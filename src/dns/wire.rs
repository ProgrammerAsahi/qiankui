//! A minimal, bounds-checked DNS wire codec.
//!
//! Only what a forwarding resolver needs is parsed: the header, the single question,
//! the EDNS payload size, and the TTLs and addresses of answer records. Every read is
//! checked, so malformed input yields an error and never a panic.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use thiserror::Error;

use crate::{DomainName, protocol::MAX_DNS_MESSAGE_BYTES};

/// Hard cap on the size of any message accepted or produced.
pub const MAX_MESSAGE_BYTES: usize = MAX_DNS_MESSAGE_BYTES;
pub const HEADER_BYTES: usize = 12;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
pub const TYPE_IXFR: u16 = 251;
pub const TYPE_AXFR: u16 = 252;
pub const TYPE_ANY: u16 = 255;
pub const CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

/// Longest label of a name.
const MAX_LABEL_BYTES: usize = 63;
/// Longest name on the wire, including length bytes and the root label.
const MAX_NAME_BYTES: usize = 255;
/// Largest UDP response a client without EDNS accepts.
const MIN_UDP_PAYLOAD: usize = 512;
/// UDP payload size advertised upstream; fits one Ethernet or tunnel packet.
const UPSTREAM_UDP_PAYLOAD: u16 = 1232;
/// Size of an OPT record without options.
const OPT_BYTES: usize = 11;

const FLAG_QR: u8 = 0x80;
const FLAG_TC: u8 = 0x02;
const FLAG_RD: u8 = 0x01;
const FLAG_RA: u8 = 0x80;
const OPCODE_MASK: u8 = 0x78;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum WireError {
    #[error("message ends unexpectedly")]
    Truncated,
    #[error("message exceeds {MAX_MESSAGE_BYTES} bytes")]
    TooLong,
    #[error("malformed name")]
    BadName,
    #[error("message is not a response")]
    NotAResponse,
    #[error("expected exactly one question")]
    QuestionCount,
    #[error("response does not answer the question")]
    Mismatch,
    #[error("malformed record")]
    BadRecord,
}

/// Why a client message cannot be answered normally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueryError {
    /// Too short or not a query: answering could start a response loop.
    Ignore,
    /// Answer with this response code (see [`error_response`]).
    Refuse(u8),
}

/// What is asked. The name is lowercase, without a trailing dot, and has unusual bytes
/// escaped as `\DDD`, so a dot always separates labels. The root is the empty string.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Question {
    pub name: Arc<str>,
    pub qtype: u16,
    pub qclass: u16,
}

/// A client query, reduced to what matters for answering it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Query {
    pub id: u16,
    pub recursion_desired: bool,
    pub question: Question,
    /// The question exactly as the client wrote it, including letter case.
    question_wire: Vec<u8>,
    /// The UDP payload size from EDNS, when the client sent an OPT record.
    udp_payload: Option<u16>,
}

fn read_u8(message: &[u8], offset: usize) -> Result<u8, WireError> {
    message.get(offset).copied().ok_or(WireError::Truncated)
}

fn read_bytes<const N: usize>(message: &[u8], offset: usize) -> Result<[u8; N], WireError> {
    message
        .get(offset..)
        .and_then(|rest| rest.first_chunk::<N>())
        .copied()
        .ok_or(WireError::Truncated)
}

fn read_u16(message: &[u8], offset: usize) -> Result<u16, WireError> {
    read_bytes(message, offset).map(u16::from_be_bytes)
}

/// Reads the name of a question. Returns it normalized (see [`Question`]) with the offset
/// just after its encoding at `offset`.
///
/// The name of the only question is the first one in a message, so there is nothing a
/// compression pointer could refer to but the name itself; such names are rejected, and so
/// are NUL bytes, which no host name contains. Equal names therefore always have equally
/// long encodings, which [`Answer::render`] relies on.
fn read_name(message: &[u8], offset: usize) -> Result<(String, usize), WireError> {
    let mut name = String::new();
    let mut at = offset;
    loop {
        let length = usize::from(read_u8(message, at)?);
        at += 1;
        if length == 0 {
            return Ok((name, at));
        }
        // The root label is still to come.
        if length > MAX_LABEL_BYTES || at + length + 1 - offset > MAX_NAME_BYTES {
            return Err(WireError::BadName);
        }
        let label = message.get(at..at + length).ok_or(WireError::Truncated)?;
        if label.contains(&0) {
            return Err(WireError::BadName);
        }
        if !name.is_empty() {
            name.push('.');
        }
        push_label(&mut name, label);
        at += length;
    }
}

fn push_label(name: &mut String, label: &[u8]) {
    use std::fmt::Write as _;

    for byte in label {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
            name.push(char::from(byte.to_ascii_lowercase()));
        } else {
            let _ = write!(name, "\\{byte:03}");
        }
    }
}

/// The offset just after the name at `offset`, without following pointers.
fn skip_name(message: &[u8], mut offset: usize) -> Result<usize, WireError> {
    loop {
        let length = read_u8(message, offset)?;
        match length & 0xc0 {
            0x00 if length == 0 => return Ok(offset + 1),
            0x00 => offset += 1 + usize::from(length),
            0xc0 => {
                read_u8(message, offset + 1)?;
                return Ok(offset + 2);
            }
            _ => return Err(WireError::BadName),
        }
    }
}

fn read_question(message: &[u8]) -> Result<(Question, usize), WireError> {
    if read_u16(message, 4)? != 1 {
        return Err(WireError::QuestionCount);
    }
    let (name, end) = read_name(message, HEADER_BYTES)?;
    let question = Question {
        name: name.into(),
        qtype: read_u16(message, end)?,
        qclass: read_u16(message, end + 2)?,
    };
    Ok((question, end + 4))
}

/// The fixed part of a resource record.
struct Record {
    start: usize,
    rtype: u16,
    class: u16,
    ttl_offset: usize,
    rdata: usize,
    end: usize,
}

fn read_record(message: &[u8], start: usize) -> Result<Record, WireError> {
    let fixed = skip_name(message, start)?;
    let rdata = fixed + 10;
    let end = rdata + usize::from(read_u16(message, fixed + 8)?);
    if end > message.len() {
        return Err(WireError::Truncated);
    }
    Ok(Record {
        start,
        rtype: read_u16(message, fixed)?,
        class: read_u16(message, fixed + 2)?,
        ttl_offset: fixed + 4,
        rdata,
        end,
    })
}

/// The TTL at `offset`. Values with the top bit set count as zero (RFC 2181).
fn read_ttl(message: &[u8], offset: usize) -> Result<u32, WireError> {
    let ttl = u32::from_be_bytes(read_bytes(message, offset)?);
    Ok(if ttl > i32::MAX as u32 { 0 } else { ttl })
}

impl Query {
    /// A recursive query for `name`.
    pub fn new(name: &DomainName, qtype: u16) -> Self {
        let mut question_wire = Vec::with_capacity(name.as_str().len() + 6);
        for label in name.as_str().split('.') {
            // A `DomainName` has no label above 63 bytes.
            question_wire.push(label.len() as u8);
            question_wire.extend_from_slice(label.as_bytes());
        }
        question_wire.push(0);
        question_wire.extend_from_slice(&qtype.to_be_bytes());
        question_wire.extend_from_slice(&CLASS_IN.to_be_bytes());
        Self {
            id: 0,
            recursion_desired: true,
            question: Question {
                name: name.as_str().into(),
                qtype,
                qclass: CLASS_IN,
            },
            question_wire,
            udp_payload: None,
        }
    }

    pub fn parse(message: &[u8]) -> Result<Self, QueryError> {
        let header: [u8; HEADER_BYTES] = read_bytes(message, 0).map_err(|_| QueryError::Ignore)?;
        if header[2] & FLAG_QR != 0 {
            return Err(QueryError::Ignore);
        }
        if header[2] & OPCODE_MASK != 0 {
            return Err(QueryError::Refuse(RCODE_NOTIMP));
        }
        let malformed = |_| QueryError::Refuse(RCODE_FORMERR);
        if message.len() > MAX_MESSAGE_BYTES {
            return Err(malformed(WireError::TooLong));
        }
        let (question, question_end) = read_question(message).map_err(malformed)?;
        let udp_payload = find_udp_payload(message, question_end).map_err(malformed)?;
        Ok(Self {
            id: u16::from_be_bytes([header[0], header[1]]),
            recursion_desired: header[2] & FLAG_RD != 0,
            question,
            question_wire: message[HEADER_BYTES..question_end].to_vec(),
            udp_payload,
        })
    }

    /// The largest UDP response this client accepts.
    pub fn max_udp_response(&self) -> usize {
        self.udp_payload
            .map_or(MIN_UDP_PAYLOAD, usize::from)
            .clamp(MIN_UDP_PAYLOAD, MAX_MESSAGE_BYTES)
    }

    /// Encodes the question as a fresh query for an upstream resolver.
    ///
    /// Only the question survives: client cookies, client subnets, and other options are
    /// never forwarded, which also makes the answer safe to share between clients.
    pub fn encode_upstream(&self, id: u16) -> Vec<u8> {
        let mut message = Vec::with_capacity(HEADER_BYTES + self.question_wire.len() + OPT_BYTES);
        message.extend_from_slice(&id.to_be_bytes());
        message.extend_from_slice(&[FLAG_RD, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
        let (name, fixed) = self.question_wire.split_at(self.question_wire.len() - 4);
        // Length bytes are at most 63, below 'A', so only letters change.
        message.extend(name.iter().map(u8::to_ascii_lowercase));
        message.extend_from_slice(fixed);
        push_opt(&mut message, UPSTREAM_UDP_PAYLOAD);
        message
    }
}

fn find_udp_payload(message: &[u8], mut offset: usize) -> Result<Option<u16>, WireError> {
    let records = usize::from(read_u16(message, 6)?)
        + usize::from(read_u16(message, 8)?)
        + usize::from(read_u16(message, 10)?);
    for _ in 0..records {
        let record = read_record(message, offset)?;
        if record.rtype == TYPE_OPT {
            // OPT reuses the class field for the payload size.
            return Ok(Some(record.class));
        }
        offset = record.end;
    }
    Ok(None)
}

fn push_opt(message: &mut Vec<u8>, payload: u16) {
    message.push(0);
    message.extend_from_slice(&TYPE_OPT.to_be_bytes());
    message.extend_from_slice(&payload.to_be_bytes());
    message.extend_from_slice(&[0; 6]);
}

/// A validated upstream answer, independent of the client that asked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Answer {
    /// The message without its OPT record.
    message: Vec<u8>,
    /// Where the question in `message` ends.
    question_end: usize,
    ttl_offsets: Vec<u16>,
    pub rcode: u8,
    /// Whether the server set `TC=1`.
    pub truncated: bool,
    /// Addresses in the answer section.
    pub addresses: Vec<IpAddr>,
    /// The lowest TTL in the answer section, or in the authority section when there are
    /// no answers.
    pub min_ttl: Option<u32>,
    /// `NXDOMAIN`, or `NOERROR` without a record of the requested type.
    pub negative: bool,
}

impl Answer {
    /// Parses `message`, which must be a response to `question`.
    pub fn parse(message: &[u8], question: &Question) -> Result<Self, WireError> {
        if message.len() > MAX_MESSAGE_BYTES {
            return Err(WireError::TooLong);
        }
        let header: [u8; HEADER_BYTES] = read_bytes(message, 0)?;
        if header[2] & FLAG_QR == 0 {
            return Err(WireError::NotAResponse);
        }
        let (answered, mut offset) = read_question(message)?;
        if answered != *question {
            return Err(WireError::Mismatch);
        }
        let truncated = header[2] & FLAG_TC != 0;
        let mut answer = Self {
            message: Vec::new(),
            question_end: offset,
            ttl_offsets: Vec::new(),
            rcode: header[3] & 0x0f,
            truncated,
            addresses: Vec::new(),
            min_ttl: None,
            negative: false,
        };
        if truncated {
            // The records may be cut anywhere, and the caller retries over TCP.
            answer.message = message[..offset].to_vec();
            answer.message[6..HEADER_BYTES].fill(0);
            return Ok(answer);
        }

        let mut matched = false;
        let mut end = None;
        let mut additional = 0_u16;
        for (section, count_offset) in [6, 8, 10].into_iter().enumerate() {
            for _ in 0..read_u16(message, count_offset)? {
                let record = read_record(message, offset)?;
                offset = record.end;
                if record.rtype == TYPE_OPT {
                    // Earlier records cannot refer to later ones, so cutting the message
                    // here keeps it valid. OPT is normally the last record.
                    end = Some(record.start);
                    break;
                }
                let ttl = read_ttl(message, record.ttl_offset)?;
                // Offsets are below `MAX_MESSAGE_BYTES`.
                answer.ttl_offsets.push(record.ttl_offset as u16);
                match section {
                    0 => {
                        answer.min_ttl = Some(answer.min_ttl.map_or(ttl, |min| min.min(ttl)));
                        matched |= record.rtype == question.qtype || question.qtype == TYPE_ANY;
                        answer.addresses.extend(record_address(message, &record)?);
                    }
                    1 if read_u16(message, 6)? == 0 => {
                        answer.min_ttl = Some(answer.min_ttl.map_or(ttl, |min| min.min(ttl)));
                    }
                    1 => {}
                    _ => additional += 1,
                }
            }
            if end.is_some() {
                if section != 2 {
                    return Err(WireError::BadRecord);
                }
                break;
            }
        }
        answer.negative =
            answer.rcode == RCODE_NXDOMAIN || (answer.rcode == RCODE_NOERROR && !matched);
        // Bytes after the last record carry no meaning.
        answer.message = message[..end.unwrap_or(offset)].to_vec();
        answer.message[10..HEADER_BYTES].copy_from_slice(&additional.to_be_bytes());
        Ok(answer)
    }

    /// Memory held by the variable-size parts.
    pub fn heap_bytes(&self) -> usize {
        self.message.capacity()
            + self.ttl_offsets.capacity() * size_of::<u16>()
            + self.addresses.capacity() * size_of::<IpAddr>()
    }

    /// Frees spare capacity before the answer is kept for a long time.
    pub fn shrink(&mut self) {
        self.message.shrink_to_fit();
        self.ttl_offsets.shrink_to_fit();
        self.addresses.shrink_to_fit();
    }

    /// Encodes the answer for `query`, which asked the same question, `age` seconds after
    /// it was received. A response longer than `max_bytes` is replaced by an empty one
    /// with `TC=1`, which makes the client retry over TCP.
    pub fn render(&self, query: &Query, age: u32, max_bytes: usize) -> Vec<u8> {
        // Letter case follows the client, so its question replaces the stored one. TTL
        // offsets and compression pointers only stay valid if both are equally long, which
        // equal questions are.
        let question_end = HEADER_BYTES + query.question_wire.len();
        let (Some(header), Some(records), true) = (
            self.message.first_chunk::<HEADER_BYTES>(),
            self.message.get(self.question_end..),
            question_end == self.question_end,
        ) else {
            return servfail(query);
        };
        let mut message = Vec::with_capacity(self.message.len() + OPT_BYTES);
        message.extend_from_slice(header);
        message.extend_from_slice(&query.question_wire);
        message.extend_from_slice(records);
        for offset in &self.ttl_offsets {
            let offset = usize::from(*offset);
            if let Ok(ttl) = read_ttl(&self.message, offset)
                && let Some(field) = message.get_mut(offset..offset + 4)
            {
                field.copy_from_slice(&ttl.saturating_sub(age).to_be_bytes());
            }
        }
        message[..2].copy_from_slice(&query.id.to_be_bytes());
        message[2] = message[2] & !FLAG_RD | u8::from(query.recursion_desired);
        // RA = 1; AD is cleared because nothing was validated for this client.
        message[3] = FLAG_RA | self.rcode;

        let opt_bytes = query.udp_payload.map_or(0, |_| OPT_BYTES);
        if message.len() + opt_bytes > max_bytes {
            message.truncate(question_end);
            message[2] |= FLAG_TC;
            message[6..HEADER_BYTES].fill(0);
        }
        finish_opt(&mut message, query);
        message
    }
}

fn record_address(message: &[u8], record: &Record) -> Result<Option<IpAddr>, WireError> {
    if record.class != CLASS_IN {
        return Ok(None);
    }
    let length = record.end - record.rdata;
    match (record.rtype, length) {
        (TYPE_A, 4) => {
            let octets: [u8; 4] = read_bytes(message, record.rdata)?;
            Ok(Some(Ipv4Addr::from(octets).into()))
        }
        (TYPE_AAAA, 16) => {
            let octets: [u8; 16] = read_bytes(message, record.rdata)?;
            Ok(Some(Ipv6Addr::from(octets).into()))
        }
        (TYPE_A | TYPE_AAAA, _) => Err(WireError::BadRecord),
        _ => Ok(None),
    }
}

/// Appends an OPT record when the client sent one (RFC 6891).
fn finish_opt(message: &mut Vec<u8>, query: &Query) {
    if query.udp_payload.is_some() {
        push_opt(message, MAX_MESSAGE_BYTES as u16);
        let additional = u16::from_be_bytes([message[10], message[11]]) + 1;
        message[10..HEADER_BYTES].copy_from_slice(&additional.to_be_bytes());
    }
}

fn synthesize(query: &Query, rcode: u8, negative_ttl: Option<u32>) -> Vec<u8> {
    let mut message = Vec::with_capacity(HEADER_BYTES + query.question_wire.len() + 45);
    message.extend_from_slice(&query.id.to_be_bytes());
    message.push(FLAG_QR | u8::from(query.recursion_desired));
    message.push(FLAG_RA | rcode);
    message.extend_from_slice(&[0, 1, 0, 0, 0, u8::from(negative_ttl.is_some()), 0, 0]);
    message.extend_from_slice(&query.question_wire);
    if let Some(ttl) = negative_ttl {
        // Clients cache a negative answer only when a SOA record says for how long.
        message.extend_from_slice(&[0xc0, HEADER_BYTES as u8]);
        message.extend_from_slice(&TYPE_SOA.to_be_bytes());
        message.extend_from_slice(&CLASS_IN.to_be_bytes());
        message.extend_from_slice(&ttl.to_be_bytes());
        message.extend_from_slice(&22_u16.to_be_bytes());
        // Root MNAME and RNAME, then serial, refresh, retry, expire, and minimum.
        message.extend_from_slice(&[0, 0]);
        for value in [1, 3_600, 600, 86_400, ttl] {
            message.extend_from_slice(&value.to_be_bytes());
        }
    }
    finish_opt(&mut message, query);
    message
}

/// `NOERROR` without answers: the name may exist, but not with this record type.
pub fn nodata(query: &Query, ttl: u32) -> Vec<u8> {
    synthesize(query, RCODE_NOERROR, Some(ttl))
}

/// `NXDOMAIN`: the name does not exist.
pub fn nxdomain(query: &Query, ttl: u32) -> Vec<u8> {
    synthesize(query, RCODE_NXDOMAIN, Some(ttl))
}

pub fn servfail(query: &Query) -> Vec<u8> {
    synthesize(query, RCODE_SERVFAIL, None)
}

pub fn refused(query: &Query) -> Vec<u8> {
    synthesize(query, RCODE_REFUSED, None)
}

/// A header-only error response to a message whose question could not be parsed.
/// Returns `None` when the message is too short to carry an ID.
pub fn error_response(message: &[u8], rcode: u8) -> Option<Vec<u8>> {
    let header = message.first_chunk::<HEADER_BYTES>()?;
    let flags = FLAG_QR | header[2] & (OPCODE_MASK | FLAG_RD);
    let mut response = vec![header[0], header[1], flags, FLAG_RA | rcode & 0x0f];
    response.resize(HEADER_BYTES, 0);
    Some(response)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A query for `name` with RD set.
    pub(in crate::dns) fn query_bytes(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut message = id.to_be_bytes().to_vec();
        message.extend_from_slice(&[FLAG_RD, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.').filter(|label| !label.is_empty()) {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&qtype.to_be_bytes());
        message.extend_from_slice(&CLASS_IN.to_be_bytes());
        message
    }

    /// A response to `query` with one record per `(rtype, ttl, rdata)`, all owned by the
    /// name in the question. An OPT record in the query is not echoed.
    pub(in crate::dns) fn response_bytes(
        query: &[u8],
        rcode: u8,
        answers: &[(u16, u32, &[u8])],
    ) -> Vec<u8> {
        let end = read_question(query).unwrap().1;
        let mut message = query[..end].to_vec();
        message[2] |= FLAG_QR;
        message[3] = FLAG_RA | rcode;
        message[6..HEADER_BYTES].fill(0);
        message[7] = answers.len() as u8;
        for (rtype, ttl, rdata) in answers {
            message.extend_from_slice(&[0xc0, 0x0c]);
            message.extend_from_slice(&rtype.to_be_bytes());
            message.extend_from_slice(&CLASS_IN.to_be_bytes());
            message.extend_from_slice(&ttl.to_be_bytes());
            message.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            message.extend_from_slice(rdata);
        }
        message
    }

    fn with_opt(mut message: Vec<u8>, payload: u16) -> Vec<u8> {
        push_opt(&mut message, payload);
        message[11] += 1;
        message
    }

    #[test]
    fn parses_and_normalizes_queries() {
        let query = Query::parse(&query_bytes(0x1234, "WwW.Example.COM", TYPE_A)).unwrap();
        assert_eq!(query.id, 0x1234);
        assert!(query.recursion_desired);
        assert_eq!(&*query.question.name, "www.example.com");
        assert_eq!(
            (query.question.qtype, query.question.qclass),
            (TYPE_A, CLASS_IN)
        );
        assert_eq!(query.max_udp_response(), 512);

        let root = Query::parse(&query_bytes(1, "", 2)).unwrap();
        assert_eq!(&*root.question.name, "");

        // A dot inside a label is escaped and cannot pose as a separator.
        let odd = Query::parse(&query_bytes(1, "a\u{1}b", TYPE_A)).unwrap();
        assert_eq!(&*odd.question.name, "a\\001b");
        let mut dotted = query_bytes(1, "axlan", TYPE_A);
        dotted[HEADER_BYTES + 2] = b'.';
        assert_eq!(&*Query::parse(&dotted).unwrap().question.name, "a\\046lan");

        for (payload, limit) in [(100, 512), (1232, 1232), (65_000, MAX_MESSAGE_BYTES)] {
            let query =
                Query::parse(&with_opt(query_bytes(1, "a.example", TYPE_A), payload)).unwrap();
            assert_eq!(query.max_udp_response(), limit);
        }
    }

    #[test]
    fn refuses_what_is_not_a_plain_query() {
        let plain = query_bytes(7, "a.example", TYPE_A);
        assert_eq!(Query::parse(&plain[..11]), Err(QueryError::Ignore));
        let mut response = plain.clone();
        response[2] |= FLAG_QR;
        assert_eq!(Query::parse(&response), Err(QueryError::Ignore));
        let mut notify = plain.clone();
        notify[2] |= 4 << 3;
        assert_eq!(Query::parse(&notify), Err(QueryError::Refuse(RCODE_NOTIMP)));
        let mut two_questions = plain.clone();
        two_questions[5] = 2;
        let mut oversized = plain.clone();
        oversized.resize(MAX_MESSAGE_BYTES + 1, 0);
        for broken in [two_questions, oversized] {
            assert_eq!(
                Query::parse(&broken),
                Err(QueryError::Refuse(RCODE_FORMERR))
            );
        }

        let error = error_response(&notify, RCODE_NOTIMP).unwrap();
        assert_eq!(error.len(), HEADER_BYTES);
        assert_eq!(&error[..2], &[0, 7]);
        assert_eq!(error[2], FLAG_QR | 4 << 3 | FLAG_RD);
        assert_eq!(error[3] & 0x0f, RCODE_NOTIMP);
        assert_eq!(error_response(&plain[..5], RCODE_FORMERR), None);
    }

    #[test]
    fn question_names_are_bounded_and_uncompressed() {
        let read = |encoded: &[u8]| {
            let mut message = vec![0; HEADER_BYTES];
            message.extend_from_slice(encoded);
            read_name(&message, HEADER_BYTES)
        };
        // 255 bytes at most, including length bytes and the root label.
        let mut long = [&[63][..], &[b'a'; 63]].concat().repeat(3);
        long.push(61);
        long.extend_from_slice(&[b'a'; 61]);
        long.push(0);
        assert_eq!(long.len(), MAX_NAME_BYTES);
        assert_eq!(read(&long).unwrap().1, HEADER_BYTES + MAX_NAME_BYTES);
        long[192] = 62;
        long.insert(193, b'a');
        assert_eq!(read(&long), Err(WireError::BadName));
        assert_eq!(read(&[3, b'a']), Err(WireError::Truncated));
        // The reserved label types 0x40 and 0x80, and compression pointers.
        for label in [0x40, 0x80, 0xc0] {
            assert_eq!(read(&[label, 0]), Err(WireError::BadName));
        }
    }

    /// The same name in encodings of different lengths once made `render` write past the
    /// question, because an answer to one was used for the other.
    #[test]
    fn ambiguous_question_encodings_are_refused() {
        let query = |name: &[u8], rest: &[u8]| {
            let header = [0, 1, FLAG_RD, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            Query::parse(&[&header, name, rest].concat())
        };
        let a_in = [0, TYPE_A as u8, 0, CLASS_IN as u8];
        for (name, rest) in [
            // A NUL inside a label serves as the root label for a pointer into it.
            (&[2, 0, b'a', 0xc0, 0x0d][..], &a_in[..]),
            (&[2, 0, b'a', 0], &a_in),
            // Without a NUL: the pointer reads a label that spans itself and the type.
            (&[2, 5, b'a', 0xc0, 0x0d], &[1, 1, 0, 1]),
        ] {
            assert_eq!(
                query(name, rest),
                Err(QueryError::Refuse(RCODE_FORMERR)),
                "{name:?}"
            );
        }
    }

    #[test]
    fn rendering_for_a_question_of_another_length_fails_cleanly() {
        let raw = query_bytes(1, "a.example", TYPE_A);
        let question = Query::parse(&raw).unwrap().question;
        let answer = Answer::parse(&response_bytes(&raw, 0, &[]), &question).unwrap();
        for name in ["", "b.a.much.longer.example"] {
            let other = Query::parse(&query_bytes(2, name, TYPE_A)).unwrap();
            assert_eq!(answer.render(&other, 0, 512), servfail(&other));
        }
    }

    #[test]
    fn upstream_queries_carry_only_the_question() {
        let client = with_opt(query_bytes(9, "MiXed.Example", TYPE_AAAA), 4096);
        let query = Query::parse(&client).unwrap();
        let upstream = query.encode_upstream(0xabcd);
        let parsed = Query::parse(&upstream).unwrap();
        assert_eq!(parsed.id, 0xabcd);
        assert_eq!(parsed.question, query.question);
        let name = DomainName::parse("mixed.example").unwrap();
        assert_eq!(
            Query::new(&name, TYPE_AAAA).encode_upstream(0xabcd),
            upstream
        );
        assert_eq!(parsed.udp_payload, Some(UPSTREAM_UDP_PAYLOAD));
        assert!(
            parsed
                .question_wire
                .starts_with(b"\x05mixed\x07example\x00")
        );
    }

    #[test]
    fn answers_expose_addresses_ttls_and_negativity() {
        let raw = query_bytes(1, "a.example", TYPE_A);
        let question = Query::parse(&raw).unwrap().question;
        let answer = Answer::parse(
            &response_bytes(
                &raw,
                0,
                &[
                    (TYPE_CNAME, 300, &[0xc0, 0x0c]),
                    (TYPE_A, 60, &[192, 0, 2, 1]),
                    (TYPE_A, 90, &[192, 0, 2, 2]),
                ],
            ),
            &question,
        )
        .unwrap();
        assert_eq!(
            answer.addresses,
            ["192.0.2.1", "192.0.2.2"].map(|ip| ip.parse::<IpAddr>().unwrap())
        );
        assert_eq!(answer.min_ttl, Some(60));
        assert!(!answer.negative && !answer.truncated);

        // Only a CNAME means the requested type does not exist.
        let cname = response_bytes(&raw, 0, &[(TYPE_CNAME, 300, &[0xc0, 0x0c])]);
        assert!(Answer::parse(&cname, &question).unwrap().negative);
        let missing = Answer::parse(&response_bytes(&raw, 3, &[]), &question).unwrap();
        assert!(missing.negative);
        assert_eq!((missing.rcode, missing.min_ttl), (RCODE_NXDOMAIN, None));
        let failed = Answer::parse(&response_bytes(&raw, 2, &[]), &question).unwrap();
        assert!(!failed.negative);

        // A TTL with the top bit set counts as zero.
        let huge = response_bytes(&raw, 0, &[(TYPE_A, u32::MAX, &[192, 0, 2, 1])]);
        assert_eq!(Answer::parse(&huge, &question).unwrap().min_ttl, Some(0));

        let v6 = query_bytes(1, "a.example", TYPE_AAAA);
        let ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let answer = Answer::parse(
            &response_bytes(&v6, 0, &[(TYPE_AAAA, 5, &ip.octets())]),
            &Query::parse(&v6).unwrap().question,
        )
        .unwrap();
        assert_eq!(answer.addresses, [IpAddr::V6(ip)]);
    }

    #[test]
    fn answers_must_match_the_question() {
        let raw = query_bytes(1, "a.example", TYPE_A);
        let question = Query::parse(&raw).unwrap().question;
        assert_eq!(Answer::parse(&raw, &question), Err(WireError::NotAResponse));
        for other in [
            query_bytes(1, "b.example", TYPE_A),
            query_bytes(1, "a.example", TYPE_AAAA),
        ] {
            assert_eq!(
                Answer::parse(&response_bytes(&other, 0, &[]), &question),
                Err(WireError::Mismatch)
            );
        }
        let short_address = response_bytes(&raw, 0, &[(TYPE_A, 1, &[1, 2, 3])]);
        assert_eq!(
            Answer::parse(&short_address, &question),
            Err(WireError::BadRecord)
        );
    }

    #[test]
    fn rendering_adapts_a_shared_answer_to_each_client() {
        let first = query_bytes(1, "a.example", TYPE_A);
        let question = Query::parse(&first).unwrap().question;
        let upstream = with_opt(
            response_bytes(&first, 0, &[(TYPE_A, 60, &[192, 0, 2, 1])]),
            1232,
        );
        let answer = Answer::parse(&upstream, &question).unwrap();

        let mut raw = query_bytes(0xbeef, "A.eXample", TYPE_A);
        raw[2] = 0;
        let client = Query::parse(&raw).unwrap();
        let rendered = answer.render(&client, 25, 512);
        assert_eq!(&rendered[..2], &[0xbe, 0xef]);
        assert_eq!(rendered[2] & FLAG_RD, 0);
        assert_eq!(rendered[HEADER_BYTES..raw.len()], raw[HEADER_BYTES..]);
        // The upstream's OPT record is not passed to a client without EDNS.
        assert_eq!(&rendered[10..12], &[0, 0]);
        let parsed = Answer::parse(&rendered, &question).unwrap();
        assert_eq!(parsed.min_ttl, Some(35));
        assert_eq!(parsed.addresses, answer.addresses);
        let expired = answer.render(&client, 100, 512);
        assert_eq!(Answer::parse(&expired, &question).unwrap().min_ttl, Some(0));

        let edns = Query::parse(&with_opt(raw.clone(), 1232)).unwrap();
        let rendered = answer.render(&edns, 0, 512);
        assert_eq!(&rendered[10..12], &[0, 1]);
        assert_eq!(
            find_udp_payload(&rendered, raw.len()).unwrap(),
            Some(MAX_MESSAGE_BYTES as u16)
        );
    }

    #[test]
    fn oversized_and_truncated_answers_set_tc() {
        let raw = query_bytes(1, "a.example", TYPE_A);
        let query = Query::parse(&raw).unwrap();
        let records = vec![(TYPE_A, 60, &[192, 0, 2, 1][..]); 60];
        let answer = Answer::parse(&response_bytes(&raw, 0, &records), &query.question).unwrap();
        assert_eq!(answer.addresses.len(), 60);
        let small = answer.render(&query, 0, 512);
        assert_eq!(small.len(), raw.len());
        assert_ne!(small[2] & FLAG_TC, 0);
        assert_eq!(&small[6..12], &[0; 6]);
        let full = answer.render(&query, 0, MAX_MESSAGE_BYTES);
        assert_eq!(full[2] & FLAG_TC, 0);

        // A truncated response is recognized even when its records are cut short.
        let mut cut = response_bytes(&raw, 0, &records);
        cut[2] |= FLAG_TC;
        cut.truncate(200);
        let answer = Answer::parse(&cut, &query.question).unwrap();
        assert!(answer.truncated && answer.addresses.is_empty());
    }

    #[test]
    fn tc_is_set_only_beyond_the_advertised_udp_size() {
        // (advertised EDNS size, the limit that applies)
        for (advertised, limit) in [
            (None, 512),
            (Some(0), 512),
            (Some(100), 512),
            (Some(511), 512),
            (Some(512), 512),
            (Some(513), 513),
            (Some(1232), 1232),
            (Some(u16::MAX), MAX_MESSAGE_BYTES.min(usize::from(u16::MAX))),
        ] {
            let mut raw = query_bytes(1, "a.example", TYPE_A);
            if let Some(size) = advertised {
                raw = with_opt(raw, size);
            }
            let query = Query::parse(&raw).unwrap();
            assert_eq!(query.max_udp_response(), limit, "{advertised:?}");
        }

        // Answers of exactly the limit and one byte more, with and without EDNS. The
        // length of the name pads the message to the byte.
        for (advertised, records, name_length) in [(None, 30, 14), (Some(100), 29, 19)] {
            for extra in [0, 1] {
                let name = format!("{}.example", "a".repeat(name_length + extra - 8));
                let plain = query_bytes(1, &name, TYPE_A);
                let raw = match advertised {
                    Some(size) => with_opt(plain.clone(), size),
                    None => plain.clone(),
                };
                let query = Query::parse(&raw).unwrap();
                let answers = vec![(TYPE_A, 60, &[192, 0, 2, 1][..]); records];
                let answer =
                    Answer::parse(&response_bytes(&plain, 0, &answers), &query.question).unwrap();
                let unlimited = answer.render(&query, 0, MAX_MESSAGE_BYTES);
                assert_eq!(unlimited.len(), 512 + extra, "{advertised:?}");

                let rendered = answer.render(&query, 0, query.max_udp_response());
                if extra == 0 {
                    assert_eq!(rendered, unlimited, "{advertised:?}");
                    assert_eq!(rendered[2] & FLAG_TC, 0, "{advertised:?}");
                } else {
                    assert_ne!(rendered[2] & FLAG_TC, 0, "{advertised:?}");
                    assert_eq!(&rendered[6..8], &[0, 0], "no answers");
                    assert!(rendered.len() < 512);
                }
            }
        }
    }

    #[test]
    fn builders_preserve_the_id_rd_and_question() {
        let raw = query_bytes(0x4242, "Blocked.Example", TYPE_AAAA);
        let query = Query::parse(&raw).unwrap();
        for (message, rcode, authority) in [
            (nodata(&query, 60), RCODE_NOERROR, 1),
            (nxdomain(&query, 60), RCODE_NXDOMAIN, 1),
            (servfail(&query), RCODE_SERVFAIL, 0),
            (refused(&query), RCODE_REFUSED, 0),
        ] {
            assert_eq!(&message[..2], &[0x42, 0x42]);
            assert_eq!(message[2], FLAG_QR | FLAG_RD);
            assert_eq!(message[3], FLAG_RA | rcode);
            assert_eq!(&message[4..12], &[0, 1, 0, 0, 0, authority, 0, 0]);
            assert_eq!(message[HEADER_BYTES..raw.len()], raw[HEADER_BYTES..]);
            let parsed = Answer::parse(&message, &query.question).unwrap();
            assert!(parsed.addresses.is_empty());
            assert_eq!(parsed.min_ttl, (authority == 1).then_some(60));
        }
    }

    #[test]
    fn malformed_messages_never_panic() {
        let raw = query_bytes(1, "a.example", TYPE_A);
        let question = Query::parse(&raw).unwrap().question;
        let response = with_opt(
            response_bytes(
                &raw,
                0,
                &[
                    (TYPE_CNAME, 300, &[0xc0, 0x0c]),
                    (TYPE_A, 60, &[192, 0, 2, 1]),
                ],
            ),
            1232,
        );
        let answer = Answer::parse(&response, &question).unwrap();
        for sample in [with_opt(raw, 512), response] {
            for end in 0..sample.len() {
                let _ = Query::parse(&sample[..end]);
                let _ = Answer::parse(&sample[..end], &question);
            }
            for at in 0..sample.len() {
                for value in 0..=u8::MAX {
                    let mut mutated = sample.clone();
                    mutated[at] = value;
                    if let Ok(query) = Query::parse(&mutated) {
                        let _ = query.encode_upstream(1);
                        let _ = nodata(&query, 1);
                        let _ = answer.render(&query, 1, MAX_MESSAGE_BYTES);
                    }
                    let _ = Answer::parse(&mutated, &question);
                }
            }
        }
    }

    /// A query with the given section counts and everything after the header.
    fn raw_message(counts: [u16; 4], body: &[u8]) -> Vec<u8> {
        let mut message = vec![0xab, 0xcd, FLAG_RD, 0];
        message.extend(counts.iter().flat_map(|count| count.to_be_bytes()));
        message.extend_from_slice(body);
        message
    }

    /// The same message as a response.
    fn as_response(message: &[u8]) -> Vec<u8> {
        let mut response = message.to_vec();
        if let Some(flags) = response.get_mut(2) {
            *flags |= FLAG_QR;
        }
        response
    }

    #[test]
    fn hostile_messages_are_rejected_cleanly() {
        const ONE: [u16; 4] = [1, 0, 0, 0];
        const A_IN: [u8; 4] = [0, TYPE_A as u8, 0, CLASS_IN as u8];
        let question = Query::parse(&query_bytes(1, "a.example", TYPE_A))
            .unwrap()
            .question;
        let named = |name: &[u8]| raw_message(ONE, &[name, &A_IN].concat());
        let plain = b"\x01a\x07example\x00\x00\x01\x00\x01";
        let with_record =
            |counts: [u16; 4], record: &[u8]| raw_message(counts, &[&plain[..], record].concat());
        let sized = |length: usize| {
            let mut message = raw_message(ONE, plain);
            message.resize(length, 0xff);
            message
        };
        // Four labels that take 256 bytes with the root label, one more than allowed.
        let mut long_name = [&[63][..], &[b'a'; 63]].concat().repeat(3);
        long_name.push(62);
        long_name.extend_from_slice(&[b'a'; 62]);
        long_name.push(0);
        assert_eq!(long_name.len(), MAX_NAME_BYTES + 1);

        let truncated = WireError::Truncated;
        let bad_name = WireError::BadName;
        let count = WireError::QuestionCount;
        let cases = [
            // Questions that end too early.
            ("no question", raw_message(ONE, &[]), truncated),
            ("cut label", raw_message(ONE, b"\x07exam"), truncated),
            ("no root label", raw_message(ONE, b"\x01a"), truncated),
            ("no type", raw_message(ONE, b"\x01a\x00"), truncated),
            ("cut type", raw_message(ONE, b"\x01a\x00\x00"), truncated),
            (
                "no class",
                raw_message(ONE, b"\x01a\x00\x00\x01"),
                truncated,
            ),
            (
                "cut class",
                raw_message(ONE, b"\x01a\x00\x00\x01\x00"),
                truncated,
            ),
            // Compressed question names. The first name starts at offset 0x0c.
            ("pointer to itself", named(b"\xc0\x0c"), bad_name),
            ("pointer cycle", named(b"\xc0\x0e\xc0\x0c"), bad_name),
            ("label and pointer back", named(b"\x01a\xc0\x0c"), bad_name),
            ("forward pointer", named(b"\xc0\x12\x01a\x00"), bad_name),
            ("pointer out of bounds", named(b"\xff\xff"), bad_name),
            ("pointer to the header", named(b"\xc0\x00"), bad_name),
            ("half a pointer", raw_message(ONE, b"\xc0"), bad_name),
            // Labels and names that are too long, and reserved label types.
            (
                "64-byte label",
                named(&[&[64][..], &[b'a'; 64], &[0]].concat()),
                bad_name,
            ),
            ("label type 0x40", named(b"\x41a\x00"), bad_name),
            ("label type 0x80", named(b"\x80\x00"), bad_name),
            ("label type 0xbf", named(b"\xbfa\x00"), bad_name),
            ("256-byte name", named(&long_name), bad_name),
            ("NUL in a label", named(b"\x03a\x00b\x00"), bad_name),
            ("NUL label", named(b"\x01\x00\x00"), bad_name),
            // Section counts that do not match the content.
            ("no questions", raw_message([0; 4], &[]), count),
            ("uncounted question", raw_message([0; 4], plain), count),
            (
                "two questions",
                raw_message([2, 0, 0, 0], &plain.repeat(2)),
                count,
            ),
            (
                "65535 questions",
                raw_message([u16::MAX, 0, 0, 0], plain),
                count,
            ),
            ("missing answer", with_record([1, 1, 0, 0], &[]), truncated),
            (
                "missing authority",
                with_record([1, 0, u16::MAX, 0], &[]),
                truncated,
            ),
            (
                "missing additional",
                with_record([1, 0, 0, u16::MAX], &[]),
                truncated,
            ),
            (
                "every count at its maximum",
                with_record([1, u16::MAX, u16::MAX, u16::MAX], &[0; 11]),
                truncated,
            ),
            // Broken records.
            (
                "record without fixed part",
                with_record([1, 1, 0, 0], b"\xc0\x0c"),
                truncated,
            ),
            (
                "half an owner pointer",
                with_record([1, 1, 0, 0], b"\xc0"),
                truncated,
            ),
            (
                "owner label past the end",
                with_record([1, 1, 0, 0], b"\x3fa"),
                truncated,
            ),
            (
                "reserved owner label type",
                with_record(
                    [1, 1, 0, 0],
                    b"\x40\x00\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00",
                ),
                bad_name,
            ),
            (
                "RDLENGTH past the end",
                with_record(
                    [1, 1, 0, 0],
                    b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\xff\xff\xc0\x00\x02\x01",
                ),
                truncated,
            ),
            (
                "cut OPT record",
                with_record([1, 0, 0, 1], b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00"),
                truncated,
            ),
            // Messages above the size limit, whatever they contain.
            (
                "one byte too long",
                sized(MAX_MESSAGE_BYTES + 1),
                WireError::TooLong,
            ),
            (
                "largest datagram",
                sized(usize::from(u16::MAX)),
                WireError::TooLong,
            ),
        ];
        for (label, message, error) in &cases {
            assert_eq!(
                Query::parse(message),
                Err(QueryError::Refuse(RCODE_FORMERR)),
                "{label}"
            );
            let refusal = error_response(message, RCODE_FORMERR).unwrap();
            assert_eq!(refusal.len(), HEADER_BYTES, "{label}");
            assert_eq!(refusal[..2], message[..2], "{label}");
            assert_eq!(refusal[2] & FLAG_QR, FLAG_QR, "{label}");
            assert_eq!(refusal[4..], [0; 8], "{label}");
            assert_eq!(
                Answer::parse(&as_response(message), &question),
                Err(*error),
                "{label}"
            );
        }

        // Without a whole header there is nothing to answer.
        let whole = raw_message(ONE, plain);
        for length in 0..HEADER_BYTES {
            let message = &whole[..length];
            assert_eq!(Query::parse(message), Err(QueryError::Ignore), "{length}");
            assert_eq!(error_response(message, RCODE_FORMERR), None, "{length}");
            assert_eq!(
                Answer::parse(&as_response(message), &question),
                Err(WireError::Truncated),
                "{length}"
            );
        }
    }

    /// Records are copied without following compression pointers, so hostile pointers in
    /// them can neither loop nor read out of bounds.
    #[test]
    fn hostile_record_names_are_never_followed() {
        let raw = query_bytes(1, "a.example", TYPE_A);
        let query = Query::parse(&raw).unwrap();
        let first_record = raw.len() as u8;
        for (label, owner) in [
            ("to itself", vec![0xc0, first_record]),
            ("into its own record", vec![0xc0, first_record + 2]),
            ("cycle", vec![1, b'a', 0xc0, first_record]),
            ("forward", vec![0xc0, first_record + 40]),
            ("out of bounds", vec![0xff, 0xff]),
        ] {
            let mut message = as_response(&raw);
            message[7] = 1;
            message.extend_from_slice(&owner);
            message.extend_from_slice(&[0, TYPE_A as u8, 0, CLASS_IN as u8]);
            message.extend_from_slice(&[0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
            let answer = Answer::parse(&message, &query.question).unwrap();
            assert_eq!(answer.addresses, [IpAddr::from([192, 0, 2, 1])], "{label}");
            let rendered = answer.render(&query, 20, MIN_UDP_PAYLOAD);
            assert_eq!(rendered.len(), message.len(), "{label}");
            let reparsed = Answer::parse(&rendered, &query.question).unwrap();
            assert_eq!(reparsed.min_ttl, Some(40), "{label}");
        }
    }

    #[test]
    fn trailing_garbage_is_never_passed_on() {
        let raw = query_bytes(1, "a.example", TYPE_A);
        let clean = Query::parse(&raw).unwrap();
        let mut padded = raw.clone();
        padded.resize(MAX_MESSAGE_BYTES, 0xff);
        let query = Query::parse(&padded).unwrap();
        assert_eq!(query, clean);
        assert_eq!(query.encode_upstream(7), clean.encode_upstream(7));

        let response = response_bytes(&raw, 0, &[(TYPE_A, 60, &[192, 0, 2, 1])]);
        let expected = Answer::parse(&response, &query.question).unwrap();
        let mut padded = response.clone();
        padded.resize(MAX_MESSAGE_BYTES, 0xff);
        let answer = Answer::parse(&padded, &query.question).unwrap();
        assert_eq!(answer, expected);
        assert_eq!(answer.render(&query, 0, MAX_MESSAGE_BYTES), response);

        // With TC=1 the counts are meaningless, and so is everything after the question.
        padded[2] |= FLAG_TC;
        padded[6..HEADER_BYTES].fill(0xff);
        let answer = Answer::parse(&padded, &query.question).unwrap();
        assert!(answer.truncated && answer.addresses.is_empty());
        let rendered = answer.render(&query, 0, MAX_MESSAGE_BYTES);
        assert_eq!(rendered.len(), raw.len());
        assert_eq!(rendered[6..HEADER_BYTES], [0; 6]);
        assert_ne!(rendered[2] & FLAG_TC, 0);
    }

    #[test]
    fn misplaced_opt_records_are_rejected() {
        let raw = query_bytes(1, "a.example", TYPE_A);
        let question = Query::parse(&raw).unwrap().question;
        for count_at in [7, 9] {
            let mut message = as_response(&raw);
            push_opt(&mut message, 1232);
            message[count_at] = 1;
            assert_eq!(
                Answer::parse(&message, &question),
                Err(WireError::BadRecord)
            );
        }
    }
}
