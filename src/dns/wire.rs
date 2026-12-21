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

use crate::protocol::MAX_DNS_MESSAGE_BYTES;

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

/// Compression pointers followed while reading one name.
const MAX_POINTERS: usize = 32;
/// Longest name on the wire, including length bytes and the root label.
const MAX_NAME_BYTES: usize = 255;
/// Largest UDP response a client without EDNS accepts.
const MIN_UDP_PAYLOAD: usize = 512;
/// UDP payload size advertised upstream; fits one Ethernet or tunnel packet.
const UPSTREAM_UDP_PAYLOAD: u16 = 1232;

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
    #[error("too many compression pointers")]
    PointerLimit,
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

/// Reads a possibly compressed name. Returns it normalized (see [`Question`]) with the
/// offset just after its encoding at `offset`.
fn read_name(message: &[u8], offset: usize) -> Result<(String, usize), WireError> {
    let mut name = String::new();
    let mut at = offset;
    let mut end = None;
    let mut pointers = 0;
    let mut wire_len = 1;
    loop {
        let length = read_u8(message, at)?;
        match length & 0xc0 {
            0x00 if length == 0 => return Ok((name, end.unwrap_or(at + 1))),
            0x00 => {
                let length = usize::from(length);
                wire_len += length + 1;
                if wire_len > MAX_NAME_BYTES {
                    return Err(WireError::BadName);
                }
                let label = message
                    .get(at + 1..at + 1 + length)
                    .ok_or(WireError::Truncated)?;
                if !name.is_empty() {
                    name.push('.');
                }
                push_label(&mut name, label);
                at += 1 + length;
            }
            0xc0 => {
                pointers += 1;
                if pointers > MAX_POINTERS {
                    return Err(WireError::PointerLimit);
                }
                let target = usize::from(read_u16(message, at)? & 0x3fff);
                // Pointers refer to an earlier name, which lies after the header.
                if !(HEADER_BYTES..at).contains(&target) {
                    return Err(WireError::BadName);
                }
                end.get_or_insert(at + 2);
                at = target;
            }
            _ => return Err(WireError::BadName),
        }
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
        let mut message = Vec::with_capacity(HEADER_BYTES + self.question_wire.len() + 11);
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
        let mut message = self.message.clone();
        for offset in &self.ttl_offsets {
            let offset = usize::from(*offset);
            if let Ok(ttl) = read_ttl(&self.message, offset) {
                message[offset..offset + 4].copy_from_slice(&ttl.saturating_sub(age).to_be_bytes());
            }
        }
        // Equal questions have equally long encodings; letter case follows the client.
        let question_end = HEADER_BYTES + query.question_wire.len();
        message[HEADER_BYTES..question_end].copy_from_slice(&query.question_wire);
        message[..2].copy_from_slice(&query.id.to_be_bytes());
        message[2] = message[2] & !FLAG_RD | u8::from(query.recursion_desired);
        // RA = 1; AD is cleared because nothing was validated for this client.
        message[3] = FLAG_RA | self.rcode;

        let opt_bytes = if query.udp_payload.is_some() { 11 } else { 0 };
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
    fn compression_pointers_are_bounded_and_point_backwards() {
        // A self-reference and a forward reference.
        for target in [HEADER_BYTES as u8, 40] {
            let mut message = vec![0; HEADER_BYTES];
            message.extend_from_slice(&[0xc0, target]);
            message.resize(64, 0);
            assert_eq!(read_name(&message, HEADER_BYTES), Err(WireError::BadName));
        }
        // A chain of pointers, each to the previous one.
        let chain = |length: usize| {
            let mut message = vec![0; HEADER_BYTES + 1];
            let mut previous = HEADER_BYTES;
            for _ in 0..length {
                let at = message.len();
                message.extend_from_slice(&[0xc0, previous as u8]);
                previous = at;
            }
            read_name(&message, previous)
        };
        assert!(chain(MAX_POINTERS).is_ok());
        assert_eq!(chain(MAX_POINTERS + 1), Err(WireError::PointerLimit));

        // 255 bytes at most, however the name is assembled.
        let mut long = vec![0; HEADER_BYTES];
        for _ in 0..4 {
            long.push(63);
            long.extend_from_slice(&[b'a'; 63]);
        }
        long.push(0);
        assert_eq!(read_name(&long, HEADER_BYTES), Err(WireError::BadName));
        // The reserved label types 0x40 and 0x80.
        for label in [0x40, 0x80] {
            let mut message = vec![0; HEADER_BYTES];
            message.extend_from_slice(&[label, 0]);
            assert_eq!(read_name(&message, HEADER_BYTES), Err(WireError::BadName));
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
                    }
                    let _ = Answer::parse(&mutated, &question);
                }
            }
        }
    }
}
