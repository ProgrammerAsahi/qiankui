use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
const INITIAL_CAPACITY: usize = 512;

#[derive(Debug, Error)]
pub enum HeaderError {
    #[error("connection ended before the HTTP header")]
    UnexpectedEof,
    #[error("HTTP header exceeds the configured limit")]
    TooLarge,
    #[error("HTTP header line is malformed")]
    Malformed,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Reads an HTTP/1.1 header block terminated by an empty CRLF line.
///
/// Every line must end in CRLF. The reader never consumes, and the returned buffer
/// never holds, more than [`MAX_HEADER_BYTES`] bytes, even when the peer sends an
/// endless line without a newline. Bytes after the header stay buffered in `reader`.
pub async fn read_header<R>(reader: &mut R) -> Result<Vec<u8>, HeaderError>
where
    R: AsyncBufRead + Unpin,
{
    let mut header = Vec::new();
    let mut line_start = 0;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(HeaderError::UnexpectedEof);
        }

        let remaining = MAX_HEADER_BYTES - header.len();
        let window = &available[..available.len().min(remaining)];
        let Some(newline) = window.iter().position(|byte| *byte == b'\n') else {
            if window.len() == remaining {
                // The header is full and the current line is still unterminated.
                return Err(HeaderError::TooLarge);
            }
            let taken = window.len();
            extend_bounded(&mut header, window);
            reader.consume(taken);
            continue;
        };

        let taken = newline + 1;
        extend_bounded(&mut header, &window[..taken]);
        reader.consume(taken);

        let line = &header[line_start..];
        if line.len() < 2 || line[line.len() - 2] != b'\r' {
            return Err(HeaderError::Malformed);
        }
        if line.len() == 2 {
            return Ok(header);
        }
        line_start = header.len();
    }
}

/// Appends `bytes` while keeping the allocation within [`MAX_HEADER_BYTES`].
fn extend_bounded(header: &mut Vec<u8>, bytes: &[u8]) {
    let required = header.len() + bytes.len();
    debug_assert!(required <= MAX_HEADER_BYTES);
    if required > header.capacity() {
        let target = (header.capacity() * 2)
            .max(required)
            .clamp(INITIAL_CAPACITY, MAX_HEADER_BYTES);
        header.reserve_exact(target - header.len());
    }
    header.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use tokio::io::{AsyncRead, AsyncReadExt, BufReader, ReadBuf};

    use super::*;

    /// An endless stream of a single byte that records how much was consumed.
    struct Endless {
        chunk: Vec<u8>,
        consumed: usize,
    }

    impl AsyncRead for Endless {
        fn poll_read(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let count = buffer.remaining().min(this.chunk.len());
            buffer.put_slice(&this.chunk[..count]);
            this.consumed += count;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncBufRead for Endless {
        fn poll_fill_buf(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<&[u8]>> {
            Poll::Ready(Ok(&self.get_mut().chunk))
        }

        fn consume(self: Pin<&mut Self>, amount: usize) {
            self.get_mut().consumed += amount;
        }
    }

    #[tokio::test]
    async fn endless_line_is_rejected_without_reading_past_the_limit() {
        let mut stream = Endless {
            chunk: vec![b'a'; 4096 + 7],
            consumed: 0,
        };
        assert!(matches!(
            read_header(&mut stream).await,
            Err(HeaderError::TooLarge)
        ));
        assert!(stream.consumed <= MAX_HEADER_BYTES, "{}", stream.consumed);

        // A single huge buffered chunk must not be consumed either.
        let mut stream = Endless {
            chunk: vec![b'a'; MAX_HEADER_BYTES * 4],
            consumed: 0,
        };
        assert!(matches!(
            read_header(&mut stream).await,
            Err(HeaderError::TooLarge)
        ));
        assert!(stream.consumed <= MAX_HEADER_BYTES, "{}", stream.consumed);
    }

    #[tokio::test]
    async fn oversized_header_with_many_lines_is_rejected() {
        let line = b"X-Filler: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
        let mut input = b"CONNECT example.com:443 HTTP/1.1\r\n".to_vec();
        while input.len() <= MAX_HEADER_BYTES {
            input.extend_from_slice(line);
        }
        input.extend_from_slice(b"\r\n");
        let mut reader = BufReader::new(input.as_slice());
        assert!(matches!(
            read_header(&mut reader).await,
            Err(HeaderError::TooLarge)
        ));
    }

    #[tokio::test]
    async fn reads_crlf_header_and_leaves_body_buffered() {
        let input = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\npayload";
        // A tiny buffer forces lines and CRLF pairs to straddle reads.
        let mut reader = BufReader::with_capacity(3, input.as_slice());
        let header = read_header(&mut reader).await.unwrap();
        assert_eq!(
            header,
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        );
        assert!(header.capacity() <= MAX_HEADER_BYTES);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"payload");
    }

    #[tokio::test]
    async fn header_exactly_at_limit_is_accepted() {
        let mut input = b"CONNECT example.com:443 HTTP/1.1\r\nX-Pad: ".to_vec();
        let padding = MAX_HEADER_BYTES - input.len() - 4;
        input.extend(std::iter::repeat_n(b'a', padding));
        input.extend_from_slice(b"\r\n\r\n");
        assert_eq!(input.len(), MAX_HEADER_BYTES);
        let mut reader = BufReader::new(input.as_slice());
        let header = read_header(&mut reader).await.unwrap();
        assert_eq!(header.len(), MAX_HEADER_BYTES);
        assert!(header.capacity() <= MAX_HEADER_BYTES);
    }

    #[tokio::test]
    async fn rejects_lf_only_lines_and_truncated_headers() {
        for input in [
            b"CONNECT example.com:443 HTTP/1.1\n\n".as_slice(),
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: x\n\r\n",
            b"\n",
        ] {
            let mut reader = BufReader::new(input);
            assert!(
                matches!(read_header(&mut reader).await, Err(HeaderError::Malformed)),
                "{input:?}"
            );
        }
        let mut reader = BufReader::new(b"CONNECT example.com:443 HTTP/1.1\r\n".as_slice());
        assert!(matches!(
            read_header(&mut reader).await,
            Err(HeaderError::UnexpectedEof)
        ));
    }

    // U3
    #[tokio::test]
    async fn one_byte_buffers_split_every_crlf_and_keep_the_payload() {
        let head = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        // The payload starts with line endings that must not be taken for header text.
        let payload = b"\r\n\r\n\x00\xffpayload";
        let input = [&head[..], &payload[..]].concat();
        let mut reader = BufReader::with_capacity(1, input.as_slice());
        assert_eq!(read_header(&mut reader).await.unwrap(), head);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, payload);
    }
}
