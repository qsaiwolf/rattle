//! Reading an answer: the head, where its body ends, and chunked coding.
//!
//! Owns: `parse_head`, `framing`, and the limits and error names for the
//! chunked decoder, over bytes already read. The decoder is `http::chunked`,
//! the same one the server uses.
//! Never absorbs: reading the socket or the clock, which is `lib.rs`.
//! The properties it keeps, tested in `tests.rs`: a head is accepted only
//! when it is complete and well formed, and one over `max_head` bytes or
//! `max_headers` fields is refused, never cut; the answer's HTTP version,
//! (1, 1) or (1, 0), is read from the status line by `version_of`; the
//! body length follows
//! RFC 9112 section 6.3: none for HEAD, 1xx, 204 and 304, `Content-Length` when
//! it is a single number, chunked when that is the only transfer coding,
//! else the connection's end; a `Content-Length` beside `Transfer-Encoding`,
//! two different ones, a bad one or any other transfer coding is refused, so
//! nobody in front of us and we can disagree about where the body ends;
//! a chunked body is decoded by `http::chunked::Decoder` (its own docs list
//! what it keeps), under the caller's `Options`: `max_body` for the data,
//! `max_head` for a size line and for the trailer section, `max_headers` for
//! the trailer fields; a body made of tiny chunks in long size lines is
//! refused as the decoder's fixed excess rule says.

use crate::{Error, Options};
use http::chunked::{self, Limits};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub status: u16,
    /// Names as sent; look them up with `header`, which ignores case.
    pub headers: Vec<(String, String)>,
}

impl Head {
    /// The first field named `name`, ignoring case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// The head, and how many bytes of the input it took.
    Done(Head, usize),
    /// No blank line yet: read more and call again.
    Incomplete,
}

/// Reads the head at the start of `input`.
pub fn parse_head(input: &[u8], options: &Options) -> Result<Parsed, Error> {
    let too_large = Error::TooLarge("the head");
    let end = match input.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => i + 4,
        None if input.len() >= options.max_head => return Err(too_large),
        None => return Ok(Parsed::Incomplete),
    };
    if end > options.max_head {
        return Err(too_large);
    }
    let head = std::str::from_utf8(&input[..end - 4]).map_err(|_| Error::Malformed("the head is not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let (status, _) = status_line(lines.next().unwrap_or(""))?;
    let mut headers = Vec::new();
    for line in lines {
        if headers.len() == options.max_headers {
            return Err(Error::TooLarge("the fields"));
        }
        headers.push(field_line(line)?);
    }
    Ok(Parsed::Done(Head { status, headers }, end))
}

/// The HTTP version of a head that `parse_head` accepted: (1, 1) or
/// (1, 0), from the status line. `parse_head` has already checked the
/// line, so this cannot fail. The version is kept out of `Head` so that
/// the public type keeps the shape its callers build literals with.
pub(crate) fn version_of(head: &[u8]) -> (u8, u8) {
    if head.starts_with(b"HTTP/1.0 ") {
        (1, 0)
    } else {
        (1, 1)
    }
}

fn plain(s: &str) -> bool {
    s.bytes().all(|b| (b >= b' ' || b == b'\t') && b != 0x7f)
}

fn status_line(line: &str) -> Result<(u16, (u8, u8)), Error> {
    let bad = Error::Malformed("the status line");
    let (rest, version) = if let Some(rest) = line.strip_prefix("HTTP/1.1 ") {
        (rest, (1, 1))
    } else if let Some(rest) = line.strip_prefix("HTTP/1.0 ") {
        (rest, (1, 0))
    } else {
        return Err(bad);
    };
    let (code, reason) = rest.split_at_checked(3).ok_or(bad)?;
    // A reason phrase may be empty, and some servers leave out the space too.
    if !code.bytes().all(|b| b.is_ascii_digit()) || !(reason.is_empty() || reason.starts_with(' ')) || !plain(reason) {
        return Err(bad);
    }
    let status: u16 = code.parse().map_err(|_| bad)?;
    if status < 100 { Err(bad) } else { Ok((status, version)) }
}

fn field_line(line: &str) -> Result<(String, String), Error> {
    // A name with no colon, or a line folded onto the last one (it starts
    // with a space), is refused: RFC 9112 section 5.2.
    let bad = Error::Malformed("a field line");
    let (name, value) = line.split_once(':').ok_or(bad)?;
    let token = !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    let value = value.trim_matches(|c| c == ' ' || c == '\t');
    if !token || !plain(value) {
        return Err(bad);
    }
    Ok((name.to_string(), value.to_string()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// No body at all.
    None,
    Length(usize),
    Chunked,
    /// The body is whatever arrives before the server closes.
    UntilClose,
}

/// Where the body of the answer to a `method` request ends.
pub fn framing(method: &str, head: &Head, options: &Options) -> Result<Framing, Error> {
    if method == "HEAD" || matches!(head.status, 100..=199 | 204 | 304) {
        return Ok(Framing::None);
    }
    let named = |name: &'static str| head.headers.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(name));
    let mut codings = named("transfer-encoding");
    let mut lengths = named("content-length");
    if let Some((_, coding)) = codings.next() {
        if lengths.next().is_some() {
            return Err(Error::Malformed("Content-Length beside Transfer-Encoding"));
        }
        if codings.next().is_some() || !coding.eq_ignore_ascii_case("chunked") {
            return Err(Error::Malformed("a transfer coding other than a single chunked"));
        }
        return Ok(Framing::Chunked);
    }
    let mut length = None;
    for (_, value) in lengths {
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Malformed("Content-Length is not a number"));
        }
        let n: usize = value.parse().map_err(|_| Error::TooLarge("the body"))?;
        if length.is_some_and(|l| l != n) {
            return Err(Error::Malformed("two different Content-Lengths"));
        }
        length = Some(n);
    }
    match length {
        Some(n) if n > options.max_body => Err(Error::TooLarge("the body")),
        Some(n) => Ok(Framing::Length(n)),
        None => Ok(Framing::UntilClose),
    }
}

/// The limits for `http::chunked::Decoder` that the caller's `options` give:
/// `max_body` for the data, `max_head` for a chunk size line and for the
/// whole trailer section, `max_headers` for the trailer fields. What the
/// options have no field for (the excess that size lines may add up to) is
/// the decoder's own, `http::chunked::MAX_EXCESS`.
pub fn chunk_limits(options: &Options) -> Limits {
    Limits {
        max_body: options.max_body,
        max_line: options.max_head,
        max_trailer_bytes: options.max_head,
        max_trailers: options.max_headers,
    }
}

/// What a refusal by the chunked decoder is called here.
pub fn chunk_error(error: chunked::Error) -> Error {
    match error {
        chunked::Error::Malformed => Error::Malformed("the chunked coding"),
        chunked::Error::BodyTooLarge => Error::TooLarge("the body"),
        chunked::Error::LineTooLong => Error::TooLarge("a chunk size line or the trailers"),
    }
}
