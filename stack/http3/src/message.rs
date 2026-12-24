//! Requests and responses from their frames (RFC 9114 section 4): which fields
//! they may and must have, and in what order their frames come.
//!
//! It is strict, as the RFC asks: a field that two programs could read in two
//! ways is how requests are smuggled past a proxy. Never absorbs decoding the
//! fields (`qpack`) or cutting a stream into frames (`frame`).

use crate::error::{Error, ErrorCode};
use crate::qpack::Header;

/// A request's header section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub method: Vec<u8>,
    /// `None` only for CONNECT.
    pub scheme: Option<Vec<u8>>,
    /// `None` if only a `host` field tells it, or if the scheme needs none.
    pub authority: Option<Vec<u8>>,
    /// `None` only for CONNECT.
    pub path: Option<Vec<u8>>,
    /// Without the four above.
    pub fields: Vec<Header>,
}

/// A response's header section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub fields: Vec<Header>,
}

/// The fields break a rule: H3_MESSAGE_ERROR on their stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the message is malformed")
    }
}

impl std::error::Error for Malformed {}

impl From<Malformed> for Error {
    fn from(_: Malformed) -> Error {
        Error::Stream(ErrorCode::MESSAGE_ERROR)
    }
}

/// Where fields stand, which decides what they may be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Request,
    Response,
    Trailers,
}

/// RFC 9110 `token` characters, but for the capital letters.
fn is_name_byte(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'0'..=b'9') || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn is_token(text: &[u8]) -> bool {
    !text.is_empty() && text.iter().all(|it| is_name_byte(it.to_ascii_lowercase()))
}

/// Checks the fields that aren't pseudo-header fields.
fn check(fields: &[Header], section: Section) -> Result<(), Malformed> {
    for Header { name, value, .. } in fields {
        let is_blank = |it: Option<&u8>| matches!(it, Some(b' ' | b'\t'));
        // The connection is QUIC's, so no field may speak of it.
        let is_refused = match &name[..] {
            b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade" => true,
            b"te" => section != Section::Request || !value.eq_ignore_ascii_case(b"trailers"),
            _ => false,
        };
        if is_refused
            || name.is_empty()
            || !name.iter().all(|it| is_name_byte(*it))
            || value.iter().any(|it| (*it < b' ' && *it != b'\t') || *it == 0x7f)
            || is_blank(value.first())
            || is_blank(value.last())
        {
            return Err(Malformed);
        }
    }
    content_length(fields).map(|_| ())
}

/// The value of `content-length`. One that comes twice has to say the same.
fn content_length(fields: &[Header]) -> Result<Option<u64>, Malformed> {
    let mut found = None;
    for field in fields.iter().filter(|it| it.name == b"content-length") {
        // `parse` would take a plus sign.
        if !field.value.iter().all(u8::is_ascii_digit) {
            return Err(Malformed);
        }
        let text = std::str::from_utf8(&field.value).map_err(|_| Malformed)?;
        let length: u64 = text.parse().map_err(|_| Malformed)?;
        if found.is_some_and(|it| it != length) {
            return Err(Malformed);
        }
        found = Some(length);
    }
    Ok(found)
}

/// Splits off the pseudo-header fields, each of which has to be one of `names`,
/// come at most once and stand before all other fields.
fn split<const N: usize>(
    fields: Vec<Header>,
    names: [&[u8]; N],
) -> Result<([Option<Vec<u8>>; N], Vec<Header>), Malformed> {
    let mut pseudo = [const { None }; N];
    let mut rest = Vec::new();
    for field in fields {
        if !field.name.starts_with(b":") {
            rest.push(field);
            continue;
        }
        let at = names.iter().position(|it| *it == field.name).ok_or(Malformed)?;
        if !rest.is_empty() || pseudo[at].replace(field.value).is_some() {
            return Err(Malformed);
        }
    }
    Ok((pseudo, rest))
}

/// A host and maybe a port, with nothing that would end or change it.
fn is_authority(text: &[u8]) -> bool {
    !text.is_empty() && text.iter().all(|it| it.is_ascii_graphic() && !b"@/?#\\".contains(it))
}

impl Request {
    pub fn from_fields(fields: Vec<Header>) -> Result<Request, Malformed> {
        let ([method, scheme, authority, path], fields) =
            split(fields, [b":method", b":scheme", b":authority", b":path"])?;
        let request = Request { method: method.ok_or(Malformed)?, scheme, authority, path, fields };
        request.check()?;
        Ok(request)
    }

    /// The fields to send, or an error if a server would have to refuse them.
    pub fn to_fields(&self) -> Result<Vec<Header>, Malformed> {
        self.check()?;
        let mut fields = vec![Header::new(b":method", &self.method)];
        for (name, value) in
            [(&b":scheme"[..], &self.scheme), (b":authority", &self.authority), (b":path", &self.path)]
        {
            if let Some(value) = value {
                fields.push(Header::new(name, value));
            }
        }
        fields.extend_from_slice(&self.fields);
        Ok(fields)
    }

    pub fn is_connect(&self) -> bool {
        self.method == b"CONNECT"
    }

    fn check(&self) -> Result<(), Malformed> {
        check(&self.fields, Section::Request)?;
        let mut hosts = self.fields.iter().filter(|it| it.name == b"host").map(|it| &it.value);
        let host = hosts.next();
        let is_valid = if self.is_connect() {
            self.scheme.is_none() && self.path.is_none() && self.authority.is_some()
        } else {
            let (Some(scheme), Some(path)) = (&self.scheme, &self.path) else {
                return Err(Malformed);
            };
            let is_web = scheme.eq_ignore_ascii_case(b"http") || scheme.eq_ignore_ascii_case(b"https");
            let is_scheme = scheme.first().is_some_and(u8::is_ascii_alphabetic)
                && scheme.iter().all(|it| it.is_ascii_alphanumeric() || b"+-.".contains(it));
            let is_path = path.starts_with(b"/") || path == b"*" && self.method == b"OPTIONS" || !is_web;
            let has_host = self.authority.is_some() || host.is_some();
            is_scheme && is_path && (has_host || !is_web) && path.iter().all(|it| it.is_ascii_graphic() && *it != b'#')
        };
        let same = |it: &Vec<u8>| self.authority.as_ref().is_none_or(|authority| authority == it);
        if is_valid
            && is_token(&self.method)
            && self.authority.as_ref().is_none_or(|it| is_authority(it))
            && host.is_none_or(|it| is_authority(it) && same(it))
            && hosts.next().is_none()
        {
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    /// The `cookie` fields as one, for a program that expects HTTP/1.1. A client
    /// may split them so that they compress better (RFC 9114 section 4.2.1).
    pub fn cookie(&self) -> Option<Vec<u8>> {
        let cookies: Vec<&[u8]> =
            self.fields.iter().filter(|it| it.name == b"cookie").map(|it| &it.value[..]).collect();
        (!cookies.is_empty()).then(|| cookies.join(&b"; "[..]))
    }
}

impl Response {
    pub fn from_fields(fields: Vec<Header>) -> Result<Response, Malformed> {
        let ([status], fields) = split(fields, [b":status"])?;
        let status = status.filter(|it| it.len() == 3 && it.iter().all(u8::is_ascii_digit)).ok_or(Malformed)?;
        let status = status.iter().fold(0, |sum, it| 10 * sum + (it - b'0') as u16);
        let response = Response { status, fields };
        response.check()?;
        Ok(response)
    }

    /// The fields to send, or an error if a client would have to refuse them.
    pub fn to_fields(&self) -> Result<Vec<Header>, Malformed> {
        self.check()?;
        let mut fields = vec![Header::new(b":status", self.status.to_string().as_bytes())];
        fields.extend_from_slice(&self.fields);
        Ok(fields)
    }

    /// One of those before the final response.
    pub fn is_interim(&self) -> bool {
        self.status < 200
    }

    fn check(&self) -> Result<(), Malformed> {
        // HTTP/3 has no 101, which would change the protocol (RFC 9114 section 4.5).
        if !(100..=599).contains(&self.status) || self.status == 101 {
            return Err(Malformed);
        }
        check(&self.fields, Section::Response)
    }
}

/// Checks a trailer section, for reading one and before sending one.
pub fn check_trailers(fields: &[Header]) -> Result<(), Malformed> {
    // A name with a colon is no token, so this refuses pseudo-header fields too.
    check(fields, Section::Trailers)
}

/// A HEADERS frame, by its place in the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    Request(Request),
    /// Another response follows it.
    Interim(Response),
    Response(Response),
    Trailers(Vec<Header>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Before the header section, or the final one of a response.
    Start,
    Content,
    /// A tunnel, which carries only DATA.
    Tunnel,
    AfterTrailers,
}

/// What a response's own fields can't say: which request it answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    Request,
    Response,
    /// It has no content, whatever its fields say.
    ResponseToHead,
    ResponseToConnect,
}

/// Follows the frames of one message as they arrive.
#[derive(Clone, Debug)]
pub struct Receiver {
    expected: Expected,
    state: State,
    /// The content's length, if the fields told it.
    length: Option<u64>,
    /// The response never has content, so `length` is only what it would have.
    is_bare: bool,
    received: u64,
}

impl Receiver {
    fn new(expected: Expected) -> Receiver {
        Receiver { expected, state: State::Start, length: None, is_bare: false, received: 0 }
    }

    /// For what a client sends.
    pub fn request() -> Receiver {
        Receiver::new(Expected::Request)
    }

    /// For what a server answers to a request with this method.
    pub fn response(method: &[u8]) -> Receiver {
        Receiver::new(match method {
            b"HEAD" => Expected::ResponseToHead,
            b"CONNECT" => Expected::ResponseToConnect,
            _ => Expected::Response,
        })
    }

    /// Whether a HEADERS frame may come now. Ask before decoding one, since a
    /// frame out of place closes the connection whatever is in it.
    pub fn check_headers(&self) -> Result<(), Error> {
        match self.state {
            State::Start | State::Content => Ok(()),
            State::Tunnel | State::AfterTrailers => Err(Error::Connection(ErrorCode::FRAME_UNEXPECTED)),
        }
    }

    /// The decoded fields of a HEADERS frame.
    pub fn headers(&mut self, fields: Vec<Header>) -> Result<Part, Error> {
        self.check_headers()?;
        if self.state == State::Content {
            check_trailers(&fields)?;
            self.state = State::AfterTrailers;
            return Ok(Part::Trailers(fields));
        }
        if self.expected == Expected::Request {
            let request = Request::from_fields(fields)?;
            self.start(request.is_connect(), &request.fields)?;
            return Ok(Part::Request(request));
        }
        let response = Response::from_fields(fields)?;
        if response.is_interim() {
            return Ok(Part::Interim(response));
        }
        let is_tunnel = self.expected == Expected::ResponseToConnect && response.status < 300;
        self.is_bare = self.expected == Expected::ResponseToHead || matches!(response.status, 204 | 304);
        self.start(is_tunnel, &response.fields)?;
        Ok(Part::Response(response))
    }

    fn start(&mut self, is_tunnel: bool, fields: &[Header]) -> Result<(), Malformed> {
        // A tunnel's length would mean nothing.
        self.length = if is_tunnel { None } else { content_length(fields)? };
        self.state = if is_tunnel { State::Tunnel } else { State::Content };
        Ok(())
    }

    /// A DATA frame with this many bytes, or a part of one.
    pub fn data(&mut self, len: u64) -> Result<(), Error> {
        if !matches!(self.state, State::Content | State::Tunnel) {
            return Err(Error::Connection(ErrorCode::FRAME_UNEXPECTED));
        }
        self.received = self.received.saturating_add(len);
        let most = if self.is_bare { Some(0) } else { self.length };
        if most.is_some_and(|it| self.received > it) {
            return Err(Malformed.into());
        }
        Ok(())
    }

    /// The clean end of the stream.
    pub fn end(&self) -> Result<(), Error> {
        if self.state == State::Start {
            return Err(match self.expected {
                Expected::Request => Error::Stream(ErrorCode::REQUEST_INCOMPLETE),
                _ => Malformed.into(),
            });
        }
        if !self.is_bare && self.length.is_some_and(|it| it != self.received) {
            return Err(Malformed.into());
        }
        Ok(())
    }
}
