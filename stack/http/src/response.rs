//! Writing a response: status line, headers and body, as bytes.
//!
//! Owns: `Response` and `to_bytes`.
//! Never absorbs: writing to the socket, which is `server`.
//! The properties it keeps, tested in `tests.rs`: a header name or value
//! that could end the line (CR, LF) or carries any control byte other than
//! HTAB (RFC 9110 section 5.5) is refused when it is added, so no caller can
//! split one response into two; `Content-Length` is always the
//! body's real length and is never taken from the caller, and neither is
//! `Transfer-Encoding`; a `HEAD` answer, 1xx, 204, 205 and 304 have no body;
//! 204 and 304 have no `Content-Length`, and 205 has `Content-Length: 0`;
//! a streamed response (`streaming`) has no
//! `Content-Length` but `Transfer-Encoding: chunked`, or nothing after
//! `until_close`, which the server uses for HTTP/1.0 (RFC 9112 section 6.1,
//! 7.1); a streamed response of known length (`streaming_sized`) has that
//! `Content-Length` and no chunks, also for `HEAD` and HTTP/1.0, and is
//! never chunked or cut by `until_close`; a `205` is the exception: its
//! payload and pieces are not sent, and its head has `Content-Length: 0`;
//! `with_headers` changes the headers
//! and nothing else, so the framing a response was built with stays;
//! `chunk` never writes an empty chunk, which would end the body. A `101`
//! may carry a `Takeover` (`switching`): what serves the connection after
//! the head, run at most once however often the response is cloned.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What a connection that a `101` switched is: a stream to read and write, and the two timeouts of the socket
/// under it. A plain socket is one, and so is a TLS stream (its timeouts are those of its socket): the new
/// protocol (WebSocket, say) does not know which.
pub trait Wire: Read + Write + Send {
    /// How long a read waits for the peer, as `TcpStream::set_read_timeout`: `None` is for ever.
    fn set_read_timeout(&self, wait: Option<Duration>) -> io::Result<()>;
    /// How long a write waits, as `TcpStream::set_write_timeout`.
    fn set_write_timeout(&self, wait: Option<Duration>) -> io::Result<()>;
}

impl Wire for TcpStream {
    fn set_read_timeout(&self, wait: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, wait)
    }

    fn set_write_timeout(&self, wait: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, wait)
    }
}

/// What serves a connection once a `101` is written: its stream, and the
/// bytes the server had read past the request (the first frames, say).
pub type Takeover = Box<dyn FnOnce(Box<dyn Wire>, Vec<u8>) + Send>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The body in pieces, instead of `body`.
    pieces: Option<Pieces>,
    /// A streamed body is written chunked, not until the connection closes.
    chunked: bool,
    /// The length of a streamed body that is known beforehand.
    length: Option<u64>,
    /// What takes over the connection after a `101`.
    takeover: Option<Taker>,
}

/// A `Takeover` that clones of a response share, and only one runs.
#[derive(Clone)]
struct Taker(Arc<Mutex<Option<Takeover>>>);

impl std::fmt::Debug for Taker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Taker")
    }
}

impl PartialEq for Taker {
    fn eq(&self, other: &Taker) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Taker {}

/// What a streamed handler produces: pieces of the body, or the error that
/// cuts it. Clones of a response share one source, which is read once.
#[derive(Clone)]
struct Pieces(Arc<Mutex<Box<dyn Iterator<Item = io::Result<Vec<u8>>> + Send>>>);

impl std::fmt::Debug for Pieces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pieces")
    }
}

impl PartialEq for Pieces {
    fn eq(&self, other: &Pieces) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Pieces {}

/// The last chunk and an empty trailer section: what ends a chunked body.
pub const LAST_CHUNK: &[u8] = b"0\r\n\r\n";

/// `piece` as one chunk (RFC 9112 section 7.1). An empty piece gives nothing,
/// since a chunk of size 0 would end the body.
pub fn chunk(piece: &[u8]) -> Vec<u8> {
    if piece.is_empty() {
        return Vec::new();
    }
    let mut out = format!("{:x}\r\n", piece.len()).into_bytes();
    out.extend_from_slice(piece);
    out.extend_from_slice(b"\r\n");
    out
}

/// The header could end its line, or names `Content-Length` or
/// `Transfer-Encoding`, which this crate writes itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadHeader(pub String);

impl Response {
    pub fn new(status: u16) -> Response {
        Response { status, headers: Vec::new(), body: Vec::new(), pieces: None, chunked: true, length: None, takeover: None }
    }

    /// A response whose body is `pieces`, sent as they come and never held
    /// whole in memory. An `Err` cuts the body: the server sends no end
    /// to it and closes the connection. The server reads no piece for `HEAD`,
    /// 204, 205 or 304. `body` stays empty, and `to_bytes` is the head only.
    pub fn streaming(status: u16, pieces: impl Iterator<Item = io::Result<Vec<u8>>> + Send + 'static) -> Response {
        let mut response = Response::new(status);
        response.pieces = Some(Pieces(Arc::new(Mutex::new(Box::new(pieces)))));
        response
    }

    /// Like `streaming`, for a body whose length is known (a file): the head
    /// has `Content-Length: length` and the pieces are written as they are, no
    /// chunks. A 205 instead has `Content-Length: 0` and its pieces are not read.
    /// When a body is sent, the server sends exactly `length` bytes: a source
    /// that ends early or runs past it cuts the body and closes the connection,
    /// so the client sees a short or a refused body, never a wrong one that looks whole.
    pub fn streaming_sized(
        status: u16,
        length: u64,
        pieces: impl Iterator<Item = io::Result<Vec<u8>>> + Send + 'static,
    ) -> Response {
        let mut response = Response::streaming(status, pieces);
        response.chunked = false;
        response.length = Some(length);
        response
    }

    /// A `101` whose connection `then` serves once the head is written,
    /// on the connection's own thread, with the bytes read past the request
    /// (RFC 9110 section 15.2.2). The server closes the connection when
    /// `then` returns. A server that cannot hand over its connection
    /// answers 501 instead; any other status keeps no takeover.
    pub fn switching(mut self, then: impl FnOnce(Box<dyn Wire>, Vec<u8>) + Send + 'static) -> Response {
        if self.status == 101 {
            self.takeover = Some(Taker(Arc::new(Mutex::new(Some(Box::new(then))))));
        }
        self
    }

    /// This response with the takeover of `source`, shared with it (only one
    /// of the two runs). For a layer that builds a response again from
    /// another and must not lose what serves the connection.
    pub fn with_takeover_of(mut self, source: &Response) -> Response {
        if self.status == 101 {
            self.takeover = source.takeover.clone();
        }
        self
    }

    /// Whether this is a `101` with a takeover.
    pub fn is_switching(&self) -> bool {
        self.takeover.is_some()
    }

    /// The takeover, taken: None the second time, and for a response that
    /// has none.
    pub fn take_over(&self) -> Option<Takeover> {
        self.takeover.as_ref()?.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take()
    }

    /// The length promised by `streaming_sized`.
    pub fn promised_length(&self) -> Option<u64> {
        self.length
    }

    pub fn is_streamed(&self) -> bool {
        self.pieces.is_some()
    }

    /// Writes a streamed body as it is, with no `Transfer-Encoding`, so that
    /// the end of the connection is its end: for HTTP/1.0, which has no chunks.
    pub fn until_close(mut self) -> Response {
        self.chunked = false;
        self
    }

    /// Whether a streamed body is written as chunks (`chunk`, `LAST_CHUNK`).
    pub fn is_chunked(&self) -> bool {
        self.chunked
    }

    /// Whether this status has a body at all: not 1xx, 204, 205 or 304.
    pub fn has_body(&self) -> bool {
        self.status != 205 && !matches!(self.status, 100..=199 | 204 | 304)
    }

    /// The next piece of a streamed body: None at its end, and for a
    /// response that is not streamed.
    pub fn next_piece(&self) -> Option<io::Result<Vec<u8>>> {
        let pieces = self.pieces.as_ref()?;
        pieces.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).next()
    }

    /// A `text/plain; charset=utf-8` response.
    pub fn text(status: u16, body: &str) -> Response {
        let mut response = Response::new(status);
        response.headers.push(("Content-Type".into(), "text/plain; charset=utf-8".into()));
        response.body = body.as_bytes().to_vec();
        response
    }

    /// Adds a header, refusing one that would break the response (including
    /// any control byte other than HTAB, RFC 9110 section 5.5).
    pub fn header(mut self, name: &str, value: &str) -> Result<Response, BadHeader> {
        let has_control = |s: &str| s.bytes().any(|b| (b < b' ' && b != b'\t') || b == 0x7f);
        let token = !name.is_empty()
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        if !token || has_control(value) || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err(BadHeader(name.to_string()));
        }
        self.headers.push((name.to_string(), value.to_string()));
        Ok(self)
    }

    /// This response with `headers` in place of its own, each refused as
    /// `header` refuses it. Status, body or pieces, framing (chunks, a
    /// promised length, `until_close`) and takeover are kept: for a layer
    /// that must remove a header, which `header` cannot.
    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Result<Response, BadHeader> {
        self.headers = Vec::new();
        headers.into_iter().try_fold(self, |response, (name, value)| response.header(&name, &value))
    }

    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.write(false)
    }

    /// The answer to `HEAD`: the head `to_bytes` would send, no body.
    pub fn to_head_bytes(&self) -> Vec<u8> {
        self.write(true)
    }

    fn write(&self, head_only: bool) -> Vec<u8> {
        // 1xx, 204 and 304 never have a body, nor a `Content-Length` (RFC 9110
        // sections 6.4.1, 8.6), so whatever body was set is not sent. A 205
        // also has no payload, but carries a zero length (RFC 9110 section
        // 15.3.6).
        let bodyless = !self.has_body();
        let mut out = format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status));
        for (name, value) in &self.headers {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        if self.status == 205 {
            out.push_str("Content-Length: 0\r\n");
        } else if !bodyless && self.pieces.is_some() {
            if let Some(length) = self.length {
                out.push_str(&format!("Content-Length: {length}\r\n"));
            } else if self.chunked {
                out.push_str("Transfer-Encoding: chunked\r\n");
            }
        } else if !bodyless {
            out.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        out.push_str("\r\n");
        let mut bytes = out.into_bytes();
        if !bodyless && !head_only && self.pieces.is_none() {
            bytes.extend_from_slice(&self.body);
        }
        bytes
    }
}

/// The reason phrase for the codes this stack sends; others get none.
pub fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}
