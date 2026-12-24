//! Download functions: an answer of bytes, of any size, sent and read as
//! it is made. See issue #337.
//!
//! Owns: the framing of a download and its reader on the client. A body
//! declared with [`download_fn!`](crate::download_fn) gives a [`Download`]
//! over any `Read`; the server reads it a piece at a time and writes each
//! piece as one frame, so the file is never whole in memory on either
//! side. The answer is `application/x-rpc-download`, written until the
//! connection closes; each frame is a tag byte, a length of four bytes
//! (big end first) and that many bytes:
//! `b` data, `e` the source's error as text, `z` the end (no bytes).
//! Never absorbs: the call itself (`lib.rs`) and sockets.
//!
//! The properties it keeps, tested in `download/tests.rs`: what the client
//! reads is exactly what the source gave, in pieces no larger than
//! `PIECE`; a download that stops before its end frame is an error on the
//! client (`UnexpectedEof`), never a short file that looks whole; a source
//! that fails partway is an error with its text, after the bytes before
//! it; the function's own `Err` comes back as `Error::Failed`.

use crate::{Error, Transport, Value, Wire};
use http::response::Response;
use std::io::{self, Read};

/// The content type of a download.
pub const CONTENT_TYPE: &str = "application/x-rpc-download";

/// The most bytes one frame carries; the source is read this much at a time.
pub const PIECE: usize = 64 * 1024;

const DATA: u8 = b'b';
const FAILED: u8 = b'e';
const END: u8 = b'z';
/// How long an error's text may be.
const MAX_TEXT: usize = 4096;

/// The bytes a download function answers with.
pub struct Download {
    source: Box<dyn Read + Send>,
}

impl Download {
    /// Sends what `source` reads, until it gives 0.
    pub fn new(source: impl Read + Send + 'static) -> Download {
        Download { source: Box::new(source) }
    }

    /// The answer: frames written until the connection closes.
    pub(crate) fn into_response(self) -> Response {
        Response::streaming(200, Frames { source: Some(self.source), buf: vec![0; PIECE] })
            .until_close()
            .header("content-type", CONTENT_TYPE)
            .and_then(|r| r.header("cache-control", "no-store"))
            .expect("valid fields")
    }
}

fn frame(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + bytes.len());
    out.push(tag);
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

/// The frames of a source: data until it ends or fails, then one last frame.
struct Frames {
    source: Option<Box<dyn Read + Send>>,
    buf: Vec<u8>,
}

impl Iterator for Frames {
    type Item = io::Result<Vec<u8>>;

    fn next(&mut self) -> Option<io::Result<Vec<u8>>> {
        let source = self.source.as_mut()?;
        loop {
            return Some(Ok(match source.read(&mut self.buf) {
                Ok(0) => {
                    self.source = None;
                    frame(END, &[])
                }
                Ok(n) => frame(DATA, &self.buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.source = None;
                    let text = e.to_string();
                    let mut end = text.len().min(MAX_TEXT);
                    while !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    frame(FAILED, text[..end].as_bytes())
                }
            }));
        }
    }
}

/// Opens the download function `name`: what a declaration's `open` does.
/// The bytes are read from the `Reader` as they arrive.
pub fn open<E: Wire>(transport: &dyn Transport, name: &str, args: Vec<Value>) -> Result<Reader, Error<E>> {
    let body = json::encode(&Value::Array(args)).into_bytes();
    let opened = transport.open(&crate::path(name), "application/json", body, &[]).map_err(Error::Transport)?;
    let media = opened.content_type.as_deref().map(crate::media_type).map(str::to_ascii_lowercase);
    if (200..300).contains(&opened.status) && media.as_deref() == Some(CONTENT_TYPE) {
        return Ok(Reader { body: opened.body, left: 0, state: Ok(false) });
    }
    Err(crate::stream::not_streamed(opened, media.as_deref(), "the answer is not a download"))
}

/// The bytes of a download, read as they arrive. A read fails, and keeps
/// failing, once the download is cut or its source failed.
pub struct Reader {
    body: Box<dyn Read + Send>,
    /// Data bytes left in the frame being read.
    left: usize,
    /// `Ok(true)` once the end frame is read; the error once there is one.
    state: Result<bool, (io::ErrorKind, String)>,
}

impl Reader {
    fn fail(&mut self, kind: io::ErrorKind, text: &str) -> io::Error {
        self.state = Err((kind, text.to_string()));
        io::Error::new(kind, text.to_string())
    }

    /// Fills `buf` from the body; a body that ends first is a cut download.
    fn exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        match self.body.read_exact(buf) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(self.fail(e.kind(), "the download was cut before its end")),
            Err(e) => Err(self.fail(e.kind(), &e.to_string())),
            Ok(()) => Ok(()),
        }
    }
}

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match &self.state {
                Err((kind, text)) => return Err(io::Error::new(*kind, text.clone())),
                Ok(true) => return Ok(0),
                Ok(false) => {}
            }
            if buf.is_empty() {
                return Ok(0);
            }
            if self.left > 0 {
                let room = buf.len().min(self.left);
                let n = match self.body.read(&mut buf[..room]) {
                    Ok(0) => return Err(self.fail(io::ErrorKind::UnexpectedEof, "the download was cut before its end")),
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(self.fail(e.kind(), &e.to_string())),
                };
                self.left -= n;
                return Ok(n);
            }
            let mut head = [0u8; 5];
            self.exact(&mut head)?;
            let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
            match head[0] {
                DATA if (1..=PIECE).contains(&length) => self.left = length,
                FAILED if length <= MAX_TEXT => {
                    let mut text = vec![0u8; length];
                    self.exact(&mut text)?;
                    return Err(self.fail(io::ErrorKind::Other, &String::from_utf8_lossy(&text)));
                }
                END if length == 0 => self.state = Ok(true),
                _ => return Err(self.fail(io::ErrorKind::InvalidData, "a frame this client cannot read")),
            }
        }
    }
}

#[cfg(test)]
mod tests;
