//! Upload functions: a body far larger than one request, read by the
//! server function as it arrives, never whole in memory (issue #337).
//!
//! Owns: `Upload`, the `Read` a body declared with [`upload_fn!`] gets;
//! the server's side of the parts protocol (`answer`: the open uploads,
//! each part handed to the body in order) and the client's (`send`, with
//! its progress).
//! Never absorbs: server I/O (each part is an ordinary request, so the
//! server's `MAX_BODY` and timeouts hold), downloads, or what the bytes mean.
//!
//! The protocol, all `POST /rpc/NAME` with the `rpc-upload` field:
//! - `start`, with the JSON arguments as the body: the checks run, the
//!   arguments are read (a mismatch is a 400), the body starts on a thread
//!   of its own, and the answer is `{"ok": ID}`, an id nobody can guess.
//! - the id, `rpc-offset: N` and up to `PART` bytes as
//!   `application/octet-stream`: the part goes to the body if N is the
//!   count received so far (else 409, and nothing changes); the answer is
//!   `{"ok": COUNT}`, the bytes received so far. A body that has already
//!   returned gets 409 `the upload has ended`.
//! - the id and `rpc-end: COUNT`, no body: the body reads the end, and its
//!   result is the answer, `{"ok": …}` or `{"err": …}`; 409 if COUNT is not
//!   what arrived, 404 for an unknown id. A body that panics answers 500.
//!
//! The properties it keeps, tested in `tests.rs`: the bytes arrive intact
//! and in order, however long the file, with at most a few parts held at
//! once (one in the request, one waiting, one being read); progress counts
//! up to the length, once a part; a part at the wrong offset is refused and
//! changes nothing; a client that goes quiet for `IDLE` makes the body's
//! read fail, so its thread ends; at most `MAX_UPLOADS` are open at once.

use crate::{Check, Context, Error, Format, Mismatch, Outcome, State, Transport, Value, Wire};
use http::response::Response;
use server::Call;
use std::any::Any;
use std::collections::HashMap;
use std::io::{self, ErrorKind, Read};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The largest part: well under the server's `MAX_BODY`.
pub const PART: usize = 256 * 1024;
/// Uploads open at once, per function.
pub const MAX_UPLOADS: usize = 64;
/// How long an upload waits for its next part before the body's read
/// fails, and how long a part waits for the body to take the one before.
#[cfg(not(test))]
pub const IDLE: Duration = Duration::from_secs(60);
#[cfg(test)]
pub const IDLE: Duration = Duration::from_millis(300);

const FIELD: &str = "rpc-upload";
const OFFSET: &str = "rpc-offset";
const END: &str = "rpc-end";
const BYTES: &str = "application/octet-stream";

enum Piece {
    Bytes(Vec<u8>),
    End,
}

/// The bytes the client sends, read as they arrive. A read waits for the
/// next part; it gives 0 at the end the client sent, and fails when the
/// client has gone quiet for `IDLE`.
pub struct Upload {
    parts: Receiver<Piece>,
    held: Vec<u8>,
    at: usize,
    ended: bool,
    state: Arc<State>,
}

impl Upload {
    /// The shared value of type `T` that `mount_with` was given.
    pub fn state<T: Any>(&self) -> Option<&T> {
        self.state.get()
    }
}

impl Read for Upload {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at == self.held.len() {
            if self.ended {
                return Ok(0);
            }
            match self.parts.recv_timeout(IDLE) {
                Ok(Piece::Bytes(bytes)) => (self.held, self.at) = (bytes, 0),
                Ok(Piece::End) => self.ended = true,
                Err(RecvTimeoutError::Timeout) => return Err(io::Error::new(ErrorKind::TimedOut, "no part came in time")),
                Err(RecvTimeoutError::Disconnected) => return Err(io::Error::new(ErrorKind::UnexpectedEof, "the upload was dropped")),
            }
        }
        let n = buf.len().min(self.held.len() - self.at);
        buf[..n].copy_from_slice(&self.held[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// The body, once its arguments are read.
pub type Started = Box<dyn FnOnce(Upload) -> Outcome + Send>;
/// Reads the arguments, giving the body to start.
pub(crate) type UploadRun = Box<dyn Fn(&[Value]) -> Result<Started, Mismatch> + Send + Sync>;

/// One upload in progress.
struct Open {
    parts: SyncSender<Piece>,
    received: u64,
    body: Option<JoinHandle<Outcome>>,
    touched: Instant,
    in_flight: bool,
}

/// The uploads of one function.
pub(crate) struct Uploads {
    run: UploadRun,
    open: Mutex<HashMap<String, Arc<Mutex<Open>>>>,
}

impl Uploads {
    pub(crate) fn new(run: UploadRun) -> Uploads {
        Uploads { run, open: Mutex::new(HashMap::new()) }
    }

    fn open(&self) -> MutexGuard<'_, HashMap<String, Arc<Mutex<Open>>>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 128 random bits from the OS CSPRNG.
    fn new_id(&self) -> Result<String, crypto::random::Error> {
        let bytes = crypto::random::array::<16>()?;
        let mut id = String::with_capacity(32);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut id, "{b:02x}");
        }
        Ok(id)
    }
}

struct InFlightGuard<'a>(&'a Mutex<Open>, bool);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.1 {
            lock(self.0).in_flight = false;
        }
    }
}

fn lock(open: &Mutex<Open>) -> MutexGuard<'_, Open> {
    open.lock().unwrap_or_else(|e| e.into_inner())
}

fn answer_with(cx: Context<'_>, key: &str, value: Value) -> Response {
    let mut response = Response::new(200).header("content-type", Format::Json.content_type()).expect("a valid field");
    response.body = Format::Json.encode(&Value::Object(vec![(key.to_string(), value)].into()));
    cx.apply(response)
}

/// Hands `piece` to the body, waiting at most `IDLE` for it to take the
/// one before. None when the body has returned.
fn hand(parts: &SyncSender<Piece>, mut piece: Piece) -> Option<Result<(), ()>> {
    let deadline = Instant::now() + IDLE;
    loop {
        match parts.try_send(piece) {
            Ok(()) => return Some(Ok(())),
            Err(TrySendError::Disconnected(_)) => return None,
            Err(TrySendError::Full(back)) if Instant::now() < deadline => {
                piece = back;
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(TrySendError::Full(_)) => return Some(Err(())),
        }
    }
}

/// Answers one request of the parts protocol.
pub(crate) fn answer(call: &Call, checks: &[Check], state: &Arc<State>, uploads: &Uploads) -> Response {
    let Some(field) = call.request.header(FIELD).map(str::to_string) else {
        return Response::text(400, "an upload function takes rpc-upload: start, or an upload's id");
    };
    let media = call.request.header("content-type").map(|c| c.split(';').next().unwrap_or("").trim().to_ascii_lowercase());
    let mut cx = Context::new(call, state.clone());
    for check in checks {
        if let Err(refusal) = check(&mut cx) {
            return refusal;
        }
    }
    if field == "start" {
        if media.as_deref() != Some(Format::Json.content_type()) {
            return Response::text(415, "send application/json");
        }
        let args = match Format::Json.decode(call.body) {
            Ok(Value::Array(args)) => args,
            Ok(_) => return Response::text(400, "the arguments are not an array"),
            Err(m) => return Response::text(400, &format!("the body does not decode at byte {}: {}", m.at, m.why)),
        };
        let started = match (uploads.run)(&args) {
            Ok(started) => started,
            Err(m) => return Response::text(400, &format!("bad arguments: {}", m.0)),
        };
        let id = match uploads.new_id() {
            Ok(id) => id,
            Err(_) => return Response::text(500, "internal server error"),
        };
        let mut open = uploads.open();
        // Uploads whose body returned and that nobody has ended in `IDLE`
        // are dropped; so are those whose client went quiet that long.
        // Never block on an upload currently handing off a piece.
        open.retain(|_, upload| match upload.try_lock() {
            Ok(it) => it.in_flight || it.touched.elapsed() < IDLE * 2,
            Err(TryLockError::Poisoned(e)) => {
                let it = e.into_inner();
                it.in_flight || it.touched.elapsed() < IDLE * 2
            }
            Err(TryLockError::WouldBlock) => true,
        });
        if open.len() >= MAX_UPLOADS {
            return Response::text(503, "too many uploads at once");
        }
        let (sender, parts) = sync_channel(1);
        let upload = Upload { parts, held: Vec::new(), at: 0, ended: false, state: state.clone() };
        let body = std::thread::spawn(move || started(upload));
        open.insert(id.clone(), Arc::new(Mutex::new(Open { parts: sender, received: 0, body: Some(body), touched: Instant::now(), in_flight: false })));
        return answer_with(cx, "ok", Value::String(id));
    }
    let Some(upload) = uploads.open().get(&field).cloned() else {
        return Response::text(404, "no such upload");
    };
    let number = |name: &str| call.request.header(name).map(|v| v.trim().parse::<u64>().ok());
    match (number(OFFSET), number(END)) {
        (Some(Some(offset)), None) => {
            if media.as_deref() != Some(BYTES) {
                return Response::text(415, "send application/octet-stream");
            }
            if call.body.len() > PART {
                return Response::text(413, "a part is at most rpc::upload::PART bytes");
            }
            let parts = {
                let mut open = lock(&upload);
                if open.in_flight {
                    return Response::text(409, "a part is already being sent");
                }
                if offset != open.received {
                    return Response::text(409, &format!("the upload has {} bytes", open.received));
                }
                open.in_flight = true;
                open.parts.clone()
            };
            let mut guard = InFlightGuard(&upload, true);
            let sent = hand(&parts, Piece::Bytes(call.body.to_vec()));
            let mut open = lock(&upload);
            open.in_flight = false;
            guard.1 = false;
            match sent {
                None => return Response::text(409, "the upload has ended"),
                Some(Err(())) => return Response::text(503, "the function is not reading"),
                Some(Ok(())) => {}
            }
            open.received += call.body.len() as u64;
            open.touched = Instant::now();
            let received = open.received;
            drop(open);
            answer_with(cx, "ok", received.to_value())
        }
        (None, Some(Some(total))) => {
            let parts = {
                let mut open = lock(&upload);
                if open.in_flight {
                    return Response::text(409, "a part is already being sent");
                }
                if total != open.received {
                    return Response::text(409, &format!("the upload has {} bytes", open.received));
                }
                open.in_flight = true;
                open.parts.clone()
            };
            let mut guard = InFlightGuard(&upload, true);
            let sent = hand(&parts, Piece::End);
            let mut open = lock(&upload);
            open.in_flight = false;
            guard.1 = false;
            // A body that returned early has no reader: its result is the answer.
            if sent == Some(Err(())) {
                return Response::text(503, "the function is not reading");
            }
            let Some(body) = open.body.take() else { return Response::text(409, "the upload has ended") };
            drop(open);
            uploads.open().remove(&field);
            match body.join() {
                Ok(Outcome::Ok(v)) => answer_with(cx, "ok", v),
                Ok(Outcome::Err(e)) => answer_with(cx, "err", e),
                Err(_) => Response::text(500, "internal server error"),
            }
        }
        _ => Response::text(400, "a part takes rpc-offset, the end takes rpc-end"),
    }
}

/// Sends what `from` reads to the upload function `name`, a part at a
/// time, calling `progress` with the bytes received after each part: what
/// a declaration's `send` does. A failed read of `from` is a `Transport`
/// error; the server then drops the upload after `IDLE`.
pub fn send<T: Wire, E: Wire>(
    transport: &dyn Transport,
    name: &str,
    args: Vec<Value>,
    from: &mut dyn Read,
    progress: &mut dyn FnMut(u64),
) -> Result<T, Error<E>> {
    let path = crate::path(name);
    let json = Format::Json.content_type();
    let post = |content_type: &str, body: Vec<u8>, fields: &[(&str, &str)]| transport.post_with(&path, content_type, body, fields).map_err(Error::Transport);
    let answer = |reply: crate::Reply| -> Result<Value, Error<E>> {
        if reply.content_type.as_deref() != Some(json) {
            return Err(crate::refused(&reply, "the answer is not JSON"));
        }
        crate::read_answer(Format::Json, &reply.body)
    };
    let id = String::from_value(&answer(post(json, Format::Json.encode(&Value::Array(args)), &[(FIELD, "start")])?)?).map_err(|m| Error::Malformed(m.0))?;
    let mut sent = 0u64;
    let mut part = Vec::with_capacity(PART);
    loop {
        part.clear();
        (&mut *from).take(PART as u64).read_to_end(&mut part).map_err(|e| Error::Transport(format!("reading what to send: {e}")))?;
        if part.is_empty() {
            break;
        }
        let offset = sent.to_string();
        let reply = post(BYTES, std::mem::replace(&mut part, Vec::with_capacity(PART)), &[(FIELD, &id), (OFFSET, &offset)])?;
        // The body returned before the end: its result is the answer.
        if reply.status == 409 && reply.body == b"the upload has ended" {
            break;
        }
        sent = u64::from_value(&answer(reply)?).map_err(|m| Error::Malformed(m.0))?;
        progress(sent);
    }
    let reply = post(BYTES, Vec::new(), &[(FIELD, &id), (END, &sent.to_string())])?;
    if reply.content_type.as_deref() != Some(json) {
        return Err(crate::refused(&reply, "the answer is not JSON"));
    }
    crate::read_answer(Format::Json, &reply.body)
}

#[cfg(test)]
mod tests;
