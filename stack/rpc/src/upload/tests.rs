//! Upload functions: large bodies in parts, read as they arrive.

use super::{IDLE, PART};
use crate::{mount, Error, HttpTransport, Reply, Transport};
use http::router::Router;
use std::io::Read;
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// The largest read the body was ever given.
static LARGEST: AtomicUsize = AtomicUsize::new(0);
/// What the quiet upload's body read last.
static QUIET: Mutex<Option<String>> = Mutex::new(None);

fn fnv(hash: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(hash, |h, &b| (h ^ b as u64).wrapping_mul(0x100000001b3))
}

const FNV_START: u64 = 0xcbf29ce484222325;

crate::upload_fn! {
    fn checksum(upload: Upload, label: String) -> Result<(String, u64, String), String> {
        let mut buf = vec![0u8; 1 << 20];
        let (mut count, mut hash) = (0u64, FNV_START);
        loop {
            let n = upload.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                return Ok((label, count, format!("{hash:016x}")));
            }
            LARGEST.fetch_max(n, Ordering::SeqCst);
            count += n as u64;
            hash = fnv(hash, &buf[..n]);
        }
    }
}

crate::upload_fn! {
    fn text(upload: Upload) -> Result<String, String> {
        let mut out = String::new();
        upload.read_to_string(&mut out).map_err(|e| e.to_string())?;
        Ok(out)
    }
}

crate::upload_fn! {
    fn limited(upload: Upload, max: u64) -> Result<u64, String> {
        let mut out = Vec::new();
        (&mut upload).take(max + 1).read_to_end(&mut out).map_err(|e| e.to_string())?;
        if out.len() as u64 > max {
            return Err("over the limit".to_string());
        }
        Ok(out.len() as u64)
    }
}

crate::upload_fn! {
    fn quiet(upload: Upload) -> Result<u64, String> {
        let mut out = Vec::new();
        let read = upload.read_to_end(&mut out);
        *QUIET.lock().unwrap() = Some(match &read {
            Ok(n) => format!("read {n}"),
            Err(e) => format!("{:?}", e.kind()),
        });
        read.map(|n| n as u64).map_err(|e| e.to_string())
    }
}

/// A file that is not in memory: bytes made as they are read.
struct Made {
    left: usize,
    seed: u64,
}

impl Read for Made {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.left);
        for b in &mut buf[..n] {
            self.seed ^= self.seed << 13;
            self.seed ^= self.seed >> 7;
            self.seed ^= self.seed << 17;
            *b = self.seed as u8;
        }
        self.left -= n;
        Ok(n)
    }
}

fn serving(run: impl FnOnce(&HttpTransport)) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = server::Server::new(listener).unwrap();
    let stopper = server.stopper();
    let routes = vec![checksum::route(), text::route(), limited::route(), quiet::route()];
    let serving = std::thread::spawn(move || server.serve(mount(Router::new(), routes)));
    run(&HttpTransport::new(&format!("http://{address}")));
    stopper.stop(Duration::from_secs(5));
    serving.join().unwrap().unwrap();
}

fn post(t: &HttpTransport, name: &str, content_type: &str, body: &[u8], fields: &[(&str, &str)]) -> Reply {
    t.post_with(&crate::path(name), content_type, body.to_vec(), fields).unwrap()
}

#[test]
fn a_large_file_arrives_intact_a_part_at_a_time() {
    let size = 12 * PART + 12_345;
    assert!(size > server::MAX_BODY * 3, "larger than any one request may be");
    let mut expected = FNV_START;
    let mut made = Made { left: size, seed: 0x9e3779b97f4a7c15 };
    let mut chunk = vec![0u8; 4096];
    loop {
        let n = made.read(&mut chunk).unwrap();
        if n == 0 {
            break;
        }
        expected = fnv(expected, &chunk[..n]);
    }
    serving(|t| {
        let mut seen = Vec::new();
        let mut file = Made { left: size, seed: 0x9e3779b97f4a7c15 };
        let got = checksum::send(t, &mut file, &mut |sent| seen.push(sent), "big".to_string());
        assert_eq!(got, Ok(("big".to_string(), size as u64, format!("{expected:016x}"))));
        // Progress: once a part, each step at most a part, ending at the length.
        assert_eq!(seen.len(), size.div_ceil(PART));
        assert!(seen.windows(2).all(|w| w[0] < w[1] && w[1] - w[0] <= PART as u64), "{seen:?}");
        assert_eq!(seen.last(), Some(&(size as u64)));
    });
    // The body was handed a part at a time, never the whole file.
    let largest = LARGEST.load(Ordering::SeqCst);
    assert!(largest > 0 && largest <= PART, "largest read {largest}");
}

#[test]
fn a_part_at_the_wrong_offset_is_refused_and_changes_nothing() {
    serving(|t| {
        let json = "application/json";
        let bytes = "application/octet-stream";
        let start = post(t, "text", json, b"[]", &[("rpc-upload", "start")]);
        assert_eq!(start.status, 200);
        let id: String = crate::read_answer::<String, String>(crate::Format::Json, &start.body).unwrap();
        assert_eq!(id.len(), 32);
        let part = |offset: &str, body: &[u8]| post(t, "text", bytes, body, &[("rpc-upload", &id), ("rpc-offset", offset)]);
        let first = part("0", b"abc");
        assert_eq!(crate::read_answer::<u64, String>(crate::Format::Json, &first.body), Ok(3));
        let again = part("0", b"xyz");
        assert_eq!((again.status, again.body.as_slice()), (409, &b"the upload has 3 bytes"[..]));
        let ahead = part("9", b"xyz");
        assert_eq!(ahead.status, 409);
        let second = part("3", b"def");
        assert_eq!(crate::read_answer::<u64, String>(crate::Format::Json, &second.body), Ok(6));
        let short = post(t, "text", bytes, b"", &[("rpc-upload", &id), ("rpc-end", "5")]);
        assert_eq!(short.status, 409);
        let end = post(t, "text", bytes, b"", &[("rpc-upload", &id), ("rpc-end", "6")]);
        assert_eq!(crate::read_answer::<String, String>(crate::Format::Json, &end.body), Ok("abcdef".to_string()));
        // Ended: the id is gone. A made-up one was never there.
        let gone = post(t, "text", bytes, b"", &[("rpc-upload", &id), ("rpc-end", "6")]);
        assert_eq!(gone.status, 404);
        let unknown = post(t, "text", bytes, b"x", &[("rpc-upload", "0123456789abcdef0123456789abcdef"), ("rpc-offset", "0")]);
        assert_eq!(unknown.status, 404);
    });
}

#[test]
fn a_body_that_returns_early_gives_its_answer() {
    serving(|t| {
        let mut file = Made { left: 3 * PART, seed: 7 };
        let mut parts = 0;
        let got = limited::send(t, &mut file, &mut |_| parts += 1, 100);
        assert_eq!(got, Err(Error::Failed("over the limit".to_string())));
        assert!(parts < 3, "stopped sending once the body returned, after {parts} parts");
        let mut small = &b"hello"[..];
        assert_eq!(limited::send(t, &mut small, &mut |_| {}, 100), Ok(5));
    });
}

#[test]
fn a_quiet_client_makes_the_body_read_fail() {
    serving(|t| {
        let json = "application/json";
        let start = post(t, "quiet", json, b"[]", &[("rpc-upload", "start")]);
        let id: String = crate::read_answer::<String, String>(crate::Format::Json, &start.body).unwrap();
        let part = post(t, "quiet", "application/octet-stream", b"abc", &[("rpc-upload", &id), ("rpc-offset", "0")]);
        assert_eq!(part.status, 200);
        std::thread::sleep(IDLE * 3);
        assert_eq!(QUIET.lock().unwrap().as_deref(), Some("TimedOut"));
        let end = post(t, "quiet", "application/octet-stream", b"", &[("rpc-upload", &id), ("rpc-end", "3")]);
        assert_eq!(crate::read_answer::<u64, String>(crate::Format::Json, &end.body), Err(Error::Failed("no part came in time".to_string())));
    });
}

#[test]
fn upload_ids_are_distinct_hex_and_stalled_part_does_not_block_start() {
    let uploads = super::Uploads::new(Box::new(|_| Ok(Box::new(|_| crate::Outcome::Ok(crate::Value::Null)))));
    let a = uploads.new_id().unwrap();
    let b = uploads.new_id().unwrap();
    assert_eq!((a.len(), b.len()), (32, 32));
    assert_ne!(a, b);
    assert!(a.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    assert!(b.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    // Concurrent part returns 409 while another part is in flight, and `start` does not block.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Mutex::new(Some(release_rx));
    let uploads = std::sync::Arc::new(super::Uploads::new(Box::new(move |_| {
        let entered_tx = entered_tx.clone();
        let rx = release_rx.lock().unwrap().take();
        Ok(Box::new(move |mut upload| {
            if let Some(rx) = rx {
                let _ = entered_tx.send(());
                let _ = rx.recv_timeout(Duration::from_secs(2));
            }
            let mut buf = Vec::new();
            let _ = upload.read_to_end(&mut buf);
            crate::Outcome::Ok(crate::Value::Null)
        }))
    })));
    let state = std::sync::Arc::new(crate::State::new());
    let call_with = |headers: Vec<(String, String)>, body: &'static [u8]| {
        let request = http::request::Request {
            method: "POST".to_string(),
            path: crate::path("held"),
            query: None,
            version: (1, 1),
            headers,
        };
        (request, body)
    };
    let answer = |req: &http::request::Request, body: &[u8]| {
        let call = server::Call { request: req, params: Vec::new(), body, peer: None };
        super::answer(&call, &[], &state, &uploads)
    };

    let (start_req, start_body) = call_with(
        vec![("content-type".into(), "application/json".into()), ("rpc-upload".into(), "start".into())],
        b"[]",
    );
    let started = answer(&start_req, start_body);
    assert_eq!(started.status, 200);
    let id: String = crate::read_answer::<String, String>(crate::Format::Json, &started.body).unwrap();

    // Wait until the upload body thread has started (it still has not called `read`).
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    // part0 fills the capacity-1 channel immediately and returns 200.
    let (p0_req, p0_body) = call_with(
        vec![
            ("content-type".into(), "application/octet-stream".into()),
            ("rpc-upload".into(), id.clone()),
            ("rpc-offset".into(), "0".into()),
        ],
        b"a",
    );
    assert_eq!(answer(&p0_req, p0_body).status, 200);

    // part1 enters `hand()` and waits with `in_flight = true` because the body has not drained part0 yet.
    let uploads_p1 = std::sync::Arc::clone(&uploads);
    let state_p1 = std::sync::Arc::clone(&state);
    let id_p1 = id.clone();
    let p1 = std::thread::spawn(move || {
        let req = http::request::Request {
            method: "POST".to_string(),
            path: crate::path("held"),
            query: None,
            version: (1, 1),
            headers: vec![
                ("content-type".into(), "application/octet-stream".into()),
                ("rpc-upload".into(), id_p1),
                ("rpc-offset".into(), "1".into()),
            ],
        };
        let call = server::Call { request: &req, params: Vec::new(), body: b"b", peer: None };
        super::answer(&call, &[], &state_p1, &uploads_p1)
    });

    // Wait until part1 sets `in_flight = true`.
    let handle = uploads.open().get(&id).cloned().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while !super::lock(&handle).in_flight {
        assert!(std::time::Instant::now() < deadline, "part1 never became in_flight");
        std::thread::yield_now();
    }

    // A racing part gets 409 immediately.
    let (race_req, race_body) = call_with(
        vec![
            ("content-type".into(), "application/octet-stream".into()),
            ("rpc-upload".into(), id.clone()),
            ("rpc-offset".into(), "1".into()),
        ],
        b"c",
    );
    let race = answer(&race_req, race_body);
    assert_eq!((race.status, race.body.as_slice()), (409, &b"a part is already being sent"[..]));

    // A concurrent `start` is never blocked and keeps the in-flight upload alive.
    let t0 = std::time::Instant::now();
    let start2 = answer(&start_req, start_body);
    assert_eq!(start2.status, 200);
    assert!(t0.elapsed() < IDLE, "start blocked behind another upload: {:?}", t0.elapsed());

    // Release the body so part1 completes cleanly (wait for IDLE? No, release immediately).
    let _ = release_tx.send(());
    let p1_resp = p1.join().unwrap();
    assert_eq!(p1_resp.status, 200);
    assert!(!super::lock(&handle).in_flight);
    let (end_req, end_body) = call_with(
        vec![("rpc-upload".into(), id), ("rpc-end".into(), "2".into())],
        b"",
    );
    assert_eq!(answer(&end_req, end_body).status, 200);
}
