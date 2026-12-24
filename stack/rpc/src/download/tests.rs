//! Download functions: bytes of any size, read as they arrive.

use super::{Reader, PIECE};
use crate::{mount, Download, Error, HttpTransport, Opened, Reply, Transport};
use http::router::Router;
use std::io::{self, Read};
use std::net::TcpListener;
use std::time::Duration;

/// Bytes made as they are read, `left` of them, then a failure if `fails`.
struct Made {
    left: usize,
    seed: u64,
    fails: bool,
}

impl Read for Made {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 && self.fails {
            return Err(io::Error::other("the disk went away"));
        }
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

const SEED: u64 = 0x9e3779b97f4a7c15;

crate::download_fn! {
    fn made(size: u64, fails: bool) -> Result<Download, String> {
        if size == 0 && !fails {
            return Err("no such file".to_string());
        }
        Ok(Download::new(Made { left: size as usize, seed: SEED, fails }))
    }
}

fn serving(run: impl FnOnce(&HttpTransport)) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = server::Server::new(listener).unwrap();
    let stopper = server.stopper();
    let serving = std::thread::spawn(move || server.serve(mount(Router::new(), vec![made::route()])));
    run(&HttpTransport::new(&format!("http://{address}")));
    stopper.stop(Duration::from_secs(5));
    serving.join().unwrap().unwrap();
}

fn expected(size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    Made { left: size, seed: SEED, fails: false }.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn a_large_download_arrives_intact_a_piece_at_a_time() {
    let size = 100 * PIECE + 777;
    assert!(size > server::MAX_BODY * 3, "larger than any one request may be");
    serving(|t| {
        let mut reader = made::open(t, size as u64, false).unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0u8; 4 * PIECE];
        let mut largest = 0;
        loop {
            let n = reader.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            largest = largest.max(n);
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got.len(), size);
        assert!(got == expected(size), "the bytes differ");
        assert!(largest <= PIECE, "a read gave {largest}");
        // Read past the end: still the end.
        assert_eq!(reader.read(&mut buf).unwrap(), 0);
    });
}

#[test]
fn a_source_that_fails_partway_is_an_error_after_its_bytes() {
    serving(|t| {
        let mut reader = made::open(t, 3 * PIECE as u64 + 5, true).unwrap();
        let mut got = Vec::new();
        let e = reader.read_to_end(&mut got).unwrap_err();
        assert_eq!(e.to_string(), "the disk went away");
        assert!(got == expected(3 * PIECE + 5), "the bytes before the failure differ");
        // And it stays failed.
        assert_eq!(reader.read(&mut [0u8; 8]).unwrap_err().to_string(), "the disk went away");
    });
}

#[test]
fn the_functions_error_comes_back_typed() {
    serving(|t| {
        let e = made::open(t, 0, false).err().unwrap();
        assert_eq!(e, Error::Failed("no such file".to_string()));
    });
}

/// A transport whose answer is fixed bytes: a download as the network left it.
struct Fixed(Vec<u8>);

impl Transport for Fixed {
    fn post(&self, _: &str, _: &str, _: Vec<u8>) -> Result<Reply, String> {
        Err("not used".to_string())
    }
    fn open(&self, _: &str, _: &str, _: Vec<u8>, _: &[(&str, &str)]) -> Result<Opened, String> {
        Ok(Opened { status: 200, content_type: Some(super::CONTENT_TYPE.to_string()), body: Box::new(io::Cursor::new(self.0.clone())) })
    }
}

fn reader(bytes: Vec<u8>) -> Reader {
    super::open::<String>(&Fixed(bytes), "made", vec![]).ok().unwrap()
}

#[test]
fn a_download_cut_before_its_end_is_an_error_not_a_short_file() {
    let whole = [super::frame(b'b', b"hello "), super::frame(b'b', b"world"), super::frame(b'z', b"")].concat();
    let mut out = Vec::new();
    reader(whole.clone()).read_to_end(&mut out).unwrap();
    assert_eq!(out, b"hello world");
    // Cut at every byte short of the whole: never read as complete.
    for cut in 0..whole.len() {
        let mut out = Vec::new();
        let e = reader(whole[..cut].to_vec()).read_to_end(&mut out).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "cut at {cut}");
    }
    // A frame larger than a piece is refused, not read.
    let big = [vec![b'b'], ((PIECE + 1) as u32).to_be_bytes().to_vec()].concat();
    assert_eq!(reader(big).read(&mut [0u8; 8]).unwrap_err().kind(), io::ErrorKind::InvalidData);
    // A zero-length DATA frame is refused instead of looping forever.
    let zero = vec![b'b', 0, 0, 0, 0];
    assert_eq!(reader(zero).read(&mut [0u8; 8]).unwrap_err().kind(), io::ErrorKind::InvalidData);
}
