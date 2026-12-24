//! The properties the module docs claim: the pure parts on bytes, then the
//! whole client over loopback sockets against a scripted fake server, which
//! also plays the servers that misbehave.
//!
//! Each guard is tested in one place only, so that a planted bug in it
//! (`stack/controls.py`) fails exactly one test.

use crate::base64;
use crate::binding::ChannelBinding;
use crate::error::{Error, ServerError};
use crate::exchange::{Exchange, Limits, Outcome};
use crate::frontend;
use crate::login::{Login, Step};
use crate::message::{decode_body, Backend, Column, Decoder, TxStatus};
use crate::scram::{pbkdf2_sha256, Scram, MECHANISM};
use crate::reuse::{self, Next, PoolOptions, Why};
use crate::{resolve, Config, Connection, Options, Pool, PoolError};
use crypto::{ct, hmac_sha256, sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long a server that holds a caller up does so at most, and the most that a caller with a deadline of half a
/// second or less may take. A busy machine can stall any thread for hundreds of milliseconds, so the bound is
/// many times the deadline and far below the hold.
const HOLD: Duration = Duration::from_secs(10);
const WELL_UNDER: Duration = Duration::from_secs(5);

/// A port where nobody answers, whatever else runs: no socket ever has port 0. Any other port can get an owner. The
/// port of a dropped listener goes to the next test that binds, and on Linux the local port of an open connection
/// can be picked once more for a connection to that very port, which then connects to itself.
const CLOSED_PORT: u16 = 0;

#[test]
fn nobody_answers_at_the_closed_port() {
    assert!(TcpStream::connect(("127.0.0.1", CLOSED_PORT)).is_err());
}

// ---- helpers for bytes ----

fn frame(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![ty];
    out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn cstr(text: &str) -> Vec<u8> {
    let mut v = text.as_bytes().to_vec();
    v.push(0);
    v
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn error_body(fields: &[(u8, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (code, value) in fields {
        body.push(*code);
        body.extend(cstr(value));
    }
    body.push(0);
    body
}

fn auth(code: i32, extra: &[u8]) -> Vec<u8> {
    let mut body = code.to_be_bytes().to_vec();
    body.extend_from_slice(extra);
    frame(b'R', &body)
}

fn row_description(columns: &[(&str, u32)]) -> Vec<u8> {
    let mut body = (columns.len() as i16).to_be_bytes().to_vec();
    for (name, oid) in columns {
        body.extend(cstr(name));
        body.extend_from_slice(&0i32.to_be_bytes());
        body.extend_from_slice(&0i16.to_be_bytes());
        body.extend_from_slice(&oid.to_be_bytes());
        body.extend_from_slice(&4i16.to_be_bytes());
        body.extend_from_slice(&(-1i32).to_be_bytes());
        body.extend_from_slice(&0i16.to_be_bytes());
    }
    frame(b'T', &body)
}

fn data_row(values: &[Option<&[u8]>]) -> Vec<u8> {
    let mut body = (values.len() as i16).to_be_bytes().to_vec();
    for v in values {
        match v {
            None => body.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(b) => {
                body.extend_from_slice(&(b.len() as i32).to_be_bytes());
                body.extend_from_slice(b);
            }
        }
    }
    frame(b'D', &body)
}

fn ready(status: u8) -> Vec<u8> {
    frame(b'Z', &[status])
}

fn err_frame(code: &str, message: &str) -> Vec<u8> {
    frame(b'E', &error_body(&[(b'S', "ERROR"), (b'V', "ERROR"), (b'C', code), (b'M', message)]))
}

fn split_frames(mut bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let len = i32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        out.push((bytes[0], bytes[5..1 + len].to_vec()));
        bytes = &bytes[1 + len..];
    }
    out
}

fn decode_all(bytes: &[u8]) -> Result<Vec<Backend>, Error> {
    let mut decoder = Decoder::new(1 << 20);
    decoder.feed(bytes);
    let mut out = Vec::new();
    while let Some(m) = decoder.next_message()? {
        out.push(m);
    }
    Ok(out)
}

// ---- base64 and PBKDF2 ----

#[test]
fn base64_round_trips_and_refuses_what_is_not_canonical() {
    for (raw, text) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
        assert_eq!(base64::encode(raw.as_bytes()), text);
        assert_eq!(base64::decode(text).as_deref(), Some(raw.as_bytes()));
    }
    for bad in ["Zg", "Zg=", "Zh==", "Zm9=", "=Zg=", "Zg==Zg==", "Z===", "====", "Zm9v!", "Zm 9", "Zm9v\n", "Zg-_"] {
        assert_eq!(base64::decode(bad), None, "{bad:?}");
    }
}

#[test]
fn pbkdf2_sha256_matches_the_published_vectors() {
    let cases = [
        (1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
        (2, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"),
        (4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"),
    ];
    for (count, expected) in cases {
        assert_eq!(hex(&pbkdf2_sha256(b"password", b"salt", count)), expected, "{count}");
    }
    // RFC 7914 section 11.
    assert_eq!(hex(&pbkdf2_sha256(b"passwd", b"salt", 1)), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc");
}

// ---- SCRAM ----

const RFC_NONCE: &str = "rOprNGfwEbeRWgbNEkqO";
const RFC_SERVER_FIRST: &str = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const RFC_CLIENT_FINAL: &str = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
const RFC_SERVER_FINAL: &str = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

fn rfc_client() -> (Scram, String) {
    Scram::start("user", RFC_NONCE, ChannelBinding::NoTls)
}

#[test]
fn scram_gives_the_messages_of_rfc_7677() {
    let (scram, first) = rfc_client();
    assert_eq!(first, "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
    let (awaiting, last) = scram.respond(RFC_SERVER_FIRST, b"pencil", 4096).unwrap();
    assert_eq!(last, RFC_CLIENT_FINAL);
    awaiting.verify(RFC_SERVER_FINAL).unwrap();
}

#[test]
fn scram_escapes_the_user_name_and_postgres_sends_none() {
    assert_eq!(Scram::start("a=b,c", "N", ChannelBinding::NoTls).1, "n,,n=a=3Db=2Cc,r=N");
    assert_eq!(Scram::start("", "N", ChannelBinding::NoTls).1, "n,,n=,r=N");
}

#[test]
fn what_the_client_says_about_channel_binding_is_sent_twice_and_is_under_the_proof() {
    // The exchange of RFC 7677 with another gs2 header, computed with Python's `hashlib` and `hmac` (the same
    // script gives the RFC's own messages for `n,,`). The hash is SHA-256 of `a certificate`.
    let nonce = "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    let cases = [
        (
            ChannelBinding::NotOffered,
            "y,,",
            "eSws",
            "FoqiHTtQEDE8lz1CdaEe3tK4mS+iMDTl77SPyDS53DY=",
            "dI4KpiQJwBr1+V+K6U1dA6l6I4I9DUNXWND4pcpRU3U=",
        ),
        (
            ChannelBinding::ServerEndPoint(sha256(b"a certificate").to_vec()),
            "p=tls-server-end-point,,",
            "cD10bHMtc2VydmVyLWVuZC1wb2ludCwsgazXYhQPppKhQoItL75NxvVLyqUB9oqzflru0Lr+TZk=",
            "PENeW0ZRP0k2JAhJJzTQl6wCR49nsIUYgRfs2eOh/Rg=",
            "jajuR8gMfQCRyUaioUEgzSfToF94H11QVgmHwaAozaI=",
        ),
    ];
    for (binding, header, input, proof, signature) in cases {
        let (scram, first) = Scram::start("user", RFC_NONCE, binding);
        assert_eq!(first, format!("{header}n=user,r={RFC_NONCE}"));
        let (awaiting, last) = scram.respond(RFC_SERVER_FIRST, b"pencil", 4096).unwrap();
        assert_eq!(last, format!("c={input},r={nonce},p={proof}"));
        awaiting.verify(&format!("v={signature}")).unwrap();
    }
}

#[test]
fn a_server_signature_that_is_wrong_is_refused() {
    let respond = || rfc_client().0.respond(RFC_SERVER_FIRST, b"pencil", 4096).unwrap().0;
    let right = "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
    // One bit off, all zeros, the wrong length, no `v=`, an error, and not base64.
    let flipped = base64::encode(&{
        let mut raw = base64::decode(right).unwrap();
        raw[31] ^= 1;
        raw
    });
    for bad in [
        format!("v={flipped}"),
        format!("v={}", base64::encode(&[0u8; 32])),
        format!("v={}", base64::encode(&[1u8; 31])),
        right.to_string(),
        "e=invalid-proof".to_string(),
        "v=".to_string(),
        "v=!!".to_string(),
        String::new(),
    ] {
        assert!(matches!(respond().verify(&bad), Err(Error::Auth(_))), "{bad:?}");
    }
    // An extension after the signature is not ours to read.
    respond().verify(&format!("v={right},x=1")).unwrap();
}

#[test]
fn scram_refuses_a_nonce_that_does_not_begin_with_ours() {
    for first in [
        "r=otherNONCEthatIsLongEnough,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        "r=rOprNGfwEbeRWgbNEkqO,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", // ours, with nothing added
        "r=rOprNGfwEbeRWgbNEkq,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",  // a shorter prefix
        "r=XrOprNGfwEbeRWgbNEkqOabc,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        "r=,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
    ] {
        assert!(matches!(rfc_client().0.respond(first, b"pencil", 4096), Err(Error::Auth(_))), "{first}");
    }
}

#[test]
fn the_iteration_count_over_the_limit_is_refused_before_any_hashing() {
    let first = |count: &str| format!("r={RFC_NONCE}x,s=W22ZaJ0SNY7soEsUEjb6gQ==,i={count}");
    assert!(rfc_client().0.respond(&first("10"), b"pencil", 10).is_ok());
    assert!(rfc_client().0.respond(&first("1"), b"pencil", 10).is_ok());
    for count in ["11", "4294967295", "4294967296", "99999999999", "0", "", "-1", "+5", "1e3", "ten"] {
        assert!(matches!(rfc_client().0.respond(&first(count), b"pencil", 10), Err(Error::Auth(_))), "{count:?}");
    }
}

#[test]
fn scram_refuses_server_first_messages_that_are_not_well_formed() {
    let nonce = format!("r={RFC_NONCE}x");
    for first in [
        String::new(),
        nonce.clone(),
        format!("{nonce},s=W22ZaJ0SNY7soEsUEjb6gQ=="),
        format!("{nonce},i=4096,s=W22ZaJ0SNY7soEsUEjb6gQ=="),
        format!("{nonce},s=,i=4096"),
        format!("{nonce},s=!!!,i=4096"),
        format!("{nonce},s=W22ZaJ0SNY7soEsUEjb6gQ,i=4096"),
        format!("{nonce},s={},i=4096", base64::encode(&[0u8; 300])),
        format!("{nonce},s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,m=x"),
        format!("r={RFC_NONCE}x y,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"),
    ] {
        assert!(matches!(rfc_client().0.respond(&first, b"pencil", 4096), Err(Error::Auth(_))), "{first:?}");
    }
}

// ---- the decoder ----

#[test]
fn each_message_is_decoded_to_what_the_docs_say() {
    let mut key = 4242i32.to_be_bytes().to_vec();
    key.extend_from_slice(&[1, 2, 3, 4]);
    let mut notification = 7i32.to_be_bytes().to_vec();
    notification.extend(cstr("chan"));
    notification.extend(cstr("hello"));
    let mut sasl = 10i32.to_be_bytes().to_vec();
    sasl.extend(cstr("SCRAM-SHA-256-PLUS"));
    sasl.extend(cstr("SCRAM-SHA-256"));
    sasl.push(0);
    let mut parameters = 2i16.to_be_bytes().to_vec();
    parameters.extend_from_slice(&23u32.to_be_bytes());
    parameters.extend_from_slice(&25u32.to_be_bytes());
    let mut status = cstr("server_version");
    status.extend(cstr("17.2"));
    let fields = error_body(&[
        (b'S', "FEHLER"),
        (b'V', "ERROR"),
        (b'C', "23505"),
        (b'M', "duplicate key"),
        (b'D', "Key (id)=(1) exists."),
        (b'H', "Use another."),
        (b'P', "15"),
        (b'q', "unknown field is ignored"),
    ]);
    let cases: Vec<(Vec<u8>, Backend)> = vec![
        (auth(0, &[]), Backend::AuthOk),
        (auth(3, &[]), Backend::AuthCleartext),
        (auth(5, &[9, 9, 9, 9]), Backend::AuthMd5),
        (frame(b'R', &sasl), Backend::AuthSasl(vec!["SCRAM-SHA-256-PLUS".into(), "SCRAM-SHA-256".into()])),
        (auth(11, b"r=abc"), Backend::AuthSaslContinue(b"r=abc".to_vec())),
        (auth(12, b"v=abc"), Backend::AuthSaslFinal(b"v=abc".to_vec())),
        (auth(7, &[]), Backend::AuthOther(7)),
        (frame(b'S', &status), Backend::ParameterStatus { name: "server_version".into(), value: "17.2".into() }),
        (frame(b'K', &key), Backend::BackendKeyData { pid: 4242, key: vec![1, 2, 3, 4] }),
        (ready(b'I'), Backend::ReadyForQuery(TxStatus::Idle)),
        (ready(b'T'), Backend::ReadyForQuery(TxStatus::InTransaction)),
        (ready(b'E'), Backend::ReadyForQuery(TxStatus::Failed)),
        (
            frame(b'E', &fields),
            Backend::Error(ServerError {
                severity: "ERROR".into(),
                sqlstate: "23505".into(),
                message: "duplicate key".into(),
                detail: Some("Key (id)=(1) exists.".into()),
                hint: Some("Use another.".into()),
                position: Some(15),
            }),
        ),
        (
            frame(b'N', &error_body(&[(b'S', "NOTICE"), (b'C', "00000"), (b'M', "hi")])),
            Backend::Notice(ServerError { severity: "NOTICE".into(), sqlstate: "00000".into(), message: "hi".into(), ..ServerError::default() }),
        ),
        (frame(b'A', &notification), Backend::Notification { pid: 7, channel: "chan".into(), payload: "hello".into() }),
        (frame(b'1', &[]), Backend::ParseComplete),
        (frame(b'2', &[]), Backend::BindComplete),
        (frame(b'3', &[]), Backend::CloseComplete),
        (frame(b'n', &[]), Backend::NoData),
        (frame(b't', &parameters), Backend::ParameterDescription(vec![23, 25])),
        (
            row_description(&[("id", 23), ("name", 25)]),
            Backend::RowDescription(vec![Column { name: "id".into(), type_oid: 23 }, Column { name: "name".into(), type_oid: 25 }]),
        ),
        (data_row(&[Some(b"1"), None, Some(b"")]), Backend::DataRow(vec![Some(b"1".to_vec()), None, Some(Vec::new())])),
        (frame(b'C', &cstr("INSERT 0 5")), Backend::CommandComplete("INSERT 0 5".into())),
        (frame(b'I', &[]), Backend::EmptyQuery),
        (frame(b's', &[]), Backend::PortalSuspended),
        (frame(b'v', &[0, 3, 0, 0, 0, 0, 0, 0]), Backend::NegotiateProtocolVersion),
        (frame(b'G', &[0, 0, 1, 0, 0]), Backend::CopyIn(vec![0, 0, 1, 0, 0])),
        (frame(b'H', &[0, 0, 1, 0, 0]), Backend::CopyOut(vec![0, 0, 1, 0, 0])),
        (frame(b'W', &[0, 0, 1, 0, 0]), Backend::CopyBoth(vec![0, 0, 1, 0, 0])),
    ];
    let mut all = Vec::new();
    for (bytes, expected) in &cases {
        assert_eq!(decode_all(bytes).unwrap(), vec![expected.clone()]);
        all.extend_from_slice(bytes);
    }
    // The same stream, however the bytes are split: whole, byte by byte, in twos, threes and sevens.
    let expected: Vec<Backend> = cases.iter().map(|(_, m)| m.clone()).collect();
    assert_eq!(decode_all(&all).unwrap(), expected);
    for step in [1, 2, 3, 7] {
        let mut decoder = Decoder::new(1 << 20);
        let mut got = Vec::new();
        for piece in all.chunks(step) {
            decoder.feed(piece);
            while let Some(m) = decoder.next_message().unwrap() {
                got.push(m);
            }
        }
        assert_eq!(got, expected, "in pieces of {step}");
        assert!(!decoder.has_pending());
    }
}

#[test]
fn a_backend_key_is_exactly_two_int32s() {
    // Int32 pid || Int32 secret: an eight-byte body, and nothing else.
    let mut body = 4242i32.to_be_bytes().to_vec();
    body.extend_from_slice(&[1, 2, 3, 4]);
    assert_eq!(decode_body(b'K', &body), Ok(Backend::BackendKeyData { pid: 4242, key: vec![1, 2, 3, 4] }));
    // A ninth byte trails the key and is refused.
    let mut trailing = body.clone();
    trailing.push(5);
    assert!(matches!(decode_body(b'K', &trailing), Err(Error::Protocol(_))));
    // A body shorter than eight bytes: no pid, or a key of zero to three bytes.
    for n in 0..8 {
        assert!(matches!(decode_body(b'K', &body[..n]), Err(Error::Protocol(_))), "{n} bytes");
    }
}

#[test]
fn a_message_is_given_only_when_all_of_it_is_there() {
    let bytes = frame(b'C', &cstr("SELECT 1"));
    for cut in 0..bytes.len() {
        let mut decoder = Decoder::new(1 << 20);
        decoder.feed(&bytes[..cut]);
        assert_eq!(decoder.next_message(), Ok(None), "cut at {cut}");
    }
}

#[test]
fn a_length_over_the_limit_is_refused_before_the_body_arrives() {
    // Five bytes only: a type and a claim of 1 GiB. Nothing is waited for or allocated.
    let mut decoder = Decoder::new(1 << 20);
    decoder.feed(&[b'D', 0x40, 0, 0, 0]);
    assert!(matches!(decoder.next_message(), Err(Error::TooLarge(_))));
    // It stays failed, and takes no more bytes.
    decoder.feed(&frame(b'1', &[]));
    assert!(matches!(decoder.next_message(), Err(Error::TooLarge(_))));
    // The limit is on the body: exactly the limit passes.
    let mut decoder = Decoder::new(8);
    decoder.feed(&frame(b'C', b"1234567\0"));
    assert!(matches!(decoder.next_message(), Ok(Some(Backend::CommandComplete(_)))));
    decoder.feed(&frame(b'C', b"12345678\0"));
    assert!(matches!(decoder.next_message(), Err(Error::TooLarge(_))));
}

#[test]
fn messages_that_are_not_the_protocol_are_errors() {
    let long_count = {
        let mut body = 1000i16.to_be_bytes().to_vec();
        body.extend_from_slice(&[0, 0, 0, 1, b'x']);
        body
    };
    let negative_length = {
        let mut body = 1i16.to_be_bytes().to_vec();
        body.extend_from_slice(&(-2i32).to_be_bytes());
        body
    };
    let huge_value = {
        let mut body = 1i16.to_be_bytes().to_vec();
        body.extend_from_slice(&i32::MAX.to_be_bytes());
        body.extend_from_slice(b"short");
        body
    };
    let cases: Vec<(u8, Vec<u8>)> = vec![
        (b'?', vec![]),
        (b'Z', vec![b'Q']),
        (b'Z', vec![]),
        (b'Z', vec![b'I', 0]),
        (b'1', vec![0]),
        (b'C', b"no end".to_vec()),
        (b'C', vec![0xff, 0xfe, 0]),
        (b'C', b"a\0trailing".to_vec()),
        (b'R', vec![0, 0, 0]),
        (b'R', vec![0, 0, 0, 0, 1]),
        (b'R', vec![0, 0, 0, 5, 1, 2]),
        (b'K', vec![0, 0, 0, 1]),
        (b'K', vec![0, 0, 0, 1, 2, 3]),
        (b'E', b"Sno end".to_vec()),
        (b'E', b"SERROR\0".to_vec()),
        (b'T', 1i16.to_be_bytes().to_vec()),
        (b'T', (-1i16).to_be_bytes().to_vec()),
        (b'T', 32000i16.to_be_bytes().to_vec()),
        (b'D', long_count),
        (b'D', negative_length),
        (b'D', huge_value),
        (b'D', (-1i16).to_be_bytes().to_vec()),
        (b't', 5i16.to_be_bytes().to_vec()),
    ];
    for (ty, body) in cases {
        assert!(matches!(decode_body(ty, &body), Err(Error::Protocol(_))), "{} {body:?}", ty as char);
    }
    for bad_length in [0i32, 3, -1, i32::MIN] {
        let mut decoder = Decoder::new(1 << 20);
        decoder.feed(&[b'Z']);
        decoder.feed(&bad_length.to_be_bytes());
        assert!(matches!(decoder.next_message(), Err(Error::Protocol(_))), "{bad_length}");
    }
}

/// A small generator, so that the test is the same on every run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn nothing_a_server_sends_makes_the_decoder_panic() {
    let samples = [
        auth(10, b"SCRAM-SHA-256\0\0"),
        auth(11, b"r=1,s=2,i=3"),
        frame(b'E', &error_body(&[(b'S', "ERROR"), (b'C', "42601"), (b'M', "syntax error"), (b'P', "7")])),
        row_description(&[("a", 23), ("b", 25)]),
        data_row(&[Some(b"1"), None, Some(b"xyz")]),
        frame(b'C', &cstr("SELECT 3")),
        frame(b'A', &[0, 0, 0, 1, b'c', 0, b'p', 0]),
        ready(b'I'),
    ];
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for round in 0..4000 {
        let mut bytes = samples[round % samples.len()].clone();
        for _ in 0..(rng.next() % 4) {
            let at = (rng.next() as usize) % bytes.len();
            bytes[at] = rng.next() as u8;
        }
        if rng.next() % 3 == 0 {
            bytes.truncate((rng.next() as usize) % (bytes.len() + 1));
        }
        if rng.next() % 5 == 0 {
            bytes.extend((0..rng.next() % 40).map(|_| rng.next() as u8));
        }
        let mut decoder = Decoder::new(4096);
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let n = 1 + (rng.next() as usize) % rest.len();
            decoder.feed(&rest[..n]);
            rest = &rest[n..];
            while let Ok(Some(_)) = decoder.next_message() {}
        }
        let _ = decode_body(bytes.first().copied().unwrap_or(0), bytes.get(5..).unwrap_or(&[]));
    }
}

// ---- what we send ----

#[test]
fn the_start_up_message_is_the_one_in_the_docs() {
    let bytes = frontend::startup(&[("user", "alice"), ("database", "db")]).unwrap();
    let mut expected = vec![0, 0, 0, 0x20, 0, 3, 0, 0];
    expected.extend(b"user\0alice\0database\0db\0\0");
    assert_eq!(bytes, expected);
    assert!(matches!(frontend::startup(&[("user", "a\0b")]), Err(Error::BadRequest(_))));
    assert!(matches!(frontend::startup(&[("us\0er", "a")]), Err(Error::BadRequest(_))));
}

#[test]
fn sql_and_values_travel_apart_in_parse_and_bind() {
    let evil = "x'); DROP TABLE users; --";
    let third = "O'Reilly \"q\" \\ \n é";
    let values = [Some(evil.to_string()), None, Some(third.to_string()), Some(String::new())];
    let sql = "SELECT $1::text, $2::int, $3::text, $4::text";
    let frames = split_frames(&frontend::query(sql, &values).unwrap());
    let types: Vec<u8> = frames.iter().map(|f| f.0).collect();
    assert_eq!(types, b"PBDES");
    // Parse: the unnamed statement, the SQL as given, no types.
    let mut parse = cstr("");
    parse.extend(cstr(sql));
    parse.extend_from_slice(&[0, 0]);
    assert_eq!(frames[0].1, parse);
    // Bind: unnamed portal and statement, no format codes (all text), the values with their lengths.
    let mut bind = cstr("");
    bind.extend(cstr(""));
    bind.extend_from_slice(&[0, 0, 0, 4]);
    bind.extend_from_slice(&(evil.len() as i32).to_be_bytes());
    bind.extend(evil.as_bytes());
    bind.extend_from_slice(&(-1i32).to_be_bytes());
    bind.extend_from_slice(&(third.len() as i32).to_be_bytes());
    bind.extend(third.as_bytes());
    bind.extend_from_slice(&0i32.to_be_bytes());
    bind.extend_from_slice(&[0, 0]);
    assert_eq!(frames[1].1, bind);
    // Describe the portal, execute with no limit, sync.
    assert_eq!(frames[2].1, b"P\0");
    assert_eq!(frames[3].1, b"\0\0\0\0\0");
    assert!(frames[4].1.is_empty());
    // The values are in the Bind only, never in the SQL.
    assert!(!frames[0].1.windows(4).any(|w| w == b"DROP"));
}

#[test]
fn sql_with_a_nul_byte_is_refused_before_anything_is_sent() {
    assert!(matches!(frontend::query("SELECT 1\0; DROP TABLE x", &[]), Err(Error::BadRequest(_))));
    // A NUL in a value cannot break framing: it has its own length.
    let frames = split_frames(&frontend::query("SELECT $1", &[Some("a\0b".to_string())]).unwrap());
    let bind = &frames[1].1;
    assert_eq!(&bind[bind.len() - 9..], &[0, 0, 0, 3, b'a', 0, b'b', 0, 0][..]);
}

#[test]
fn the_other_messages_are_the_ones_in_the_docs() {
    assert_eq!(frontend::terminate(), [b'X', 0, 0, 0, 4]);
    let mut initial = vec![b'p', 0, 0, 0, 0];
    initial.extend(cstr("SCRAM-SHA-256"));
    initial.extend_from_slice(&5i32.to_be_bytes());
    initial.extend(b"n,,xx");
    let len = (initial.len() - 1) as i32;
    initial[1..5].copy_from_slice(&len.to_be_bytes());
    assert_eq!(frontend::sasl_initial("SCRAM-SHA-256", b"n,,xx").unwrap(), initial);
    assert!(matches!(frontend::sasl_initial("SCRAM\0SHA", b"n,,xx"), Err(Error::BadRequest(_))));
    assert_eq!(frontend::sasl_response(b"abc").unwrap(), [b'p', 0, 0, 0, 7, b'a', b'b', b'c']);
    let many = vec![None; frontend::MAX_PARAMS + 1];
    assert!(matches!(frontend::query("SELECT 1", &many), Err(Error::BadRequest(_))));
}

// ---- signing in ----

fn fixed_nonce(buf: &mut [u8]) -> std::io::Result<()> {
    buf.fill(7);
    Ok(())
}

fn no_randomness(_: &mut [u8]) -> std::io::Result<()> {
    Err(std::io::ErrorKind::NotFound.into())
}

fn login(password: Option<&str>) -> Login {
    Login::new(password.map(String::from), fixed_nonce, 10_000)
}

fn sasl_offer() -> Backend {
    Backend::AuthSasl(vec!["SCRAM-SHA-256".into()])
}

#[test]
fn a_clear_text_or_md5_password_request_is_refused_and_says_why() {
    for (message, word) in [(Backend::AuthCleartext, "clear-text"), (Backend::AuthMd5, "MD5")] {
        let Err(Error::Unsupported(why)) = login(Some("pw")).on_message(message) else { panic!("not refused") };
        assert!(why.contains(word) && why.contains("TLS") && why.contains("scram-sha-256"), "{why}");
    }
    assert!(matches!(login(Some("pw")).on_message(Backend::AuthOther(7)), Err(Error::Unsupported(_))));
    assert!(matches!(login(Some("pw")).on_message(Backend::AuthSasl(vec!["SCRAM-SHA-256-PLUS".into()])), Err(Error::Unsupported(_))));
}

#[test]
fn the_server_must_prove_itself_before_authentication_ok_counts() {
    let mut l = login(Some("pencil"));
    assert!(matches!(l.on_message(sasl_offer()), Ok(Step::Send(_))));
    // `AuthenticationOk` at once, with no challenge answered, is a protocol error.
    assert!(matches!(l.on_message(Backend::AuthOk), Err(Error::Protocol(_))));
    // Also after our proof is sent and before the server's signature came.
    let mut l = login(Some("pencil"));
    l.on_message(sasl_offer()).unwrap();
    let nonce = base64::encode(&[7u8; 18]);
    let first = format!("r={nonce}srv,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096");
    assert!(matches!(l.on_message(Backend::AuthSaslContinue(first.into_bytes())), Ok(Step::Send(_))));
    assert!(matches!(l.on_message(Backend::AuthOk), Err(Error::Protocol(_))));
    // It stays failed.
    assert!(matches!(l.on_message(Backend::ReadyForQuery(TxStatus::Idle)), Err(Error::Unusable)));
}

#[test]
fn a_sasl_request_needs_a_password_and_a_nonce() {
    assert!(matches!(login(None).on_message(sasl_offer()), Err(Error::Auth(_))));
    let mut l = Login::new(Some("pw".into()), no_randomness, 10);
    assert!(matches!(l.on_message(sasl_offer()), Err(Error::Io(std::io::ErrorKind::NotFound))));
}

#[test]
fn sign_in_messages_out_of_order_are_protocol_errors() {
    let early = [Backend::ReadyForQuery(TxStatus::Idle), Backend::AuthSaslContinue(vec![]), Backend::AuthSaslFinal(vec![]), Backend::DataRow(vec![]), Backend::ParseComplete];
    for message in early {
        assert!(matches!(login(Some("pw")).on_message(message.clone()), Err(Error::Protocol(_))), "{message:?}");
    }
    // After AuthOk only parameters, the key and ReadyForQuery are expected.
    let mut l = login(None);
    assert_eq!(l.on_message(Backend::AuthOk), Ok(Step::Continue));
    assert!(matches!(l.on_message(Backend::AuthOk), Err(Error::Protocol(_))));
}

#[test]
fn notices_and_a_server_error_are_taken_at_any_point_of_signing_in() {
    let mut l = login(None);
    assert_eq!(l.on_message(Backend::Notice(ServerError::default())), Ok(Step::Continue));
    assert_eq!(l.on_message(Backend::AuthOk), Ok(Step::Continue));
    assert_eq!(l.on_message(Backend::ParameterStatus { name: "a".into(), value: "b".into() }), Ok(Step::Continue));
    assert_eq!(l.on_message(Backend::BackendKeyData { pid: 5, key: vec![1; 4] }), Ok(Step::Continue));
    assert_eq!(l.on_message(Backend::ReadyForQuery(TxStatus::Idle)), Ok(Step::Ready(TxStatus::Idle)));
    assert_eq!(l.params, vec![("a".to_string(), "b".to_string())]);
    assert_eq!(l.key, Some((5, vec![1; 4])));
    let e = ServerError { severity: "FATAL".into(), sqlstate: "28P01".into(), ..ServerError::default() };
    assert_eq!(login(Some("x")).on_message(Backend::Error(e.clone())), Err(Error::Server(e)));
}

// ---- one answer ----

fn limits() -> Limits {
    Limits { max_rows: 3, max_bytes: 100 }
}

fn feed(exchange: &mut Exchange, messages: Vec<Backend>) -> Result<Outcome, Error> {
    let mut last = Outcome::More;
    for m in messages {
        last = exchange.on_message(m)?;
    }
    Ok(last)
}

fn columns(names: &[&str]) -> Backend {
    Backend::RowDescription(names.iter().map(|n| Column { name: n.to_string(), type_oid: 25 }).collect())
}

fn row(values: &[&str]) -> Backend {
    Backend::DataRow(values.iter().map(|v| Some(v.as_bytes().to_vec())).collect())
}

#[test]
fn an_answer_is_columns_rows_tag_and_ready() {
    let mut e = Exchange::new(limits());
    let outcome = feed(
        &mut e,
        vec![
            Backend::ParseComplete,
            Backend::BindComplete,
            columns(&["a", "b"]),
            Backend::Notice(ServerError::default()),
            row(&["1", "x"]),
            Backend::ParameterStatus { name: "n".into(), value: "v".into() },
            Backend::DataRow(vec![None, Some(Vec::new())]),
            Backend::CommandComplete("SELECT 2".into()),
            Backend::ReadyForQuery(TxStatus::InTransaction),
        ],
    )
    .unwrap();
    let Outcome::Done(Ok(rows), status) = outcome else { panic!("{outcome:?}") };
    assert_eq!(status, TxStatus::InTransaction);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows.tag(), "SELECT 2");
    assert_eq!(rows.rows_affected(), Some(2));
    assert_eq!(rows.column_index("b"), Some(1));
    assert_eq!(rows.get(0).unwrap().get_text(1).unwrap(), Some("x"));
    assert_eq!(rows.get(1).unwrap().get(0).unwrap(), None);
    assert_eq!(rows.get(1).unwrap().get(1).unwrap(), Some(&b""[..]));
    assert_eq!((&rows).into_iter().count(), 2);

    // A statement with no rows, and an empty query.
    let mut e = Exchange::new(limits());
    let outcome = feed(&mut e, vec![Backend::ParseComplete, Backend::BindComplete, Backend::NoData, Backend::CommandComplete("UPDATE 4".into()), Backend::ReadyForQuery(TxStatus::Idle)]).unwrap();
    let Outcome::Done(Ok(rows), _) = outcome else { panic!() };
    assert_eq!((rows.is_empty(), rows.columns().len(), rows.rows_affected()), (true, 0, Some(4)));
    let mut e = Exchange::new(limits());
    let outcome = feed(&mut e, vec![Backend::ParseComplete, Backend::BindComplete, Backend::NoData, Backend::EmptyQuery, Backend::ReadyForQuery(TxStatus::Idle)]).unwrap();
    let Outcome::Done(Ok(rows), _) = outcome else { panic!() };
    assert_eq!((rows.tag(), rows.rows_affected()), ("", None));
}

#[test]
fn an_error_is_read_on_to_ready_for_query_wherever_it_comes() {
    let server_error = ServerError { severity: "ERROR".into(), sqlstate: "23505".into(), message: "dup".into(), ..ServerError::default() };
    let prefixes: Vec<Vec<Backend>> = vec![
        vec![],
        vec![Backend::ParseComplete],
        vec![Backend::ParseComplete, Backend::BindComplete],
        vec![Backend::ParseComplete, Backend::BindComplete, columns(&["a"]), row(&["1"]), row(&["2"])],
    ];
    for prefix in prefixes {
        let mut e = Exchange::new(limits());
        assert_eq!(feed(&mut e, prefix).unwrap(), Outcome::More);
        assert_eq!(e.on_message(Backend::Error(server_error.clone())).unwrap(), Outcome::More);
        assert_eq!(e.on_message(Backend::Notice(ServerError::default())).unwrap(), Outcome::More);
        assert_eq!(e.on_message(Backend::ReadyForQuery(TxStatus::Failed)).unwrap(), Outcome::Done(Err(server_error.clone()), TxStatus::Failed));
    }
    // After the error nothing but ReadyForQuery may come.
    let mut e = Exchange::new(limits());
    e.on_message(Backend::Error(server_error.clone())).unwrap();
    assert!(matches!(e.on_message(row(&["1"])), Err(Error::Protocol(_))));
    // A fatal error ends the answer at once: the server closes the connection.
    let fatal = ServerError { severity: "FATAL".into(), ..server_error };
    let mut e = Exchange::new(limits());
    assert_eq!(e.on_message(Backend::Error(fatal.clone())).unwrap(), Outcome::Fatal(fatal));
}

#[test]
fn an_answer_out_of_order_is_a_protocol_error() {
    let ok_start = || vec![Backend::ParseComplete, Backend::BindComplete];
    let done = || vec![Backend::NoData, Backend::CommandComplete("X".into())];
    let bad: Vec<Vec<Backend>> = vec![
        vec![Backend::BindComplete],
        vec![Backend::ReadyForQuery(TxStatus::Idle)],
        [ok_start(), vec![row(&["1"])]].concat(),
        [ok_start(), vec![Backend::NoData, row(&["1"])]].concat(),
        [ok_start(), vec![columns(&["a"]), columns(&["a"])]].concat(),
        [ok_start(), vec![columns(&["a"]), row(&["1", "2"])]].concat(),
        [ok_start(), vec![columns(&["a", "b"]), row(&["1"])]].concat(),
        [ok_start(), vec![columns(&["a"]), Backend::ReadyForQuery(TxStatus::Idle)]].concat(),
        [ok_start(), vec![columns(&["a"]), Backend::PortalSuspended]].concat(),
        [ok_start(), done(), vec![Backend::CommandComplete("Y".into())]].concat(),
        [ok_start(), done(), vec![row(&[])]].concat(),
        [ok_start(), done(), vec![Backend::ReadyForQuery(TxStatus::Idle), Backend::ReadyForQuery(TxStatus::Idle)]].concat(),
    ];
    for messages in bad {
        let mut e = Exchange::new(limits());
        let result = feed(&mut e, messages.clone());
        assert!(matches!(result, Err(Error::Protocol(_))), "{messages:?} gave {result:?}");
    }
    let mut e = Exchange::new(limits());
    assert!(matches!(e.on_message(Backend::CopyIn(vec![])), Err(Error::Unsupported(_))));
}

#[test]
fn rows_and_bytes_over_the_limits_are_refused() {
    let start = vec![Backend::ParseComplete, Backend::BindComplete, columns(&["a"])];
    // Three rows are the limit.
    let mut e = Exchange::new(limits());
    feed(&mut e, start.clone()).unwrap();
    for _ in 0..3 {
        e.on_message(row(&["x"])).unwrap();
    }
    assert!(matches!(e.on_message(row(&["x"])), Err(Error::TooLarge(_))));
    // 100 bytes are the limit, in all.
    let mut e = Exchange::new(limits());
    feed(&mut e, start).unwrap();
    e.on_message(row(&[&"y".repeat(60)])).unwrap();
    e.on_message(row(&[&"y".repeat(40)])).unwrap();
    assert!(matches!(e.on_message(row(&["z"])), Err(Error::TooLarge(_))));
}

#[test]
fn typed_getters_read_text_and_say_what_is_wrong() {
    let mut e = Exchange::new(Limits { max_rows: 9, max_bytes: 999 });
    let outcome = feed(
        &mut e,
        vec![
            Backend::ParseComplete,
            Backend::BindComplete,
            columns(&["a", "b", "c", "d", "e"]),
            Backend::DataRow(vec![Some(b"-42".to_vec()), Some(b"t".to_vec()), Some(b"caf\xc3\xa9".to_vec()), None, Some(b"\xff".to_vec())]),
            Backend::CommandComplete("SELECT 1".into()),
            Backend::ReadyForQuery(TxStatus::Idle),
        ],
    )
    .unwrap();
    let Outcome::Done(Ok(rows), _) = outcome else { panic!() };
    let r = rows.get(0).unwrap();
    assert_eq!((r.len(), r.is_empty()), (5, false));
    assert_eq!(r.get_i32(0).unwrap(), Some(-42));
    assert_eq!(r.get_i64(0).unwrap(), Some(-42));
    assert_eq!(r.get_bool(1).unwrap(), Some(true));
    assert_eq!(r.get_text(2).unwrap(), Some("café"));
    assert_eq!((r.get_i32(3).unwrap(), r.get_i64(3).unwrap(), r.get_bool(3).unwrap(), r.get_text(3).unwrap()), (None, None, None, None));
    assert!(matches!(r.get_bool(0), Err(Error::BadValue(_))));
    assert!(matches!(r.get_i32(1), Err(Error::BadValue(_))));
    assert!(matches!(r.get_i32(2), Err(Error::BadValue(_))));
    assert!(matches!(r.get_text(4), Err(Error::BadValue(_))));
    assert_eq!(r.get_i32(5), Err(Error::NoColumn(5)));
    assert_eq!(r.get(4).unwrap(), Some(&b"\xff"[..]));
    // A number too big for the type is refused, not cut.
    let big = crate::row::Row::new(vec![Some(b"2147483648".to_vec()), Some(b"9223372036854775808".to_vec())]);
    assert!(matches!(big.get_i32(0), Err(Error::BadValue(_))));
    assert_eq!(big.get_i64(0).unwrap(), Some(2147483648));
    assert!(matches!(big.get_i64(1), Err(Error::BadValue(_))));
}

#[test]
fn parameters_have_a_text_form() {
    use crate::ToParam;
    assert_eq!("a'b".to_param(), Some("a'b".to_string()));
    assert_eq!(String::from("x").to_param(), Some("x".to_string()));
    assert_eq!((-5i32).to_param(), Some("-5".to_string()));
    assert_eq!(u64::MAX.to_param(), Some("18446744073709551615".to_string()));
    assert_eq!(true.to_param(), Some("t".to_string()));
    assert_eq!(false.to_param(), Some("f".to_string()));
    assert_eq!(None::<i32>.to_param(), None);
    assert_eq!(Some("q").to_param(), Some("q".to_string()));
    assert_eq!((&&7i16).to_param(), Some("7".to_string()));
    // What a caller writes in the list of parameters: a borrowed text, a text in an option, a `&dyn` again.
    let seven: &dyn ToParam = &7u8;
    let params: [&dyn ToParam; 4] = [&"text", &Some("x"), &seven, &&None::<&str>];
    let texts: Vec<Option<String>> = params.iter().map(|p| p.to_param()).collect();
    assert_eq!(texts, [Some("text".to_string()), Some("x".to_string()), Some("7".to_string()), None]);
}

#[test]
fn errors_say_whether_the_connection_can_go_on() {
    let server = |severity: &str| Error::Server(ServerError { severity: severity.into(), ..ServerError::default() });
    assert!(server("ERROR").leaves_connection_usable());
    assert!(!server("FATAL").leaves_connection_usable());
    assert!(!server("PANIC").leaves_connection_usable());
    for e in [Error::BadRequest("x"), Error::NoColumn(1), Error::BadValue("x"), Error::RolledBack] {
        assert!(e.leaves_connection_usable(), "{e:?}");
    }
    let broken = [
        Error::Timeout,
        Error::Io(std::io::ErrorKind::BrokenPipe),
        Error::Protocol("x"),
        Error::TooLarge("x"),
        Error::Unsupported("x"),
        Error::Auth("x"),
        Error::Unusable,
        Error::Connect(std::io::ErrorKind::NotFound),
    ];
    for e in broken {
        assert!(!e.leaves_connection_usable(), "{e:?}");
    }
    let shown = Error::Server(ServerError { severity: "ERROR".into(), sqlstate: "42P01".into(), message: "no table".into(), ..ServerError::default() });
    assert!(shown.to_string().contains("42P01"));
}

#[test]
fn the_password_stays_out_of_debug() {
    let config = Config::new("h", 1, "u").password("hunter2").database("d");
    let shown = format!("{config:?}");
    assert!(!shown.contains("hunter2") && shown.contains("\"u\""), "{shown}");
}

mod secure;

// ---- the fake server ----

/// The server side of one connection, run by a script on its own thread.
struct Peer {
    stream: Box<dyn Channel>,
}

/// What the script needs of the server's end: bytes both ways and a read timeout. A plain socket is one; so is a
/// TLS connection (`tests/tls.rs`).
trait Channel: Read + Write + Send {
    fn set_timeout(&mut self, timeout: Duration);
    fn nodelay(&mut self);
    /// Cuts the connection at once, as a server that vanishes does.
    fn cut(&mut self);
}

impl Channel for TcpStream {
    fn set_timeout(&mut self, timeout: Duration) {
        self.set_read_timeout(Some(timeout)).unwrap();
    }
    fn nodelay(&mut self) {
        self.set_nodelay(true).unwrap();
    }
    fn cut(&mut self) {
        TcpStream::shutdown(self, std::net::Shutdown::Both).unwrap();
    }
}

impl Peer {
    fn read_exact(&mut self, n: usize) -> Vec<u8> {
        let mut buf = vec![0; n];
        self.stream.read_exact(&mut buf).expect("the client sent less than the script expects");
        buf
    }

    /// The start-up message: its body after the length.
    fn startup(&mut self) -> Vec<u8> {
        let len = self.read_exact(4);
        let len = i32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
        self.read_exact(len - 4)
    }

    fn msg(&mut self) -> (u8, Vec<u8>) {
        let head = self.read_exact(5);
        let len = i32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        (head[0], self.read_exact(len - 4))
    }

    fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).unwrap();
    }

    /// Whether the client closed the connection without sending more.
    fn closed(&mut self) -> bool {
        self.stream.set_timeout(Duration::from_secs(5));
        let mut one = [0u8; 1];
        matches!(self.stream.read(&mut one), Ok(0) | Err(_))
    }

    fn trust_login(&mut self) -> Vec<u8> {
        let start = self.startup();
        self.send(&auth(0, &[]));
        let mut status = cstr("server_version");
        status.extend(cstr("17.2"));
        self.send(&frame(b'S', &status));
        let mut key = 99i32.to_be_bytes().to_vec();
        key.extend_from_slice(&[5, 6, 7, 8]);
        self.send(&frame(b'K', &key));
        self.send(&ready(b'I'));
        start
    }

    /// Reads one `Parse Bind Describe Execute Sync` and gives the SQL and the values.
    fn query(&mut self) -> (String, Vec<Option<Vec<u8>>>) {
        let frames: Vec<(u8, Vec<u8>)> = (0..5).map(|_| self.msg()).collect();
        let types: Vec<u8> = frames.iter().map(|f| f.0).collect();
        assert_eq!(types, b"PBDES", "the order of the client's messages");
        let parse = &frames[0].1;
        let sql_end = parse[1..].iter().position(|&b| b == 0).unwrap() + 1;
        let sql = String::from_utf8(parse[1..sql_end].to_vec()).unwrap();
        let bind = &frames[1].1;
        let mut at = 2; // two empty names
        at += 2; // no format codes
        let n = i16::from_be_bytes([bind[at], bind[at + 1]]) as usize;
        at += 2;
        let mut values = Vec::new();
        for _ in 0..n {
            let len = i32::from_be_bytes([bind[at], bind[at + 1], bind[at + 2], bind[at + 3]]);
            at += 4;
            if len < 0 {
                values.push(None);
            } else {
                values.push(Some(bind[at..at + len as usize].to_vec()));
                at += len as usize;
            }
        }
        (sql, values)
    }

    /// The answer, from `ParseComplete` to `CommandComplete` and `ReadyForQuery`.
    fn answer(&mut self, columns: &[(&str, u32)], rows: &[Vec<Option<&[u8]>>], tag: &str, status: u8) {
        let mut out = frame(b'1', &[]);
        out.extend(frame(b'2', &[]));
        out.extend(if columns.is_empty() { frame(b'n', &[]) } else { row_description(columns) });
        for r in rows {
            out.extend(data_row(r));
        }
        out.extend(frame(b'C', &cstr(tag)));
        out.extend(ready(status));
        self.send(&out);
    }

    /// A statement that fails: `ParseComplete`, the error, `ReadyForQuery` with `status`.
    fn fail(&mut self, code: &str, message: &str, status: u8) {
        let mut out = frame(b'1', &[]);
        out.extend(err_frame(code, message));
        out.extend(ready(status));
        self.send(&out);
    }

    /// The server half of SCRAM-SHA-256 for `password`, with no TLS; false if the proof was wrong.
    fn scram(&mut self, password: &str, forge_signature: bool) -> bool {
        self.scram_with(MECHANISM, "n,,", &[], password, forge_signature)
    }

    /// An error that ends the sign-in, as PostgreSQL sends it.
    fn refuse(&mut self, code: &str, message: &str) {
        self.send(&frame(b'E', &error_body(&[(b'S', "FATAL"), (b'V', "FATAL"), (b'C', code), (b'M', message)])));
    }

    /// The server half of SCRAM for `password`: the client has to pick `mechanism` and send `header`. False if
    /// what it bound the proof to is not `end_point`, or if the proof was wrong.
    fn scram_with(&mut self, mechanism: &str, header: &str, end_point: &[u8], password: &str, forge_signature: bool) -> bool {
        let (ty, body) = self.msg();
        assert_eq!(ty, b'p');
        let name_end = body.iter().position(|&b| b == 0).unwrap();
        assert_eq!(&body[..name_end], mechanism.as_bytes());
        let len = i32::from_be_bytes([body[name_end + 1], body[name_end + 2], body[name_end + 3], body[name_end + 4]]) as usize;
        let first = String::from_utf8(body[name_end + 5..].to_vec()).unwrap();
        assert_eq!(len, first.len());
        let client_nonce = base64::encode(&[7u8; 18]);
        assert_eq!(first, format!("{header}n=,r={client_nonce}"));
        let salt = b"0123456789abcdef";
        let server_first = format!("r={client_nonce}SERVERnonce,s={},i=4096", base64::encode(salt));
        self.send(&auth(11, server_first.as_bytes()));
        let (ty, last) = self.msg();
        assert_eq!(ty, b'p');
        let last = String::from_utf8(last).unwrap();
        let (without_proof, proof) = last.split_once(",p=").unwrap();
        let input = base64::encode(&[header.as_bytes(), end_point].concat());
        if without_proof != format!("c={input},r={client_nonce}SERVERnonce") {
            self.refuse("28000", "SCRAM channel binding check failed");
            return false;
        }
        let salted = pbkdf2_sha256(password.as_bytes(), salt, 4096);
        let stored = sha256(&hmac_sha256(&salted, b"Client Key"));
        let auth_message = format!("n=,r={client_nonce},{server_first},{without_proof}");
        let signature = hmac_sha256(&stored, auth_message.as_bytes());
        let mut key = base64::decode(proof).unwrap();
        for (k, s) in key.iter_mut().zip(signature.iter()) {
            *k ^= s;
        }
        if !ct::eq(&sha256(&key), &stored) {
            self.refuse("28P01", "password authentication failed for user \"alice\"");
            return false;
        }
        let mut server_signature = hmac_sha256(&hmac_sha256(&salted, b"Server Key"), auth_message.as_bytes());
        if forge_signature {
            server_signature[0] ^= 1;
        }
        self.send(&auth(12, format!("v={}", base64::encode(&server_signature)).as_bytes()));
        self.send(&auth(0, &[]));
        true
    }
}

struct Fake {
    port: u16,
    thread: JoinHandle<()>,
}

impl Fake {
    fn start(script: impl FnOnce(&mut Peer) + Send + 'static) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            script(&mut Peer { stream: Box::new(stream) });
        });
        Fake { port, thread }
    }

    /// The script gets the socket as it is, to speak `SSLRequest` and TLS itself.
    fn raw(script: impl FnOnce(TcpStream) + Send + 'static) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            script(stream);
        });
        Fake { port, thread }
    }

    fn config(&self) -> Config {
        Config::new("127.0.0.1", self.port, "alice").password("pencil").database("shop")
    }

    /// Waits for the script, so that its assertions count.
    fn finish(self) {
        self.thread.join().expect("the script of the fake server failed");
    }
}

fn options() -> Options {
    Options { nonce: fixed_nonce, connect_timeout: Duration::from_secs(5), timeout: Duration::from_secs(5), ..Options::default() }
}

fn connect(fake: &Fake) -> Connection {
    Connection::connect(&fake.config(), &options()).unwrap()
}

// ---- the whole client against it ----

#[test]
fn a_session_signs_in_with_scram_asks_and_ends_in_order() {
    let fake = Fake::start(|p| {
        let start = p.startup();
        assert_eq!(start, b"\0\x03\0\0user\0alice\0client_encoding\0UTF8\0database\0shop\0\0");
        p.send(&auth(10, b"SCRAM-SHA-256\0\0"));
        assert!(p.scram("pencil", false));
        let mut status = cstr("server_version");
        status.extend(cstr("17.2"));
        p.send(&frame(b'S', &status));
        let mut key = 99i32.to_be_bytes().to_vec();
        key.extend_from_slice(&[5, 6, 7, 8]);
        p.send(&frame(b'K', &key));
        p.send(&frame(b'N', &error_body(&[(b'S', "NOTICE"), (b'C', "00000"), (b'M', "hello")])));
        p.send(&ready(b'I'));
        let (sql, values) = p.query();
        assert_eq!(sql, "SELECT $1::int + 1, $2::text");
        assert_eq!(values, vec![Some(b"41".to_vec()), None]);
        p.answer(&[("n", 23), ("t", 25)], &[vec![Some(&b"42"[..]), None]], "SELECT 1", b'I');
        assert_eq!(p.msg(), (b'X', vec![]));
        assert!(p.closed());
    });
    let mut conn = connect(&fake);
    assert_eq!(conn.parameter("server_version"), Some("17.2"));
    assert_eq!(conn.backend_pid(), Some(99));
    assert_eq!(conn.tx_status(), TxStatus::Idle);
    let rows = conn.query("SELECT $1::int + 1, $2::text", &[&41i32, &None::<&str>]).unwrap();
    assert_eq!(rows.columns()[0].name, "n");
    assert_eq!(rows.get(0).unwrap().get_i32(0).unwrap(), Some(42));
    assert_eq!(rows.get(0).unwrap().get_text(1).unwrap(), None);
    conn.close().unwrap();
    fake.finish();
}

#[test]
fn a_wrong_password_is_the_servers_error_with_its_sqlstate() {
    let fake = Fake::start(|p| {
        p.startup();
        p.send(&auth(10, b"SCRAM-SHA-256\0\0"));
        assert!(!p.scram("not-the-password", false));
    });
    let Err(Error::Server(e)) = Connection::connect(&fake.config(), &options()) else { panic!("signed in") };
    assert_eq!((e.sqlstate.as_str(), e.severity.as_str()), ("28P01", "FATAL"));
    assert!(e.message.contains("password authentication failed"));
    fake.finish();
}

#[test]
fn a_clear_text_request_is_refused_and_the_password_is_never_sent() {
    let fake = Fake::start(|p| {
        p.startup();
        p.send(&auth(3, &[]));
        assert!(p.closed(), "the client sent something after the request");
    });
    let Err(Error::Unsupported(why)) = Connection::connect(&fake.config(), &options()) else { panic!("signed in") };
    assert!(why.contains("TLS"));
    fake.finish();
}

#[test]
fn a_server_that_cannot_sign_is_refused() {
    let fake = Fake::start(|p| {
        p.startup();
        p.send(&auth(10, b"SCRAM-SHA-256\0\0"));
        assert!(p.scram("pencil", true));
    });
    assert!(matches!(Connection::connect(&fake.config(), &options()), Err(Error::Auth(_))));
    fake.finish();
}

#[test]
fn after_a_server_error_the_connection_is_ready_again() {
    let fake = Fake::start(|p| {
        p.trust_login();
        p.query();
        p.fail("23505", "duplicate key value", b'I');
        let (sql, _) = p.query();
        assert_eq!(sql, "SELECT 1");
        p.answer(&[("x", 23)], &[vec![Some(&b"1"[..])]], "SELECT 1", b'I');
        assert_eq!(p.msg().0, b'X');
    });
    let mut conn = connect(&fake);
    let Err(Error::Server(e)) = conn.query("INSERT INTO t VALUES ($1)", &[&1]) else { panic!("no error") };
    assert_eq!(e.sqlstate, "23505");
    assert!(conn.is_usable());
    assert_eq!(conn.query("SELECT 1", &[]).unwrap().len(), 1);
    drop(conn);
    fake.finish();
}

#[test]
fn a_fatal_error_ends_the_connection() {
    let fake = Fake::start(|p| {
        p.trust_login();
        p.query();
        p.send(&frame(b'E', &error_body(&[(b'S', "FATAL"), (b'V', "FATAL"), (b'C', "57P01"), (b'M', "terminating connection due to administrator command")])));
    });
    let mut conn = connect(&fake);
    let Err(Error::Server(e)) = conn.query("SELECT 1", &[]) else { panic!() };
    assert_eq!(e.sqlstate, "57P01");
    assert!(!conn.is_usable());
    assert_eq!(conn.query("SELECT 1", &[]), Err(Error::Unusable));
    fake.finish();
}

#[test]
fn a_connection_whose_reading_broke_off_cannot_be_used_again() {
    let fake = Fake::start(|p| {
        p.trust_login();
        p.query();
        // A whole message and half of the next, then the end.
        let mut cut = frame(b'1', &[]);
        cut.extend_from_slice(&frame(b'2', &[])[..3]);
        p.send(&cut);
    });
    let mut conn = connect(&fake);
    assert_eq!(conn.query("SELECT 1", &[]), Err(Error::Io(std::io::ErrorKind::UnexpectedEof)));
    assert!(!conn.is_usable());
    for _ in 0..2 {
        assert_eq!(conn.query("SELECT 1", &[]), Err(Error::Unusable));
        assert!(matches!(conn.transaction(), Err(Error::Unusable)));
    }
    assert_eq!(conn.execute("SELECT 1", &[]), Err(Error::Unusable));
    fake.finish();
}

#[test]
fn a_server_that_goes_quiet_ends_in_a_timeout_and_the_connection_is_unusable() {
    let fake = Fake::start(|p| {
        p.trust_login();
        p.query();
        assert!(p.closed(), "quiet until the client has gone");
    });
    let mut conn = Connection::connect(&fake.config(), &Options { timeout: Duration::from_millis(300), ..options() }).unwrap();
    let start = Instant::now();
    assert_eq!(conn.query("SELECT pg_sleep(100)", &[]), Err(Error::Timeout));
    assert!(start.elapsed() < WELL_UNDER, "{:?}", start.elapsed());
    assert!(!conn.is_usable());
    assert_eq!(conn.query("SELECT 1", &[]), Err(Error::Unusable));
    drop(conn);
    fake.finish();
}

#[test]
fn a_server_that_trickles_bytes_cannot_hold_the_caller_past_the_deadline() {
    let fake = Fake::start(|p| {
        p.trust_login();
        p.query();
        // 10 s of it, unless the client goes.
        for _ in 0..200 {
            if p.stream.write_all(&[b'1']).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    let mut conn = Connection::connect(&fake.config(), &Options { timeout: Duration::from_millis(400), ..options() }).unwrap();
    let start = Instant::now();
    assert!(conn.query("SELECT 1", &[]).is_err());
    assert!(start.elapsed() < WELL_UNDER, "{:?}", start.elapsed());
    drop(conn);
    fake.finish();
}

#[test]
fn a_server_that_reads_slowly_cannot_hold_a_write_past_the_deadline() {
    // A parameter far bigger than the socket buffers, and a server that
    // takes 64 KiB every 10 ms and gives up after 6 s, before it has all. Each `write` call
    // makes some progress, so a timeout that is set once, before the
    // loop in `write_all`, never fires: the caller would wait for the
    // server to give up, and then see a broken connection, not a timeout.
    // A slower server would not do: Linux wakes a writer when a third of
    // its buffer is free, up to 1.3 MiB, and one wait for that could pass
    // the timeout.
    let fake = Fake::start(|p| {
        p.trust_login();
        let start = Instant::now();
        let mut buf = vec![0u8; 64 * 1024];
        while start.elapsed() < Duration::from_secs(6) {
            std::thread::sleep(Duration::from_millis(10));
            if p.stream.read(&mut buf).unwrap_or(0) == 0 {
                break;
            }
        }
    });
    let mut conn = Connection::connect(&fake.config(), &Options { timeout: Duration::from_millis(500), ..options() }).unwrap();
    let big = "x".repeat(40 * 1024 * 1024);
    let start = Instant::now();
    let result = conn.query("SELECT length($1::text)", &[&big]);
    assert_eq!(result, Err(Error::Timeout));
    assert!(start.elapsed() < WELL_UNDER, "{:?}", start.elapsed());
    assert!(!conn.is_usable());
    drop(conn);
    fake.finish();
}

#[test]
fn connecting_has_a_deadline_too() {
    // Accepts and says nothing.
    let fake = Fake::start(|p| {
        p.startup();
        assert!(p.closed(), "quiet until the client has gone");
    });
    let start = Instant::now();
    let result = Connection::connect(&fake.config(), &Options { connect_timeout: Duration::from_millis(300), ..options() });
    assert!(matches!(result, Err(Error::Timeout)), "{:?}", result.err());
    assert!(start.elapsed() < WELL_UNDER, "{:?}", start.elapsed());
    fake.finish();
    // Nothing listens: refused, which is not a timeout.
    assert!(matches!(Connection::connect(&Config::new("127.0.0.1", CLOSED_PORT, "u"), &options()), Err(Error::Connect(_))));
}

#[test]
fn servers_that_misbehave_make_the_connection_unusable_and_never_panic_the_client() {
    let rows_of_the_wrong_width = {
        let mut out = frame(b'1', &[]);
        out.extend(frame(b'2', &[]));
        out.extend(row_description(&[("a", 25)]));
        out.extend(data_row(&[Some(b"1"), Some(b"2")]));
        out
    };
    let copy = {
        let mut out = frame(b'1', &[]);
        out.extend(frame(b'2', &[]));
        out.extend(frame(b'G', &[0, 0, 0]));
        out
    };
    let bad_answers: Vec<(Vec<u8>, fn(&Error) -> bool)> = vec![
        (frame(b'?', &[]), |e| matches!(e, Error::Protocol(_))),
        (frame(b'Z', &[b'I']), |e| matches!(e, Error::Protocol(_))), // ReadyForQuery before ParseComplete
        (rows_of_the_wrong_width, |e| matches!(e, Error::Protocol(_))),
        (copy, |e| matches!(e, Error::Unsupported(_))),
        (vec![b'1', 0, 0, 0, 3], |e| matches!(e, Error::Protocol(_))),
    ];
    for (bytes, expected) in bad_answers {
        let fake = Fake::start(move |p| {
            p.trust_login();
            p.query();
            p.send(&bytes);
            assert!(p.closed(), "the client sent more to a connection it cannot trust");
        });
        let mut conn = connect(&fake);
        let error = conn.query("SELECT 1", &[]).unwrap_err();
        assert!(expected(&error), "{error:?}");
        assert!(!conn.is_usable());
        assert_eq!(conn.query("SELECT 1", &[]), Err(Error::Unusable));
        drop(conn);
        fake.finish();
    }
}

#[test]
fn a_refused_call_sends_nothing_and_the_connection_stays_usable() {
    let fake = Fake::start(|p| {
        p.trust_login();
        let (sql, _) = p.query();
        assert_eq!(sql, "SELECT 2");
        p.answer(&[], &[], "SELECT 0", b'I');
        assert_eq!(p.msg().0, b'X');
    });
    let mut conn = connect(&fake);
    assert!(matches!(conn.query("SELECT 1\0", &[]), Err(Error::BadRequest(_))));
    assert!(conn.is_usable());
    conn.query("SELECT 2", &[]).unwrap();
    drop(conn);
    fake.finish();
}

#[test]
fn the_answer_is_the_same_when_it_arrives_a_byte_at_a_time() {
    let fake = Fake::start(|p| {
        p.trust_login();
        p.query();
        let mut out = frame(b'1', &[]);
        out.extend(frame(b'2', &[]));
        out.extend(row_description(&[("a", 25)]));
        for i in 0..20 {
            out.extend(data_row(&[Some(format!("row {i}").as_bytes())]));
        }
        out.extend(frame(b'C', &cstr("SELECT 20")));
        out.extend(ready(b'I'));
        p.stream.nodelay();
        for b in out {
            p.send(&[b]);
        }
        p.msg();
    });
    let mut conn = connect(&fake);
    let rows = conn.query("SELECT a FROM t", &[]).unwrap();
    assert_eq!(rows.len(), 20);
    assert_eq!(rows.get(19).unwrap().get_text(0).unwrap(), Some("row 19"));
    drop(conn);
    fake.finish();
}

#[test]
fn a_transaction_commits_with_begin_and_commit() {
    let fake = Fake::start(|p| {
        p.trust_login();
        assert_eq!(p.query().0, "BEGIN");
        p.answer(&[], &[], "BEGIN", b'T');
        let (sql, values) = p.query();
        assert_eq!((sql.as_str(), values), ("INSERT INTO t VALUES ($1)", vec![Some(b"5".to_vec())]));
        p.answer(&[], &[], "INSERT 0 1", b'T');
        assert_eq!(p.query().0, "COMMIT");
        p.answer(&[], &[], "COMMIT", b'I');
        assert_eq!(p.msg().0, b'X');
    });
    let mut conn = connect(&fake);
    let mut tx = conn.transaction().unwrap();
    assert_eq!(tx.execute("INSERT INTO t VALUES ($1)", &[&5]).unwrap(), 1);
    tx.commit().unwrap();
    assert_eq!(conn.tx_status(), TxStatus::Idle);
    drop(conn);
    fake.finish();
}

#[test]
fn a_transaction_dropped_without_commit_rolls_back() {
    let fake = Fake::start(|p| {
        p.trust_login();
        assert_eq!(p.query().0, "BEGIN");
        p.answer(&[], &[], "BEGIN", b'T');
        p.query();
        p.answer(&[], &[], "INSERT 0 1", b'T');
        assert_eq!(p.query().0, "ROLLBACK");
        p.answer(&[], &[], "ROLLBACK", b'I');
        assert_eq!(p.msg().0, b'X');
    });
    let mut conn = connect(&fake);
    {
        let mut tx = conn.transaction().unwrap();
        tx.execute("INSERT INTO t VALUES (1)", &[]).unwrap();
    }
    assert_eq!(conn.tx_status(), TxStatus::Idle);
    assert!(conn.is_usable());
    drop(conn);
    fake.finish();
}

#[test]
fn rollback_on_request_and_commit_of_a_failed_transaction() {
    let fake = Fake::start(|p| {
        p.trust_login();
        // One: an error inside, then COMMIT, which the server turns into a rollback.
        assert_eq!(p.query().0, "BEGIN");
        p.answer(&[], &[], "BEGIN", b'T');
        p.query();
        p.fail("22012", "division by zero", b'E');
        assert_eq!(p.query().0, "COMMIT");
        p.answer(&[], &[], "ROLLBACK", b'I');
        // Two: a rollback on request.
        assert_eq!(p.query().0, "BEGIN");
        p.answer(&[], &[], "BEGIN", b'T');
        assert_eq!(p.query().0, "ROLLBACK");
        p.answer(&[], &[], "ROLLBACK", b'I');
        // Three: a transaction that the caller began by hand is not nested in.
        assert_eq!(p.query().0, "BEGIN");
        p.answer(&[], &[], "BEGIN", b'T');
        assert_eq!(p.msg().0, b'X');
    });
    let mut conn = connect(&fake);
    let mut tx = conn.transaction().unwrap();
    assert!(matches!(tx.query("SELECT 1/0", &[]), Err(Error::Server(e)) if e.sqlstate == "22012"));
    assert_eq!(tx.commit(), Err(Error::RolledBack));
    assert_eq!(conn.tx_status(), TxStatus::Idle);
    conn.transaction().unwrap().rollback().unwrap();
    conn.execute("BEGIN", &[]).unwrap();
    assert!(matches!(conn.transaction(), Err(Error::BadRequest(_))));
    assert!(conn.is_usable());
    drop(conn);
    fake.finish();
}

#[test]
fn a_session_is_ended_with_terminate_when_it_is_closed_or_dropped() {
    for explicit in [true, false] {
        let fake = Fake::start(|p| {
            p.trust_login();
            assert_eq!(p.msg(), (b'X', vec![]));
            assert!(p.closed());
        });
        let conn = connect(&fake);
        if explicit { conn.close().unwrap() } else { drop(conn) }
        fake.finish();
    }
}

#[test]
fn looking_up_a_host_has_the_connect_deadline_too() {
    // A lookup that ends only after the caller, against a deadline in 200 ms.
    let (gave_up, wait) = std::sync::mpsc::channel::<()>();
    let start = Instant::now();
    let slow = resolve(start + Duration::from_millis(200), move || {
        let _ = wait.recv_timeout(HOLD);
        Ok(Vec::new())
    });
    assert_eq!(slow, Err(Error::Timeout));
    assert!(start.elapsed() < WELL_UNDER, "{:?}", start.elapsed());
    drop(gave_up);
    // A quick one is found, and its failure is told as a failure to connect.
    let address: std::net::SocketAddr = "127.0.0.1:5432".parse().unwrap();
    assert_eq!(resolve(Instant::now() + Duration::from_secs(30), move || Ok(vec![address])), Ok(vec![address]));
    let refused = resolve(Instant::now() + Duration::from_secs(30), || Err(std::io::ErrorKind::NotFound.into()));
    assert_eq!(refused, Err(Error::Connect(std::io::ErrorKind::NotFound)));
}

#[cfg(any(unix, windows))]
#[test]
fn the_default_nonce_comes_from_the_system_and_is_fresh() {
    let (mut a, mut b) = ([0u8; 24], [0u8; 24]);
    crate::urandom(&mut a).unwrap();
    crate::urandom(&mut b).unwrap();
    assert_ne!(a, [0u8; 24], "the buffer was not filled");
    assert_ne!(a, b, "two nonces were equal (chance 2^-192)");
}

#[cfg(not(any(unix, windows)))]
#[test]
fn without_a_system_source_the_default_nonce_fails_with_a_clear_error() {
    let mut buf = [0xAAu8; 24];
    let error = crate::urandom(&mut buf).unwrap_err();
    assert!(error.to_string().contains("no source of random bytes"), "{error}");
    assert_eq!(buf, [0u8; 24], "the buffer of a failed fill is zero");
}

// ---- the pool: its decisions on their own ----

fn pool_options() -> PoolOptions {
    PoolOptions { max_size: 4, checkout_timeout: Duration::from_secs(5), max_lifetime: Some(Duration::from_secs(100)), max_idle_age: Some(Duration::from_secs(10)) }
}

#[test]
fn next_step_follows_the_counts_and_opens_only_while_there_is_room() {
    assert_eq!(reuse::next_step(true, 3, 3, 4), Next::Closed, "a closed pool refuses, idle connections or not");
    assert_eq!(reuse::next_step(false, 1, 4, 4), Next::Reuse, "an idle connection is taken before a new one is opened");
    assert_eq!(reuse::next_step(false, 0, 3, 4), Next::Create, "one place is left");
    assert_eq!(reuse::next_step(false, 0, 4, 4), Next::Wait, "no place is left");
    assert_eq!(reuse::next_step(false, 0, 0, 1), Next::Create);
    assert_eq!(reuse::next_step(false, 0, 1, 1), Next::Wait);
}

#[test]
fn on_return_never_keeps_an_unusable_or_busy_connection() {
    let (o, t0) = (pool_options(), Instant::now());
    let now = t0 + Duration::from_secs(1);
    assert_eq!(reuse::on_return(&o, false, true, TxStatus::Idle, t0, now), None);
    assert_eq!(reuse::on_return(&o, false, false, TxStatus::Idle, t0, now), Some(Why::Unusable));
    assert_eq!(reuse::on_return(&o, false, true, TxStatus::InTransaction, t0, now), Some(Why::InTransaction));
    assert_eq!(reuse::on_return(&o, false, true, TxStatus::Failed, t0, now), Some(Why::InTransaction));
    assert_eq!(reuse::on_return(&o, true, true, TxStatus::Idle, t0, now), Some(Why::PoolClosed));
    assert_eq!(reuse::on_return(&o, false, false, TxStatus::Failed, t0, now), Some(Why::Unusable), "the first reason is the one given");
}

#[test]
fn on_return_closes_a_connection_at_its_lifetime() {
    let (o, t0) = (pool_options(), Instant::now());
    let at = |s: u64, ms: u64| t0 + Duration::from_secs(s) + Duration::from_millis(ms);
    assert_eq!(reuse::on_return(&o, false, true, TxStatus::Idle, t0, at(99, 999)), None);
    assert_eq!(reuse::on_return(&o, false, true, TxStatus::Idle, t0, at(100, 0)), Some(Why::TooOld), "exactly max_lifetime is too old");
    assert_eq!(reuse::on_return(&o, false, true, TxStatus::Idle, t0, at(5000, 0)), Some(Why::TooOld));
    let none = PoolOptions { max_lifetime: None, ..o };
    assert_eq!(reuse::on_return(&none, false, true, TxStatus::Idle, t0, at(5000, 0)), None, "None is no limit");
    // A clock that goes back (it cannot with `Instant`, but a caller's `now` may be older) is not an age.
    assert_eq!(reuse::on_return(&o, false, true, TxStatus::Idle, at(50, 0), t0), None);
}

#[test]
fn on_idle_closes_by_age_and_by_idle_time_at_the_limit() {
    let (o, t0) = (pool_options(), Instant::now());
    let at = |s: u64, ms: u64| t0 + Duration::from_secs(s) + Duration::from_millis(ms);
    assert_eq!(reuse::on_idle(&o, t0, at(5, 0), at(14, 999)), None);
    assert_eq!(reuse::on_idle(&o, t0, at(5, 0), at(15, 0)), Some(Why::TooLongIdle), "exactly max_idle_age is too long");
    assert_eq!(reuse::on_idle(&o, t0, at(99, 0), at(100, 0)), Some(Why::TooOld), "old, though only just idle");
    assert_eq!(reuse::on_idle(&o, t0, at(99, 0), at(99, 999)), None);
    let none = PoolOptions { max_idle_age: None, max_lifetime: None, ..o };
    assert_eq!(reuse::on_idle(&none, t0, t0, at(100_000, 0)), None);
}

#[test]
fn pool_options_that_cannot_work_are_refused() {
    let ok = pool_options();
    assert!(ok.check().is_ok());
    assert!(PoolOptions::default().check().is_ok());
    let bad = [
        PoolOptions { max_size: 0, ..ok },
        PoolOptions { checkout_timeout: Duration::ZERO, ..ok },
        PoolOptions { checkout_timeout: Duration::MAX, ..ok },
        PoolOptions { max_lifetime: Some(Duration::ZERO), ..ok },
        PoolOptions { max_idle_age: Some(Duration::ZERO), ..ok },
    ];
    for b in bad {
        assert!(matches!(b.check(), Err(Error::BadRequest(_))), "{b:?}");
        assert!(matches!(Pool::new(&Config::new("127.0.0.1", 1, "u"), &options(), &b), Err(Error::BadRequest(_))));
    }
    assert!(PoolOptions { max_size: 1, ..ok }.check().is_ok());
}

// ---- the pool against a fake server that takes many connections ----

impl Peer {
    /// The next message, or `None` when the client has closed the connection.
    fn try_msg(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut head = [0u8; 5];
        self.stream.read_exact(&mut head).ok()?;
        let len = i32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let mut body = vec![0; len - 4];
        self.stream.read_exact(&mut body).ok()?;
        Some((head[0], body))
    }

    /// Answers statements until `Terminate` (true) or until the client goes (false).
    /// `BEGIN` leaves the session in a transaction, `BAD` fails it, `COMMIT` and `ROLLBACK` end it.
    fn serve(&mut self) -> bool {
        let mut status = b'I';
        loop {
            let Some((ty, body)) = self.try_msg() else { return false };
            match ty {
                b'X' => return true,
                b'P' => {
                    for _ in 0..4 {
                        self.msg();
                    }
                    let end = body[1..].iter().position(|&b| b == 0).unwrap() + 1;
                    match &body[1..end] {
                        b"BAD" => {
                            status = b'E';
                            self.fail("42601", "syntax error", status);
                        }
                        sql => {
                            status = match sql {
                                b"BEGIN" => b'T',
                                b"COMMIT" | b"ROLLBACK" => b'I',
                                _ => status,
                            };
                            self.answer(&[("n", 23)], &[vec![Some(&b"1"[..])]], "SELECT 1", status);
                        }
                    }
                }
                other => panic!("the client sent {other}"),
            }
        }
    }
}

/// A server that runs `script(n, peer)` for its n-th connection (from 0), each on a thread of its own.
/// The script does the sign-in itself (`trust_login`).
struct Many {
    port: u16,
    accepted: Arc<AtomicUsize>,
    /// How many sessions the client ended with `Terminate`, as counted by `serve_and_count`.
    ended: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<Vec<JoinHandle<()>>>,
}

impl Many {
    fn start(ended: &Arc<AtomicUsize>, script: impl Fn(usize, &mut Peer) + Send + Sync + 'static) -> Many {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (accepted, stop) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
        let script = Arc::new(script);
        let (a, s) = (accepted.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let mut scripts = Vec::new();
            loop {
                let (stream, _) = listener.accept().unwrap();
                if s.load(Ordering::SeqCst) {
                    return scripts;
                }
                let n = a.fetch_add(1, Ordering::SeqCst);
                let script = script.clone();
                scripts.push(std::thread::spawn(move || {
                    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                    script(n, &mut Peer { stream: Box::new(stream) });
                }));
            }
        });
        Many { port, accepted, ended: ended.clone(), stop, thread }
    }

    /// Every connection signs in and is served until it ends; `ended` counts the sessions closed with `Terminate`.
    fn serving() -> Many {
        let ended = Arc::new(AtomicUsize::new(0));
        let count = ended.clone();
        Many::start(&ended, move |_, p| {
            p.trust_login();
            if p.serve() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        })
    }

    fn config(&self) -> Config {
        Config::new("127.0.0.1", self.port, "alice").password("pencil").database("shop")
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    /// Waits until `n` sessions were ended with `Terminate`.
    fn wait_ended(&self, n: usize) {
        let until = Instant::now() + Duration::from_secs(5);
        while self.ended.load(Ordering::SeqCst) < n {
            assert!(Instant::now() < until, "the server saw {} Terminate, wanted {n}", self.ended.load(Ordering::SeqCst));
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits for the scripts, so that their assertions count. Close every pool first.
    fn finish(self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        for script in self.thread.join().unwrap() {
            script.join().expect("the script of the fake server failed");
        }
    }
}

fn pool_of(many: &Many, max_size: usize) -> Pool {
    Pool::new(&many.config(), &options(), &PoolOptions { max_size, checkout_timeout: Duration::from_secs(5), max_lifetime: None, max_idle_age: None }).unwrap()
}

fn one_row(db: &mut Connection) {
    let rows = db.query("SELECT 1", &[]).unwrap();
    assert_eq!(rows.get(0).unwrap().get_i32(0).unwrap(), Some(1));
}

#[test]
fn a_returned_connection_is_used_again_with_one_sign_in() {
    let many = Many::serving();
    let pool = pool_of(&many, 4);
    assert_eq!(pool.stats().open, 0, "a new pool opens nothing");
    for _ in 0..3 {
        let mut db = pool.get().unwrap();
        one_row(&mut db);
    }
    assert_eq!(many.accepted(), 1, "one connection, one sign-in");
    let stats = pool.stats();
    assert_eq!((stats.open, stats.idle, stats.max_size, stats.closed), (1, 1, 4, false));
    // Two at once need two.
    let (mut a, mut b) = (pool.get().unwrap(), pool.get().unwrap());
    one_row(&mut a);
    one_row(&mut b);
    assert_eq!((many.accepted(), pool.stats().open, pool.stats().idle), (2, 2, 0));
    drop((a, b));
    assert_eq!(pool.stats().idle, 2);
    pool.close();
    many.wait_ended(2);
    many.finish();
}

#[test]
fn get_waits_at_most_the_checkout_timeout_and_says_so() {
    let many = Many::serving();
    let pool = Pool::new(&many.config(), &options(), &PoolOptions { max_size: 1, checkout_timeout: Duration::from_millis(250), ..pool_options() }).unwrap();
    let held = pool.get().unwrap();
    let start = Instant::now();
    let error = pool.get().unwrap_err();
    let took = start.elapsed();
    match &error {
        PoolError::Timeout { waited, max_size } => {
            assert_eq!(*max_size, 1);
            assert!(*waited >= Duration::from_millis(200), "waited {waited:?}");
        }
        other => panic!("wanted a timeout, got {other:?}"),
    }
    assert!(took >= Duration::from_millis(200) && took < Duration::from_secs(3), "took {took:?}");
    let text = error.to_string();
    assert!(text.contains("all 1 are in use") && text.contains("max_size"), "{text}");
    assert_eq!((pool.stats().open, many.accepted()), (1, 1), "a timeout opens nothing");
    drop(held);
    one_row(&mut pool.get().unwrap());
    assert_eq!(many.accepted(), 1);
    pool.close();
    many.finish();
}

#[test]
fn a_waiting_get_is_woken_when_a_connection_comes_back() {
    let many = Many::serving();
    let pool = pool_of(&many, 1);
    let held = pool.get().unwrap();
    let giver = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        drop(held);
    });
    let start = Instant::now();
    let mut db = pool.get().expect("the connection came back in time");
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(100) && took < Duration::from_secs(3), "took {took:?}");
    one_row(&mut db);
    giver.join().unwrap();
    drop(db);
    assert_eq!(many.accepted(), 1);
    pool.close();
    many.finish();
}

#[test]
fn many_threads_share_a_small_pool_and_never_exceed_it() {
    let many = Many::serving();
    let pool = pool_of(&many, 3);
    let in_use = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (pool, in_use, most) = (pool.clone(), in_use.clone(), most.clone());
            std::thread::spawn(move || {
                for _ in 0..15 {
                    let mut db = pool.get().unwrap();
                    let now = in_use.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    one_row(&mut db);
                    std::thread::sleep(Duration::from_millis(1));
                    in_use.fetch_sub(1, Ordering::SeqCst);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert!(most.load(Ordering::SeqCst) <= 3, "{} in use at once", most.load(Ordering::SeqCst));
    assert!(many.accepted() <= 3, "{} sessions were opened", many.accepted());
    let stats = pool.stats();
    assert_eq!((stats.open, stats.idle), (many.accepted(), many.accepted()), "everything is back");
    pool.close();
    many.wait_ended(many.accepted());
    many.finish();
}

/// The first connection runs `first` after its first statement has arrived; every later one is served.
fn a_session_that_failed_is_replaced(first: fn(&mut Peer), timeout: Duration) {
    let ended = Arc::new(AtomicUsize::new(0));
    let count = ended.clone();
    let many = Many::start(&ended, move |n, p| {
        p.trust_login();
        if n == 0 {
            p.query();
            first(p);
        } else if p.serve() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let pool = Pool::new(&many.config(), &Options { timeout, ..options() }, &PoolOptions { max_size: 1, ..pool_options() }).unwrap();
    let mut db = pool.get().unwrap();
    let error = db.query("SELECT 1", &[]).unwrap_err();
    assert!(!error.leaves_connection_usable(), "{error:?}");
    assert!(!db.is_usable());
    drop(db);
    assert_eq!((pool.stats().open, pool.stats().idle), (0, 0), "the failed connection was not kept");
    let mut db = pool.get().unwrap();
    one_row(&mut db);
    assert_eq!(many.accepted(), 2, "the next caller got a new session");
    drop(db);
    pool.close();
    many.wait_ended(1);
    many.finish();
}

#[test]
fn a_connection_that_failed_is_closed_and_never_handed_out_again() {
    // A server that vanishes in the middle of an answer, one that goes quiet (a timeout), one that sends a fatal error, and one that sends rubbish.
    a_session_that_failed_is_replaced(|p| p.stream.cut(), Duration::from_secs(5));
    a_session_that_failed_is_replaced(|p| assert!(p.closed()), Duration::from_millis(300));
    a_session_that_failed_is_replaced(|p| p.send(&frame(b'E', &error_body(&[(b'S', "FATAL"), (b'V', "FATAL"), (b'C', "57P01"), (b'M', "terminating connection")]))), Duration::from_secs(5));
    a_session_that_failed_is_replaced(|p| p.send(&frame(b'?', b"junk")), Duration::from_secs(5));
}

#[test]
fn a_connection_returned_inside_a_transaction_is_closed_not_reused() {
    let many = Many::serving();
    let pool = pool_of(&many, 1);
    let mut db = pool.get().unwrap();
    db.execute("BEGIN", &[]).unwrap();
    assert_eq!(db.tx_status(), TxStatus::InTransaction);
    drop(db);
    assert_eq!((pool.stats().open, pool.stats().idle), (0, 0), "not kept");
    many.wait_ended(1);
    let mut db = pool.get().unwrap();
    assert_eq!(db.tx_status(), TxStatus::Idle, "a new session, outside any transaction");
    assert_eq!(many.accepted(), 2);
    // A failed transaction as well.
    assert!(db.query("BAD", &[]).is_err());
    assert_eq!(db.tx_status(), TxStatus::Failed);
    drop(db);
    assert_eq!(pool.stats().open, 0);
    many.wait_ended(2);
    // One that is committed is kept.
    let mut db = pool.get().unwrap();
    db.execute("BEGIN", &[]).unwrap();
    db.execute("COMMIT", &[]).unwrap();
    drop(db);
    assert_eq!((pool.stats().open, pool.stats().idle, many.accepted()), (1, 1, 3));
    pool.close();
    many.finish();
}

#[test]
fn an_idle_connection_that_is_too_old_is_closed_and_replaced() {
    let many = Many::serving();
    let idle = PoolOptions { max_size: 2, max_lifetime: None, max_idle_age: Some(Duration::from_millis(500)), ..pool_options() };
    let pool = Pool::new(&many.config(), &options(), &idle).unwrap();
    one_row(&mut pool.get().unwrap());
    one_row(&mut pool.get().unwrap());
    assert_eq!(many.accepted(), 1, "inside the idle limit it is reused");
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(pool.stats().idle, 1, "nothing is closed before the next get: there is no thread");
    one_row(&mut pool.get().unwrap());
    assert_eq!(many.accepted(), 2, "the old one was not used");
    many.wait_ended(1);
    assert_eq!((pool.stats().open, pool.stats().idle), (1, 1));
    pool.close();
    many.wait_ended(2);
    many.finish();
}

#[test]
fn a_connection_past_its_lifetime_is_closed_when_it_is_returned() {
    let many = Many::serving();
    let life = PoolOptions { max_size: 1, max_lifetime: Some(Duration::from_millis(150)), max_idle_age: None, ..pool_options() };
    let pool = Pool::new(&many.config(), &options(), &life).unwrap();
    let mut db = pool.get().unwrap();
    std::thread::sleep(Duration::from_millis(400));
    one_row(&mut db);
    drop(db);
    assert_eq!((pool.stats().open, pool.stats().idle), (0, 0));
    many.wait_ended(1);
    one_row(&mut pool.get().unwrap());
    assert_eq!(many.accepted(), 2);
    pool.close();
    many.finish();
}

#[test]
fn an_idle_connection_past_its_lifetime_is_closed_and_replaced() {
    let many = Many::serving();
    let life = PoolOptions { max_size: 2, max_lifetime: Some(Duration::from_secs(1)), max_idle_age: None, ..pool_options() };
    let pool = Pool::new(&many.config(), &options(), &life).unwrap();
    let first = pool.get().unwrap(); // opened at 0 ms
    std::thread::sleep(Duration::from_millis(800));
    let second = pool.get().unwrap(); // opened at 800 ms
    drop(second);
    drop(first); // the older one is returned last, so it is the next to be handed out
    assert_eq!((pool.stats().idle, many.accepted()), (2, 2));
    std::thread::sleep(Duration::from_millis(400)); // 1,200 ms: the first is past its lifetime, the second is 400 ms old
    let mut db = pool.get().unwrap(); // held, so that returning it cannot hide a reuse of the old one
    one_row(&mut db);
    many.wait_ended(1);
    assert_eq!((pool.stats().open, pool.stats().idle, many.accepted()), (1, 0, 2), "the old one was closed, the young one used");
    drop(db);
    pool.close();
    many.wait_ended(2);
    many.finish();
}

#[test]
fn get_as_a_whole_stays_inside_the_checkout_timeout_even_when_sign_in_hangs() {
    let ended = Arc::new(AtomicUsize::new(0));
    let many = Many::start(&ended, |_, p| {
        p.startup(); // and then says nothing
        assert!(p.closed());
    });
    let slow = Options { connect_timeout: HOLD, ..options() };
    let pool = Pool::new(&many.config(), &slow, &PoolOptions { max_size: 1, checkout_timeout: Duration::from_millis(300), ..pool_options() }).unwrap();
    let start = Instant::now();
    let error = pool.get().unwrap_err();
    assert!(start.elapsed() < WELL_UNDER, "took {:?}", start.elapsed());
    assert_eq!(error, PoolError::Connect(Error::Timeout));
    assert_eq!(pool.stats().open, 0);
    pool.close();
    many.finish();
}

#[test]
fn a_failed_sign_in_gives_the_place_back() {
    let ended = Arc::new(AtomicUsize::new(0));
    let count = ended.clone();
    let many = Many::start(&ended, move |n, p| {
        if n == 0 {
            p.startup();
            p.send(&frame(b'E', &error_body(&[(b'S', "FATAL"), (b'V', "FATAL"), (b'C', "28P01"), (b'M', "password authentication failed")])));
        } else {
            p.trust_login();
            if p.serve() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let pool = pool_of(&many, 1);
    match pool.get().unwrap_err() {
        PoolError::Connect(Error::Server(e)) => assert_eq!(e.sqlstate, "28P01"),
        other => panic!("{other:?}"),
    }
    assert_eq!(pool.stats().open, 0, "the place is free again");
    one_row(&mut pool.get().unwrap()); // would wait for the whole timeout if the place were lost
    // A server that is not there: each failure gives its place back, so none waits.
    let refused = Pool::new(&Config::new("127.0.0.1", CLOSED_PORT, "alice"), &options(), &PoolOptions { max_size: 1, ..pool_options() }).unwrap();
    for _ in 0..3 {
        let start = Instant::now();
        assert!(matches!(refused.get(), Err(PoolError::Connect(Error::Connect(_)))));
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(refused.stats().open, 0);
    }
    pool.close();
    many.wait_ended(1);
    many.finish();
}

#[test]
fn close_ends_idle_sessions_refuses_get_and_closes_what_comes_back() {
    let many = Many::serving();
    let pool = pool_of(&many, 2);
    let (mut a, b) = (pool.get().unwrap(), pool.get().unwrap());
    one_row(&mut a);
    drop(b);
    assert_eq!((pool.stats().open, pool.stats().idle), (2, 1));
    pool.close();
    many.wait_ended(1);
    let stats = pool.stats();
    assert_eq!((stats.open, stats.idle, stats.closed), (1, 0, true), "the one in use is still counted");
    assert_eq!(pool.get().unwrap_err(), PoolError::Closed);
    assert_eq!(pool.get().unwrap_err().to_string(), "the pool is closed");
    one_row(&mut a); // the one in use still works
    drop(a);
    assert_eq!(pool.stats().open, 0, "closed when returned");
    many.wait_ended(2);
    pool.close(); // again: nothing happens
    many.finish();
}

#[test]
fn close_wakes_a_get_that_is_waiting() {
    let many = Many::serving();
    let pool = pool_of(&many, 1);
    let held = pool.get().unwrap();
    let waiter = {
        let pool = pool.clone();
        std::thread::spawn(move || {
            let start = Instant::now();
            (pool.get().err(), start.elapsed())
        })
    };
    std::thread::sleep(Duration::from_millis(150));
    pool.close();
    let (error, took) = waiter.join().unwrap();
    assert_eq!(error, Some(PoolError::Closed));
    assert!(took < Duration::from_secs(3), "the waiter was left to time out ({took:?})");
    drop(held);
    many.wait_ended(1);
    many.finish();
}

// ---- the pool against a real PostgreSQL (run by hand: see the README) ----

fn real_config() -> Config {
    let host = std::env::var("PGHOST").expect("PGHOST names the server");
    let port = std::env::var("PGPORT").unwrap_or("5432".into()).parse().unwrap();
    Config::new(&host, port, "alice").password("pencil").database("shop")
}

fn real_pid(db: &mut Connection) -> i64 {
    db.query("SELECT pg_backend_pid()", &[]).unwrap().get(0).unwrap().get_i64(0).unwrap().unwrap()
}

#[test]
#[ignore = "needs a PostgreSQL server: PGHOST, PGPORT; run with --ignored"]
fn a_pool_against_a_real_server_shares_few_sessions_and_drops_bad_ones() {
    let opts = Options::default();
    let pool = Pool::new(&real_config(), &opts, &PoolOptions { max_size: 4, checkout_timeout: Duration::from_secs(30), ..PoolOptions::default() }).unwrap();
    // Many threads, few sessions.
    let pids = Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
    let threads: Vec<_> = (0..16)
        .map(|_| {
            let (pool, pids) = (pool.clone(), pids.clone());
            std::thread::spawn(move || {
                for _ in 0..25 {
                    let mut db = pool.get().unwrap();
                    let pid = real_pid(&mut db);
                    pids.lock().unwrap().insert(pid);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let seen = pids.lock().unwrap().len();
    assert!((1..=4).contains(&seen), "{seen} server sessions for 400 calls");
    // A session the server ends is dropped by the pool, and the pool goes on.
    let solo = Pool::new(&real_config(), &opts, &PoolOptions { max_size: 1, ..PoolOptions::default() }).unwrap();
    let killer = Pool::new(&real_config(), &opts, &PoolOptions { max_size: 1, ..PoolOptions::default() }).unwrap();
    let mut db = solo.get().unwrap();
    let victim = real_pid(&mut db);
    killer.get().unwrap().query("SELECT pg_terminate_backend($1::int)", &[&(victim as i32)]).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(db.query("SELECT 1", &[]).is_err());
    drop(db);
    assert_eq!(solo.stats().open, 0);
    let mut db = solo.get().unwrap();
    assert_ne!(real_pid(&mut db), victim);
    // A connection returned inside a transaction does not carry it to the next caller.
    db.execute("BEGIN", &[]).unwrap();
    db.execute("CREATE TEMP TABLE pool_probe (x int)", &[]).unwrap();
    drop(db);
    let mut db = solo.get().unwrap();
    assert_eq!(db.tx_status(), TxStatus::Idle);
    let found = db.query("SELECT to_regclass('pg_temp.pool_probe')::text", &[]).unwrap();
    assert_eq!(found.get(0).unwrap().get_text(0).unwrap(), None, "the table of the dropped transaction is gone");
    drop(db);
    // What the pool saves.
    let n = 40;
    let start = Instant::now();
    for _ in 0..n {
        one_real(&mut pool.get().unwrap());
    }
    let pooled = start.elapsed();
    let start = Instant::now();
    for _ in 0..n {
        one_real(&mut Connection::connect(&real_config(), &opts).unwrap());
    }
    let fresh = start.elapsed();
    println!("{n} calls: pooled {pooled:?}, a new session each {fresh:?}");
    assert!(pooled * 2 < fresh, "pooled {pooled:?}, fresh {fresh:?}");
    pool.close();
    solo.close();
    killer.close();
}

fn one_real(db: &mut Connection) {
    assert_eq!(db.query("SELECT 1", &[]).unwrap().get(0).unwrap().get_i32(0).unwrap(), Some(1));
}

// ---- COPY: the tests live beside the fake server they use ----

mod copy_tests;

// ---- statements kept between calls: beside the fake server too ----

mod kept;
