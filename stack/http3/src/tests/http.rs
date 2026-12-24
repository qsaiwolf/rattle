//! Frames, settings, stream kinds and messages of RFC 9114.

use super::{Numbers, protected, unhex};
use crate::error::{Error, ErrorCode};
use crate::frame::{Event, Frame, PeerStreams, Place, Reader, StreamKind};
use crate::message::{self, Part, Receiver, Request, Response};
use crate::qpack::{Decoder, Encoder, Header, Section};
use crate::quic::Side::{self, Client, Server};
use crate::quic::header::Kind;
use crate::quic::protect::{Keys, Suite};
use crate::quic::varint;
use crate::settings::Settings;

fn read(place: Place, from: Side, bytes: &[u8]) -> Result<Vec<Event>, ErrorCode> {
    let mut events = Vec::new();
    Reader::new(place, from, 100).read(bytes, &mut events)?;
    Ok(events)
}

const SETTINGS: &str = "0400";

/// What the control stream holds after an empty SETTINGS frame.
fn control(from: Side, bytes: &str) -> Result<Vec<Event>, ErrorCode> {
    let mut events = read(Place::Control, from, &unhex(&format!("{SETTINGS} {bytes}")))?;
    assert_eq!(events.remove(0), Event::Frame(Frame::Settings(Settings::default())));
    Ok(events)
}

#[test]
fn every_frame_is_written_as_the_rfc_draws_it_and_reads_back() {
    let settings =
        Settings { qpack_max_table_capacity: 4096, qpack_blocked_streams: 16, max_field_section_size: Some(0) };
    let push = Frame::PushPromise { push: 1, section: vec![9, 9] };
    for (place, from, frame, bytes) in [
        (Place::Request, Client, Frame::Headers(vec![1, 2, 3]), "01 03 010203"),
        (Place::Push, Server, Frame::Headers(Vec::new()), "01 00"),
        (Place::Request, Server, push, "05 03 01 0909"),
        (Place::Control, Client, Frame::Settings(settings), "04 07 01 5000 06 00 07 10"),
    ] {
        let mut out = vec![7];
        frame.encode(&mut out).unwrap();
        assert_eq!(out[1..], unhex(bytes));
        assert_eq!(read(place, from, &out[1..]), Ok(vec![Event::Frame(frame)]));
    }
    for (from, frame, bytes) in [
        (Server, Frame::CancelPush(5), "03 01 05"),
        (Server, Frame::GoAway(400), "07 02 4190"),
        (Client, Frame::GoAway(5), "07 01 05"),
        (Client, Frame::MaxPushId(0), "0d 01 00"),
    ] {
        let mut out = Vec::new();
        frame.encode(&mut out).unwrap();
        assert_eq!(out, unhex(bytes));
        assert_eq!(control(from, bytes), Ok(vec![Event::Frame(frame)]));
    }
    let mut out = Vec::new();
    Frame::Data(vec![5; 3]).encode(&mut out).unwrap();
    assert_eq!(out, unhex("00 03 050505"));
    assert_eq!(read(Place::Request, Client, &out), Ok(vec![Event::DataStart(3), Event::Data(vec![5; 3])]));
    let mut out = vec![7];
    assert!(Frame::GoAway(varint::MAX + 1).encode(&mut out).is_err());
    assert_eq!(out, [7]);
}

#[test]
fn a_stream_may_be_cut_anywhere() {
    // A head in longer integers, an empty DATA frame and two unknown frames.
    let stream = unhex("01 4002 aabb 00 00 21 03 ffffff 00 05 0102030405 80000040 00 01 00");
    let expected = vec![
        Event::Frame(Frame::Headers(vec![0xaa, 0xbb])),
        Event::DataStart(0),
        Event::DataStart(5),
        Event::Data(vec![1, 2, 3, 4, 5]),
        Event::Frame(Frame::Headers(Vec::new())),
    ];
    assert_eq!(read(Place::Request, Client, &stream), Ok(expected.clone()));
    for step in 1..stream.len() {
        let mut reader = Reader::new(Place::Request, Client, 100);
        let mut events: Vec<Event> = Vec::new();
        for piece in stream.chunks(step) {
            let mut new = Vec::new();
            reader.read(piece, &mut new).unwrap();
            for event in new {
                match (events.last_mut(), event) {
                    (Some(Event::Data(data)), Event::Data(more)) => data.extend(more),
                    (_, event) => events.push(event),
                }
            }
        }
        assert_eq!((events, reader.end()), (expected.clone(), Ok(())), "in pieces of {step}");
    }
}

#[test]
fn a_stream_may_not_end_inside_a_frame() {
    let stream = unhex("01 02 aabb 21 02 ffff 00 02 0102");
    for len in 0..=stream.len() {
        let mut reader = Reader::new(Place::Request, Client, 100);
        reader.read(&stream[..len], &mut Vec::new()).unwrap();
        let expected = if [0, 4, 8, 12].contains(&len) { Ok(()) } else { Err(ErrorCode::FRAME_ERROR) };
        assert_eq!(reader.end(), expected, "after {len} bytes");
    }
}

#[test]
fn each_stream_takes_only_its_frames() {
    let unexpected = |it: Result<Vec<Event>, ErrorCode>| match it {
        Ok(_) => false,
        Err(code) => {
            assert_eq!(code, ErrorCode::FRAME_UNEXPECTED);
            true
        }
    };
    // RFC 9114 Table 1: the control, a request and a push stream, by who sends it.
    for (frame, control_client, control_server, request_client, request_server, push) in [
        ("00 01 00", false, false, true, true, true),
        ("01 01 00", false, false, true, true, true),
        ("03 01 00", true, true, false, false, false),
        ("04 00", false, false, false, false, false),
        ("05 01 00", false, false, false, true, false),
        ("07 01 00", true, true, false, false, false),
        ("0d 01 00", true, false, false, false, false),
        // Those of HTTP/2 alone, then some that nobody knows.
        ("02 01 00", false, false, false, false, false),
        ("06 01 00", false, false, false, false, false),
        ("08 01 00", false, false, false, false, false),
        ("09 01 00", false, false, false, false, false),
        ("0a 01 00", true, true, true, true, true),
        ("21 01 00", true, true, true, true, true),
    ] {
        assert_eq!(!unexpected(control(Client, frame)), control_client, "{frame}");
        assert_eq!(!unexpected(control(Server, frame)), control_server, "{frame}");
        let bytes = unhex(frame);
        assert_eq!(!unexpected(read(Place::Request, Client, &bytes)), request_client, "{frame}");
        assert_eq!(!unexpected(read(Place::Request, Server, &bytes)), request_server, "{frame}");
        assert_eq!(!unexpected(read(Place::Push, Server, &bytes)), push, "{frame}");
    }
    for first in ["07 01 00", "21 00", "00 00"] {
        assert_eq!(read(Place::Control, Client, &unhex(first)), Err(ErrorCode::MISSING_SETTINGS), "{first}");
    }
}

#[test]
fn a_frame_of_a_wrong_size_is_refused() {
    for (bytes, code) in [
        // Too short, too long, and a number that can't be so long.
        ("07 00", ErrorCode::FRAME_ERROR),
        ("07 01 40", ErrorCode::FRAME_ERROR),
        ("07 02 0000", ErrorCode::FRAME_ERROR),
        ("03 09", ErrorCode::FRAME_ERROR),
    ] {
        assert_eq!(control(Client, bytes), Err(code), "{bytes}");
    }
    assert_eq!(read(Place::Request, Server, &unhex("05 00")), Err(ErrorCode::FRAME_ERROR));
    // The limit is 100 here. It is told before the payload comes, and not for DATA.
    assert_eq!(read(Place::Request, Client, &unhex("01 4064")), Ok(vec![]));
    assert_eq!(read(Place::Request, Client, &unhex("01 4065")), Err(ErrorCode::EXCESSIVE_LOAD));
    let long = read(Place::Request, Client, &unhex("00 ffffffffffffffff 01"));
    assert_eq!(long, Ok(vec![Event::DataStart(varint::MAX), Event::Data(vec![1])]));
    assert_eq!(read(Place::Request, Client, &unhex("21 ffffffffffffffff 01")), Ok(vec![]));
}

#[test]
fn goaway_only_goes_down_and_max_push_id_only_up() {
    let id_error = Err(ErrorCode::ID_ERROR);
    assert!(control(Server, "07 01 08 07 01 08 07 01 04").is_ok());
    assert_eq!(control(Server, "07 01 04 07 01 08"), id_error);
    // A server's names a request, which a client's bidirectional streams are.
    assert_eq!(control(Server, "07 01 05"), id_error);
    assert!(control(Client, "0d 01 04 0d 01 04 0d 01 05").is_ok());
    assert_eq!(control(Client, "0d 01 04 0d 01 03"), id_error);
}

#[test]
fn settings_are_checked_and_unknown_ones_ignored() {
    assert_eq!(Settings::decode(&unhex("21 05 4040 00")), Ok(Settings::default()));
    let limit = Settings { max_field_section_size: Some(9), ..Settings::default() };
    assert_eq!(Settings::decode(&unhex("06 09")), Ok(limit));
    // Sent twice, known or not, and those that only HTTP/2 has.
    for payload in ["06 09 06 09", "21 00 21 01", "00 00", "02 00", "03 00", "04 00", "05 00"] {
        assert_eq!(Settings::decode(&unhex(payload)), Err(ErrorCode::SETTINGS_ERROR), "{payload}");
    }
    for payload in ["06", "06 40"] {
        assert_eq!(Settings::decode(&unhex(payload)), Err(ErrorCode::FRAME_ERROR), "{payload}");
    }
}

#[test]
fn a_unidirectional_stream_says_its_kind_first() {
    for (kind, bytes) in [
        (StreamKind::Control, "00"),
        (StreamKind::Push(64), "01 4040"),
        (StreamKind::QpackEncoder, "02"),
        (StreamKind::QpackDecoder, "03"),
        (StreamKind::Unknown(0x21), "21"),
    ] {
        let mut out = Vec::new();
        kind.write(&mut out).unwrap();
        assert_eq!(out, unhex(bytes));
        assert_eq!(StreamKind::read(&[&out[..], &[1]].concat()), Some((kind, out.len())));
        assert_eq!(StreamKind::read(&out[..out.len() - 1]), None);
    }
}

#[test]
fn a_peer_has_one_of_each_stream_that_must_stay_open() {
    for kind in [StreamKind::Control, StreamKind::QpackEncoder, StreamKind::QpackDecoder] {
        let mut streams = PeerStreams::new(Client);
        assert_eq!(streams.open(kind), Ok(()));
        assert_eq!(streams.open(kind), Err(ErrorCode::STREAM_CREATION_ERROR));
        assert_eq!(streams.close(kind), Err(ErrorCode::CLOSED_CRITICAL_STREAM));
    }
    let mut streams = PeerStreams::new(Server);
    for kind in [StreamKind::Push(1), StreamKind::Push(2), StreamKind::Unknown(9), StreamKind::Unknown(9)] {
        assert_eq!((streams.open(kind), streams.close(kind)), (Ok(()), Ok(())));
    }
    // Only a server pushes.
    assert_eq!(PeerStreams::new(Client).open(StreamKind::Push(1)), Err(ErrorCode::STREAM_CREATION_ERROR));
}

/// `name=value` pairs.
fn fields(text: &str) -> Vec<Header> {
    let pair = |it: &str| {
        let (name, value) = it.split_once('=').unwrap();
        Header::new(name.as_bytes(), value.as_bytes())
    };
    text.split('|').filter(|it| !it.is_empty()).map(pair).collect()
}

const GET: &str = ":method=GET|:scheme=https|:authority=a.example|:path=/";

#[test]
fn good_requests_read_and_are_written_back() {
    for text in [
        GET,
        ":method=GET|:scheme=https|:path=/x?y=z|host=a.example:8443",
        ":method=GET|:scheme=https|:authority=[2001:db8::1]:443|:path=/|host=[2001:db8::1]:443",
        ":method=OPTIONS|:scheme=https|:authority=a.example|:path=*",
        ":method=CONNECT|:authority=a.example:443",
        // A scheme that needs no host or path.
        ":method=GET|:scheme=urn|:path=",
        ":method=POST|:scheme=http|:authority=a|:path=/|te=trailers|content-length=5|content-length=5|x-empty=",
    ] {
        let request = Request::from_fields(fields(text)).unwrap_or_else(|_| panic!("{text}"));
        assert_eq!(request.to_fields(), Ok(fields(text)), "{text}");
    }
    let request = Request::from_fields(fields(&format!("{GET}|cookie=a=1|x=y|cookie=b=2"))).unwrap();
    assert_eq!(request.cookie(), Some(b"a=1; b=2".to_vec()));
    assert_eq!(Request { fields: Vec::new(), ..request }.cookie(), None);
}

#[test]
fn malformed_requests_are_refused() {
    for text in [
        "",
        // One of the four missing, empty or twice.
        ":scheme=https|:authority=a|:path=/",
        ":method=GET|:authority=a|:path=/",
        ":method=GET|:scheme=https|:path=/",
        ":method=GET|:scheme=https|:authority=a",
        ":method=GET|:scheme=https|:authority=|:path=/",
        ":method=GET|:scheme=https|:authority=a|:path=",
        ":method=|:scheme=https|:authority=a|:path=/",
        ":method=GET|:method=GET|:scheme=https|:authority=a|:path=/",
        // One of a response, an unknown one, and one after a field.
        ":method=GET|:scheme=https|:authority=a|:path=/|:status=200",
        ":method=GET|:scheme=https|:authority=a|:path=/|:protocol=websocket",
        ":method=GET|:scheme=https|:authority=a|x=y|:path=/",
        // Values that mean something else in HTTP/1.1.
        ":method=GET /|:scheme=https|:authority=a|:path=/",
        ":method=GET|:scheme=https|:authority=a|:path=/ HTTP/1.1",
        ":method=GET|:scheme=https|:authority=a|:path=x",
        ":method=GET|:scheme=https|:authority=a|:path=*",
        ":method=GET|:scheme=https|:authority=a|:path=/#x",
        ":method=GET|:scheme=ht tp|:authority=a|:path=/",
        ":method=GET|:scheme=https|:authority=user@a|:path=/",
        ":method=GET|:scheme=https|:authority=a/b|:path=/",
        // Two hosts.
        ":method=GET|:scheme=https|:authority=a|:path=/|host=b",
        ":method=GET|:scheme=https|:path=/|host=a|host=a",
        ":method=GET|:scheme=https|:path=/|host=",
        // CONNECT has a host and nothing else.
        ":method=CONNECT",
        ":method=CONNECT|:authority=a:1|:path=/",
        ":method=CONNECT|:authority=a:1|:scheme=https",
    ] {
        assert!(Request::from_fields(fields(text)).is_err(), "{text}");
    }
}

#[test]
fn bad_fields_are_refused_in_each_section() {
    for bad in [
        "X=y", "=y", "a b=y", "a:b=y", "é=y",
        "x=a\nb", "x=a\rb", "x=a\0b", "x=a\u{1}b", "x=a\u{b}b", "x=a\u{c}b", "x=a\u{1f}b", "x=a\u{7f}b", "x= a", "x=a ", "x=\ta",
        "connection=close", "keep-alive=1", "proxy-connection=x", "transfer-encoding=chunked", "upgrade=h2c",
        "te=gzip", "content-length=", "content-length=-1", "content-length=+1", "content-length=1, 1",
        "content-length=18446744073709551616", "content-length=1|content-length=2",
    ] {
        assert!(Request::from_fields(fields(&format!("{GET}|{bad}"))).is_err(), "{bad:?}");
        assert!(Response::from_fields(fields(&format!(":status=200|{bad}"))).is_err(), "{bad:?}");
        assert!(message::check_trailers(&fields(bad)).is_err(), "{bad:?}");
    }
    // `te` is for requests only, and trailers have no pseudo-header field.
    assert!(Response::from_fields(fields(":status=200|te=trailers")).is_err());
    assert!(message::check_trailers(&fields(":status=200")).is_err());
    // A horizontal tab is the one control character a field value may hold.
    assert!(Request::from_fields(fields(&format!("{GET}|x=a\tb"))).is_ok());
    assert!(Response::from_fields(fields(":status=200|x=a\tb")).is_ok());
    assert!(message::check_trailers(&fields("x=\u{e9} b\tc")).is_ok());
}

#[test]
fn a_response_has_one_status_of_three_digits() {
    let response = Response::from_fields(fields(":status=404|x=y")).unwrap();
    assert_eq!((response.status, response.to_fields()), (404, Ok(fields(":status=404|x=y"))));
    for bad in ["", "x=y", ":status=", ":status=20", ":status=2000", ":status=+20", ":status=099", ":status=600",
        ":status=101", ":status=200|:status=200", ":status=200|:path=/", "x=y|:status=200"]
    {
        assert!(Response::from_fields(fields(bad)).is_err(), "{bad}");
    }
    assert!(Response { status: 101, fields: Vec::new() }.to_fields().is_err());
}

const UNEXPECTED: Error = Error::Connection(ErrorCode::FRAME_UNEXPECTED);
const MALFORMED: Error = Error::Stream(ErrorCode::MESSAGE_ERROR);

#[test]
fn a_message_is_headers_content_and_trailers_in_that_order() {
    let mut request = Receiver::request();
    assert_eq!(request.data(0), Err(UNEXPECTED));
    assert_eq!(request.end(), Err(Error::Stream(ErrorCode::REQUEST_INCOMPLETE)));
    assert!(matches!(request.headers(fields(GET)), Ok(Part::Request(_))));
    assert_eq!((request.data(3), request.data(0), request.end()), (Ok(()), Ok(()), Ok(())));
    assert_eq!(request.headers(fields("x=y")), Ok(Part::Trailers(fields("x=y"))));
    assert_eq!((request.data(0), request.check_headers(), request.end()), (Err(UNEXPECTED), Err(UNEXPECTED), Ok(())));

    // Any number of interim responses, with no content.
    let mut response = Receiver::response(b"GET");
    assert!(matches!(response.headers(fields(":status=100")), Ok(Part::Interim(_))));
    assert_eq!(response.data(1), Err(UNEXPECTED));
    assert!(matches!(response.headers(fields(":status=103")), Ok(Part::Interim(_))));
    assert_eq!(response.end(), Err(MALFORMED));
    assert!(matches!(response.headers(fields(":status=200")), Ok(Part::Response(_))));
    // A second final response stands where only trailers may.
    assert_eq!(response.headers(fields(":status=200")), Err(MALFORMED));
}

#[test]
fn content_has_the_length_that_the_fields_say() {
    let started = |method: &[u8], text: &str| {
        let mut receiver = Receiver::response(method);
        receiver.headers(fields(text)).unwrap();
        receiver
    };
    let mut exact = started(b"GET", ":status=200|content-length=5");
    assert_eq!((exact.data(4), exact.end()), (Ok(()), Err(MALFORMED)));
    assert_eq!((exact.data(1), exact.end()), (Ok(()), Ok(())));
    // One more is refused when it comes, not at the end.
    assert_eq!(exact.data(1), Err(MALFORMED));

    // These have no content, whatever length they tell.
    for (method, status) in [(&b"HEAD"[..], 200), (b"GET", 304), (b"GET", 204)] {
        let mut bare = started(method, &format!(":status={status}|content-length=5"));
        assert_eq!((bare.end(), bare.data(1)), (Ok(()), Err(MALFORMED)), "{status}");
    }

    let mut request = Receiver::request();
    request.headers(fields(&format!("{GET}|content-length=1"))).unwrap();
    assert_eq!(request.end(), Err(MALFORMED));
}

#[test]
fn a_tunnel_carries_only_data() {
    let mut request = Receiver::request();
    request.headers(fields(":method=CONNECT|:authority=a:443")).unwrap();
    assert_eq!((request.data(9), request.headers(fields("x=y"))), (Ok(()), Err(UNEXPECTED)));
    let mut response = Receiver::response(b"CONNECT");
    response.headers(fields(":status=200|content-length=5")).unwrap();
    assert_eq!((response.data(9), response.check_headers(), response.end()), (Ok(()), Err(UNEXPECTED), Ok(())));
    // One that is refused is a response as any other.
    let mut refused = Receiver::response(b"CONNECT");
    refused.headers(fields(":status=407|content-length=5")).unwrap();
    assert_eq!((refused.data(5), refused.headers(fields("x=y")).is_ok()), (Ok(()), true));
}

/// A request through every layer that is here: fields, QPACK, a HEADERS frame, a
/// STREAM frame and a sealed packet, and back.
#[test]
fn a_request_goes_through_a_packet_and_back() {
    use crate::quic::frame::{self as quic_frame, Frame as QuicFrame};
    let keys = Keys::new(Suite::ChaCha20Poly1305, &[3; 32]);
    let request = Request::from_fields(fields(&format!("{GET}|user-agent=test|x-id=7"))).unwrap();
    let mut encoder = Encoder::new(true);
    let (mut section, mut stream, mut payload) = (Vec::new(), Vec::new(), Vec::new());
    encoder.encode(0, &request.to_fields().unwrap(), &mut section);
    Frame::Headers(section).encode(&mut stream).unwrap();
    Frame::Data(b"hello".to_vec()).encode(&mut stream).unwrap();
    QuicFrame::Stream { stream: 0, offset: 0, fin: true, data: stream }.encode(&mut payload).unwrap();
    let header = crate::quic::header::Header::OneRtt { dcid: Vec::new(), spin: false, key_phase: false };
    let packet = keys.seal(&header, 1, 1, &payload).unwrap();

    let unmasked = keys.unmask(&packet, protected(&packet).number_at).unwrap();
    let opened = keys.open(&packet, &unmasked, None).unwrap();
    let frames = quic_frame::decode_all(&opened.payload, Kind::OneRtt, Client).unwrap();
    let [QuicFrame::Stream { stream: 0, fin: true, data, .. }] = &frames[..] else { panic!() };
    let mut receiver = Receiver::request();
    let mut content = Vec::new();
    for event in read(Place::Request, Client, data).unwrap() {
        match event {
            Event::Frame(Frame::Headers(section)) => {
                receiver.check_headers().unwrap();
                let Ok(Section::Fields(read)) = Decoder::new(0, 0, 1000).decode(0, &section) else { panic!() };
                assert_eq!(receiver.headers(read), Ok(Part::Request(request.clone())));
            }
            Event::DataStart(len) => receiver.data(len).unwrap(),
            Event::Data(data) => content.extend(data),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!((receiver.end(), &content[..]), (Ok(()), &b"hello"[..]));
}

#[test]
fn no_bytes_make_a_frame_reader_panic() {
    let mut numbers = Numbers(21);
    let mut events = Vec::new();
    for round in 0..40_000 {
        let place = [Place::Control, Place::Request, Place::Push][round % 3];
        let from = if round % 2 == 0 { Client } else { Server };
        let mut reader = Reader::new(place, from, 50);
        if place == Place::Control {
            reader.read(&unhex(SETTINGS), &mut events).unwrap();
        }
        // Types and lengths that are likely to mean something.
        let mut bytes = Vec::new();
        for _ in 0..numbers.below(5) {
            let len = numbers.below(12);
            bytes.extend([numbers.below(16) as u8, len as u8]);
            bytes.extend(numbers.bytes(len));
        }
        for piece in bytes.chunks(1 + numbers.below(9)) {
            if reader.read(piece, &mut events).is_err() {
                break;
            }
        }
    }
    assert!(events.len() > 10_000);
}
