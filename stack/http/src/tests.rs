//! The properties the module docs claim, checked here until they are
//! contracts.

use crate::chunked::{Decoder, Error, Limits, MAX_CHUNK_LINE, MAX_EXCESS};
use crate::request::{parse, parse_by_lines, Framing, Parsed, Refused, Request, MAX_HEAD, MAX_HEADERS};
use crate::response::{chunk, reason, BadHeader, Response, LAST_CHUNK};
use crate::router::{percent_decode, Found, Router};

fn done(input: &str) -> (Request, usize) {
    match parse(input.as_bytes()) {
        Ok(Parsed::Done(request, used)) => (request, used),
        other => panic!("{input:?} gave {other:?}"),
    }
}

#[test]
fn a_complete_head_parses_and_reports_its_length() {
    let input = "GET /users/7?x=1 HTTP/1.1\r\nHost: a\r\nContent-Length:  3 \r\n\r\nabc";
    let (request, used) = done(input);
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, "/users/7");
    assert_eq!(request.query.as_deref(), Some("x=1"));
    assert_eq!(request.version, (1, 1));
    assert_eq!(request.header("content-length"), Some("3"));
    assert_eq!(request.framing(), Ok(Framing::Length(3)));
    assert_eq!(&input[used..], "abc");
}

#[test]
fn every_prefix_of_a_head_is_incomplete_never_refused() {
    let input = "POST /a HTTP/1.0\r\nX: y\r\n\r\n";
    for cut in 0..input.len() {
        assert_eq!(parse(&input.as_bytes()[..cut]), Ok(Parsed::Incomplete), "cut at {cut}");
    }
    assert_eq!(done(input).0.version, (1, 0));
}

#[test]
fn malformed_heads_are_refused() {
    let bad = [
        "GET /a\r\n\r\n",                    // no version
        "GET  /a HTTP/1.1\r\nHost: a\r\n\r\n",          // two spaces
        "GET a HTTP/1.1\r\nHost: a\r\n\r\n",            // target not a path
        "G(T /a HTTP/1.1\r\nHost: a\r\n\r\n",           // method not a token
        "GET /a HTTP/1.1\r\nHost: a\r\nNoColon\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: a\r\nBad Name: x\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: a\r\nX: a\r\n folded\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: a\r\nX: a\u{1}b\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        "GET /a FTP/1.1\r\n\r\n",
    ];
    for input in bad {
        assert_eq!(parse(input.as_bytes()), Err(Refused::Malformed), "{input:?}");
    }
    assert_eq!(parse(b"GET /a HTTP/2.0\r\n\r\n"), Err(Refused::Version));
    // The same length twice is not ambiguous.
    let twice = "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\n";
    assert_eq!(done(twice).0.framing(), Ok(Framing::Length(2)));
}

#[test]
fn host_is_read_back_under_any_case_of_its_name_and_other_refusals_keep_their_answers() {
    // Which values are valid, and which heads lack a Host or have two, is in `heads.txt`.
    let input = "GET /a HTTP/1.1\r\nHost: \t[::1]:80 \r\n\r\n";
    assert_eq!(done(input).0.header("host"), Some("[::1]:80"));
    for name in ["host", "HOST", "hOsT"] {
        let input = format!("GET /a HTTP/1.0\r\n{name}: \ta:80 \r\n\r\n");
        assert_eq!(done(&input).0.header("host"), Some("a:80"), "{input:?}");
    }
    // HTTP/1.0 may leave it out.
    assert_eq!(done("GET /a HTTP/1.0\r\n\r\n").0.header("host"), None);
    // A head refused for another reason keeps that answer, Host or not.
    assert_eq!(parse(b"GET /a HTTP/2.0\r\n\r\n"), Err(Refused::Version));
    assert_eq!(parse(b"POST /a HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n"), Err(Refused::Unsupported));
}

#[test]
fn heads_past_the_limits_are_refused_not_cut() {
    let long = format!("GET /a HTTP/1.1\r\nX: {}\r\n\r\n", "y".repeat(MAX_HEAD));
    assert_eq!(parse(long.as_bytes()), Err(Refused::TooLarge));
    let unfinished = "y".repeat(MAX_HEAD);
    assert_eq!(parse(unfinished.as_bytes()), Err(Refused::TooLarge));
    let at_limit = |n: usize| format!("GET /a HTTP/1.1\r\nHost: a\r\n{}\r\n", "X: y\r\n".repeat(n - 1));
    assert!(matches!(parse(at_limit(MAX_HEADERS).as_bytes()), Ok(Parsed::Done(..))));
    assert_eq!(parse(at_limit(MAX_HEADERS + 1).as_bytes()), Err(Refused::TooLarge));
}

#[test]
fn responses_carry_the_real_length_and_refuse_split_headers() {
    let response = Response::text(200, "hé").header("X-A", "1").unwrap();
    let text = String::from_utf8(response.to_bytes()).unwrap();
    assert_eq!(
        text,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-A: 1\r\nContent-Length: 3\r\n\r\nhé"
    );
    for (name, value) in [
        ("X", "a\r\nSet-Cookie: s=1"),
        ("X", "a\nb"),
        ("X", "a\0b"),
        ("X", "a\u{1}b"),
        ("X", "a\u{b}b"),
        ("X", "a\u{c}b"),
        ("X", "a\u{1f}b"),
        ("X", "a\u{7f}b"),
        ("X\r\nY", "1"),
        ("", "1"),
        ("content-length", "9"),
    ] {
        assert_eq!(Response::new(200).header(name, value), Err(BadHeader(name.to_string())), "{name:?} {value:?}");
    }
    assert!(Response::new(200).header("X", "a\tb").is_ok());
}

#[test]
fn routes_match_whole_segments_first_route_wins() {
    let router = Router::new()
        .route("GET", "/users/:id", 1)
        .route("GET", "/users/me", 2)
        .route("POST", "/users", 3)
        .route("GET", "/", 4);
    assert_eq!(router.find("GET", "/users/me"), Found::Route(&1, vec![("id".into(), "me".into())]));
    assert_eq!(router.find("GET", "/users/a%20b/"), Found::Route(&1, vec![("id".into(), "a b".into())]));
    assert_eq!(router.find("GET", "/"), Found::Route(&4, vec![]));
    assert_eq!(router.find("GET", "/users/7/posts"), Found::NotFound);
    assert_eq!(router.find("GET", "/usersx/7"), Found::NotFound);
    assert_eq!(router.find("GET", "/users/%zz"), Found::NotFound);
}

#[test]
fn a_path_with_an_empty_segment_is_not_another_path() {
    let router = Router::new().route("GET", "/users/:id", 1).route("GET", "/health", 2).route("GET", "/", 3);
    assert_eq!(router.find("GET", "/users//7"), Found::NotFound);
    assert_eq!(router.find("GET", "//health"), Found::NotFound);
    assert_eq!(router.find("GET", "//"), Found::NotFound);
    // A pattern that names the empty segment still matches it.
    let exact = Router::new().route("GET", "/a//b", 4);
    assert_eq!(exact.find("GET", "/a//b"), Found::Route(&4, vec![]));
    // A trailing slash alone is still the same path.
    assert_eq!(router.find("GET", "/users/7/"), Found::Route(&1, vec![("id".into(), "7".into())]));
}

#[test]
fn a_path_with_other_methods_lists_them() {
    let router = Router::new()
        .route("GET", "/a/:x", 1)
        .route("PUT", "/a/:x", 2)
        .route("GET", "/a/b", 3)
        .route("DELETE", "/a/:x", 4);
    assert_eq!(router.find("POST", "/a/b"), Found::NotAllowed(vec!["GET".into(), "PUT".into(), "DELETE".into()]));
    assert_eq!(router.find("POST", "/nope"), Found::<i32>::NotFound);
}

#[test]
fn a_fallback_gets_what_no_route_takes_and_never_what_a_route_takes() {
    let router = Router::new().route("GET", "/a/:x", 1).fallback(9).route("PUT", "/b", 2);
    assert_eq!(router.find("GET", "/a/q"), Found::Route(&1, vec![("x".into(), "q".into())]));
    assert_eq!(router.find("PUT", "/b"), Found::Route(&2, vec![]));
    // Unknown path, and a known path with another method: both are the fallback's.
    assert_eq!(router.find("GET", "/nope"), Found::Route(&9, vec![]));
    assert_eq!(router.find("POST", "/a/q"), Found::Route(&9, vec![]));
    assert_eq!(router.find("OPTIONS", "/"), Found::Route(&9, vec![]));
}

#[test]
fn percent_decoding_refuses_broken_escapes() {
    assert_eq!(percent_decode("a%2Fb%c3%A9").as_deref(), Some("a/bé"));
    for bad in ["%", "%4", "%g1", "%ff", "a%+1"] {
        assert_eq!(percent_decode(bad), None, "{bad:?}");
    }
}

#[test]
fn connection_close_is_read_in_any_case_field_and_list_item_and_http_1_0_closes() {
    let closes = |head: &str| done(head).0.wants_close();
    assert!(closes("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"));
    assert!(closes("GET / HTTP/1.1\r\nHost: a\r\nCONNECTION: Keep-Alive,\t CLOSE \r\n\r\n"));
    assert!(closes("GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nconnection: close\r\n\r\n"));
    assert!(closes("GET / HTTP/1.0\r\n\r\n"));
    assert!(closes("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"));
    assert!(!closes("GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
    assert!(!closes("GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive\r\nX-Connection: close\r\nClose: 1\r\n\r\n"));
    assert!(!closes("GET / HTTP/1.1\r\nHost: a\r\nConnection: closed, x-close\r\n\r\n"));
}

#[test]
fn expect_100_continue_is_read_in_any_case_and_list_item_and_only_in_http_1_1() {
    let expects = |head: &str| done(head).0.expects_continue();
    assert!(expects("POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n"));
    assert!(expects("POST / HTTP/1.1\r\nHost: a\r\nEXPECT: 100-Continue\r\nContent-Length: 1\r\n\r\n"));
    assert!(expects("POST / HTTP/1.1\r\nHost: a\r\nExpect: x-other,\t 100-CONTINUE \r\nContent-Length: 1\r\n\r\n"));
    assert!(expects("POST / HTTP/1.1\r\nHost: a\r\nExpect: x-other\r\nexpect: 100-continue\r\nContent-Length: 1\r\n\r\n"));
    // HTTP/1.0 has no interim answers: the field is ignored (RFC 9110 section 10.1.1).
    assert!(!expects("POST / HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n"));
    assert!(!expects("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\n"));
    assert!(!expects("POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continued, x-100-continue\r\nContent-Length: 1\r\n\r\n"));
    assert!(!expects("POST / HTTP/1.1\r\nHost: a\r\nX-Expect: 100-continue\r\nContent-Length: 1\r\n\r\n"));
}

#[test]
fn bodyless_answers_have_no_body_and_204_and_304_no_length() {
    let text = |response: Response, head: bool| {
        String::from_utf8(if head { response.to_head_bytes() } else { response.to_bytes() }).unwrap()
    };
    let ct = "Content-Type: text/plain; charset=utf-8\r\n";
    assert_eq!(text(Response::text(200, "hi"), true), format!("HTTP/1.1 200 OK\r\n{ct}Content-Length: 2\r\n\r\n"));
    assert_eq!(text(Response::text(204, "x"), false), format!("HTTP/1.1 204 No Content\r\n{ct}\r\n"));
    assert_eq!(text(Response::text(304, "x"), false), format!("HTTP/1.1 304 Not Modified\r\n{ct}\r\n"));
    assert_eq!(text(Response::text(200, "hi"), false), format!("HTTP/1.1 200 OK\r\n{ct}Content-Length: 2\r\n\r\nhi"));
}

#[test]
fn reset_content_has_no_payload_and_a_zero_length() {
    let response = Response::text(205, "x");
    assert!(!response.has_body());
    let want = "HTTP/1.1 205 Reset Content\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(String::from_utf8(response.to_bytes()).unwrap(), want);
    assert_eq!(String::from_utf8(response.to_head_bytes()).unwrap(), want);
    assert_eq!(reason(205), "Reset Content");
}

#[test]
fn reset_content_streamed_responses_have_only_a_zero_length_head() {
    let pieces = || vec![Ok(b"x".to_vec())].into_iter();
    let responses = [
        Response::streaming(205, pieces()),
        Response::streaming(205, pieces()).until_close(),
        Response::streaming_sized(205, 1, pieces()),
    ];
    for response in responses {
        assert!(!response.has_body());
        let want = "HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(String::from_utf8(response.to_bytes()).unwrap(), want);
        assert_eq!(response.to_head_bytes(), response.to_bytes());
    }
}

/// Text with `\r \n \t \0 \xNN` written out, as `heads.txt` has it.
fn unescape(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        assert!(c.is_ascii(), "{text:?}");
        if c != '\\' {
            out.push(c as u8);
            continue;
        }
        out.push(match chars.next() {
            Some('r') => b'\r',
            Some('n') => b'\n',
            Some('t') => b'\t',
            Some('0') => 0,
            Some('x') => u8::from_str_radix(&chars.by_ref().take(2).collect::<String>(), 16).unwrap(),
            _ => panic!("bad escape in {text:?}"),
        });
    }
    out
}

/// `heads.txt` is also checked by the grammar in `rattle/examples/http`, which
/// proves its first column. Here: the parser takes no head that the grammar
/// refuses (a `gap` row is a known exception), and where both take one they
/// read the same method, target, version and fields.
#[test]
fn the_parser_takes_nothing_the_grammar_refuses() {
    let mut rows = 0;
    for row in include_str!("heads.txt").lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        rows += 1;
        let cols: Vec<&str> = row.split('\t').collect();
        let input = unescape(cols[2]);
        let got = parse(&input);
        let takes = match (cols[0], cols[1]) {
            ("ok", "ok") | ("no", "gap") => true,
            ("ok", "no") | ("no", "no") => false,
            other => panic!("{row:?}: {other:?} is not allowed"),
        };
        assert_eq!(matches!(got, Ok(Parsed::Done(..))), takes, "{row:?} gave {got:?}");
        if let (Ok(Parsed::Done(request, used)), "ok") = (&got, cols[0]) {
            let target = request.path.clone() + &request.query.as_ref().map_or(String::new(), |q| format!("?{q}"));
            let mut read = vec![request.method.clone(), target, format!("{}.{}", request.version.0, request.version.1)];
            read.extend(request.headers.iter().map(|(name, value)| format!("{name}={value}")));
            let written: Vec<String> = cols[3..].iter().map(|c| String::from_utf8(unescape(c)).unwrap()).collect();
            assert_eq!((read, *used), (written, input.len()), "{row:?}");
        }
    }
    assert!(rows > 50, "heads.txt was not read");
}

/// `parse` reads a head with `read_head::read`, which is proved against the grammar. `parse_by_lines` is the reader that
/// `parse` replaced. They have to give the same answer for every input, the refusal included: so each head of
/// `heads.txt`, and every head that differs from one of them by one byte (changed, left out or added), is read both ways.
#[test]
fn the_proved_reader_and_the_one_by_lines_agree_on_every_head_and_its_neighbours() {
    let rows: Vec<Vec<u8>> = include_str!("heads.txt")
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|row| unescape(row.split('\t').nth(2).unwrap()))
        .collect();
    // The bytes that a reader treats in its own way, and some that it does not.
    let odd: Vec<u8> = b"\r\n :\t\0/?[]@,;%\\0123456789.-_~aAhHoOsStT\"x".iter().copied().chain([0x7f, 0x80, 0xc3, 0xff]).collect();
    let (mut checked, mut taken, mut refused) = (0, 0, 0);
    let mut same = |input: &[u8]| {
        let got = parse(input);
        assert_eq!(got, parse_by_lines(input), "{:?}", String::from_utf8_lossy(input));
        checked += 1;
        match got {
            Ok(Parsed::Done(..)) => taken += 1,
            Err(_) => refused += 1,
            Ok(Parsed::Incomplete) => {}
        }
    };
    for row in &rows {
        same(row);
        for at in 0..=row.len() {
            for &b in &odd {
                let mut added = row.clone();
                added.insert(at, b);
                same(&added);
                if at < row.len() {
                    let mut changed = row.clone();
                    changed[at] = b;
                    same(&changed);
                }
            }
            if at < row.len() {
                let mut left_out = row.clone();
                left_out.remove(at);
                same(&left_out);
            }
        }
    }
    // Heads made by a small generator: parts from a list, glued with line ends that are right or wrong.
    let parts: [&[u8]; 24] = [
        b"GET", b"POST", b"G@T", b"", b"/", b"/a?b=c", b"*", b"http://h/", b"HTTP/1.1", b"HTTP/1.0", b"HTTP/2.0", b"HTTP/1.x",
        b"Host: a", b"host:b:80", b"HOST: [::1]:8080", b"Host: a b", b"X: y", b"X : y", b" X: y", b"Content-Length: 1",
        b"Transfer-Encoding: chunked", b"Transfer-Encoding: gzip", b"A:\tb \t", b"\xc3\xa9: x",
    ];
    let ends: [&[u8]; 4] = [b"\r\n", b"\n", b"\r", b" "];
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = |most: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % most as u64) as usize
    };
    for _ in 0..200_000 {
        let mut input = Vec::new();
        for (i, count) in [3usize, 1 + next(4)].into_iter().enumerate() {
            for j in 0..count {
                if i == 0 {
                    // the request line: three parts, mostly
                    input.extend_from_slice(parts[[0, 4, 8][j] + next(4)]);
                    input.extend_from_slice(if next(8) == 0 { b"  " } else { b" " });
                } else {
                    input.extend_from_slice(parts[12 + next(12)]);
                    input.extend_from_slice(ends[if next(6) == 0 { next(4) } else { 0 }]);
                }
            }
            if i == 0 {
                input.truncate(input.len() - 1);
                input.extend_from_slice(ends[if next(6) == 0 { next(4) } else { 0 }]);
            }
        }
        input.extend_from_slice(ends[if next(6) == 0 { next(4) } else { 0 }]);
        same(&input);
    }
    assert!(checked > 100_000 && taken > 10_000 && refused > 10_000, "{checked} inputs, {taken} taken, {refused} refused");
}

#[test]
fn a_body_is_chunked_only_as_one_chunked_in_http_1_1_with_no_length() {
    let framing = |head: &str| match parse(head.as_bytes()) {
        Ok(Parsed::Done(request, _)) => Ok(request.framing().unwrap()),
        Ok(Parsed::Incomplete) => panic!("{head:?} is incomplete"),
        Err(refused) => Err(refused),
    };
    let post = |fields: &str| format!("POST /a HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
    for value in ["chunked", "Chunked", "CHUNKED", " \tchunked \t"] {
        assert_eq!(framing(&post(&format!("Transfer-Encoding: {value}\r\n"))), Ok(Framing::Chunked), "{value:?}");
    }
    assert_eq!(framing(&post("transfer-encoding: chunked\r\n")), Ok(Framing::Chunked));
    // HTTP/1.0: a proxy might read it the other way.
    for head in [
        "POST /a HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n".to_string(),
        // Chunked twice, in one field or two, or not last; an empty item.
        post("Transfer-Encoding: chunked, chunked\r\n"),
        post("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n"),
        post("Transfer-Encoding: chunked, gzip\r\n"),
        post("Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n"),
        post("Transfer-Encoding: chunked,\r\n"),
        post("Transfer-Encoding: ,chunked\r\n"),
        post("Transfer-Encoding:\r\n"),
    ] {
        assert_eq!(framing(&head), Err(Refused::Malformed), "{head:?}");
    }
    // Other codings are not ours to read.
    for value in ["identity", "gzip", "gzip, chunked", "chunked;q=1", "chunkedx"] {
        assert_eq!(framing(&post(&format!("Transfer-Encoding: {value}\r\n"))), Err(Refused::Unsupported), "{value:?}");
    }
    let split = post("Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n");
    assert_eq!(framing(&split), Err(Refused::Unsupported));
}

#[test]
fn a_length_beside_transfer_encoding_is_refused_in_any_order() {
    // The check that matters most against request smuggling (RFC 9112 section 6.3):
    // a proxy may take the length and we the chunks, or the other way round.
    // `framing` is called on the request itself, since `parse` refuses it first.
    let request = |fields: &[(&str, &str)]| Request {
        method: "POST".into(),
        path: "/a".into(),
        query: None,
        version: (1, 1),
        headers: fields.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(),
    };
    let te = ("Transfer-Encoding", "chunked");
    for fields in [
        vec![te, ("Content-Length", "4")],
        vec![("Content-Length", "4"), te],
        vec![("Content-Length", "0"), te],
        vec![("X", "y"), te, ("x", "y"), ("content-length", "4")],
        vec![te, ("Content-Length", "x")],
    ] {
        assert_eq!(request(&fields).framing(), Err(Refused::Malformed), "{fields:?}");
    }
    assert_eq!(request(&[te]).framing(), Ok(Framing::Chunked));
}

fn decode(input: &[u8], limits: Limits) -> Result<(Vec<u8>, usize), Error> {
    let mut decoder = Decoder::new(limits);
    let used = decoder.feed(input)?;
    assert!(decoder.is_done(), "{:?} is not complete", String::from_utf8_lossy(input));
    Ok((decoder.into_body(), used))
}

fn limits() -> Limits {
    Limits::new(1000)
}

#[test]
fn a_chunked_body_is_the_chunks_joined_and_stops_where_it_ends() {
    let cases: [(&str, &str); 6] = [
        ("0\r\n\r\n", ""),
        ("5\r\nhello\r\n0\r\n\r\n", "hello"),
        ("2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n", "hello"),
        ("A\r\n0123456789\r\na\r\nabcdefghij\r\n000\r\n\r\n", "0123456789abcdefghij"),
        ("1;a=b;c=\"d e\"\r\nx\r\n0 ; last\r\n\r\n", "x"),
        ("1 \t;x\r\nx\r\n0\r\nExpires: soon\r\nX-A:\tb c\r\nEmpty:\r\n\r\n", "x"),
    ];
    for (input, want) in cases {
        let next = "GET /next HTTP/1.1\r\n\r\n";
        let whole = format!("{input}{next}");
        // All at once: what follows is left alone.
        assert_eq!(decode(whole.as_bytes(), limits()), Ok((want.as_bytes().to_vec(), input.len())), "{input:?}");
        // Split at every position, and a byte at a time.
        for at in 0..whole.len() {
            let mut decoder = Decoder::new(limits());
            let first = decoder.feed(&whole.as_bytes()[..at]).unwrap();
            let second = decoder.feed(&whole.as_bytes()[at..][..whole.len() - at]).unwrap();
            assert_eq!((first + second, decoder.is_done(), decoder.body()), (input.len(), true, want.as_bytes()), "{input:?} at {at}");
        }
        let mut decoder = Decoder::new(limits());
        let mut used = 0;
        for b in whole.bytes() {
            used += decoder.feed(&[b]).unwrap();
        }
        assert_eq!((used, decoder.into_body()), (input.len(), want.as_bytes().to_vec()), "{input:?}");
    }
}

#[test]
fn a_body_that_is_not_chunked_the_way_the_standard_says_is_refused() {
    let bad = [
        "\r\n\r\n",                         // no size
        "g\r\n",                            // not hex
        "-1\r\n",                           // sign
        "0x5\r\nhello\r\n0\r\n\r\n",        // prefix
        " 5\r\nhello\r\n0\r\n\r\n",         // blank before the size
        "5 x\r\nhello\r\n0\r\n\r\n",        // blank, then not `;`
        "5\nhello\r\n0\r\n\r\n",            // bare LF in the size line
        "5\rx",                             // bare CR
        "5;a\nb\r\nhello\r\n0\r\n\r\n",     // bare LF in an extension
        "5;a\u{1}\r\nhello\r\n0\r\n\r\n",   // control byte in an extension
        "5\r\nhello\n0\r\n\r\n",            // data not followed by CRLF
        "5\r\nhelloX\r\n0\r\n\r\n",
        "5\r\nhello\r0\r\n\r\n",
        "5\r\nhello\r\n0\r\n\n",            // bare LF ends the trailers
    ];
    for input in bad {
        let mut decoder = Decoder::new(limits());
        assert_eq!(decoder.feed(input.as_bytes()), Err(Error::Malformed), "{input:?}");
    }
    let trailers = [
        "0\r\nX\r\n\r\n",                   // no colon
        "0\r\n X: a\r\n\r\n",               // folded onto nothing
        "0\r\nX : a\r\n\r\n",               // blank in the name
        "0\r\nX: a\nY: b\r\n\r\n",          // bare LF
        "0\r\nX: a\u{0}b\r\n\r\n",          // control byte
        "0\r\nX: a\r\n\n",
    ];
    for input in trailers {
        let mut decoder = Decoder::new(limits());
        assert_eq!(decoder.feed(input.as_bytes()), Err(Error::Malformed), "{input:?}");
    }
}

#[test]
fn chunked_sizes_and_lines_past_the_limits_are_refused_before_their_data() {
    let small = Limits { max_body: 10, max_line: 20, max_trailer_bytes: 30, max_trailers: 2 };
    // Exactly the limit is fine, in one chunk or two; one more byte is not,
    // and it is seen from the size, with no data sent.
    assert_eq!(decode(b"a\r\n0123456789\r\n0\r\n\r\n", small).map(|r| r.0.len()), Ok(10));
    assert_eq!(decode(b"5\r\n01234\r\n5\r\n56789\r\n0\r\n\r\n", small).map(|r| r.0.len()), Ok(10));
    let mut decoder = Decoder::new(small);
    assert_eq!(decoder.feed(b"b\r\n"), Err(Error::BodyTooLarge));
    let mut decoder = Decoder::new(small);
    assert_eq!(decoder.feed(b"5\r\n01234\r\n6\r\n"), Err(Error::BodyTooLarge));
    // Overflow of usize (with no body limit in the way) is refused, not wrapped.
    for size in ["ffffffffffffffffffffffffffff", "10000000000000000"] {
        let mut decoder = Decoder::new(Limits { max_body: usize::MAX, max_line: 100, ..small });
        assert_eq!(decoder.feed(format!("{size}\r\n").as_bytes()), Err(Error::BodyTooLarge), "{size}");
    }
    // Leading zeros are no size: the line limit stops a stream of them.
    let mut decoder = Decoder::new(small);
    assert_eq!(decoder.feed("0".repeat(21).as_bytes()), Err(Error::LineTooLong));
    let mut decoder = Decoder::new(small);
    assert_eq!(decoder.feed(format!("1;{}\r\n", "x".repeat(20)).as_bytes()), Err(Error::LineTooLong));
    // A line of exactly the limit is read, with its CRLF, and so is its data.
    let line = format!("1;{}\r\nx\r\n0\r\n\r\n", "x".repeat(16));
    assert_eq!(decode(line.as_bytes(), small).map(|r| r.0), Ok(b"x".to_vec()));
    // Trailers: too many fields, too many bytes, and the line limit is not theirs.
    assert!(decode(b"0\r\nA: 1\r\nB: 2\r\n\r\n", small).is_ok());
    let mut decoder = Decoder::new(small);
    assert_eq!(decoder.feed(b"0\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n"), Err(Error::LineTooLong));
    let mut decoder = Decoder::new(small);
    assert_eq!(decoder.feed(format!("0\r\nA: {}\r\n\r\n", "x".repeat(24)).as_bytes()), Err(Error::LineTooLong));
    assert!(decode(format!("0\r\nA: {}\r\n\r\n", "x".repeat(23)).as_bytes(), small).is_ok());
}

#[test]
fn tiny_chunks_in_long_lines_are_refused_and_tiny_chunks_alone_are_not() {
    let room = Limits::new(1 << 20);
    let long = |n: usize| format!("1;{}\r\nx\r\n", "x".repeat(n));
    let mut decoder = Decoder::new(room);
    let many = long(MAX_CHUNK_LINE - 4).repeat(1000);
    assert_eq!(decoder.feed(many.as_bytes()), Err(Error::LineTooLong));
    assert!(decoder.body().len() <= MAX_EXCESS / (MAX_CHUNK_LINE - 18) + 1, "{}", decoder.body().len());
    // A byte in each chunk is a slow way to send, and a fair one, also with a short extension.
    for chunk in [long(10), "1\r\nx\r\n".to_string()] {
        let body = chunk.repeat(100_000) + "0\r\n\r\n";
        assert_eq!(decode(body.as_bytes(), room).map(|r| r.0.len()), Ok(100_000), "{chunk:?}");
    }
    // One long line before much data is fair too.
    let body = format!("{:x};{}\r\n{}\r\n", 1000, "x".repeat(1000), "y".repeat(1000)).repeat(50) + "0\r\n\r\n";
    assert_eq!(decode(body.as_bytes(), room).map(|r| r.0.len()), Ok(50_000));
}

#[test]
fn streamed_responses_are_chunked_or_until_close_and_never_have_a_length() {
    let pieces = || vec![Ok(b"ab".to_vec()), Ok(Vec::new()), Ok(b"c".to_vec())].into_iter();
    let head = |response: &Response| String::from_utf8(response.to_bytes()).unwrap();
    let streamed = Response::streaming(200, pieces());
    assert!(streamed.is_streamed() && streamed.is_chunked());
    assert_eq!(head(&streamed), "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    assert_eq!(streamed.to_head_bytes(), streamed.to_bytes());
    let old = Response::streaming(200, pieces()).header("X-A", "1").unwrap().until_close();
    assert!(!old.is_chunked());
    assert_eq!(head(&old), "HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\n");
    for status in [204, 101] {
        let none = Response::streaming(status, pieces());
        assert!(!none.has_body());
        assert!(!head(&none).contains("Transfer-Encoding") && !head(&none).contains("Content-Length"), "{status}");
    }
    // A caller may not set the framing itself.
    for name in ["Transfer-Encoding", "transfer-encoding"] {
        assert_eq!(Response::new(200).header(name, "chunked"), Err(BadHeader(name.to_string())));
    }
    // Pieces come out in order, once, and an empty one is no chunk.
    let mut out = Vec::new();
    while let Some(Ok(piece)) = streamed.next_piece() {
        out.extend(chunk(&piece));
    }
    out.extend_from_slice(LAST_CHUNK);
    assert_eq!(out, b"2\r\nab\r\n1\r\nc\r\n0\r\n\r\n");
    assert!(streamed.next_piece().is_none());
    assert!(chunk(&[7; 17]).starts_with(b"11\r\n"));
    // What the writer produces, the decoder reads back.
    assert_eq!(decode(&out, limits()).map(|r| r.0), Ok(b"abc".to_vec()));
    assert!(Response::text(200, "x").next_piece().is_none());
}

#[test]
fn a_streamed_response_of_known_length_has_that_length_and_no_chunks() {
    let pieces = || vec![Ok(b"ab".to_vec()), Ok(b"c".to_vec())].into_iter();
    let head = |response: &Response| String::from_utf8(response.to_bytes()).unwrap();
    let sized = Response::streaming_sized(206, 3, pieces());
    assert!(sized.is_streamed() && !sized.is_chunked() && sized.promised_length() == Some(3));
    let want = "HTTP/1.1 206 Partial Content\r\nContent-Length: 3\r\n\r\n";
    assert_eq!(head(&sized), want);
    // HEAD says the same length; HTTP/1.0 (`until_close`) keeps it and still has no chunks.
    assert_eq!(sized.to_head_bytes(), sized.to_bytes());
    let old = Response::streaming_sized(206, 3, pieces()).until_close();
    assert_eq!((head(&old), old.is_chunked()), (want.to_string(), false));
    // An empty file is a length of 0.
    assert!(head(&Response::streaming_sized(200, 0, std::iter::empty())).contains("Content-Length: 0\r\n"));
    // The caller still cannot set the length itself, and a plain stream has none.
    assert!(Response::streaming_sized(200, 3, pieces()).header("Content-Length", "9").is_err());
    assert_eq!(Response::streaming(200, pieces()).promised_length(), None);
    // The new codes have their phrases.
    for (status, phrase) in [(206, "Partial Content"), (412, "Precondition Failed"), (416, "Range Not Satisfiable"), (429, "Too Many Requests")] {
        assert_eq!(reason(status), phrase);
    }
}

#[test]
fn new_headers_change_the_headers_and_nothing_else() {
    let pieces = || vec![Ok(b"ab".to_vec()), Ok(b"c".to_vec())].into_iter();
    let new = || vec![("B".to_string(), "2".to_string())];
    let text = Response::text(201, "body").header("A", "1").unwrap().with_headers(new()).unwrap();
    assert_eq!(text, Response::text(201, "body").with_headers(Vec::new()).unwrap().header("B", "2").unwrap());
    // Each framing a stream can have stays, for GET and for HEAD: the
    // answer is the one built with the new headers in the first place.
    let framings: [fn(Response) -> Response; 2] = [|r| r, Response::until_close];
    for framing in framings {
        for sized in [false, true] {
            let build = || framing(if sized { Response::streaming_sized(200, 3, pieces()) } else { Response::streaming(200, pieces()) });
            let after = build().header("A", "1").unwrap().with_headers(new()).unwrap();
            let want = build().header("B", "2").unwrap();
            assert_eq!((after.to_bytes(), after.to_head_bytes()), (want.to_bytes(), want.to_head_bytes()));
            assert_eq!((after.is_chunked(), after.promised_length()), (want.is_chunked(), want.promised_length()));
            let got: Vec<Vec<u8>> = std::iter::from_fn(|| after.next_piece()).map(Result::unwrap).collect();
            assert_eq!(got, [b"ab".to_vec(), b"c".to_vec()]);
        }
    }
    let switching = Response::new(101).header("Upgrade", "x").unwrap().switching(|_, _| {});
    assert!(switching.with_headers(new()).unwrap().take_over().is_some());
    // What `header` refuses, this refuses too.
    for name in ["Content-Length", "a b"] {
        let bad = vec![(name.to_string(), "1".to_string())];
        assert_eq!(Response::new(200).with_headers(bad), Err(BadHeader(name.to_string())));
    }
    assert!(Response::new(200).with_headers(vec![("A".to_string(), "1\r\nB: 2".to_string())]).is_err());
}

#[test]
fn a_response_built_again_can_carry_the_takeover_of_another_101() {
    let switching = Response::new(101).switching(|_, _| {});
    let again = Response::new(101).with_takeover_of(&switching);
    assert!(again.is_switching());
    // One takeover, shared: whichever is asked first has it.
    assert!(again.take_over().is_some());
    assert!(switching.take_over().is_none());
    // Only a 101 carries one, and a source without one gives none.
    assert!(!Response::new(200).with_takeover_of(&Response::new(101).switching(|_, _| {})).is_switching());
    assert!(!Response::new(101).with_takeover_of(&Response::new(101)).is_switching());
}
