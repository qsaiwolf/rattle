// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

#[cfg(unix)]
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(unix)]
use std::time::Duration;
use std::time::Instant;
use std::{env, fs, io, process};

use json::Value;

use crate::check::PAUSE;
use crate::lexer::{lex, Kind};
use crate::lookup::{completions, definitions, Found};
use crate::place::{path_of, uri_of, Lines};
use crate::report::{problems, Place};
#[cfg(unix)]
use crate::shadow::Shadow;
use crate::source::Source;
use crate::symbols::{symbols, Symbol};
use crate::uses::{references, rename};
use crate::workspace::Workspace;
use crate::{frame, run, Server};

/// Where the cursor is in a test's text.
const CURSOR: &str = "<|>";

/// A folder that is deleted at the end of its test.
struct Folder(PathBuf);

impl Folder {
    fn new(files: &[(&str, &str)]) -> Folder {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let name = format!("lsp tests {} {}", process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
        fs::create_dir(env::temp_dir().join(&name)).unwrap();
        let folder = Folder(env::temp_dir().join(&name).canonicalize().unwrap());
        for (path, text) in files {
            let path = folder.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        folder
    }

    fn uri(&self, path: &str) -> String {
        uri_of(&self.0.join(path)).unwrap()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Looks up the cursor of the first file.
fn at_cursor<T>(files: &[(&str, &str)], ask: impl FnOnce(&mut Workspace, &Path, usize) -> T) -> T {
    let (path, text) = files[0];
    let cursor = text.find(CURSOR).expect("a cursor");
    let mut files = files.to_vec();
    let text = text.replace(CURSOR, "");
    files[0].1 = &text;
    let folder = Folder::new(&files);
    let mut workspace = Workspace::default();
    workspace.root = folder.0.clone();
    ask(&mut workspace, &folder.0.join(path), cursor)
}

fn found(files: &[(&str, &str)]) -> Vec<Found> {
    at_cursor(files, definitions)
}

/// The line, from 1, of the only thing that the cursor's name means.
fn line_of(text: &str) -> usize {
    let found = found(&[("src/lib.rt", text)]);
    let [one] = found.as_slice() else {
        panic!("one place in {text}: {found:?}");
    };
    text.replace(CURSOR, "")[..one.at.start].matches('\n').count() + 1
}

fn offered(files: &[(&str, &str)]) -> Vec<String> {
    let (offers, cut) = at_cursor(files, completions);
    assert!(!cut);
    offers.into_iter().filter(|o| !o.keyword).map(|o| o.name).collect()
}

#[test]
fn a_message_is_read_back_and_a_bad_header_is_refused() {
    let message = json::decode(r#"{"id":1,"text":"\u00e9"}"#).unwrap();
    let mut bytes = Vec::new();
    frame::write(&mut bytes, &message).unwrap();
    // The length is in bytes, not characters.
    assert_eq!(String::from_utf8_lossy(&bytes), "Content-Length: 20\r\n\r\n{\"id\":1,\"text\":\"é\"}");
    let mut input = io::Cursor::new(bytes);
    let body = frame::read(&mut input).unwrap().unwrap();
    assert_eq!(json::decode(std::str::from_utf8(&body).unwrap()).unwrap(), message);
    assert!(frame::read(&mut input).unwrap().is_none());

    let long = format!("Content-Length: {}\r\n\r\n", frame::MAX_BODY + 1);
    let endless = "a".repeat(10_000);
    for bad in ["\r\n", "Content-Length: x\r\n\r\n", "no colon\r\n\r\n", "Content-Length: 5\r\n\r\nabc", &long, &endless] {
        assert!(frame::read(&mut io::Cursor::new(bad.as_bytes())).is_err(), "{bad:.40}");
    }
    assert_eq!(frame::read(&mut io::Cursor::new(long.as_bytes())).unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(frame::read(&mut io::Cursor::new(&b"Content-Length: 5\r\n\r\nabc"[..])).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn a_body_read_retries_after_an_interrupted_read() {
    struct Interrupting {
        data: Vec<u8>,
        pos: usize,
        interrupted: bool,
    }
    impl io::Read for Interrupting {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted && self.pos > 0 && buf.len() > 1 {
                self.interrupted = true;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR"));
            }
            let left = &self.data[self.pos..];
            let n = left.len().min(buf.len()).min(2);
            buf[..n].copy_from_slice(&left[..n]);
            self.pos += n;
            Ok(n)
        }
    }
    impl io::BufRead for Interrupting {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            Ok(&self.data[self.pos..])
        }
        fn consume(&mut self, amt: usize) {
            self.pos += amt;
        }
    }
    let raw = b"Content-Length: 10\r\n\r\n{\"id\":123}".to_vec();
    let mut input = Interrupting { data: raw, pos: 0, interrupted: false };
    let body = frame::read(&mut input).unwrap().unwrap();
    assert!(input.interrupted);
    assert_eq!(body, br#"{"id":123}"#);
    assert!(frame::read(&mut input).unwrap().is_none());

    let short = b"Content-Length: 10\r\n\r\n{\"id\":1".to_vec();
    let mut truncated = Interrupting { data: short, pos: 0, interrupted: false };
    assert_eq!(frame::read(&mut truncated).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn columns_count_utf_16_units() {
    let text = "a\r\né𝄞z\n";
    let lines = Lines::new(text);
    let z = text.find('z').unwrap();
    assert_eq!(lines.place(text, z), (1, 3));
    assert_eq!(lines.offset(text, 1, 3), z);
    assert_eq!(lines.line(text, 0), "a");
    // Past the end of a line, and of the file.
    assert_eq!(lines.offset(text, 0, 99), 1);
    assert_eq!(lines.offset(text, 99, 0), text.len());
}

#[test]
fn a_uri_and_its_path_give_each_other() {
    let path = Path::new("/a b/ü%.rt");
    assert_eq!(uri_of(path).unwrap(), "file:///a%20b/%C3%BC%25.rt");
    assert_eq!(path_of("file:///a%20b/%C3%BC%25.rt").unwrap(), path);
    assert_eq!(path_of("file://localhost/a/./b/../c").unwrap(), Path::new("/a/c"));
    for bad in ["http://a/b", "file://host/a", "file:///%2", "file:///%+1", "file:///%FF", "untitled:1"] {
        assert_eq!(path_of(bad), None, "{bad}");
    }
}

#[test]
fn no_name_is_read_in_a_string_or_a_comment() {
    let text = r##"a /* b /* c */ d */ "e \" f" r#"g " h"# '\'' 'i' 'j r#k 1.5 b"l" // m
        /// n
        1..o"##;
    let lexed = lex(text);
    let words: Vec<&str> = lexed.tokens.iter().filter(|t| t.kind == Kind::Word).map(|t| &text[t.start..t.end]).collect();
    assert_eq!(words, ["a", "k", "o"]);
    assert_eq!(lexed.docs.iter().map(|(_, line)| line.as_str()).collect::<Vec<_>>(), ["n"]);
    // What does not end reaches the end.
    for open in ["\"a", "/* a", "r#\"a\"", "'\\", "b'", "r#", "é\u{301}"] {
        assert!(lex(open).tokens.iter().all(|t| t.end <= open.len()), "{open}");
    }
}

#[test]
fn a_variable_is_the_closest_one_that_is_live() {
    for (text, line) in [
        ("fn f(x: u8) {\nlet x = <|>x;\n}", 1),
        ("fn f(x: u8) {\nlet x = 1;\n<|>x;\n}", 2),
        ("fn f(x: u8) {\n{ let x = 1; }\nx<|>;\n}", 1),
        ("fn f(x: u8) {\nif let Some(x) = x {\n}\n<|>x;\n}", 1),
        ("fn f(x: u8) {\nif let Some(x) = x {\n<|>x;\n}\n}", 2),
        ("fn f(x: u8) {\nif let Some(x) = x\n&& <|>x > 1 {}\n}", 2),
        ("fn f(x: u8) {\nfor x in <|>x {}\n}", 1),
        ("fn f(x: u8) {\nfor x in y {\n<|>x;\n}\n}", 2),
        ("fn f(x: u8) {\nmatch y {\nA { x } => {}\nB => <|>x,\n}\n}", 1),
        ("fn f(x: u8) {\nmatch y {\nA => { x }\nB => <|>x,\n}\n}", 1),
        ("fn f(x: u8) {\nmatch y {\nB => {}\nA { a: x } if x > 1 => <|>x,\n}\n}", 4),
        ("fn f(x: u8) {\nmatch y {\nA(x)\nif <|>x > 1 => 1,\n}\n}", 3),
        ("fn f(x: u8) {\ng(|x| 1,\n<|>x);\n}", 1),
        ("fn f(x: u8) {\ng(\n|x: B<C, D>| <|>x);\n}", 3),
        // The end of one closure's parameters is not the start of another.
        ("fn f(x: u8) {\ng(|y: B<C>| z,\n<|>x);\n}", 1),
        ("fn f(x: u8) {}\nfn g(\nx: u8) { <|>x }", 3),
        ("fn f() {\nlet (a, Point { x: b, .. }): C =\nd;\n<|>b }", 2),
        // The name itself.
        ("fn f(x: u8) {\nlet <|>x = 1;\n}", 2),
        // The braces of a contract are not the body, and it can name parameters.
        ("fn f(x: u8)\nrequires { a }\nensures* same { b }\n{\n<|>x }", 1),
        ("fn f(x: u8)\nrequires { a }\nghost g: { b } = { <|>x.now }\nspec { c }\n{}", 1),
        ("fn f(x: u8) {\nprove! { let x = 1 in x };\n<|>x }", 1),
        ("fn f(spec: u8) {\nmatch spec {\nx => <|>x }}", 3),
    ] {
        assert_eq!(line_of(text), line, "{text}");
    }
}

#[test]
fn a_type_parameter_is_local_to_its_item() {
    for (text, line) in [
        ("fn id<T>(x: <|>T) -> T { x }", 1),
        ("struct Wrap<T> {\nvalue: <|>T }", 1),
        ("enum Either<L, R> {\nRight(<|>R) }", 1),
        ("type List<T> = Vec<<|>T>;", 1),
        ("trait Read<T> {\nfn read(&self) -> <|>T; }", 1),
        ("impl<T> Wrap<<|>T> {}", 1),
        ("impl<T> Wrap<T> {\nfn f<U>(&self, x: U) -> &<|>T { &self.value } }", 1),
        ("impl<T> Wrap<T> {\nfn f<U>(&self, x: U)\nwhere T: Copy, <|>U: Clone {} }", 2),
        ("impl<T> Wrap<T> {\nfn f<T>(&self) -> <|>T {} }", 2),
        ("fn f<T: Trait>() {\n<|>T::run(); }", 1),
        ("fn f<t>() {\nlet t = 0;\n<|>t; }", 2),
        ("fn f<'a, T: Map<A, B>, const N: usize,\nU: Fn(T) -> T, V>(v: <|>V) {}", 2),
        ("struct B;\nfn f<T: Map<A, B>>(x: <|>B) {}", 1),
        ("struct T;\nfn f<T>(x: crate::<|>T) {}", 1),
        ("struct T;\nfn f<T>() {}\nfn g(x: <|>T) {}", 1),
        ("struct T;\nfn f<\nT>(x: <|>T) -> T { x }", 3),
    ] {
        assert_eq!(line_of(text), line, "{text}");
    }
}

#[test]
fn a_type_parameter_and_a_struct_do_not_share_edits() {
    let text = "pub struct T;\npub fn id<T>(arg: <|>T) -> T { arg }";
    let files = [("lib.rt", text)];
    assert_eq!(used(&files), ["lib.rt:2!", "lib.rt:2", "lib.rt:2"]);
    assert!(renamed(&files, "Other").is_err());
    let item = "pub struct <|>T;\npub fn id<T>(arg: T) -> T { arg }";
    assert_eq!(used(&[("lib.rt", item)]), ["lib.rt:1!"]);
    // The last T is a value, even though the type parameter is in scope.
    let value = "pub struct <|>T;\npub fn make<T>() -> crate::T { T }";
    assert!(renamed(&[("lib.rt", value)], "Other").is_err());
    assert!(renamed(&[("lib.rt", "fn f<t>(<|>t: t) -> t { t }")], "other").is_err());
}

#[test]
fn a_name_of_antt_is_not_taken_for_one_of_the_program() {
    for text in [
        "fn f(x: u8) requires { <|>x-new } {}",
        "fn f(x: u8) requires { specs.<|>x } {}",
        "fn x() {} fn f() requires { <|>x } {}",
        "fn x() {} ghost { from A use <|>x };",
        "fn x() {} macro_rules! m { ($<|>x:expr) => {} }",
    ] {
        assert_eq!(found(&[("src/lib.rt", text)]), [], "{text}");
    }
}

/// The lines, from 1, of each place that the cursor's name has, with `!` at a declaration.
fn used(files: &[(&str, &str)]) -> Vec<String> {
    at_cursor(files, |workspace, path, offset| {
        let line = |workspace: &mut Workspace, path: &Path, at| {
            let source = workspace.source(path).unwrap();
            source.lines.place(&source.text, at).0 + 1
        };
        let uses = references(workspace, path, offset);
        let shown = uses.iter().map(|u| {
            let name = u.path.strip_prefix(&workspace.root).unwrap().display().to_string();
            format!("{name}:{}{}", line(workspace, &u.path, u.at.start), if u.is_declaration { "!" } else { "" })
        });
        shown.collect()
    })
}

#[test]
fn references_are_the_places_that_mean_the_same() {
    let text = "fn f(<|>x: u8)\nensures { x }\n{\nx;\nlet x = x + 1;\nx; }\nfn g(x: u8) { x; }";
    assert_eq!(used(&[("src/lib.rt", text)]), ["src/lib.rt:1!", "src/lib.rt:2", "src/lib.rt:4", "src/lib.rt:5"]);
    let files = [
        ("a/src/lib.rt", "mod part;\nuse part::{\n<|>go, stay};\nfn f() { go(); \"go\"; }\n// go"),
        ("a/src/part.rt", "pub fn go() {}\nfn stay() { go(); }\nmod other { fn f(go: u8) {\ngo; } }"),
        ("b/src/lib.rt", "fn f() {\ngo(); }"),
        ("c/src/lib.rt", "fn go() {\ngo(); }"),
    ];
    let all = ["a/src/lib.rt:3", "a/src/lib.rt:4", "a/src/part.rt:1!", "a/src/part.rt:2", "b/src/lib.rt:2"];
    assert_eq!(used(&files), all);
    // What is not public is looked for in its crate only.
    let mut private = files;
    private[1].1 = "pub(crate) fn go() {}\nfn stay() { go(); }";
    assert_eq!(used(&private), all[..4]);
    let own = "struct P;\nimpl P {\nfn new() -> <|>Self { P }\n}";
    assert_eq!(used(&[("src/lib.rt", own)]), ["src/lib.rt:1!", "src/lib.rt:2", "src/lib.rt:3"]);
}

/// The files after the cursor's name is changed to `new`, or why it is not.
fn renamed(files: &[(&str, &str)], new: &str) -> Result<Vec<String>, String> {
    at_cursor(files, |workspace, path, offset| {
        let edits = rename(workspace, path, offset, Some(new))?;
        let mut texts = Vec::new();
        for (path, _) in files.iter().filter(|(path, _)| !path.ends_with(".antt")) {
            let path = workspace.root.join(path);
            let mut text = workspace.source(&path).unwrap().text.clone();
            for at in edits.iter().filter(|(of, _)| *of == path).flat_map(|(_, places)| places.iter().rev()) {
                text.replace_range(at.clone(), new);
            }
            texts.push(text);
        }
        Ok(texts)
    })
}

#[test]
fn a_rename_changes_each_place_and_no_other() {
    for (old, new) in [
        ("fn f(<|>x: u8) requires { x.now } { x; let x = x; x }", "fn f(n: u8) requires { n.now } { n; let x = n; x }"),
        ("fn f(x: u8) { P { x: <|>x }; a.x; x::y; }", "fn f(n: u8) { P { x: n }; a.x; x::y; }"),
        ("fn f(<|>b: u8) { b == b'b' && b != b'\\''; b }", "fn f(n: u8) { n == b'b' && n != b'\\''; n }"),
        ("struct <|>P; use std::a::{P as Q}; fn f(p: std::a::P) { P; }", "struct n; use std::a::{P as Q}; fn f(p: std::a::P) { n; }"),
        ("struct P; impl P { fn <|>go() { std::a::P::go(); P::go(); } }", "struct P; impl P { fn n() { std::a::P::go(); P::n(); } }"),
        ("mod std { pub fn <|>go() {} } fn f() { std::go(); }", "mod std { pub fn n() {} } fn f() { std::n(); }"),
        ("struct <|>P { x: u8 } impl P { fn f(p: P) -> P { P { x: 1 } } }", "struct n { x: u8 } impl n { fn f(p: n) -> n { n { x: 1 } } }"),
        ("struct P { <|>x: u8 } impl P { fn f(&self, x: u8) { self.x; P { x: x } } }", "struct P { n: u8 } impl P { fn f(&self, x: u8) { self.n; P { n: x } } }"),
        ("enum E { <|>A, B } fn f() { E::A; B; }", "enum E { n, B } fn f() { E::n; B; }"),
        ("struct P; impl P { fn <|>go(&self) { self.go(); P::go(&P); go(); } }", "struct P; impl P { fn n(&self) { self.n(); P::n(&P); go(); } }"),
        ("macro_rules! <|>m { () => {} } fn m() { m!(); m(); }", "macro_rules! n { () => {} } fn m() { n!(); m(); }"),
    ] {
        assert_eq!(renamed(&[("src/lib.rt", old)], "n").as_deref(), Ok([new.to_owned()].as_slice()), "{old}");
    }
    let files = [("src/lib.rt", "mod part; use part::{<|>go}; fn f() { go(); part::go(); }"), ("src/part.rt", "pub fn go() {}")];
    let new = ["mod part; use part::{n}; fn f() { n(); part::n(); }", "pub fn n() {}"];
    assert_eq!(renamed(&files, "n").unwrap(), new);
}

#[test]
fn a_rename_that_is_not_sure_is_refused() {
    for (text, why) in [
        ("fn f(<|>x: u8) { let n = 1; x }", "already used"),
        ("fn <|>f() { let n = 1; }", "already used"),
        ("fn f(<|>x: u8) { P { x } }", "a field's name"),
        ("struct P { <|>x: u8 } fn f(p: P) { let P { x } = p; }", "a field's name"),
        ("struct P { <|>x: u8 } fn f(p: P) { p.x; }", "only the types"),
        ("fn f(<|>x: u8) { p!(\"{x:?}\"); }", "a string"),
        ("const <|>X: u8 = 1; fn f() { p!(\"{X}\"); }", "a string"),
        ("fn f() { match a { A(<|>x) | B(x) => x } }", "a second pattern"),
        ("fn f(<|>x: u8) ensures { (x : Nat) } {}", "of its own"),
        ("fn f(<|>x: u8) ensures { x-new } {}", "a contract"),
        ("fn <|>go() {} fn f() ensures { go } {}", "a contract"),
        ("fn <|>go() {} #[a(go)] fn f() {}", "an attribute"),
        ("trait T { fn <|>go(); }", "a trait"),
        ("impl T for P { fn <|>go() {} }", "a trait"),
        ("impl T for () { fn <|>go() {} }", "a trait"),
        ("struct P; impl P { fn <|>go() {} } m! { a(go) }", "not clear"),
        ("fn <|>tt() {} macro_rules! m { ($a:tt) => {} }", "a macro"),
        ("fn <|>go() {} mod a { fn go() {} } fn f() { go(); }", "may mean something else"),
        ("fn go() {} mod a { fn go() {} } fn f() { <|>go(); }", "2 places"),
        ("struct P; impl P { fn <|>go() {} } type Q = P; fn f() { Q::go(); }", "not clear"),
        ("<|>go();", "not declared"),
        ("<|>fn f() {}", "word of the language"),
        ("use a::go as <|>x;", "not a name of the program"),
    ] {
        let error = renamed(&[("src/lib.rt", text)], "n").expect_err(text);
        assert!(error.contains(why), "{text}: {error}");
    }
    for new in ["", "_", "1a", "a b", "a-b", "fn", "Self"] {
        assert!(renamed(&[("src/lib.rt", "fn <|>f() {}")], new).unwrap_err().contains("can't be a name"), "{new}");
    }

    let go = ("a/src/part.rt", "pub fn <|>go() {}");
    for (path, text, why) in [
        ("a/src/lib.rt", "fn f() {\ngo(); }", "a/src/lib.rt:2 it may mean something else"),
        ("a/src/lib.rt", "fn f() { b::go(); }", "not clear"),
        ("b/src/lib.rt", "fn f() { go(); }", "another crate"),
        ("a/src/part/go.rt", "fn f() { part::go(); let n = 1; }", "already used"),
        ("a/specs/Lib.antt", "a = go-always", "a/specs/Lib.antt:1 a proof or spec has it"),
        ("a/specs/Lib.antt", "a = Go", "a proof or spec has it"),
    ] {
        let lib = ("a/src/lib.rt", "mod part;");
        let error = renamed(&[go, lib, (path, text)], "n").expect_err(text);
        assert!(error.contains(why), "{text}: {error}");
    }
    let proof = |text| renamed(&[("src/lib.rt", "fn f(<|>x: u8) {}"), ("specs/Lib.antt", text)], "n");
    assert!(proof("a = known.x").unwrap_err().contains("a proof or spec"));
    assert_eq!(proof("a = x + go_x").unwrap(), ["fn f(n: u8) {}"]);
    // A file of another crate can't stop it.
    let files = [("a/src/lib.rt", "fn <|>go() {}"), ("b/specs/Lib.antt", "go"), ("b/src/lib.rt", "")];
    assert_eq!(renamed(&files, "n").unwrap()[0], "fn n() {}");
}

#[test]
fn symbols_are_inside_what_declares_them() {
    fn shown(symbols: &[Symbol]) -> String {
        let each = symbols.iter().map(|s| if s.inside.is_empty() { s.name.clone() } else { format!("{}({})", s.name, shown(&s.inside)) });
        each.collect::<Vec<_>>().join(" ")
    }
    let text = "#[a]\npub struct P {\nx: u8,\nghost g: { b },\ny: u8 }\nimpl<T>\n  Go for P {\nfn go() ensures { a } { fn deep() {} } }\n\
                enum E { A { z: u8 }, B }\nmod m { const C: u8 = 1; }\nmod far;\nfn last() {}";
    let source = Source::new(text.to_owned());
    let all = symbols(&source);
    assert_eq!(shown(&all), "P(x y) impl<T> Go for P(go(deep)) E(A(z) B) m(C) far last");
    assert_eq!(&text[all[0].whole.clone()], &text[..text.find("\nimpl").unwrap()]);
    assert!(all[1].inside[0].is_method && !all[1].inside[0].inside[0].is_method);
}

#[test]
fn an_item_is_found_by_how_it_is_named() {
    let text = "struct Point {\nx: Map<u8, u8>,\npub(crate) y: u8,\n}\n\
                impl Point {\nfn new() -> Self { Self::zero() }\nfn zero() {}\n}\n\
                impl<T> Shape<T> for Circle<T> {\nfn new() {}\nfn area(&self) { self.x; }\n}\n\
                enum Side {\n#[a] Left(u8),\nRight { far: u8 },\n}\n\
                macro_rules! point {\n() => {} }\nmod inner {\npub const unsafe fn deep() {}\n}\n";
    for (code, line) in [
        ("Point::<|>new()", 6),
        ("Circle::<|>new()", 10),
        ("<|>Point::new()", 1),
        ("a.<|>y", 3),
        ("a.b().<|>x", 2),
        ("a.<|>area()", 11),
        ("Side::<|>Right", 15),
        ("<|>Left(1)", 14),
        ("Point { <|>x: 1 }", 2),
        ("Side::Right { <|>far: 1 }", 15),
        ("<|>point!()", 17),
        ("inner::<|>deep()", 20),
        ("inner<|>::deep()", 19),
    ] {
        assert_eq!(line_of(&format!("{text}fn main() {{ {code}; }}")), line, "{code}");
    }
    // Nothing here says what these are.
    for code in ["Vec::<|>new()", "Vec::<Point>::<|>new()", "<|>area()", "a.<|>Right", "<|>1", "Point::<|>y", "\"<|>Point\""] {
        let text = format!("{text}fn main() {{ {code}; }}");
        assert_eq!(found(&[("src/lib.rt", &text)]), [], "{code}");
    }
    assert_eq!(line_of(&text.replace("Self::zero", "Self::<|>zero")), 7);
    assert_eq!(line_of(&text.replace("-> Self", "-> <|>Self")), 1);
}

#[test]
fn a_crate_comes_before_the_rest_of_the_workspace() {
    let files = [
        ("a/src/lib.rt", "mod part;\nfn f() { part::<|>go(); }"),
        ("a/src/part.rt", "pub fn go() {}"),
        ("a/src/other.rt", "pub fn go() {}"),
        ("b/src/lib.rt", "pub fn go() {}\npub fn far() {}"),
        ("a/target/x.rs", "pub fn far() {}"),
    ];
    let paths = |text: &'static str| -> Vec<String> {
        let mut files = files;
        files[0].1 = text;
        let found = found(&files);
        found.iter().map(|f| f.path.components().rev().take(3).map(|c| c.as_os_str().to_str().unwrap()).collect::<Vec<_>>().join("<")).collect()
    };
    assert_eq!(paths("fn f() { part::<|>go(); }"), ["part.rt<src<a"]);
    assert_eq!(paths("fn f() { <|>go(); }"), ["other.rt<src<a", "part.rt<src<a"]);
    assert_eq!(paths("fn f() { <|>far(); }"), ["lib.rt<src<b"]);
    // A module is its file.
    assert_eq!(paths("mod <|>part;"), ["part.rt<src<a"]);
    assert_eq!(paths("mod part; fn f() { <|>part::go(); }"), ["part.rt<src<a"]);
    assert_eq!(paths("mod part; fn go() {} fn f() { <|>go(); }"), ["lib.rt<src<a"]);
}

#[test]
fn hover_has_the_declaration_and_its_docs() {
    let text = "/// Not this.\nfn a() {}\n\n/// Adds.\n#[inline]\n/// Twice.\npub fn add(\n    x: u8,\n) -> u8 { <|>add(x) }";
    let found = found(&[("src/lib.rt", text)]);
    assert_eq!(found[0].code, "pub fn add(\n    x: u8,\n) -> u8");
    assert_eq!(found[0].docs, "Adds.\nTwice.");
    // The comma in `<>` does not end the field.
    let field = "struct P {\n    /// Both.\n    x: Map<u8, u8>,\n    y: u8,\n}\nfn f() { p.<|>x; }";
    let found = self::found(&[("src/lib.rt", field)]);
    assert_eq!((found[0].code.as_str(), found[0].docs.as_str()), ("x: Map<u8, u8>", "Both."));
    let nested = "mod m {\n    struct P {\n        x: u8,\n    }\n    fn f() { <|>P; }\n}";
    assert_eq!(self::found(&[("src/lib.rt", nested)])[0].code, "struct P {\n    x: u8,\n}");
}

#[test]
fn completion_offers_what_can_be_named_there() {
    let types = "struct Point { x: u8 }\nimpl Point { fn len(&self) {} }\nstruct Line { y: u8 }\nenum Side { Left }\n";
    let ask = |code: &str| offered(&[("src/lib.rt", &format!("{types}{code}"))]);
    assert_eq!(ask("fn f(p: Point) { let old = 1; <|> }"), ["old", "p", "Point", "Line", "Side", "f"]);
    assert_eq!(ask("fn f(p: Point) { p.<|> }"), ["x", "len", "y"]);
    assert_eq!(ask("fn f(p: Point) { p.l<|> }"), ["x", "len", "y"]);
    assert_eq!(ask("fn f() { Side::<|> }"), ["Left"]);
    assert_eq!(ask("impl Point { fn f(&self) { self.<|> } }"), ["x", "len", "f"]);
    assert_eq!(ask("impl Line { fn f() { Self::<|> } }"), ["f"]);
    assert_eq!(ask("fn f() { Vec::<|> }"), [""; 0]);
    for code in ["// a.<|>", "fn f() { \"a.<|>\" }", "/* <|> */"] {
        assert_eq!(ask(code), [""; 0], "{code}");
    }
}

#[test]
fn any_text_can_be_read() {
    let text = include_str!("source.rs");
    let odd = "fn f( { let x = ; match { => } } impl for { struct A { x: , } enum B { , | |a| } ) ] } let é = 'a mod";
    // Every start of a text, as when it is typed, and every end.
    for text in [&text[..4000], odd, "impl<T: Map<A, B>> Wrap<T> { fn f<'a, U>(&self, x: U) where T: Copy {} }"] {
        for (at, _) in text.char_indices() {
            for part in [&text[..at], &text[at..]] {
                let source = crate::source::Source::new(part.to_owned());
                assert!(source.binds.iter().all(|b| b.live.start <= b.live.end && b.live.end <= part.len()));
                assert!(source.decls.iter().all(|d| part[d.shown.clone()].contains(&d.name)), "{part}");
            }
        }
    }
    let deep = "mod a {".repeat(50_000);
    crate::source::Source::new(deep);
}

const REPORT: &str = "\
error[E0382]: `x` is used after it was moved
  --> src/lib.rt:12:5
   |
12 |     xy
   |     ^^
note: the move is at src/lib.rt:9:1
  |
9 | f(x);
  | ^
note: you may mean `a::x`

warning: unused variable: `y` [unused_variables]
 --> src/a:b.rt:1:2
  |
1 | y
  | ^

error: this needs `--unproved`
found 2 errors";

#[test]
fn a_report_gives_each_problem_with_its_place() {
    let found = problems(REPORT);
    let place = |path: &str, line, column, width| Place { path: path.to_owned(), line, column, width };
    assert_eq!(found.len(), 2);
    assert!(found[0].is_error);
    assert_eq!(found[0].code.as_deref(), Some("E0382"));
    assert_eq!(found[0].message, "`x` is used after it was moved\nyou may mean `a::x`");
    assert_eq!(found[0].place, place("src/lib.rt", 12, 5, 2));
    assert_eq!(found[0].notes, [("the move is".to_owned(), place("src/lib.rt", 9, 1, 1))]);
    assert!(!found[1].is_error);
    assert_eq!(found[1].message, "unused variable: `y` [unused_variables]");
    assert_eq!(found[1].place, place("src/a:b.rt", 1, 2, 1));
    assert_eq!(problems("error: a\n --> src/lib.rt:0:1\n --> x\n"), []);
}

#[cfg(unix)]
#[test]
fn the_copy_has_the_open_text_and_leaves_the_workspace_alone() {
    let folder = Folder::new(&[("src/lib.rt", "old"), ("src/a.rt", "a"), ("specs/Lib.antt", "spec")]);
    let texts = [("src/lib.rt", "new"), ("src/b.rt", "b"), ("gone/c.rt", "c")];
    let texts: HashMap<PathBuf, String> = texts.iter().map(|(p, t)| (folder.0.join(p), (*t).to_owned())).collect();
    let shadow = Shadow::new(&folder.0, &texts).unwrap();
    let root = shadow.root();
    for (path, text) in [("src/lib.rt", "new"), ("src/a.rt", "a"), ("src/b.rt", "b"), ("specs/Lib.antt", "spec")] {
        assert_eq!(fs::read_to_string(root.join(path)).unwrap(), text, "{path}");
    }
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(root.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);

    let original = |path: &Path| shadow.original(&folder.0, path);
    assert_eq!(original(Path::new("./src/lib.rt")), folder.0.join("src/lib.rt"));
    assert_eq!(original(&root.join("src/lib.rt")), folder.0.join("src/lib.rt"));
    assert_eq!(original(Path::new("/lib/core.rt")), Path::new("/lib/core.rt"));

    drop(shadow);
    assert!(!root.parent().unwrap().exists());
    assert_eq!(fs::read_to_string(folder.0.join("src/lib.rt")).unwrap(), "old");
    assert_eq!(fs::read_to_string(folder.0.join("specs/Lib.antt")).unwrap(), "spec");
    assert!(!folder.0.join("src/b.rt").exists());
}

/// An editor that speaks to a server.
struct Editor {
    server: Server,
    folder: Folder,
    now: Instant,
}

impl Editor {
    fn new(check: &[&str], files: &[(&str, &str)]) -> Editor {
        let check = check.iter().map(|w| (*w).to_owned()).collect();
        let mut editor = Editor { server: Server::new(check), folder: Folder::new(files), now: Instant::now() };
        let root = uri_of(&editor.folder.0).unwrap();
        let answer = editor.ask("initialize", &format!(r#"{{"rootUri":"{root}"}}"#));
        assert!(answer.contains(r#""change":1"#), "{answer}");
        editor
    }

    /// The answer to a request, as text.
    fn ask(&mut self, method: &str, params: &str) -> String {
        let message = format!(r#"{{"jsonrpc":"2.0","id":"a","method":"{method}","params":{params}}}"#);
        let answers = self.server.read(message.as_bytes());
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].get("id"), Some(&Value::String("a".to_owned())));
        json::encode(&answers[0])
    }

    fn tell(&mut self, method: &str, path: &str, rest: &str) {
        let uri = self.folder.uri(path);
        let message = format!(r#"{{"jsonrpc":"2.0","method":"{method}","params":{{"textDocument":{{"uri":"{uri}"{rest}}}}}"#);
        assert_eq!(self.server.read(message.as_bytes()), []);
        self.now = Instant::now();
    }

    fn open(&mut self, path: &str, text: &str) {
        let text = json::encode(&Value::String(text.to_owned()));
        self.tell("textDocument/didOpen", path, &format!(r#","text":{text}}}"#));
    }

    #[cfg(unix)]
    fn change(&mut self, path: &str, text: &str) {
        let text = json::encode(&Value::String(text.to_owned()));
        self.tell("textDocument/didChange", path, &format!(r#"}},"contentChanges":[{{"text":"no"}},{{"text":{text}}}]"#));
    }

    /// Starts the check that is due.
    #[cfg(unix)]
    fn start(&mut self) {
        assert_eq!(self.server.tick(self.now), [], "nothing starts before the pause");
        self.now += PAUSE + Duration::from_secs(1);
        self.server.tick(self.now);
    }

    /// What the check that is due led to, as text.
    #[cfg(unix)]
    fn check(&mut self) -> Vec<String> {
        self.now += PAUSE + Duration::from_secs(1);
        let end = Instant::now() + Duration::from_secs(30);
        while Instant::now() < end {
            let messages = self.server.tick(self.now);
            if !messages.is_empty() {
                return messages.iter().map(json::encode).collect();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the check did not end");
    }
}

/// A stand-in for the compiler: each line with `bad` is an error, and it fails then.
#[cfg(unix)]
const COMPILER: [&str; 3] = [
    "sh",
    "-c",
    "awk '/bad/ { print \"error[E0382]: \" $0 \"\\n --> src/lib.rt:\" NR \":2\\n\" }' src/lib.rt > '{out}'
     cat '{out}'
     ! grep -q error '{out}'",
];

#[cfg(unix)]
#[test]
fn errors_come_from_the_text_in_the_editor_and_go_with_it() {
    let mut editor = Editor::new(&COMPILER, &[("src/lib.rt", "fine")]);
    let uri = editor.folder.uri("src/lib.rt");
    editor.open("src/lib.rt", "fine\n𝄞bad");
    let messages = editor.check();
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains(&format!(r#""uri":"{uri}""#)), "{}", messages[0]);
    assert!(messages[0].contains(r#""message":"𝄞bad","code":"E0382""#), "{}", messages[0]);
    // Column 2 of characters is after a character of two units.
    let range = r#""range":{"start":{"line":1,"character":2},"end":{"line":1,"character":3}}"#;
    assert!(messages[0].contains(range), "{}", messages[0]);

    editor.change("src/lib.rt", "fine");
    let messages = editor.check();
    assert!(messages[0].contains(r#""diagnostics":[]"#), "{messages:?}");
    assert_eq!(fs::read_to_string(editor.folder.0.join("src/lib.rt")).unwrap(), "fine");
}

#[cfg(unix)]
#[test]
fn a_change_stops_the_check_of_the_old_text() {
    let check = ["sh", "-c", "grep -q slow src/lib.rt && sleep 30; echo \"error: $(cat src/lib.rt)\"; echo ' --> src/lib.rt:1:1'; exit 1"];
    let mut editor = Editor::new(&check, &[("src/lib.rt", "")]);
    editor.open("src/lib.rt", "slow");
    editor.start();
    let begin = Instant::now();
    editor.change("src/lib.rt", "quick");
    let messages = editor.check();
    assert!(messages[0].contains(r#""message":"quick""#), "{messages:?}");
    assert!(begin.elapsed() < Duration::from_secs(20));
}

#[cfg(unix)]
#[test]
fn a_check_that_can_not_run_says_so() {
    let mut editor = Editor::new(&["/no/such/program"], &[("src/lib.rt", "")]);
    editor.open("src/lib.rt", "");
    let messages = editor.check();
    assert!(messages[0].contains("window/showMessage") && messages[0].contains("could not run"), "{messages:?}");

    // A failure with no place is passed on, and is not taken for a crate without errors.
    let mut editor = Editor::new(&["sh", "-c", "echo 'error: no such crate: core'; exit 1"], &[("src/lib.rt", "")]);
    editor.open("src/lib.rt", "");
    let messages = editor.check();
    assert!(messages[0].contains("window/logMessage") && messages[0].contains("no such crate: core"), "{messages:?}");
}

#[test]
fn hover_uses_the_first_supported_format() {
    let text = "struct A {\n    /// First.\n    x: u8,\n}\nstruct B { x: u16 }\nfn f(p: A) { p.x; }";
    let plain = ("plaintext", "x: u8\n\nFirst.\n\nx: u16");
    let markdown = ("markdown", "```rust\nx: u8\n```\n\nFirst.\n\n---\n\n```rust\nx: u16\n```");
    for (formats, (kind, value)) in [
        (r#"["plaintext"]"#, plain),
        (r#"["plaintext","markdown"]"#, plain),
        (r#"["markdown","plaintext"]"#, markdown),
        (r#"["other","plaintext"]"#, plain),
        (r#"["other"]"#, markdown),
        ("[]", markdown),
    ] {
        let mut editor = Editor { server: Server::new(Vec::new()), folder: Folder::new(&[]), now: Instant::now() };
        let can = format!(r#"{{"textDocument":{{"hover":{{"contentFormat":{formats}}}}}}}"#);
        let root = uri_of(&editor.folder.0).unwrap();
        editor.ask("initialize", &format!(r#"{{"rootUri":"{root}","capabilities":{can}}}"#));
        editor.open("lib.rt", text);
        let uri = editor.folder.uri("lib.rt");
        let place = format!(r#"{{"textDocument":{{"uri":"{uri}"}},"position":{{"line":5,"character":15}}}}"#);
        let answer = json::decode(&editor.ask("textDocument/hover", &place)).unwrap();
        let contents = answer.get("result").unwrap().get("contents").unwrap();
        assert_eq!(contents.get("kind").and_then(Value::as_str), Some(kind), "{formats}");
        assert_eq!(contents.get("value").and_then(Value::as_str), Some(value), "{formats}");
    }
}

#[test]
fn a_session_answers_each_request() {
    let mut editor = Editor::new(&[], &[("src/lib.rt", "")]);
    let uri = editor.folder.uri("src/lib.rt");
    let text = "/// Doc.\nfn go() {}\nfn f() { go(); }";
    editor.open("src/lib.rt", text);
    // With no check command, nothing is run.
    assert!(editor.server.tick(editor.now + PAUSE * 2).is_empty());
    let place = format!(r#"{{"textDocument":{{"uri":"{uri}"}},"position":{{"line":2,"character":10}}}}"#);
    let range = r#""range":{"start":{"line":1,"character":3},"end":{"line":1,"character":5}}"#;
    let answer = editor.ask("textDocument/definition", &place);
    assert!(answer.contains(&format!(r#""result":[{{"uri":"{uri}",{range}}}]"#)), "{answer}");
    let answer = editor.ask("textDocument/hover", &place);
    assert!(answer.contains("```rust\\nfn go()\\n```\\n\\nDoc."), "{answer}");
    let answer = editor.ask("textDocument/completion", &place);
    assert!(answer.contains(r#"{"label":"go","kind":3,"sortText":"1go","detail":"fn go()"}"#), "{answer}");

    assert!(editor.ask("textDocument/hover", "{}").contains(r#""result":null"#));
    let asked = |more: &str| format!("{},{more}}}", place.strip_suffix('}').unwrap());
    let used = r#""range":{"start":{"line":2,"character":9},"end":{"line":2,"character":11}}"#;
    let answer = editor.ask("textDocument/references", &place);
    assert!(answer.contains(range) && answer.contains(used), "{answer}");
    let answer = editor.ask("textDocument/references", &asked(r#""context":{"includeDeclaration":false}"#));
    assert!(!answer.contains(range) && answer.contains(used), "{answer}");
    let answer = editor.ask("textDocument/prepareRename", &place);
    assert!(answer.contains(&used.replace("\"range\"", "\"result\"")), "{answer}");
    let answer = editor.ask("textDocument/rename", &asked(r#""newName":"r#run""#));
    let edits = format!(r#""result":{{"changes":{{"{uri}":[{{{range},"newText":"run"}},{{{used},"newText":"run"}}]}}}}"#);
    assert!(answer.contains(&edits), "{answer}");
    for more in [r#""newName":"f""#, r#""newName":1"#] {
        let answer = editor.ask("textDocument/rename", &asked(more));
        assert!(answer.contains("-32803"), "{answer}");
    }
    // This editor has not said that it knows trees.
    let answer = editor.ask("textDocument/documentSymbol", &place);
    let whole = r#""range":{"start":{"line":1,"character":0},"end":{"line":1,"character":10}}"#;
    assert!(answer.contains(&format!(r#"{{"name":"go","kind":12,"location":{{"uri":"{uri}",{whole}}}}}"#)), "{answer}");
    let tree = r#"{"capabilities":{"textDocument":{"documentSymbol":{"hierarchicalDocumentSymbolSupport":true}}}}"#;
    let mut other = Editor { server: Server::new(Vec::new()), folder: Folder::new(&[]), now: Instant::now() };
    other.ask("initialize", tree);
    other.open("a.rt", text);
    let answer = other.ask("textDocument/documentSymbol", &format!(r#"{{"textDocument":{{"uri":"{}"}}}}"#, other.folder.uri("a.rt")));
    let selection = range.replace("\"range\"", "\"selectionRange\"");
    assert!(answer.contains(&format!(r#"{{"name":"go","kind":12,{whole},{selection},"children":[]}}"#)), "{answer}");

    assert!(editor.ask("textDocument/foldingRange", "{}").contains("-32601"));
    let answer = json::encode(&editor.server.read(b"{")[0]);
    assert!(answer.contains("-32700") && answer.contains(r#""id":null"#), "{answer}");
    assert!(editor.ask("shutdown", "null").contains(r#""result":null"#));
    assert!(editor.ask("textDocument/hover", &place).contains("-32600"));
}

#[cfg(unix)]
#[test]
fn a_copy_never_writes_to_the_workspace() {
    let folder = Folder::new(&[("src/lib.rt", "old")]);
    // The second is the same file where the disk takes capitals and small letters
    // for the same.
    for name in ["src/lib.rt", "src/LIB.rt"] {
        let texts = HashMap::from([(folder.0.join(name), "new".to_owned())]);
        let shadow = Shadow::new(&folder.0, &texts).unwrap();
        assert_eq!(fs::read_to_string(shadow.root().join(name)).unwrap(), "new");
        assert_eq!(fs::read_to_string(folder.0.join("src/lib.rt")).unwrap(), "old");
        // Many at once each get a folder of their own.
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| (0..50).for_each(|_| drop(Shadow::new(&folder.0, &texts).unwrap())));
            }
        });
    }
}

#[cfg(unix)]
#[test]
fn nothing_outside_the_workspace_is_read_for_a_request() {
    use std::os::unix::fs::symlink;
    let other = Folder::new(&[("a.rt", "fn go() {}"), ("b/c.rt", "fn stay() {}")]);
    let mut editor = Editor::new(&[], &[("src/lib.rt", "fn go() {}")]);
    symlink(&other.0, editor.folder.0.join("linked")).unwrap();
    symlink(other.0.join("a.rt"), editor.folder.0.join("src/a.rt")).unwrap();
    let inside = editor.folder.uri("src/lib.rt");
    let out = [other.uri("a.rt"), editor.folder.uri("linked/a.rt"), editor.folder.uri("src/a.rt"), format!("{inside}/../../../{}", other.0.join("a.rt").display())];
    let ask = |editor: &mut Editor, method: &str, uri: &str| {
        editor.ask(&format!("textDocument/{method}"), &format!(r#"{{"textDocument":{{"uri":"{uri}"}},"position":{{"line":0,"character":3}}}}"#))
    };
    for method in ["hover", "definition", "references", "completion", "documentSymbol"] {
        assert!(!ask(&mut editor, method, &inside).contains(r#""result":null"#), "{method}");
        for uri in &out {
            assert!(ask(&mut editor, method, uri).contains(r#""result":null"#), "{method} {uri}");
        }
    }
    // The editor has given the text of an open one, but not of what is beside it.
    let text = "fn go() { stay(); }";
    let open = format!(r#"{{"method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","text":"{text}"}}}}}}"#, out[0]);
    editor.server.read(open.as_bytes());
    assert!(ask(&mut editor, "hover", &out[0]).contains("fn go()"));
    let of_stay = format!(r#"{{"textDocument":{{"uri":"{}"}},"position":{{"line":0,"character":12}}}}"#, out[0]);
    assert!(editor.ask("textDocument/definition", &of_stay).contains(r#""result":null"#));
}

/// Asks for a rename to `new` of the name at the start of a line's column.
fn ask_rename(editor: &mut Editor, uri: &str, character: usize) -> String {
    let place = format!(r#"{{"textDocument":{{"uri":"{uri}"}},"position":{{"line":0,"character":{character}}},"newName":"new"}}"#);
    let first = editor.ask("textDocument/prepareRename", &place);
    let answer = editor.ask("textDocument/rename", &place);
    // The editor hears of a refusal before the user has typed a name.
    assert_eq!(first.contains("-32803"), answer.contains("-32803"), "{first} {answer}");
    answer
}

#[cfg(unix)]
#[test]
fn a_rename_stays_in_the_workspace_and_off_unsaved_text() {
    use std::os::unix::fs::symlink;
    let refused = |answer: String, why: &str| assert!(answer.contains("-32803") && answer.contains(why), "{answer}");
    // An open file outside, whose folder has another one with the name.
    let other = Folder::new(&[("lib.rt", "fn go() {}"), ("b.rt", "fn f() { crate::go(); }")]);
    let mut editor = Editor::new(&[], &[("src/lib.rt", "")]);
    let open = |editor: &mut Editor, uri: &str, text: &str| {
        let open = format!(r#"{{"method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{uri}","text":"{text}"}}}}}}"#);
        editor.server.read(open.as_bytes());
    };
    open(&mut editor, &other.uri("lib.rt"), "fn go() {}");
    refused(ask_rename(&mut editor, &other.uri("lib.rt"), 3), "not a file of the workspace");
    // A variable too, which is only ever in one file.
    open(&mut editor, &other.uri("lib.rt"), "fn go(x: u8) {}");
    refused(ask_rename(&mut editor, &other.uri("lib.rt"), 6), "not a file of the workspace");

    // The same through a link in the workspace.
    symlink(&other.0, editor.folder.0.join("linked")).unwrap();
    let linked = editor.folder.uri("linked/lib.rt");
    open(&mut editor, &linked, "fn go() {}");
    refused(ask_rename(&mut editor, &linked, 3), "not a file of the workspace");

    // An open file that the editor reached by a link, here one in a hidden folder,
    // which is not searched: its text is not the disk's.
    let mut editor = Editor::new(&[], &[("src/lib.rt", "pub fn go() {}"), ("src/a.rt", "")]);
    symlink(editor.folder.0.join("src"), editor.folder.0.join(".other")).unwrap();
    editor.open(".other/a.rt", "fn f() { crate::go(); }");
    let lib = editor.folder.uri("src/lib.rt");
    refused(ask_rename(&mut editor, &lib, 7), ".other/a.rt");
    // Also when the unsaved text no longer has the name.
    editor.open(".other/a.rt", "");
    fs::write(editor.folder.0.join("src/a.rt"), "fn f() { crate::go(); }").unwrap();
    refused(ask_rename(&mut editor, &lib, 7), ".other/a.rt");
    editor.tell("textDocument/didClose", ".other/a.rt", "}");
    fs::remove_file(editor.folder.0.join(".other")).unwrap();
    assert!(ask_rename(&mut editor, &lib, 7).contains(&editor.folder.uri("src/a.rt")));
    // Where the disk takes capitals and small letters for the same.
    if editor.folder.0.join("SRC").exists() {
        editor.open("SRC/a.rt", "");
        refused(ask_rename(&mut editor, &lib, 7), "SRC/a.rt");
    }
}

#[cfg(unix)]
#[test]
fn a_rename_is_refused_if_a_file_could_not_be_looked_at() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let other = Folder::new(&[("go.rt", "fn f() { go(); }"), ("no.rt", "fn f() {}"), ("go.antt", "a = go")]);
    let mut editor = Editor::new(&[], &[("src/lib.rt", "pub fn go() {}"), ("specs/Lib.antt", ""), ("src/deep/a.rt", "")]);
    let (root, lib) = (editor.folder.0.clone(), editor.folder.uri("src/lib.rt"));
    let mut check = |why: Option<&str>| {
        let answer = ask_rename(&mut editor, &lib, 7);
        match why {
            Some(why) => assert!(answer.contains("-32803") && answer.contains(why), "{why}: {answer}"),
            None => assert!(answer.contains(r#""newText":"new""#), "{answer}"),
        }
    };
    check(None);
    fs::write(root.join("src/b.rt"), b"// \xff\nfn f() { go(); }").unwrap();
    check(Some("src/b.rt"));
    // Without the name in it, it does not matter.
    fs::write(root.join("src/b.rt"), b"// \xff").unwrap();
    check(None);
    fs::File::create(root.join("src/b.rt")).unwrap().set_len((8 << 20) + 1).unwrap();
    check(Some("src/b.rt"));
    fs::remove_file(root.join("src/b.rt")).unwrap();

    symlink(other.0.join("no.rt"), root.join("src/b.rt")).unwrap();
    check(None);
    symlink(other.0.join("go.rt"), root.join("src/c.rt")).unwrap();
    check(Some("src/c.rt"));
    fs::remove_file(root.join("src/c.rt")).unwrap();
    symlink(other.0.join("go.antt"), root.join("specs/C.antt")).unwrap();
    check(Some("specs/C.antt"));
    fs::remove_file(root.join("specs/C.antt")).unwrap();
    symlink(&other.0, root.join("src/more")).unwrap();
    check(Some("src/more/go"));
    fs::remove_file(root.join("src/more")).unwrap();
    // A link that leads around, and one that leads nowhere.
    symlink(&root, root.join("src/around")).unwrap();
    symlink(root.join("gone.rt"), root.join("src/gone.rt")).unwrap();
    check(Some("src/around"));
    fs::remove_file(root.join("src/around")).unwrap();
    check(None);

    let deep = root.join("src/deep");
    fs::set_permissions(&deep, fs::Permissions::from_mode(0)).unwrap();
    // The superuser can read it all the same.
    let is_closed = fs::read_dir(&deep).is_err();
    if is_closed {
        check(Some("src/deep"));
    }
    fs::set_permissions(&deep, fs::Permissions::from_mode(0o700)).unwrap();
    check(None);
}

#[test]
fn a_rename_goes_by_the_unsaved_text_of_a_proof() {
    let mut editor = Editor::new(&[], &[("src/lib.rt", "fn go() {}"), ("specs/Lib.antt", "a = go")]);
    let lib = editor.folder.uri("src/lib.rt");
    assert!(ask_rename(&mut editor, &lib, 3).contains("a proof or spec has it"));
    editor.open("specs/Lib.antt", "a = b");
    assert!(ask_rename(&mut editor, &lib, 3).contains(r#""newText":"new""#));
    fs::write(editor.folder.0.join("specs/Lib.antt"), "a = b").unwrap();
    editor.open("specs/Lib.antt", "a = b\nb = go");
    assert!(ask_rename(&mut editor, &lib, 3).contains("specs/Lib.antt:2 a proof or spec has it"));
}

#[test]
fn a_rename_says_which_text_it_is_for() {
    let files = [("src/lib.rt", "pub fn go() {}"), ("src/a.rt", "fn f() { crate::go(); }"), ("src/b.rt", "fn f() { crate::go(); }")];
    let mut editor = Editor { server: Server::new(Vec::new()), folder: Folder::new(&files), now: Instant::now() };
    let root = uri_of(&editor.folder.0).unwrap();
    let can = r#"{"workspace":{"workspaceEdit":{"documentChanges":true}}}"#;
    editor.ask("initialize", &format!(r#"{{"rootUri":"{root}","capabilities":{can}}}"#));
    editor.tell("textDocument/didOpen", "src/lib.rt", r#","version":3,"text":"pub fn go() {}"}"#);
    // An editor that gives no version gets none back.
    editor.open("src/a.rt", "fn f() { crate::go(); }");
    let of = |editor: &Editor, path: &str, version: &str| format!(r#"{{"textDocument":{{"uri":"{}","version":{version}}},"edits":[{{"#, editor.folder.uri(path));
    let lib = editor.folder.uri("src/lib.rt");
    let answer = ask_rename(&mut editor, &lib, 7);
    for (path, version) in [("src/lib.rt", "3"), ("src/a.rt", "null"), ("src/b.rt", "null")] {
        assert!(answer.contains(&of(&editor, path, version)), "{path}: {answer}");
    }
    assert!(answer.contains(r#""result":{"documentChanges":[{"#) && !answer.contains(r#""changes""#), "{answer}");
    editor.tell("textDocument/didChange", "src/lib.rt", r#","version":4},"contentChanges":[{"text":"pub fn go() { }"}]"#);
    assert!(ask_rename(&mut editor, &lib, 7).contains(&of(&editor, "src/lib.rt", "4")));
}

/// Runs editor/tests.js in a folder.
#[cfg(unix)]
fn node(folder: &Path, words: &[&str]) {
    // This file is lsp/src/tests.rs; the extension is in lsp/editor.
    let script = Path::new(file!()).ancestors().nth(2).unwrap().join("editor/tests.js").canonicalize().unwrap();
    let mut node = process::Command::new("node");
    let out = node.arg(script).args(words).current_dir(folder).output().expect("node runs (the stack tests need Node.js)");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[cfg(unix)]
#[test]
fn the_editor_extension_shows_what_the_server_says() {
    let folder = Folder::new(&[("src/lib.rt", "")]);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    // The extension starts a script that passes its input and output on to here.
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            let input = io::BufReader::new(stream.try_clone().unwrap());
            let server = Server::new(COMPILER.iter().map(|w| (*w).to_owned()).collect());
            sender.send(run(input, stream, server).unwrap()).unwrap();
        }
    });
    node(&folder.0, &["session", &port]);
    // It started two servers, and each was shut down as the protocol asks.
    for _ in 0..2 {
        assert_eq!(receiver.recv_timeout(Duration::from_secs(10)), Ok(true));
    }
    assert!(receiver.try_recv().is_err());
}

#[cfg(unix)]
#[test]
fn the_editor_grammar_knows_the_words_of_the_language() {
    let words: Vec<&str> = ["grammar"].into_iter().chain(crate::source::KEYWORDS).collect();
    node(Path::new("."), &words);
}

#[test]
fn the_server_ends_as_the_editor_asks() {
    let message = |text: &str| format!("Content-Length: {}\r\n\r\n{text}", text.len());
    let early = message(r#"{"id":1,"method":"textDocument/hover"}"#);
    let start = message(r#"{"id":2,"method":"initialize","params":{}}"#);
    let shutdown = message(r#"{"id":3,"method":"shutdown"}"#);
    let exit = message(r#"{"method":"exit"}"#);
    for (input, was_shut_down, answers) in [
        (format!("{early}{start}{shutdown}{exit}{start}"), true, 3),
        (format!("{start}{exit}"), false, 1),
        (start.clone(), false, 1),
    ] {
        let mut output = Vec::new();
        let ended = run(io::Cursor::new(input.into_bytes()), &mut output, Server::new(Vec::new())).unwrap();
        assert_eq!(ended, was_shut_down);
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("Content-Length").count(), answers, "{output}");
        assert_eq!(output.contains("-32002"), answers == 3);
    }
}
