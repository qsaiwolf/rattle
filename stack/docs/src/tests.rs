// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::PathBuf;

use crate::links::{Links, Place};
use crate::page;
use crate::run;
use crate::search;
use crate::source::{self, Item, Module};

fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("docs-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn names(items: &[Item]) -> Vec<String> {
    items.iter().map(|i| format!("{} {}", i.kind, i.name)).collect()
}

const SAMPLE: &str = r#"//! The crate.
//!
//! Second paragraph.

use std::fmt;

/// Adds.
///
/// Two lines.
#[inline]

pub fn add(a: u8, b: u8) -> u8 {
    /// Not an item: inside a function.
    pub fn inner() {}
    a + b
}

/// A long one.
pub fn long<T>(
    first: [u8; 2],
    second: T,
) -> T
where
    T: Copy,
{
    second
}

//// A plain comment, not a doc.
pub(crate) fn hidden() {}
fn private() {}

/// The limit.
//// Not part of it.
pub const LIMIT: [u8; 2] = [1, 2];

/// A point.
pub struct Point {
    pub x: u8,
}

impl Point {
    /// Makes one.
    pub fn new() -> Self { Point { x: 0 } }
    fn helper() {}
}

impl fmt::Display for Point {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { Ok(()) }
}

pub mod child;
mod secret;
"#;

#[test]
fn public_items_are_listed_with_their_docs_and_declarations() {
    let module = source::parse(SAMPLE);
    assert_eq!(module.doc, "The crate.\n\nSecond paragraph.");
    assert_eq!(module.mods, ["child"]);
    assert_eq!(names(&module.items), ["fn add", "fn long", "const LIMIT", "struct Point", "fn Point::new", "mod child"]);
    let add = &module.items[0];
    assert_eq!(add.doc, "Adds.\n\nTwo lines.");
    assert_eq!(add.signature, "pub fn add(a: u8, b: u8) -> u8");
    assert_eq!(module.items[1].signature, "pub fn long<T>(\n    first: [u8; 2],\n    second: T,\n) -> T\nwhere\n    T: Copy,");
    assert_eq!(module.items[2].doc, "The limit.");
    assert_eq!(module.items[2].signature, "pub const LIMIT: [u8; 2]");
    assert_eq!(module.items[3].signature, "pub struct Point");
    assert_eq!(module.items[4].doc, "Makes one.");
    assert_eq!(module.items[4].signature, "pub fn new() -> Self");
    assert_eq!(module.items[5].doc, "");
}

#[test]
fn braces_in_comments_strings_and_chars_are_not_code() {
    let text = r##"pub fn tricky() {
    let a = "}{ \" }";
    let b = '}';
    let c = '\'';
    let d = r#"} " }"#;
    let e = br"}\";
    /* } /* } */ } */
    // }
    let f: &'static str = "x";
    pub fn nested() {}
}

pub fn after() {}

pub fn multi() {
    let s = "line one }
line two }";
    pub fn still_inside() {}
}

pub fn last() {}
"##;
    let module = source::parse(text);
    assert_eq!(names(&module.items), ["fn tricky", "fn after", "fn multi", "fn last"]);
}

#[test]
fn every_word_from_the_source_is_escaped() {
    let doc = "Uses `Vec<u8>` & <b>bold</b>.\n\n- one `a`\n  more\n- two\n\n```\nlet x = \"<script>\";\n```\nA ` lone tick.";
    let html = page::doc_html(doc, &Place { links: &Links::default(), module: &[], owner: None });
    assert_eq!(
        html,
        "<p>Uses <code>Vec&lt;u8&gt;</code> &amp; &lt;b&gt;bold&lt;/b&gt;.</p>\n<ul>\n<li>one <code>a</code> more</li>\n<li>two</li>\n</ul>\n\
<pre><code>let x = &quot;&lt;script&gt;&quot;;</code></pre>\n<p>A ` lone tick.</p>\n"
    );
    let module = source::parse("/// <img onerror=x>\npub fn f<T: Into<u8>>(x: T) {}\n");
    let text = page::render("k", &[], &module, &Links::default());
    assert!(text.contains("&lt;img onerror=x&gt;") && text.contains("pub fn f&lt;T: Into&lt;u8&gt;&gt;(x: T)"), "{text}");
    assert!(!text.contains("<img") && !text.contains("<T"), "{text}");
}

#[test]
fn each_public_module_gets_a_page_linked_from_its_parent() {
    let dir = folder("crate").join("my-crate");
    fs::create_dir_all(dir.join("src/a")).unwrap();
    fs::write(dir.join("src/lib.rs"), "//! Root.\npub mod a;\nmod hidden;\npub mod inline {\n    pub fn g() {}\n}\n").unwrap();
    fs::write(dir.join("src/a.rs"), "//! A.\npub mod b;\n/// F.\npub fn f() {}\n").unwrap();
    fs::write(dir.join("src/a/b.rs"), "//! B.\n").unwrap();
    let out = dir.join("doc");
    let pages = run::generate(&dir, &out).unwrap();
    assert_eq!(pages, ["index.html", "my_crate.a.html", "my_crate.a.b.html", "search-index.js", "search.js"]);
    let mut written: Vec<String> = fs::read_dir(&out).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    written.sort();
    assert_eq!(written, ["index.html", "my_crate.a.b.html", "my_crate.a.html", "search-index.js", "search.js"]);
    let index = fs::read_to_string(out.join("index.html")).unwrap();
    assert!(index.contains("<a href=\"my_crate.a.html\">a</a>") && !index.contains("hidden"), "{index}");
    let a = fs::read_to_string(out.join("my_crate.a.html")).unwrap();
    assert!(a.contains("<a href=\"my_crate.a.b.html\">b</a>") && a.contains("<section id=\"fn.f\">") && a.contains("<p>F.</p>"), "{a}");
    assert!(fs::read_to_string(out.join("my_crate.a.b.html")).unwrap().contains("<p>B.</p>"));
}

#[test]
fn a_missing_module_file_stops_the_run_before_any_page() {
    let dir = folder("broken").join("k");
    fs::create_dir_all(dir.join("src/both")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub mod gone;\n").unwrap();
    let out = dir.join("doc");
    let error = run::generate(&dir, &out).unwrap_err();
    assert!(error.contains("module gone"), "{error}");
    assert!(!out.exists());
    fs::write(dir.join("src/lib.rs"), "pub mod both;\n").unwrap();
    fs::write(dir.join("src/both.rs"), "").unwrap();
    fs::write(dir.join("src/both/mod.rs"), "").unwrap();
    assert!(run::generate(&dir, &out).unwrap_err().contains("both"));
    assert!(!out.exists());
    fs::remove_file(dir.join("src/both.rs")).unwrap();
    assert!(run::generate(&dir, &dir.join("src/doc")).unwrap_err().contains("inside the crate's src"));
    assert!(!dir.join("src/doc").exists());
    assert_eq!(run::generate(&dir, &out).unwrap(), ["index.html", "k.both.html", "search-index.js", "search.js"]);
}

#[cfg(unix)]
#[test]
fn a_symlinked_output_path_into_src_is_refused() {
    let dir = folder("symlink-out").join("k");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let link = dir.join("link-to-src");
    std::os::unix::fs::symlink(dir.join("src"), &link).unwrap();
    let out = link.join("doc");
    let error = run::generate(&dir, &out).unwrap_err();
    assert!(error.contains("inside the crate's src"), "{error}");
    assert!(!dir.join("src/doc").exists());
}

fn path(text: &str) -> Vec<String> {
    text.split("::").filter(|w| !w.is_empty()).map(|w| w.to_string()).collect()
}

/// A crate with `a` and `a::b`, and two items named `twin`.
fn modules() -> Vec<(Vec<String>, Module)> {
    let root = "//! Root.\npub mod a;\npub struct Top {}\nimpl Top {\n    /// Makes \"one\".\n    pub fn new() -> Self { Top {} }\n}\n";
    let a = "//! A.\npub mod b;\npub fn twin() {}\npub mod twin {}\npub struct Top {}\n#[cfg(unix)]\npub fn both() {}\n#[cfg(windows)]\npub fn both() {}\npub fn deeper() {}\n";
    let b = "//! B.\n/// First\n/// line. </script>\n///\n/// Second.\npub const DEEP: u8 = 1;\n";
    [("", root), ("a", a), ("a::b", b)].into_iter().map(|(at, text)| (path(at), source::parse(text))).collect()
}

#[test]
fn a_path_is_read_from_the_module_of_its_comment() {
    let links = Links::new("k", &modules());
    let href = |module: &str, owner: Option<&str>, text: &str| -> String {
        let module = path(module);
        let place = Place { links: &links, module: &module, owner };
        place.href(text).unwrap_or("none").to_string()
    };
    for (module, text, want) in [
        ("", "Top", "index.html#struct.Top"),
        ("a", "Top", "k.a.html#struct.Top"),
        ("a", "super::Top", "index.html#struct.Top"),
        ("a::b", "super::super::Top::new", "index.html#fn.Top.new"),
        ("a::b", "crate::Top::new()", "index.html#fn.Top.new"),
        ("a::b", "self::DEEP", "k.a.b.html#const.DEEP"),
        ("", "a::b", "k.a.b.html"),
        ("a", "b::DEEP", "k.a.b.html#const.DEEP"),
        ("a", "crate", "index.html"),
        ("a::b", "super", "k.a.html"),
        ("a", "both", "k.a.html#fn.both"),
        // Two items: only a word for the kind chooses one.
        ("a", "twin", "none"),
        ("a", "twin()", "k.a.html#fn.twin"),
        ("a", "mod@twin", "k.a.html#mod.twin"),
        ("a", "fn@twin", "k.a.html#fn.twin"),
        ("a", "struct@twin", "none"),
        ("a", "odd@twin", "none"),
        // Nothing of that name from there, or no path at all.
        ("", "DEEP", "none"),
        ("a::b", "Top", "none"),
        ("", "super::Top", "none"),
        ("", "Self::new", "none"),
        ("", "a::", "none"),
        ("", "", "none"),
        ("", "0", "none"),
        ("", "Top Top", "none"),
    ] {
        assert_eq!(href(module, None, text), want, "{text} from {module:?}");
    }
    assert_eq!(href("", Some("Top"), "Self::new"), "index.html#fn.Top.new");
    assert_eq!(href("", Some("Top"), "Self"), "index.html#struct.Top");
}

#[test]
fn links_in_doc_text_lead_to_items_and_web_addresses_only() {
    let links = Links::new("k", &modules());
    let place = Place { links: &links, module: &[], owner: Some("Top") };
    let html = |text: &str| -> String {
        let html = page::doc_html(text, &place);
        html.strip_prefix("<p>").and_then(|h| h.strip_suffix("</p>\n")).unwrap_or(&html).to_string()
    };
    for (text, want) in [
        ("See [`Top`].", "See <a href=\"index.html#struct.Top\"><code>Top</code></a>."),
        ("[Self::new]", "<a href=\"index.html#fn.Top.new\">Self::new</a>"),
        ("[`struct@Top`]", "<a href=\"index.html#struct.Top\"><code>Top</code></a>"),
        ("[a <b> `c`](a::b)", "<a href=\"k.a.b.html\">a &lt;b&gt; <code>c</code></a>"),
        ("[the\ntype][Top]", "<a href=\"index.html#struct.Top\">the\ntype</a>"),
        ("[x](https://a.b/c_(d)?e=\"&f)", "<a href=\"https://a.b/c_(d)?e=&quot;&amp;f\">x</a>"),
        ("[x](http://a.b)", "<a href=\"http://a.b\">x</a>"),
        // These stay as they are written.
        ("[x](javascript:alert(1))", "[x](javascript:alert(1))"),
        ("[x](https://a.b c)", "[x](https://a.b c)"),
        ("[`Gone`] and [0, 1]", "[<code>Gone</code>] and [0, 1]"),
        ("`[Top]`", "<code>[Top]</code>"),
        ("v[[Top]", "v[<a href=\"index.html#struct.Top\">Top</a>"),
        ("[Top", "[Top"),
        ("[Top](", "[Top]("),
    ] {
        assert_eq!(html(text), want, "{text}");
    }
    assert_eq!(html("- [Top]\n- b"), "<ul>\n<li><a href=\"index.html#struct.Top\">Top</a></li>\n<li>b</li>\n</ul>\n");
    assert_eq!(html("```\n[Top]\n```"), "<pre><code>[Top]</code></pre>\n");
}

#[test]
fn the_search_list_has_every_module_and_item_with_its_place() {
    let list = search::index("k", &modules());
    let want = [
        "const docsIndex = [",
        r#"["crate","k","index.html","Root."],"#,
        r#"["struct","k::Top","index.html#struct.Top",""],"#,
        r#"["fn","k::Top::new","index.html#fn.Top.new","Makes \"one\"."],"#,
        r#"["mod","k::a","k.a.html","A."],"#,
        r#"["fn","k::a::twin","k.a.html#fn.twin",""],"#,
        r#"["mod","k::a::twin","k.a.html#mod.twin",""],"#,
        r#"["struct","k::a::Top","k.a.html#struct.Top",""],"#,
        r#"["fn","k::a::both","k.a.html#fn.both",""],"#,
        r#"["fn","k::a::deeper","k.a.html#fn.deeper",""],"#,
        r#"["mod","k::a::b","k.a.b.html","B."],"#,
        r#"["const","k::a::b::DEEP","k.a.b.html#const.DEEP","First line. \u003c/script>"],"#,
        "];",
    ];
    assert_eq!(list.lines().collect::<Vec<_>>(), want);
    let long = source::parse(&format!("//! {}\\ é\n", "é".repeat(search::MAX_SUMMARY)));
    let line = search::index("k", &[(Vec::new(), long)]);
    assert!(line.contains(&format!("\"{}…\"", "é".repeat(search::MAX_SUMMARY - 1))), "{line}");
    let slash = source::parse("//! a\\b\n");
    assert!(search::index("k", &[(Vec::new(), slash)]).contains(r#""a\\b""#));
}

/// Runs the search script and the list in Node. Every runner of CI has
/// Node, so there it has to be found; elsewhere the test says that it ran
/// nothing.
#[test]
fn a_search_finds_names_the_best_match_first() {
    let queries = ["top", "TOP new", "a::top", "deep", "ee", "k", "b", "gone", " : "];
    let program = format!(
        "{}{}for (const q of {:?}) console.log(docsFind(docsIndex, q).map((e) => e[1]).join(\" \"));\n",
        search::index("k", &modules()),
        search::SCRIPT,
        queries
    );
    let dir = folder("search");
    fs::write(dir.join("search.js"), program).unwrap();
    let node = std::env::var("NODE").unwrap_or_else(|_| "node".to_string());
    let run = match std::process::Command::new(node).arg(dir.join("search.js")).output() {
        Ok(run) => run,
        Err(e) if std::env::var_os("CI").is_none() => {
            eprintln!("not run: node: {e}");
            return;
        }
        Err(e) => panic!("node: {e}"),
    };
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let found = String::from_utf8(run.stdout).unwrap();
    let want = [
        // The name itself, the shorter path first, and then a path with it.
        "k::Top k::a::Top k::Top::new",
        "k::Top::new",
        "k::a::Top",
        "k::a::b::DEEP k::a::deeper",
        "k::a::deeper k::a::b::DEEP",
        "k k::a k::Top k::a::b k::a::Top k::a::both k::a::twin k::a::twin k::Top::new k::a::deeper k::a::b::DEEP",
        "k::a::b k::a::both k::a::b::DEEP",
        "",
        "",
    ];
    assert_eq!(found.lines().collect::<Vec<_>>(), want);
}
