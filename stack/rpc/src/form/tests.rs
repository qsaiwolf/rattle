use super::{BadForm, Form, MAX_PARTS};
use crate::{mount, Error, HttpTransport, Transport};
use http::request::Request;
use http::response::Response;
use http::router::Router;
use server::Call;
use std::net::TcpListener;
#[cfg(panic = "unwind")]
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

/// Every form `save_profile` was given, in order.
static SAVED: Mutex<Vec<Form>> = Mutex::new(Vec::new());
/// Held by each test that reads `SAVED`, so two never run at once.
static ONE: Mutex<()> = Mutex::new(());

crate::form_fn! {
    fn save_profile(cx: &mut Context, form: Form) -> Result<String, String> {
        SAVED.lock().unwrap().push(form.clone());
        let name = form.get("name").filter(|n| !n.is_empty()).ok_or("a name is needed")?;
        if form.get("go") == Some("home") {
            cx.set_header("location", "/home").unwrap();
        }
        let picture = form.file("picture").map_or(0, |f| f.bytes.len());
        Ok(format!("{name} with {} tags and {picture} bytes", form.all("tag").count()))
    }
}

/// Serves `save_profile` on a free port while `run` posts to it.
fn with_server(run: impl FnOnce(&HttpTransport, &str)) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = server::Server::new(listener).unwrap();
    let stopper = server.stopper();
    let router = mount(Router::new(), vec![save_profile::route()]);
    let serving = std::thread::spawn(move || server.serve(router));
    run(&HttpTransport::new(&format!("http://{address}")), &address.to_string());
    stopper.stop(Duration::from_secs(5));
    serving.join().unwrap().unwrap();
}

/// What the page holds: a name with quotes, a two-line bio, two checked
/// tags and a picture whose bytes hold every byte value and a line end
/// before dashes.
fn profile() -> Form {
    let picture: Vec<u8> = (0..=255u8).chain(*b"\r\n--x\r\n").collect();
    Form::new()
        .with("name", "Zoë \"Z\" & co=1+1")
        .with("bio", "first line\r\nsecond ☃")
        .with("tag", "rust")
        .with("tag", "web")
        .with_file("picture", "me \"1\".png", "image/png", &picture)
}

/// The body a browser with no script sends for `profile()`: its own
/// boundary, quotes in names written as `%22`, a preamble to skip.
fn browser_body(boundary: &str) -> Vec<u8> {
    let form = profile();
    let mut body = b"ignored preamble\r\n".to_vec();
    for (name, value) in &form.fields {
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes());
    }
    let file = &form.files[0];
    body.extend_from_slice(
        format!("--{boundary}\r\ncontent-disposition: form-data; name=\"picture\"; filename=\"me %221%22.png\"\r\ncontent-type: image/png\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(&file.bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

// A build with Rattle leaves out the test of the script and its helper: its std has no `std::process::Command`, and there is no Node.js to run.
// `panic` is "abort" there and "unwind" under rustc, so the attribute keeps it under rustc only (stack/rattle.sh).
/// Sends `profile()` from Node's own `FormData` and `fetch`, through
/// `form.js`'s `send`: the bytes a browser with the script sends.
#[cfg(panic = "unwind")]
fn send_from_script(url: &str) -> String {
    let form = profile();
    let script = format!(
        r#"
        const {{pathToFileURL}} = await import("node:url");
        const {{send}} = await import(pathToFileURL(process.argv[1]).href);
        const data = new FormData();
        for (const [name, value] of {fields}) data.append(name, value);
        const bytes = Uint8Array.from({bytes});
        data.append("picture", new File([bytes], {file_name}, {{type: "image/png"}}));
        console.log(JSON.stringify(await send(process.argv[2], data)));
        "#,
        fields = json::encode(&json::Value::Array(
            form.fields.iter().map(|(n, v)| json::Value::Array(vec![json::Value::String(n.clone()), json::Value::String(v.clone())])).collect()
        )),
        bytes = format!("{:?}", form.files[0].bytes),
        file_name = json::encode(&json::Value::String(form.files[0].name.clone())),
    );
    // This file is rpc/src/form/tests.rs; form.js sits in rpc/.
    let module = std::path::Path::new(file!()).ancestors().nth(3).unwrap().join("form.js");
    // A path, not a `file://` text: Node makes the URL itself, which is right for `C:\...` too.
    let module = std::fs::canonicalize(module).unwrap();
    let module = module.to_str().unwrap().trim_start_matches(r"\\?\");
    let out = Command::new("node").args(["--input-type=module", "-e", &script, &module, url]).output().expect("node runs (the stack tests need Node.js)");
    assert!(out.status.success(), "node failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
#[cfg(panic = "unwind")]
fn a_form_with_a_file_reaches_the_function_the_same_with_or_without_a_script() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    SAVED.lock().unwrap().clear();
    let said = "Zoë \"Z\" & co=1+1 with 2 tags and 263 bytes".to_string();
    with_server(|t, host| {
        let origin = format!("http://{host}");
        let referer = format!("http://{host}/profile?tab=1#top");
        let path = save_profile::action();
        let page = [("origin", origin.as_str()), ("referer", referer.as_str())];

        // No script: the browser posts the form and follows a 303 back to the page.
        let boundary = "----WebKitFormBoundaryq0Zt3bY2";
        let content_type = format!("multipart/form-data; boundary=\"{boundary}\"");
        let reply = t.post_with(&path, &content_type, browser_body(boundary), &page).unwrap();
        assert_eq!(reply.status, 303, "{}", String::from_utf8_lossy(&reply.body));

        // The same fields as URL-encoded, the default encoding of a form.
        let urlencoded = "name=Zo%C3%AB+%22Z%22+%26+co%3D1%2B1&bio=first+line%0D%0Asecond+%E2%98%83&tag=rust&tag=web";
        let reply = t.post_with(&path, "application/x-www-form-urlencoded", urlencoded.into(), &page).unwrap();
        assert_eq!(reply.status, 303);

        // A script: form.js posts the same form and gets the answer.
        assert_eq!(send_from_script(&format!("{origin}{path}")), json::encode(&json::Value::Object(vec![("ok".to_string(), json::Value::String(said.clone()))].into())));

        // And from Rust, as a script would.
        assert_eq!(save_profile::submit(t, &profile()), Ok(said.clone()));
    });
    let saved = SAVED.lock().unwrap().clone();
    let fields_only = Form { files: Vec::new(), ..profile() };
    assert_eq!(saved, vec![profile(), fields_only, profile(), profile()]);
}

/// Answers one post to `save_profile` with these headers and no socket.
fn post(headers: &[(&str, &str)], body: &[u8]) -> Response {
    let request = Request {
        method: "POST".to_string(),
        path: save_profile::action(),
        query: None,
        version: (1, 1),
        headers: headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(),
    };
    save_profile::route().answer(&Call { request: &request, params: Vec::new(), body, peer: None })
}

fn header<'r>(response: &'r Response, name: &str) -> Option<&'r str> {
    response.headers().iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

#[test]
fn a_page_path_with_a_backslash_goes_home() {
    const FORM: &str = "application/x-www-form-urlencoded";
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let host = ("host", "shop.test");
    // A client reads a backslash as a slash, so `/\evil.test` is another host's page.
    for referer in ["http://shop.test/\\evil.test/x", "http://shop.test/a\\b?c=d", "http://shop.test/?next=\\\\evil.test"] {
        let done = post(&[host, ("content-type", FORM), ("referer", referer)], b"name=x");
        assert_eq!((done.status, header(&done, "location")), (303, Some("/")), "{referer}");
    }
}

#[test]
fn a_plain_post_goes_back_and_a_form_from_elsewhere_never_runs() {
    const FORM: &str = "application/x-www-form-urlencoded";
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let ran = || SAVED.lock().unwrap().len();
    let host = ("host", "shop.test");
    let before = ran();

    // Another site's page, said either way, is refused before the body runs.
    for elsewhere in [
        [host, ("content-type", FORM), ("origin", "https://evil.test")],
        [host, ("content-type", FORM), ("origin", "null")],
        [host, ("content-type", FORM), ("sec-fetch-site", "cross-site")],
        [host, ("content-type", FORM), ("sec-fetch-site", "same-site")],
    ] {
        assert_eq!(post(&elsewhere, b"name=x").status, 403, "{elsewhere:?}");
    }
    // Another encoding, or a form that does not read, never runs either.
    assert_eq!(post(&[host, ("content-type", "application/json")], b"[]").status, 415);
    assert_eq!(post(&[host, ("content-type", FORM)], b"name=%zz").status, 400);
    assert_eq!(post(&[host, ("content-type", "multipart/form-data")], b"").status, 400);
    assert_eq!(ran(), before);

    // A post from this site's own page goes back to that page.
    let own = [host, ("content-type", FORM), ("origin", "http://shop.test"), ("sec-fetch-site", "same-origin"), ("referer", "http://shop.test/a/b?c=d#e")];
    let done = post(&own, b"name=x");
    assert_eq!((done.status, header(&done, "location")), (303, Some("/a/b?c=d")));
    // A page elsewhere, or no page, goes to `/`; the body may choose.
    for referer in [
        "https://shop.test.evil/x",
        "http://shop.test:8080/x",
        "http://evil.test/x",
        "http://shop.test//evil.test/x",
        "http://shop.test/\\evil.test/x",
        "http://shop.test/a\tb",
        "http://shop.test/a\u{b}b",
        "http://shop.test/a\u{7f}b",
        "/relative",
    ] {
        let done = post(&[host, ("content-type", FORM), ("referer", referer)], b"name=x");
        assert_eq!((done.status, header(&done, "location")), (303, Some("/")), "{referer}");
    }
    let done = post(&[host, ("content-type", FORM)], b"name=x&go=home");
    assert_eq!((done.status, header(&done, "location")), (303, Some("/home")));
    let headers: Vec<_> = done.headers().iter().filter(|(n, _)| n.eq_ignore_ascii_case("location")).collect();
    assert_eq!(headers.len(), 1);

    // The body's error, to a page with no script: 422 and the error.
    let refused = post(&[host, ("content-type", FORM)], b"name=");
    assert_eq!((refused.status, refused.body.as_slice()), (422, &b"\"a name is needed\""[..]));
    // To a script, the envelope at 200, read back as the typed error.
    let json = post(&[host, ("content-type", FORM), ("accept", "text/html, application/json;q=0.9")], b"name=");
    assert_eq!((json.status, header(&json, "content-type")), (200, Some("application/json")));
    assert_eq!(json.body, b"{\"err\":\"a name is needed\"}");
    assert_eq!(ran(), before + 13);
}

struct Plain;
impl Transport for Plain {
    fn post(&self, _: &str, _: &str, _: Vec<u8>) -> Result<crate::Reply, String> {
        unreachable!("submit asks for JSON, which needs a header")
    }
}

#[test]
fn submit_needs_a_transport_that_sends_headers() {
    assert_eq!(save_profile::submit(&Plain, &profile()), Err(Error::Transport("this transport cannot add headers".to_string())));
}

fn multipart(boundary: &str, body: &str) -> Result<Form, BadForm> {
    Form::read(&format!("multipart/form-data; boundary={boundary}"), body.as_bytes())
}

#[test]
fn forms_read_as_browsers_write_them() {
    // Written forms read back, whatever their names and bytes hold.
    let odd = Form::new().with("a\"b\r\nc", "").with("", "x").with_file("f", "", "application/octet-stream", b"");
    for form in [profile(), Form::new(), odd] {
        let (content_type, body) = form.to_multipart();
        assert_eq!(Form::read(&content_type, &body), Ok(form));
    }
    // A name is written as browsers write it, with no line end or quote
    // left in the part's head.
    let (_, body) = Form::new().with("a\"b\r\nc", "").to_multipart();
    let head: &[u8] = b"name=\"a%22b%0D%0Ac\"\r\n";
    assert!(body.windows(head.len()).any(|w| w == head), "{}", String::from_utf8_lossy(&body));
    // A boundary found in the content is never used.
    let (content_type, _) = Form::new().with("x", "rattle-form-0000000000000000").to_multipart();
    assert!(content_type.ends_with("rattle-form-0000000000000001"), "{content_type}");

    // URL-encoded: `+` is a space, empty pairs are skipped, a name alone has an empty value.
    let read = Form::read("Application/X-WWW-Form-Urlencoded; charset=UTF-8", b"a+b=c+d%2B&&e&=f").unwrap();
    assert_eq!(read.fields, [("a b".into(), "c d+".into()), ("e".into(), "".into()), ("".into(), "f".into())]);
    assert_eq!(Form::read("application/x-www-form-urlencoded", b"a=%e2%98"), Err(BadForm("a bad percent escape")));
    assert_eq!(Form::read("application/x-www-form-urlencoded", b"a=\xff"), Err(BadForm("not UTF-8")));
    assert_eq!(Form::read("text/plain", b"a=b"), Err(BadForm("not a form encoding")));

    // A quoted boundary holding `;`, a part's own content type, a file with no content type.
    let read = Form::read(
        "multipart/form-data; charset=utf-8; boundary=\"a;b c\"",
        b"--a;b c\r\nContent-Disposition: form-data; name=\"x\"\r\nContent-Type: text/plain\r\n\r\n1\r\n--a;b c\r\nContent-Disposition: form-data; filename=\"f;g\"; name=y\r\n\r\n\r\n--a;b c--",
    );
    let want = Form::new().with("x", "1").with_file("y", "f;g", "application/octet-stream", b"");
    assert_eq!(read, Ok(want));

    // RFC 2046 section 5.1.1: a receiver must take transport padding (blanks
    // and tabs) between a boundary and its line end; a closing boundary
    // ends the parts whatever follows it.
    let padded = "--b \r\nContent-Disposition: form-data; name=x\r\n\r\n1\r\n--b\t \t\r\nContent-Disposition: form-data; name=y\r\n\r\n2\r\n--b-- \r\n";
    assert_eq!(multipart("b", padded), Ok(Form::new().with("x", "1").with("y", "2")));
    assert_eq!(multipart("b", "--b \r\n--b--"), Err(BadForm("a part with no end to its head")));

    for (body, why) in [
        ("", "no boundary in the body"),
        ("--b \tX\r\n--b--", "a boundary not followed by a line end"),
        ("--b \n--b--", "a boundary not followed by a line end"),
        ("--b\r\nContent-Disposition: form-data; name=x\r\n\r\nno end", "a part with no closing boundary"),
        ("--b\r\nContent-Disposition: form-data; name=x\r\n", "a part with no end to its head"),
        ("--bX\r\n--b--", "a boundary not followed by a line end"),
        ("--b\r\nContent-Disposition: attachment; name=x\r\n\r\n\r\n--b--", "a part that is not form-data"),
        ("--b\r\nContent-Disposition: form-data\r\n\r\n\r\n--b--", "a part with no name"),
        ("--b\r\nContent-Type: text/plain\r\n\r\n\r\n--b--", "a part with no Content-Disposition"),
        ("--b\r\nno colon\r\n\r\n\r\n--b--", "a part head line with no colon"),
    ] {
        assert_eq!(multipart("b", body), Err(BadForm(why)), "{body:?}");
    }
    assert_eq!(
        Form::read("multipart/form-data; boundary=b", b"--b\r\nContent-Disposition: form-data; name=x\r\n\r\n\xff\r\n--b--"),
        Err(BadForm("a field not in UTF-8"))
    );
    let long = "b".repeat(71);
    assert_eq!(multipart(&long, ""), Err(BadForm("multipart without a boundary of 1 to 70 characters")));
    assert_eq!(Form::read("multipart/form-data", b""), Err(BadForm("multipart without a boundary of 1 to 70 characters")));

    // At most MAX_PARTS parts, in either encoding.
    let many = |n: usize| (0..n).map(|i| format!("k{i}=v")).collect::<Vec<_>>().join("&");
    assert_eq!(Form::read("application/x-www-form-urlencoded", many(MAX_PARTS).as_bytes()).map(|f| f.fields.len()), Ok(MAX_PARTS));
    assert_eq!(Form::read("application/x-www-form-urlencoded", many(MAX_PARTS + 1).as_bytes()), Err(BadForm("too many parts")));
    let parts = |n: usize| {
        let mut form = Form::new();
        for i in 0..n {
            form = if i % 2 == 0 { form.with("k", "v") } else { form.with_file("f", "n", "t", b"x") };
        }
        form.to_multipart()
    };
    let (content_type, body) = parts(MAX_PARTS);
    assert_eq!(Form::read(&content_type, &body).map(|f| f.fields.len() + f.files.len()), Ok(MAX_PARTS));
    let (content_type, body) = parts(MAX_PARTS + 1);
    assert_eq!(Form::read(&content_type, &body), Err(BadForm("too many parts")));

    // Asking for one field, all of a name, or a file.
    let form = profile();
    assert_eq!((form.get("tag"), form.all("tag").collect::<Vec<_>>(), form.get("none")), (Some("rust"), vec!["rust", "web"], None));
    assert_eq!(form.file("picture").map(|f| f.name.as_str()), Some("me \"1\".png"));
    assert!(form.file("name").is_none());
}
