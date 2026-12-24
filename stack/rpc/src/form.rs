//! Forms posted to a server function. See issue #338.
//!
//! Owns: `Form` and `File`, read from an `application/x-www-form-urlencoded`
//! or `multipart/form-data` body (RFC 7578) and written as multipart; and
//! how a form function answers: the function's `ok`/`err` envelope as JSON
//! to a script that asks for it (`Accept: application/json`), or, to a plain
//! form post from a page with no script, a 303 back to the page it came
//! from (or a 422 with the error as text).
//! Never absorbs: the envelope itself (`lib.rs`) and the browser side
//! (`../form.js`).
//!
//! A browser posts a form across sites without asking first, so a form
//! function refuses a request whose `Origin` names another host than its
//! `Host`, or whose `Sec-Fetch-Site` says it came from another site.

use crate::{Context, Outcome, Value};
use http::response::Response;
use http::router::percent_decode;
use server::Call;

pub const URLENCODED: &str = "application/x-www-form-urlencoded";
pub const MULTIPART: &str = "multipart/form-data";

/// At most this many fields and files in one form.
pub const MAX_PARTS: usize = 1000;

/// A file the form carried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    /// The name of the form's input.
    pub field: String,
    /// The file's name on the sender's computer, as sent; it may be empty
    /// (a file input left empty) and is never a path to trust.
    pub name: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

/// The fields and files of a form, each in the order it was sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Form {
    pub fields: Vec<(String, String)>,
    pub files: Vec<File>,
}

/// Why a body is not a form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadForm(pub &'static str);

impl Form {
    pub fn new() -> Form {
        Form::default()
    }

    /// Adds a field.
    pub fn with(mut self, name: &str, value: &str) -> Form {
        self.fields.push((name.to_string(), value.to_string()));
        self
    }

    /// Adds a file.
    pub fn with_file(mut self, field: &str, name: &str, content_type: &str, bytes: &[u8]) -> Form {
        self.files.push(File { field: field.to_string(), name: name.to_string(), content_type: content_type.to_string(), bytes: bytes.to_vec() });
        self
    }

    /// The first field called `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// Every field called `name` (a group of checkboxes), in order.
    pub fn all<'f>(&'f self, name: &'f str) -> impl Iterator<Item = &'f str> + 'f {
        self.fields.iter().filter(move |(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// The first file sent for the input called `field`.
    pub fn file(&self, field: &str) -> Option<&File> {
        self.files.iter().find(|f| f.field == field)
    }

    /// Reads a body sent as `content_type`, either form encoding.
    pub fn read(content_type: &str, body: &[u8]) -> Result<Form, BadForm> {
        let (media, params) = split_type(content_type);
        if media.eq_ignore_ascii_case(URLENCODED) {
            read_urlencoded(body)
        } else if media.eq_ignore_ascii_case(MULTIPART) {
            let boundary = params.iter().find(|(k, _)| k.eq_ignore_ascii_case("boundary")).map(|(_, v)| v.as_str());
            match boundary {
                Some(b) if (1..=70).contains(&b.len()) => read_multipart(b.as_bytes(), body),
                _ => Err(BadForm("multipart without a boundary of 1 to 70 characters")),
            }
        } else {
            Err(BadForm("not a form encoding"))
        }
    }

    /// The form as `multipart/form-data`: the content type and the body.
    pub fn to_multipart(&self) -> (String, Vec<u8>) {
        let boundary = self.boundary();
        let mut body = Vec::new();
        for (name, value) in &self.fields {
            body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n", escape(name)).as_bytes());
            body.extend_from_slice(value.as_bytes());
            body.extend_from_slice(b"\r\n");
        }
        for file in &self.files {
            body.extend_from_slice(
                format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"; filename=\"{}\"\r\nContent-Type: {}\r\n\r\n",
                    escape(&file.field),
                    escape(&file.name),
                    file.content_type.replace(['\r', '\n'], " ")
                )
                .as_bytes(),
            );
            body.extend_from_slice(&file.bytes);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        (format!("{MULTIPART}; boundary={boundary}"), body)
    }

    /// A boundary found in no value, name or file.
    fn boundary(&self) -> String {
        let used = |b: &str| {
            let b = b.as_bytes();
            let within = |x: &[u8]| x.windows(b.len()).any(|w| w == b);
            self.fields.iter().any(|(n, v)| within(n.as_bytes()) || within(v.as_bytes()))
                || self.files.iter().any(|f| within(&f.bytes) || within(f.name.as_bytes()) || within(f.field.as_bytes()))
        };
        (0u64..).map(|n| format!("rattle-form-{n:016x}")).find(|b| !used(b)).expect("some boundary is unused")
    }
}

/// Writes a name inside quotes the way browsers do: `"`, CR and LF as
/// percent escapes, which `unescape` reads back.
fn escape(name: &str) -> String {
    name.replace('"', "%22").replace('\r', "%0D").replace('\n', "%0A")
}

fn unescape(name: &str) -> String {
    name.replace("%22", "\"").replace("%0D", "\r").replace("%0A", "\n")
}

/// A content type's media type and its parameters (a quoted value
/// unquoted).
fn split_type(field: &str) -> (&str, Vec<(String, String)>) {
    let (media, rest) = field.split_once(';').unwrap_or((field, ""));
    (media.trim(), params(rest))
}

/// `; key=value` pairs, where a value may be quoted and hold `;`.
fn params(mut rest: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    loop {
        rest = rest.trim_start_matches([';', ' ', '\t']);
        let Some((key, after)) = rest.split_once('=') else { return out };
        let (value, next) = match after.strip_prefix('"') {
            Some(quoted) => match quoted.find('"') {
                Some(end) => (&quoted[..end], &quoted[end + 1..]),
                None => (quoted, ""),
            },
            None => after.split_once(';').unwrap_or((after, "")),
        };
        out.push((key.trim().to_string(), value.trim_end().to_string()));
        rest = next;
    }
}

fn read_urlencoded(body: &[u8]) -> Result<Form, BadForm> {
    let text = std::str::from_utf8(body).map_err(|_| BadForm("not UTF-8"))?;
    let mut form = Form::new();
    for pair in text.split('&').filter(|p| !p.is_empty()) {
        if form.fields.len() == MAX_PARTS {
            return Err(BadForm("too many parts"));
        }
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let decode = |s: &str| percent_decode(&s.replace('+', " ")).ok_or(BadForm("a bad percent escape"));
        form.fields.push((decode(name)?, decode(value)?));
    }
    Ok(form)
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|i| i + from)
}

fn read_multipart(boundary: &[u8], body: &[u8]) -> Result<Form, BadForm> {
    let delimiter = [b"\r\n--", boundary].concat();
    // The first delimiter may open the body, with no line end before it;
    // anything before it is a preamble to skip.
    let mut at = if body.starts_with(&delimiter[2..]) {
        delimiter.len() - 2
    } else {
        find(body, &delimiter, 0).ok_or(BadForm("no boundary in the body"))? + delimiter.len()
    };
    let mut form = Form::new();
    loop {
        if body[at..].starts_with(b"--") {
            return Ok(form);
        }
        // Transport padding: blanks and tabs a transport may add before the
        // line end, which a receiver must take (RFC 2046 section 5.1.1).
        at += body[at..].iter().take_while(|&&b| b == b' ' || b == b'\t').count();
        if !body[at..].starts_with(b"\r\n") {
            return Err(BadForm("a boundary not followed by a line end"));
        }
        if form.fields.len() + form.files.len() == MAX_PARTS {
            return Err(BadForm("too many parts"));
        }
        let head_start = at + 2;
        let head_end = find(body, b"\r\n\r\n", head_start).ok_or(BadForm("a part with no end to its head"))?;
        let content_end = find(body, &delimiter, head_end + 4).ok_or(BadForm("a part with no closing boundary"))?;
        let head = std::str::from_utf8(&body[head_start..head_end]).map_err(|_| BadForm("a part head not in UTF-8"))?;
        let content = &body[head_end + 4..content_end];
        let (mut disposition, mut content_type) = (None, None);
        for line in head.split("\r\n") {
            let (name, value) = line.split_once(':').ok_or(BadForm("a part head line with no colon"))?;
            if name.trim().eq_ignore_ascii_case("content-disposition") {
                disposition = Some(value.trim());
            } else if name.trim().eq_ignore_ascii_case("content-type") {
                content_type = Some(value.trim());
            }
        }
        let (kind, params) = split_type(disposition.ok_or(BadForm("a part with no Content-Disposition"))?);
        if !kind.eq_ignore_ascii_case("form-data") {
            return Err(BadForm("a part that is not form-data"));
        }
        let param = |key: &str| params.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| unescape(v));
        let name = param("name").ok_or(BadForm("a part with no name"))?;
        match param("filename") {
            Some(filename) => form.files.push(File {
                field: name,
                name: filename,
                content_type: content_type.unwrap_or("application/octet-stream").to_string(),
                bytes: content.to_vec(),
            }),
            None => {
                let value = std::str::from_utf8(content).map_err(|_| BadForm("a field not in UTF-8"))?;
                form.fields.push((name, value.to_string()));
            }
        }
        at = content_end + delimiter.len();
    }
}

/// The host and port a URL names, when it is `http` or `https`.
fn authority(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    Some(rest.split(['/', '?', '#']).next().unwrap_or(""))
}

/// Whether the request came from a page of another site.
pub(crate) fn from_elsewhere(cx: &Context<'_>) -> bool {
    let host = cx.header("host");
    let origin_elsewhere = cx.header("origin").is_some_and(|o| authority(o).is_none_or(|a| Some(a) != host));
    let fetched_elsewhere = cx.header("sec-fetch-site").is_some_and(|s| !matches!(s.trim(), "same-origin" | "none"));
    origin_elsewhere || fetched_elsewhere
}

/// Whether a script asked for the envelope.
fn wants_json(cx: &Context<'_>) -> bool {
    cx.header("accept").is_some_and(|a| a.split(',').any(|m| m.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/json")))
}

/// Where a plain post goes back to: the path of the page it came from
/// when that page is on this host, else `/`.
fn back(cx: &Context<'_>) -> String {
    let referer = cx.header("referer").unwrap_or("");
    let path = match authority(referer) {
        Some(a) if Some(a) == cx.header("host") => {
            let scheme = if referer.starts_with("https://") { 8 } else { 7 };
            &referer[scheme + a.len()..]
        }
        _ => "",
    };
    let path = path.split('#').next().unwrap_or("");
    // A backslash is not a URI character (RFC 3986 section 2.3) and a client reads it as a slash,
    // so `/\evil.test` would go to another host: only a plain path of this host goes back.
    if path.starts_with('/') && !path.starts_with("//") && !path.contains('\\')
        && !path.bytes().any(|b| b < b' ' || b == 0x7f)
    {
        path.to_string()
    } else {
        "/".to_string()
    }
}

pub(crate) type FormRun = Box<dyn Fn(&mut Context<'_>, Form) -> Outcome + Send + Sync>;

/// Answers one post to a form function.
pub(crate) fn answer(call: &Call, checks: &[crate::Check], state: &std::sync::Arc<crate::State>, run: &FormRun) -> Response {
    let content_type = call.request.header("content-type").unwrap_or("");
    let media = split_type(content_type).0;
    if !media.eq_ignore_ascii_case(URLENCODED) && !media.eq_ignore_ascii_case(MULTIPART) {
        return Response::text(415, &format!("send {URLENCODED} or {MULTIPART}"));
    }
    let mut cx = Context::new(call, state.clone());
    if from_elsewhere(&cx) {
        return Response::text(403, "a form from another site");
    }
    for check in checks {
        if let Err(refusal) = check(&mut cx) {
            return refusal;
        }
    }
    let form = match Form::read(content_type, call.body) {
        Ok(form) => form,
        Err(BadForm(why)) => return Response::text(400, &format!("the form does not read: {why}")),
    };
    let json = wants_json(&cx);
    let back = back(&cx);
    let outcome = run(&mut cx, form);
    if json {
        let (key, value) = match outcome {
            Outcome::Ok(v) => ("ok", v),
            Outcome::Err(e) => ("err", e),
        };
        let mut response = Response::new(200).header("content-type", "application/json").expect("a valid field");
        response.body = json::encode(&Value::Object(vec![(key.to_string(), value)].into())).into_bytes();
        return cx.apply(response);
    }
    let set = cx.status != 200;
    let response = match outcome {
        Outcome::Ok(_) => {
            // A body that set its own `Location` chooses where the page goes.
            let chosen = cx.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("location"));
            let response = if chosen { Response::new(303) } else { Response::new(303).header("location", &back).expect("a path is a valid field") };
            if !set {
                cx.status = 303;
            }
            response
        }
        Outcome::Err(e) => {
            if !set {
                cx.status = 422;
            }
            Response::text(422, &json::encode(&e))
        }
    };
    cx.apply(response)
}

#[cfg(test)]
mod tests;
