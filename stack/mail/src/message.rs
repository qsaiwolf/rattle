//! A message builder for e-mail (RFC 5322, with MIME per RFC 2045-2047
//! and RFC 2231).
//! Pure code, no I/O: it writes the bytes of a message; sending them is
//! `smtp`.
//!
//! Owns: `Message`, `Attachment`, `build`. Never absorbs: the encodings
//! (`encoding`), the SMTP conversation (`smtp`).
//!
//! The properties kept, tested in `tests.rs` and `tests/address.rs`:
//! - A header value containing CR, LF or NUL is refused, never folded
//!   into a new header (header injection); an attachment's `filename`
//!   and `content_type` are checked the same way, and `"` and `\` in a
//!   filename are escaped for the quoted-string;
//! - `From` and each entry of `To` and `Cc` is one address that
//!   `address` can read, or the message is refused with the place and the
//!   reason (`Error::Address`). An empty one, and one with CR, LF or NUL,
//!   is refused before that, with the header alone;
//! - Non-ASCII header values are written as encoded-words (RFC 2047);
//!   in an address value only the display name is encoded, without its
//!   quotes and escaping backslashes. The address beside it is ASCII, or
//!   `address` refuses it: an encoded-word must not appear there (RFC
//!   2047 section 5);
//! - A non-ASCII attachment `filename` is written as an extended
//!   parameter (RFC 2231), an ASCII one as a quoted-string;
//! - A message header longer than 78 characters, or 76 with
//!   encoded-words, is folded at its white space (RFC 5322 section
//!   2.2.3), after the injection check; a shorter one stays on one line;
//! - No line of the output exceeds 998 bytes (RFC 5322 section 2.1.1);
//!   a line that cannot fit is refused with `Error::LineTooLong`;
//! - Text parts are quoted-printable (line breaks in the text become
//!   CRLF line breaks), attachments are base64 wrapped at 76 characters
//!   (RFC 2045);
//! - `To` and `Cc` are each written as one header field with all the
//!   recipients, comma-separated;
//! - A text and an HTML part become `multipart/alternative`; attachments
//!   add a `multipart/mixed` around them;
//! - The boundary has 16 random bytes, and a message that needs one is
//!   refused when there are none (`Error::NoRandom`). It does not appear
//!   in any attachment's data; it is found with a single scan of each, so
//!   a hostile attachment cannot make the search quadratic.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use crate::address::{self, Mailbox};
use crate::encoding::{base64_wrapped, encoded_word, escape_quoted, extended_value, quoted_printable};

/// The longest line RFC 5322 section 2.1.1 allows, excluding CRLF.
pub const MAX_LINE: usize = 998;

/// The length past which a header line is folded, excluding CRLF: what
/// RFC 5322 section 2.1.1 recommends.
const FOLD: usize = 78;

/// The same for a header with encoded-words (RFC 2047 section 2).
const FOLD_ENCODED: usize = 76;

/// One attachment: a file named `filename`, of type `content_type`
/// (for example `application/pdf`), with its raw `data`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

/// A message to send. The caller gives every header value; `build`
/// checks them and writes the MIME structure.
#[derive(Clone, Debug, Default)]
pub struct Message {
    /// The `From` header: one address, optionally with a display name
    /// (`"Alice" <alice@example.com>`). The module `address` says what is
    /// taken here and in `to` and `cc`.
    pub from: String,
    /// The addresses of the `To` header, one each; `build` writes them
    /// as one comma-separated field.
    pub to: Vec<String>,
    /// The addresses of the `Cc` header, one each; `build` writes them
    /// as one comma-separated field.
    pub cc: Vec<String>,
    /// The `Subject` header. Non-ASCII text is written as an
    /// encoded-word.
    pub subject: String,
    /// The `Date` header, in the format RFC 5322 section 3.3 gives
    /// (for example `Mon, 01 Jan 2024 12:00:00 +0000`). Given by the
    /// caller; this crate does not read the clock.
    pub date: String,
    /// The `Message-ID` header. When `None`, `build` makes one from the
    /// `From` address.
    pub message_id: Option<String>,
    /// The plain-text part. When `None` and there is no HTML part,
    /// `build` refuses the message.
    pub text: Option<String>,
    /// The HTML part. When both `text` and `html` are set, they become
    /// a `multipart/alternative`.
    pub html: Option<String>,
    /// Files to attach, each as base64.
    pub attachments: Vec<Attachment>,
}

/// Why a message could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A value contains CR, LF or NUL: it is refused, never folded into
    /// a new header. An attachment's `content_type` also refuses `"` and
    /// `\`, which would break the header's syntax (it is written as an
    /// unquoted token).
    HeaderInjection(&'static str),
    /// A header value is empty where one is required.
    Empty(&'static str),
    /// No text and no HTML part: there is nothing to say.
    NoBody,
    /// A line of the output would exceed 998 bytes, and could not be
    /// folded.
    LineTooLong,
    /// A value of an address header is not one address.
    Address {
        /// `From`, `To` or `Cc`.
        header: &'static str,
        /// Which entry of `to` or `cc` it is, counted from 0. 0 for
        /// `From`.
        index: usize,
        /// What is wrong with it, and where in the entry.
        error: address::Error,
    },
    /// `Date` or `Message-ID` is not ASCII: both have a fixed syntax
    /// (RFC 5322 sections 3.3 and 3.6.4) where an encoded-word cannot go.
    NonAscii(&'static str),
    /// The operating system gave no random bytes for the boundary between
    /// parts. There is no fallback to one that can be predicted.
    NoRandom,
}

impl Message {
    /// Writes the message as RFC 5322 bytes, with CRLF line endings.
    ///
    /// The boundary between parts has 16 random bytes from the operating
    /// system (`crypto::random`). A message with several parts is refused
    /// with [`Error::NoRandom`] when there are none; a message with one
    /// part has no boundary and needs none.
    pub fn build(&self) -> Result<Vec<u8>, Error> {
        self.build_from_source(crypto::random::array::<16>)
    }

    /// [`Message::build`] with the caller's bytes in the boundaries, so
    /// that a test can compare whole messages (set `message_id` too).
    /// Bytes that somebody can guess make the boundaries predictable.
    pub fn build_with_random(&self, random: [u8; 16]) -> Result<Vec<u8>, Error> {
        self.build_from_source(|| Ok(random))
    }

    /// `build` with the source as a parameter, so that a test can pass one
    /// that fails. It is called once, and only for a message with parts.
    pub(crate) fn build_from_source<F>(&self, random: F) -> Result<Vec<u8>, Error>
    where
        F: FnOnce() -> Result<[u8; 16], crypto::random::Error>,
    {
        // The attachment fields are written into MIME headers inside
        // quoted strings, as extended values or as an unquoted token;
        // check them before anything is written.
        for attachment in &self.attachments {
            check_attachment_field("attachment filename", &attachment.filename, false)?;
            check_attachment_field("attachment content type", &attachment.content_type, true)?;
        }

        let mut out = String::new();
        let from = check_address("From", 0, &self.from)?;
        push_line(&mut out, "From", &encode_address(&from, &self.from))?;
        // One `To` field with all the recipients, comma-separated
        // (RFC 5322 section 3.6 allows the field once).
        if !self.to.is_empty() {
            push_list(&mut out, "To", &encode_addresses("To", &self.to)?)?;
        }
        if !self.cc.is_empty() {
            push_list(&mut out, "Cc", &encode_addresses("Cc", &self.cc)?)?;
        }
        check_header_value("Subject", &self.subject)?;
        push_line(&mut out, "Subject", &encoded_word(&self.subject))?;
        check_header_value("Date", &self.date)?;
        if !self.date.is_ascii() {
            return Err(Error::NonAscii("Date"));
        }
        push_line(&mut out, "Date", &self.date)?;
        let message_id = self.message_id.clone().unwrap_or_else(|| default_message_id(from.domain()));
        check_header_value("Message-ID", &message_id)?;
        if !message_id.is_ascii() {
            return Err(Error::NonAscii("Message-ID"));
        }
        push_line(&mut out, "Message-ID", &message_id)?;
        push_line(&mut out, "MIME-Version", "1.0")?;

        // The body: text and/or HTML, plus attachments.
        let body = self.body(random)?;
        out.push_str(&body);
        Ok(out.into_bytes())
    }

    /// The body of the message, with its `Content-Type` header.
    fn body<F>(&self, random: F) -> Result<String, Error>
    where
        F: FnOnce() -> Result<[u8; 16], crypto::random::Error>,
    {
        if self.text.is_none() && self.html.is_none() {
            return Err(Error::NoBody);
        }

        // One token for the whole message: the two boundaries differ in
        // their names, so neither is the start of the other.
        let has_parts = !self.attachments.is_empty() || (self.text.is_some() && self.html.is_some());
        let token = if has_parts { hex(&random().map_err(|_| Error::NoRandom)?) } else { String::new() };

        // The text and HTML parts, each as (content-type, quoted-printable body).
        let mut text_parts: Vec<(&str, String)> = Vec::new();
        if let Some(text) = &self.text {
            text_parts.push(("text/plain; charset=utf-8", quoted_printable(text.as_bytes())));
        }
        if let Some(html) = &self.html {
            text_parts.push(("text/html; charset=utf-8", quoted_printable(html.as_bytes())));
        }

        // When there are both, they go in a multipart/alternative.
        let alternative: Option<(String, String)> = if text_parts.len() == 2 {
            let boundary = unique_boundary(&format!("=_mail_alt_{token}_="), &text_parts.iter().map(|(_, b)| b.as_bytes()).collect::<Vec<_>>());
            let mut body = String::new();
            let line = format!("Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n");
            check_line(&line)?;
            body.push_str(&line);
            body.push_str("\r\n");
            for (content_type, content) in &text_parts {
                body.push_str(&format!("--{boundary}\r\n"));
                body.push_str(&format!("Content-Type: {content_type}\r\n"));
                body.push_str("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
                body.push_str(content);
                body.push_str("\r\n");
            }
            body.push_str(&format!("--{boundary}--\r\n"));
            Some(("multipart/alternative".to_string(), body))
        } else {
            None
        };

        // Attachments go in a multipart/mixed around everything else.
        if !self.attachments.is_empty() {
            let all_content: Vec<&[u8]> = self.attachments.iter().map(|a| a.data.as_slice()).collect();
            let boundary = unique_boundary(&format!("=_mail_mixed_{token}_="), &all_content);
            let mut body = String::new();
            let line = format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n");
            check_line(&line)?;
            body.push_str(&line);
            body.push_str("\r\n");
            // The first part: the alternative, or the single text part.
            body.push_str(&format!("--{boundary}\r\n"));
            if let Some((_, alt)) = alternative {
                body.push_str(&alt);
            } else if let Some((content_type, content)) = text_parts.into_iter().next() {
                body.push_str(&format!("Content-Type: {content_type}\r\n"));
                body.push_str("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
                body.push_str(&content);
            }
            // The CRLF immediately before the next boundary delimiter
            // belongs to the delimiter (RFC 2046 section 5.1.1), so the
            // part content ends exactly at `content` or at the end of
            // the alternative body.
            body.push_str("\r\n");
            // Then each attachment as base64, wrapped at 76 characters.
            for attachment in &self.attachments {
                body.push_str(&format!("--{boundary}\r\n"));
                let line = format!("Content-Type: {}; {}\r\n", attachment.content_type, parameter("name", &attachment.filename));
                check_line(&line)?;
                body.push_str(&line);
                body.push_str("Content-Transfer-Encoding: base64\r\n");
                let line = format!("Content-Disposition: attachment; {}\r\n", parameter("filename", &attachment.filename));
                check_line(&line)?;
                body.push_str(&line);
                body.push_str("\r\n");
                body.push_str(&base64_wrapped(&attachment.data));
                body.push_str("\r\n");
            }
            body.push_str(&format!("--{boundary}--\r\n"));
            Ok(body)
        } else if let Some((_, alt)) = alternative {
            Ok(alt)
        } else if let Some((content_type, content)) = text_parts.into_iter().next() {
            Ok(format!("Content-Type: {content_type}\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{content}"))
        } else {
            Err(Error::NoBody)
        }
    }
}

/// Refuses ASCII control bytes other than HTAB in a header value: CR, LF,
/// NUL and other controls could inject or corrupt headers.
fn check_header_value(name: &'static str, value: &str) -> Result<(), Error> {
    if value.is_empty() {
        return Err(Error::Empty(name));
    }
    for c in value.chars() {
        if c.is_ascii_control() && c != '\t' {
            return Err(Error::HeaderInjection(name));
        }
    }
    Ok(())
}

/// Refuses ASCII control bytes other than HTAB in an attachment field: they
/// are written into MIME headers and could inject or corrupt a header. The
/// content type is also refused `"` and `\`, because it is written as an
/// unquoted token; a filename may contain them (they are escaped when written).
fn check_attachment_field(name: &'static str, value: &str, unquoted: bool) -> Result<(), Error> {
    for c in value.chars() {
        if (c.is_ascii_control() && c != '\t') || (unquoted && matches!(c, '"' | '\\')) {
            return Err(Error::HeaderInjection(name));
        }
    }
    Ok(())
}

/// One MIME parameter: `name="value"`, or `name*=utf-8''value` with the
/// value percent-encoded when it is not ASCII (RFC 2231 section 4).
fn parameter(name: &str, value: &str) -> String {
    if value.is_ascii() {
        format!("{name}=\"{}\"", escape_quoted(value))
    } else {
        format!("{name}*={}", extended_value(value))
    }
}

/// Refuses a line longer than 998 bytes, CRLF included (RFC 5322
/// section 2.1.1).
fn check_line(line: &str) -> Result<(), Error> {
    if line.len() > MAX_LINE + 2 {
        return Err(Error::LineTooLong);
    }
    Ok(())
}

/// Writes one header field, `name: value` with CRLF, folded when it is
/// long. The value must already have been checked for injection and
/// encoded.
fn push_line(out: &mut String, name: &'static str, value: &str) -> Result<(), Error> {
    push_list(out, name, &[value.to_string()])
}

/// Writes one header field with `values` separated by commas. A field
/// too long for one line is folded (RFC 5322 section 2.2.3): a CRLF goes
/// before white space that is already there, so unfolding gives the same
/// field. The break comes after a comma when the next value fits on a
/// line of its own, and inside a value only when it does not.
fn push_list(out: &mut String, name: &'static str, values: &[String]) -> Result<(), Error> {
    let encoded = values.iter().any(|value| value.contains("=?"));
    let limit = if encoded { FOLD_ENCODED } else { FOLD };
    let mut line = format!("{name}:");
    // The first word stays beside the name, whatever its length.
    let mut can_fold = false;
    for (i, value) in values.iter().enumerate() {
        let comma = if i + 1 < values.len() { "," } else { "" };
        let value = format!(" {value}{comma}");
        let before = if i == 0 { line.len() } else { 0 };
        let pieces = if before + value.len() <= limit { vec![value.as_str()] } else { words(&value) };
        for piece in pieces {
            // White space alone never gets its own line (section 3.2.2).
            if can_fold && line.len() + piece.len() > limit && !piece.trim().is_empty() {
                line.push_str("\r\n");
                check_line(&line)?;
                out.push_str(&line);
                line.clear();
            }
            line.push_str(piece);
            can_fold = true;
        }
    }
    line.push_str("\r\n");
    check_line(&line)?;
    out.push_str(&line);
    Ok(())
}

/// Splits `value` before each run of spaces and tabs, where a header may
/// be folded. A space after a backslash is not such a place: the two may
/// be a quoted-pair (RFC 5322 section 3.2.1).
fn words(value: &str) -> Vec<&str> {
    let bytes = value.as_bytes();
    let mut words = Vec::new();
    let mut start = 0;
    for i in 1..bytes.len() {
        if matches!(bytes[i], b' ' | b'\t') && !matches!(bytes[i - 1], b' ' | b'\t' | b'\\') {
            words.push(&value[start..i]);
            start = i;
        }
    }
    words.push(&value[start..]);
    words
}

/// Reads the value of an address header, entry `index` of its list. CR, LF
/// and NUL are refused before it is read.
fn check_address(header: &'static str, index: usize, value: &str) -> Result<Mailbox, Error> {
    check_header_value(header, value)?;
    Mailbox::parse(value).map_err(|error| Error::Address { header, index, error })
}

/// The entries of an address header, each checked and encoded.
fn encode_addresses(header: &'static str, values: &[String]) -> Result<Vec<String>, Error> {
    values.iter().enumerate().map(|(i, value)| Ok(encode_address(&check_address(header, i, value)?, value))).collect()
}

/// `value` as it goes into the header, with `mailbox` read from it. Pure
/// ASCII is kept as it is. Otherwise it has a name, the one place where
/// `address` takes other text, and the name is written as encoded-words.
/// What is encoded is its value: the quotes would show inside an
/// encoded-word.
fn encode_address(mailbox: &Mailbox, value: &str) -> String {
    match mailbox.name() {
        Some(name) if !value.is_ascii() => format!("{} <{}>", encoded_word(name), mailbox.address()),
        _ => value.to_string(),
    }
}

/// A default Message-ID, `<time.process.count@domain>` with the domain of
/// the From address: different for every message built (RFC 5322 section
/// 3.6.4 asks for a unique one).
fn default_message_id(domain: &str) -> String {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let time = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let count = COUNT.fetch_add(1, Ordering::Relaxed);
    format!("<{time:x}.{:x}.{count:x}@{domain}>", std::process::id())
}

/// `bytes` in lower-case hexadecimal, which a boundary may hold (RFC 2046
/// section 5.1.1).
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A MIME boundary that does not appear in any of `contents`: the
/// `prefix` alone when it appears nowhere, and otherwise the `prefix`
/// and the smallest number that directly follows it in no content, as 16
/// hexadecimal digits. The width is fixed, so a prefix of up to 54
/// characters stays within the 70 that RFC 2046 section 5.1.1 allows.
/// Each content is scanned once, so a hostile attachment cannot make the
/// search quadratic.
fn unique_boundary(prefix: &str, contents: &[&[u8]]) -> String {
    let needle = prefix.as_bytes();
    let mut found = false;
    // The 16 bytes after each occurrence, where there are so many.
    let mut taken: Vec<&[u8]> = Vec::new();
    for content in contents {
        let mut i = 0;
        while i + needle.len() <= content.len() {
            if content[i..].starts_with(needle) {
                found = true;
                let end = i + needle.len();
                if let Some(after) = content.get(end..end + 16) {
                    taken.push(after);
                }
            }
            i += 1;
        }
    }
    if !found {
        return prefix.to_string();
    }
    // Numbers of one width sort as their digits do, so one walk finds the
    // first gap.
    taken.sort_unstable();
    let mut number = 0u64;
    let mut suffix = format!("{number:016x}");
    for after in taken {
        if after == suffix.as_bytes() {
            number += 1;
            suffix = format!("{number:016x}");
        }
    }
    format!("{prefix}{suffix}")
}
