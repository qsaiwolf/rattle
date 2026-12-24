//! A blocking SMTP client (RFC 5321), over TLS when `Options::tls` asks
//! for it and over plain TCP when not. See the crate README for the
//! security note.
//!
//! Owns: `Client`, `Options`, `Error`. Never absorbs: building the
//! message (`message`), the encodings (`encoding`), the encrypted
//! connection and what may come before it (`secure`).
//!
//! The conversation: `EHLO`, `STARTTLS` and `EHLO` again when that is the
//! way into TLS, optional `AUTH PLAIN`, `MAIL FROM`, `RCPT TO` for each
//! recipient, `DATA` with dot-stuffing, `QUIT`.
//! Multiline replies are read until the line without a dash after the
//! code. Every read and write stops at a deadline.
//!
//! The properties kept, tested in `tests.rs` and `tests/address.rs`:
//! - An address with CR, LF, NUL, spaces or angle brackets is refused
//!   (command injection), and so is one that `address` cannot read. The
//!   address in a command is written from the parts that `address` gives,
//!   never copied from the caller;
//! - A message with a CR or LF outside a CRLF is refused: a server that
//!   takes one as a line end would read what follows as commands (SMTP
//!   smuggling);
//! - A server error is returned with its code and text;
//! - Dot-stuffing: a line starting with `.` in the data is doubled;
//! - AUTH PLAIN is refused unless the connection is encrypted, the peer
//!   is loopback or the caller set `allow_cleartext_auth`;
//! - With `Options::tls`, only `EHLO` and `STARTTLS` ever go out in plain
//!   text, whatever the server says (tested in `tests/secure.rs`);
//! - Multiline replies are read correctly;
//! - A reply is judged by its code, whatever its text: there may be none,
//!   or bytes that are not UTF-8.

use crate::address::{self, Mailbox};
use crate::encoding::base64;
use crate::secure::{self, Tls, TlsMode, Transport};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tls::client::ClientConfig;

/// The options for connecting and sending.
#[derive(Clone)]
pub struct Options {
    /// The deadline for the conversation once the host is resolved:
    /// connect, the TLS handshake, EHLO, send, QUIT. When it passes, the
    /// operation fails with `Error::Timeout`. Name resolution
    /// (`to_socket_addrs`) is a blocking std call and is not bounded by
    /// the deadline.
    pub timeout: Duration,
    /// Credentials for `AUTH PLAIN`: `(username, password)`. They are sent
    /// when the connection is encrypted (`tls`), to loopback, or with
    /// `allow_cleartext_auth`; otherwise connecting fails with
    /// `Error::AuthNotAllowed`.
    pub auth: Option<(String, String)>,
    /// Allows `AUTH PLAIN` to a non-loopback peer on a connection without
    /// TLS, where the password crosses the network in clear text (base64
    /// does not encrypt). Only set this when you trust the network. It
    /// changes nothing when `tls` is set.
    pub allow_cleartext_auth: bool,
    /// TLS with the server's certificate checked, or none (plain text).
    /// When it is set and the server does not do TLS, connecting fails.
    pub tls: Option<Tls>,
}

/// Written by hand so that the password never reaches a log.
impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let auth = self.auth.as_ref().map(|(user, _)| (user.as_str(), "[hidden]"));
        f.debug_struct("Options")
            .field("timeout", &self.timeout)
            .field("auth", &auth)
            .field("allow_cleartext_auth", &self.allow_cleartext_auth)
            .field("tls", &self.tls)
            .finish()
    }
}

impl Default for Options {
    fn default() -> Options {
        Options { timeout: Duration::from_secs(30), auth: None, allow_cleartext_auth: false, tls: None }
    }
}

/// Why an SMTP operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The host did not resolve or nothing accepted the connection.
    Connect(io::ErrorKind),
    /// The deadline passed.
    Timeout,
    /// The connection failed after it was made.
    Io(io::ErrorKind),
    /// The server sent something that is not an SMTP reply, or a reply
    /// that neither completes nor refuses the command.
    Protocol(&'static str),
    /// The server refused a command. The code and the text are the
    /// server's own, with U+FFFD for bytes that are not UTF-8. For
    /// `AUTH PLAIN` the text is ours.
    Server(u16, String),
    /// `STARTTLS` was asked for, and the greeting or the first `EHLO` was
    /// refused with this code, 400 or more. That was before TLS, so the
    /// server has not proved who it is and anybody on the path can have
    /// sent it. Don't take it as final, not even a 5xx: it says nothing
    /// about the message. The text of the reply is left out.
    RefusedBeforeTls(u16),
    /// Our own check refused the call before anything was sent.
    BadRequest(&'static str),
    /// An address given to `send` is not one, found before anything was
    /// sent.
    Address {
        /// Which recipient it is, counted from 0, or `None` for the sender.
        recipient: Option<usize>,
        /// What is wrong with it, and where.
        error: address::Error,
    },
    /// AUTH PLAIN was asked for but is not allowed: the connection is not
    /// encrypted, the peer is not loopback and `allow_cleartext_auth` is
    /// not set.
    AuthNotAllowed,
    /// `STARTTLS` was asked for and the server does not list it, or refused
    /// it. Only `EHLO` and `STARTTLS` were sent, and the client does not go
    /// on in plain text.
    NoTls,
    /// The encrypted connection failed: the certificate was refused (the
    /// name, the chain, the time, the signature), the server sent an alert
    /// or something that is not TLS, or the connection was cut in the
    /// handshake. (A cut after it is `Io`, as without TLS.)
    Tls(tls::stream::Error),
}

impl Error {
    /// The server's code, when this is a server refusal. A
    /// `RefusedBeforeTls` is not one for sure, so it gives `None`.
    pub fn code(&self) -> Option<u16> {
        match self {
            Error::Server(code, _) => Some(*code),
            _ => None,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Connect(k) => write!(f, "cannot connect: {k}"),
            Error::Timeout => f.write_str("timed out"),
            Error::Io(k) => write!(f, "connection failed: {k}"),
            Error::Protocol(w) => write!(f, "protocol error: {w}"),
            Error::Server(code, text) => write!(f, "server said {code}: {text}"),
            Error::RefusedBeforeTls(code) => {
                write!(f, "refused with code {code} before TLS, by a server that had not proved who it is; this is not final")
            }
            Error::BadRequest(w) => write!(f, "bad request: {w}"),
            Error::Address { recipient: None, error } => write!(f, "bad sender address, {error}"),
            Error::Address { recipient: Some(i), error } => write!(f, "bad recipient address to[{i}], {error}"),
            Error::AuthNotAllowed => f.write_str(
                "AUTH PLAIN is not allowed: the connection has no TLS, so the password would go in clear text, \
                 the peer is not loopback and allow_cleartext_auth is not set",
            ),
            Error::NoTls => f.write_str("the server does not do STARTTLS, and the client does not go on without it"),
            Error::Tls(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

/// A blocking SMTP connection.
pub struct Client {
    stream: Transport,
    peer: SocketAddr,
    options: Options,
    deadline: Instant,
}

impl Client {
    /// Connects to `host`:`port`, over TLS as `options.tls` says, says
    /// `EHLO` and signs in when there is `options.auth`. The conversation
    /// after name resolution must finish within `options.timeout` (name
    /// resolution itself is a blocking std call, not bounded by it).
    pub fn connect(host: &str, port: u16, options: Options) -> Result<Client, Error> {
        // First, so that a name that no certificate can be for is refused
        // before any connection is made.
        let secure = match &options.tls {
            Some(tls) => Some((tls.mode, secure::client_config(host, tls)?)),
            None => None,
        };
        let deadline = Instant::now().checked_add(options.timeout).ok_or(Error::BadRequest("the timeout is too long"))?;
        let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|e| Error::Connect(e.kind()))?.collect();
        let mut last_error = None;
        for addr in addrs {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Timeout);
            }
            match TcpStream::connect_timeout(&addr, left) {
                Ok(stream) => return Client::begin(stream, addr, options, secure, deadline),
                Err(e) => last_error = Some(e),
            }
        }
        Err(Error::Connect(last_error.map_or(io::ErrorKind::NotFound, |e| e.kind())))
    }

    /// The conversation up to the point where a message can be sent, on a
    /// socket that is connected to `peer`.
    pub(crate) fn begin(
        stream: TcpStream,
        peer: SocketAddr,
        options: Options,
        secure: Option<(TlsMode, Arc<ClientConfig>)>,
        deadline: Instant,
    ) -> Result<Client, Error> {
        let mut client = Client { stream: Transport::Plain(stream), peer, options, deadline };
        match secure {
            None => {
                client.read_completion()?; // the 220 greeting
                client.ehlo()?;
            }
            Some((TlsMode::Implicit, config)) => {
                client = client.encrypted(config)?;
                client.read_completion()?;
                client.ehlo()?;
            }
            Some((TlsMode::StartTls, config)) => {
                client.read_completion().map_err(before_tls)?;
                if !client.ehlo().map_err(before_tls)? {
                    return Err(Error::NoTls);
                }
                client.starttls()?;
                client = client.encrypted(config)?;
                // RFC 3207 section 4.2: the server has forgotten the first
                // EHLO, and what it answered then counts for nothing.
                client.ehlo()?;
            }
        }
        let auth = client.options.auth.clone();
        if let Some((user, password)) = auth {
            client.auth_plain(&user, &password)?;
        }
        Ok(client)
    }

    /// The same client inside TLS. It takes the plain one: when the
    /// handshake fails there is no client left that could go on.
    fn encrypted(self, config: Arc<ClientConfig>) -> Result<Client, Error> {
        let Client { stream, peer, options, deadline } = self;
        Ok(Client { stream: stream.encrypted(config, deadline)?, peer, options, deadline })
    }

    /// Sends one message: `MAIL FROM`, `RCPT TO` for each recipient,
    /// `DATA` with the message bytes (dot-stuffed). `from` and `to` are
    /// addresses without a name, `user@host`, as `Mailbox::address` gives
    /// them. Every CR and LF of `message` must be part of a CRLF. After a
    /// refusal of the server the transaction is reset, so the connection
    /// can send again.
    ///
    /// `Ok` says that the server has taken the message. `Error::Server`,
    /// `Error::BadRequest` and `Error::Address` say that it has not. After
    /// any other error, such as a timeout or a connection that was cut,
    /// nobody can tell: it may have come between the end of the message and
    /// the server's answer to it. Sending the message again can then
    /// deliver it twice.
    pub fn send(&mut self, from: &str, to: &[String], message: &[u8]) -> Result<(), Error> {
        let from = check_address(None, from)?;
        let to = to.iter().enumerate().map(|(i, to)| check_address(Some(i), to)).collect::<Result<Vec<String>, Error>>()?;
        if to.is_empty() {
            return Err(Error::BadRequest("there is no recipient"));
        }
        if has_bare_line_break(message) {
            return Err(Error::BadRequest("the message has a CR or LF that is not part of a CRLF"));
        }
        let result = self.transaction(&from, &to, message);
        if matches!(result, Err(Error::Server(..))) {
            // The refusal is what the caller needs to see, not how this goes.
            let _ = self.command("RSET");
        }
        result
    }

    fn transaction(&mut self, from: &str, to: &[String], message: &[u8]) -> Result<(), Error> {
        self.command(&format!("MAIL FROM:<{from}>"))?;
        for recipient in to {
            self.command(&format!("RCPT TO:<{recipient}>"))?;
        }
        // The one command whose good reply is not a 2xx.
        self.write_all(b"DATA\r\n")?;
        if self.read_reply()? != 354 {
            return Err(Error::Protocol("a reply to DATA other than 354"));
        }
        // Dot-stuffing: a line starting with `.` is doubled (RFC 5321
        // section 4.5.2). The data is terminated by `<CRLF>.<CRLF>`
        // (RFC 5321 section 4.1.1.4): the message is first made to end
        // with CRLF, then `.\r\n` is sent, so a message that already
        // ends with CRLF does not gain a blank line.
        let stuffed = dot_stuff(message);
        self.write_all(&stuffed)?;
        if stuffed.ends_with(b"\r\n") {
            self.write_all(b".\r\n")?;
        } else {
            self.write_all(b"\r\n.\r\n")?;
        }
        self.read_completion()?;
        Ok(())
    }

    /// Says `QUIT` and closes the connection. An error here says that the
    /// connection did not end in order, and nothing about the messages: each
    /// `send` that gave `Ok` was taken by the server.
    pub fn quit(mut self) -> Result<(), Error> {
        let result = self.command("QUIT").map(drop);
        self.stream.shut_down();
        result
    }

    /// `EHLO` with this crate's name as the domain. Whether the server lists
    /// `STARTTLS` is the answer, and nothing else of its list is kept.
    fn ehlo(&mut self) -> Result<bool, Error> {
        self.write_all(b"EHLO openrattle.mail\r\n")?;
        let mut lines = 0;
        let mut starttls = false;
        let code = self.read_reply_lines(|text| {
            // The first line is the server's name and greeting (RFC 5321
            // section 4.1.1.1): no extension, whatever it says.
            starttls |= lines > 0 && secure::is_starttls(text);
            lines += 1;
        })?;
        completion(code)?;
        Ok(starttls)
    }

    /// `STARTTLS` (RFC 3207), up to where the handshake may begin. A refusal
    /// is `Error::NoTls`; its text is not passed on, since it comes from a
    /// server that has not proved who it is.
    fn starttls(&mut self) -> Result<(), Error> {
        self.write_all(b"STARTTLS\r\n")?;
        match self.read_reply() {
            Ok(220) => self.stream.nothing_waiting(),
            Ok(_) => Err(Error::Protocol("a reply to STARTTLS other than 220")),
            Err(Error::Server(..)) => Err(Error::NoTls),
            Err(e) => Err(e),
        }
    }

    /// `AUTH PLAIN`: the connection must be encrypted, the peer must be
    /// loopback, or the caller must have set `allow_cleartext_auth`.
    fn auth_plain(&mut self, username: &str, password: &str) -> Result<(), Error> {
        if !self.stream.is_encrypted() && !cleartext_auth_allowed(self.peer.ip(), self.options.allow_cleartext_auth) {
            return Err(Error::AuthNotAllowed);
        }
        if username.contains('\0') || password.contains('\0') {
            return Err(Error::BadRequest("a user name or password with a NUL byte"));
        }
        // AUTH PLAIN: base64 of \0username\0password.
        let token = base64(format!("\0{username}\0{password}").as_bytes());
        // Of a refusal only the code stays: a server that does not know the
        // command may repeat the line, and an error may be written to a log.
        self.command(&format!("AUTH PLAIN {token}")).map(drop).map_err(|error| match error {
            Error::Server(code, _) => Error::Server(code, "the server refused AUTH PLAIN".to_string()),
            other => other,
        })
    }

    /// Sends one command line and reads the reply that completes it.
    fn command(&mut self, line: &str) -> Result<u16, Error> {
        self.write_all(line.as_bytes())?;
        self.write_all(b"\r\n")?;
        self.read_completion()
    }

    /// Reads a reply that must be a 2xx. A 3xx means that the server waits
    /// for more, and SMTP has no 1xx (RFC 5321 section 4.2.1): neither says
    /// that the command was done.
    fn read_completion(&mut self) -> Result<u16, Error> {
        completion(self.read_reply()?)
    }

    /// Reads a reply, which may span several lines: each line is a
    /// three-digit code, a separator (space for the last line, dash for
    /// continuation) and text. The last line may be the code alone (RFC
    /// 5321 section 4.2). Its code of 400 or more is an `Error::Server`
    /// with its code and text.
    fn read_reply(&mut self) -> Result<u16, Error> {
        self.read_reply_lines(|_| {})
    }

    /// `read_reply`, with the text of each line given to `each` as it comes.
    /// The lines are not kept: their number has no limit but the deadline.
    fn read_reply_lines(&mut self, mut each: impl FnMut(&str)) -> Result<u16, Error> {
        let (code, text) = loop {
            let line = self.read_line()?;
            let bytes = line.as_bytes();
            if bytes.len() < 3 || !bytes[..3].iter().all(|b| b.is_ascii_digit()) {
                return Err(Error::Protocol("a reply line without a three-digit code"));
            }
            let separator = bytes.get(3).copied().unwrap_or(b' ');
            if separator != b' ' && separator != b'-' {
                return Err(Error::Protocol("a reply line with a bad separator"));
            }
            // The three code bytes are ASCII digits and the separator, if
            // there is one, is ASCII, so the code and the text start and
            // end on char boundaries.
            let code: u16 = line[..3].parse().map_err(|_| Error::Protocol("a reply code that is not a number"))?;
            let text = line.get(4..).unwrap_or("").to_string();
            each(&text);
            if separator == b' ' {
                break (code, text);
            }
        };
        if code >= 400 {
            return Err(Error::Server(code, text));
        }
        Ok(code)
    }

    /// Reads one line, ending at CRLF, up to the deadline. One byte at a
    /// time, so that nothing after the line is taken off the connection:
    /// there is no buffer in which a reply from before the TLS handshake
    /// could wait and be read after it.
    fn read_line(&mut self) -> Result<String, Error> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if self.stream.read(&mut byte, self.deadline)? == 0 {
                return Err(Error::Io(io::ErrorKind::UnexpectedEof));
            }
            if byte[0] == b'\n' {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            line.push(byte[0]);
            if line.len() > 512 {
                return Err(Error::Protocol("a reply line longer than 512 bytes"));
            }
        }
    }

    /// Writes all of `bytes`, stopping at the deadline.
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.stream.write_all(bytes, self.deadline)
    }
}

/// A refusal that came before `STARTTLS`: its code, without its text.
fn before_tls(error: Error) -> Error {
    match error {
        Error::Server(code, _) => Error::RefusedBeforeTls(code),
        error => error,
    }
}

/// The code of a reply that must be a 2xx.
fn completion(code: u16) -> Result<u16, Error> {
    if code / 100 != 2 {
        return Err(Error::Protocol("a reply other than 2xx to a finished command"));
    }
    Ok(code)
}

/// Whether `AUTH PLAIN` may be sent to `peer` on a connection without TLS:
/// the peer must be loopback, or the caller must have set
/// `allow_cleartext_auth` explicitly. Otherwise the password would cross
/// the network in clear text (base64 does not encrypt).
pub(crate) fn cleartext_auth_allowed(peer: IpAddr, allow_cleartext: bool) -> bool {
    let loopback = match peer {
        IpAddr::V4(a) => a.is_loopback(),
        IpAddr::V6(a) => a.is_loopback(),
    };
    loopback || allow_cleartext
}

/// The address to write into a command, for the sender or the recipient
/// with this index. ASCII control bytes other than HTAB (which `Mailbox::parse`
/// trims at the edges), spaces and angle brackets could inject a new SMTP
/// command and are refused, also where an address may have them, in quotes.
/// The rest has to be an address, and what is returned is made of its parts.
fn check_address(recipient: Option<usize>, address: &str) -> Result<String, Error> {
    if address.is_empty() {
        return Err(Error::BadRequest("an address is empty"));
    }
    for c in address.chars() {
        if (c.is_ascii_control() && c != '\t') || matches!(c, ' ' | '<' | '>') {
            return Err(Error::BadRequest(match recipient {
                None => "the sender address contains a character that could inject a command",
                Some(_) => "a recipient address contains a character that could inject a command",
            }));
        }
    }
    match Mailbox::parse(address) {
        Ok(mailbox) => Ok(mailbox.address()),
        Err(error) => Err(Error::Address { recipient, error }),
    }
}

/// Doubles every line that starts with `.` (RFC 5321 section 4.5.2), so
/// the server does not mistake it for the end of the data. A line starts
/// at the beginning of the message or after a CRLF: `send` has refused
/// any other CR or LF.
fn dot_stuff(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 16);
    for (i, &b) in message.iter().enumerate() {
        let at_line_start = i == 0 || (i >= 2 && message[i - 1] == b'\n' && message[i - 2] == b'\r');
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
    }
    out
}

/// Whether `message` has a CR without an LF after it, or an LF without a CR
/// before it (RFC 5321 section 2.3.8 forbids both).
fn has_bare_line_break(message: &[u8]) -> bool {
    message.iter().enumerate().any(|(i, &b)| match b {
        b'\r' => message.get(i + 1) != Some(&b'\n'),
        b'\n' => i == 0 || message[i - 1] != b'\r',
        _ => false,
    })
}
