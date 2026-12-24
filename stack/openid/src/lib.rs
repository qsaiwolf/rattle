// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

//! `openid`: signs people in at any OpenID Connect provider, from the button to a checked ID token
//! (OpenID Connect Core 1.0, section 3.1: the authorization code flow, always with PKCE). See issue #1408.
//! `AccountSignIn` does the same at GitHub and Discord, which have no ID token and tell who it is themselves (#1411).
//!
//! Owns: the requests to the provider over `https` (its discovery document, its keys, the change of the code for
//! tokens, a person's profile, the renewal and the return of a token), the sign-ins that wait for the person to come back, and the cookie that ties each to one browser.
//! Never absorbs: the checks themselves, which are pure and in `auth` (`oauth`, `discovery`, `jwk`, `id_token`),
//! who a person is in the app, the app's own session, and the clock: `now`, in seconds since 1970, is an argument.
//!
//! ```text
//!   let sign_in = SignIn::connect(app, roots, now)?;    // once, at start
//!   GET /sign-in         sign_in.start(request, now)    // the answer that sends the browser to the provider
//!   GET /sign-in/back    sign_in.finish(request, body, now)  // the person, or why not
//!
//!   sign_in.profile(&person)                            // the name and the email address
//!   sign_in.renew(refresh_token, now)                   // later: a new access token, without the person
//!   sign_in.revoke(refresh_token, now)                  // at sign-out: the provider forgets the token
//! ```
//!
//! The properties it keeps, tested in `tests.rs` against a provider on loopback that speaks real TLS:
//!
//! - Every address is `https`, and a provider whose certificate does not lead to the roots given is not spoken to.
//!   A redirect from the provider's own endpoints is not followed.
//! - The verifier, the state and the nonce are made for one sign-in from the OS random source, stay on the server,
//!   and are forgotten when that browser comes back with the state, before anything else is looked at. So each is
//!   used once, whether or not the sign-in worked.
//! - Only the browser that started a sign-in can finish it. A link with somebody else's code and state does nothing.
//! - A sign-in waits at most `LIFETIME` seconds and at most `MAX_WAITING` wait; past that the oldest is dropped, so
//!   the memory used is bounded and a flood cannot shut the door for longer than it lasts.
//! - No claim is given out before `auth::id_token::verify` took the token. When a token names a key that is not
//!   known, the keys are fetched again once, and not more often than every `KEY_WAIT` seconds; keys older than
//!   `KEY_AGE` are fetched again before they are used.
//! - A profile answer about somebody else than the person who signed in is refused.
//! - A name that came through the browser, as Apple's does, fills a gap at most. An address that came so is not read.
//! - A provider without an ID token is asked who holds the access token, and only one that this server got for its own
//!   code. An answer without a usable id signs nobody in.
//! - A renewal always leaves the refresh token to use next: the new one, or the old one when none came.
//! - The client secret, the code and the tokens are in no error and in no `Debug`, and neither is a profile.

use auth::discovery::{self, Document};
use auth::id_token::{self, Expected, IdToken, Issuer};
use auth::jwk::{KeySet, SetError};
use auth::oauth::{self, AuthorizationRequest, Nonce, RedirectResult, State, Token, Verifier};
use auth::providers::ClientAuth;
use client::{Options, Roots};
use session::base64url;
use session::cookie::{Cookies, SameSite, SetCookie};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use known::Names;
use waiting::{Pending, Waiting};

mod account;
mod apple;
pub mod desktop;
mod known;
mod profile;
mod waiting;

pub use account::{Account, AccountSignIn};
pub use apple::AppleKey;
pub use known::{Tenant, TokenIssuer};
pub use profile::Profile;
pub use waiting::{LIFETIME, MAX_WAITING};

/// The cookie that names the browser. It holds a random value and nothing else.
pub const COOKIE: &str = "__Host-openid";
/// The same for a provider that sends the person back with a form. A browser sends this one along from another
/// site's page, so it has a name of its own: a sign-in elsewhere does not write over it with a stricter one.
pub const FORM_COOKIE: &str = "__Host-openid-form";
/// The fewest seconds between two fetches of the keys because a token named an unknown one.
pub const KEY_WAIT: u64 = 60;
/// The most seconds that keys are used for, so one that the provider withdrew does not stay good here.
pub const KEY_AGE: u64 = 24 * 60 * 60;
/// How long one request to the provider may take.
const TIMEOUT: Duration = Duration::from_secs(10);

/// How the app proves at the provider that it is the app.
#[derive(Clone)]
pub enum Secret {
    /// Not at all: it was registered without a secret.
    None,
    /// With the text that the provider gave.
    Text(String),
    /// With a key of its own, the way Apple asks for it.
    Apple(AppleKey),
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("hidden")
    }
}

/// The app's registration at the provider. `App::google`, `App::gitlab`, `App::entra` and `App::apple` fill in theirs.
#[derive(Clone, Debug)]
pub struct App {
    /// The provider's issuer address. A setting, never a visitor's input: whoever names it decides who may sign in.
    pub issuer: String,
    /// `TokenIssuer::Same`, unless the provider is known to differ.
    pub token_issuer: TokenIssuer,
    pub client_id: String,
    pub client_secret: Secret,
    /// The full address of the route that calls `finish`, as registered.
    pub redirect_uri: String,
    /// What to ask for, with spaces between; `openid` has to be there.
    pub scope: String,
    /// More parameters for the address that the browser is sent to, such as `("access_type", "offline")` for Google.
    /// With `("response_mode", "form_post")` the person comes back in a POST, and `finish` reads its body.
    pub extra: &'static [(&'static str, &'static str)],
}

impl App {
    /// Whether it asks for an ID token (OpenID Connect Core 1.0, section 3.1.2.1).
    fn asks_for_an_id_token(&self) -> bool {
        self.scope.split(' ').any(|scope| scope == "openid")
    }

    fn comes_back_in_a_form(&self) -> bool {
        self.extra.contains(&("response_mode", "form_post"))
    }

    fn cookie(&self) -> &'static str {
        if self.comes_back_in_a_form() { FORM_COOKIE } else { COOKIE }
    }
}

/// Why a sign-in could not be prepared, started or finished. For the server's log; tell the person only that it did
/// not work and that they can try again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The issuer is not a plain `https` address, or the scope lacks `openid`.
    Settings(&'static str),
    /// The provider could not be reached, or its certificate was refused.
    Http(client::Error),
    /// The provider answered with this status where a 200 was needed.
    Status(u16),
    /// An answer that is not text.
    NotText,
    /// The discovery document was refused.
    Discovery(discovery::Refused),
    /// The key set was refused.
    Keys(SetError),
    /// The OS gave no random bytes.
    Random(crypto::random::Error),
    /// A request could not be built: a value too long, or an endpoint that cannot be used.
    Request(oauth::Refused),
    /// This browser has no such sign-in waiting: never started, started elsewhere, too old, or finished already.
    NotStarted,
    /// The address that the person came back to was refused.
    Redirect(oauth::RedirectRefused),
    /// The provider or the person said no: the `error` code, such as `access_denied`.
    Denied(String),
    /// The provider refused a code or a token: the `error` code, such as `invalid_grant`.
    TokenDenied(String),
    /// The answer of the token endpoint could not be read.
    Token(oauth::ReadRefused),
    /// The provider gave tokens, but no ID token.
    NoIdToken,
    /// The ID token was refused.
    IdToken(id_token::Failure),
    /// The profile is not the JSON that was asked for, names nobody, or is about somebody else.
    Profile,
    /// The provider's document names no address for this.
    NotOffered,
}

/// Somebody who signed in.
#[derive(Clone, Debug)]
pub struct SignedIn {
    /// Who: find the account by `id.issuer()` and `id.subject()` together, never by the email address.
    pub id: IdToken,
    /// The tokens for the provider's own services. They are secrets.
    pub token: Token,
    /// What the browser told, unsigned.
    unsigned: Profile,
}

struct Keys {
    set: Arc<KeySet>,
    /// When the provider last answered with these keys.
    fetched: u64,
    /// When the provider was last asked for them.
    asked: u64,
}

/// What every sign-in with a code does, whatever then says who the person is.
struct Flow {
    app: App,
    document: Document,
    options: Options,
    /// The `User-Agent` field, for a provider that wants one.
    agent: Option<&'static str>,
    waiting: Waiting,
}

/// A person who came back with a good code.
struct Back {
    token: Token,
    nonce: Nonce,
    /// What the browser told, unsigned.
    unsigned: Profile,
}

/// Sign-in at one provider. Make one at start and share it between the threads.
pub struct SignIn {
    flow: Flow,
    /// The issuers that its tokens may name.
    names: Names,
    keys: Mutex<Keys>,
    /// Held while the keys are fetched, so many sign-ins at once make one request.
    fetching: Mutex<()>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl SignIn {
    /// Reads the provider's document and its keys. `roots` are the certificates to trust for `https`.
    pub fn connect(app: App, roots: Arc<Roots>, now: u64) -> Result<SignIn, Error> {
        if !app.asks_for_an_id_token() {
            return Err(Error::Settings("the scope has to hold openid"));
        }
        let names = Names::of(&app)?;
        let url = discovery::url(&app.issuer).ok_or(Error::Settings("the issuer has to be a plain https address"))?;
        let options = Options { timeout: TIMEOUT, max_body: discovery::MAX_DOCUMENT, tls: Some(roots), ..Options::default() };
        let document = discovery::read(&get(&url, &options)?, &names.in_document(&app)).map_err(Error::Discovery)?;
        let set = Arc::new(fetch_keys(&document, &options)?);
        let keys = Mutex::new(Keys { set, fetched: now, asked: now });
        let flow = Flow { app, document, options, agent: None, waiting: Waiting::new(MAX_WAITING) };
        Ok(SignIn { flow, names, keys, fetching: Mutex::new(()) })
    }

    /// Starts a sign-in: the answer that sends this browser to the provider.
    pub fn start(&self, request: &http::request::Request, now: u64) -> Result<http::response::Response, Error> {
        self.flow.start(request, now)
    }

    /// Finishes a sign-in: `request` is the browser's, at the redirect address, and `body` is its body. That is read
    /// only for a provider that sends the person back with a form, and then the address is not.
    ///
    /// Start the app's own session for the account of `id`, with a new session id, and send the browser on.
    pub fn finish(&self, request: &http::request::Request, body: &[u8], now: u64) -> Result<SignedIn, Error> {
        let Back { token, nonce, unsigned } = self.flow.finish(request, body, now)?;
        let text = token.id_token.as_deref().ok_or(Error::NoIdToken)?;
        let id = self.check(text, &nonce, now)?;
        Ok(SignedIn { id, token, unsigned })
    }

    /// Reads the person's name and email address: from the ID token, and from the provider's userinfo address when
    /// the token lacks one of them and there is such an address. For them, `scope` has to hold `profile` and
    /// `email`. A provider that tells neither is no error.
    ///
    /// Apple tells the name only at the person's first sign-in, and through their browser, where they can change it.
    ///
    /// Call it right after `finish`. If it fails, the person is still signed in.
    pub fn profile(&self, person: &SignedIn) -> Result<Profile, Error> {
        let told = Profile::read(|name| person.id.claim(name));
        let Some(url) = self.flow.document.userinfo_endpoint.as_deref().filter(|_| !told.is_whole()) else {
            return Ok(told.or(person.unsigned.clone()));
        };
        let claims = match self.flow.ask(url, &person.token)? {
            (200, text) => json::decode(&text).map_err(|_| Error::Profile)?,
            (status, _) => return Err(Error::Status(status)),
        };
        // OpenID Connect Core 1.0, section 5.3.2: the claims are used only when the subject is the same.
        if claims.get("sub").and_then(json::Value::as_str) != Some(person.id.subject()) {
            return Err(Error::Profile);
        }
        Ok(told.or(Profile::read(|name| claims.get(name))).or(person.unsigned.clone()))
    }

    /// Gets a new access token with a refresh token, while the person is away (RFC 6749, section 6).
    ///
    /// Store the `refresh_token` of the answer over the old one: it is always there, and the old one may be dead
    /// already. So renew once at a time for each person: a provider that sees an old one again may end them all.
    /// `Error::TokenDenied` with `invalid_grant` means that the person has to sign in again. An ID token that comes
    /// along was not checked and is left out; who the person is does not change.
    pub fn renew(&self, refresh_token: &str, now: u64) -> Result<Token, Error> {
        self.flow.renew(refresh_token, now)
    }

    /// Gives a token back, so that nobody can use it any more (RFC 7009). Give the refresh token when there is one:
    /// the provider then ends the access tokens made from it too, if it can. This ends neither the app's own session
    /// nor the person's at the provider.
    ///
    /// A token that the provider does not know is no error. After an error, take the token to be alive still.
    pub fn revoke(&self, token: &str, now: u64) -> Result<(), Error> {
        self.flow.revoke(token, now)
    }

    /// Checks an ID token with the provider's keys, and once more with fresh ones when it names an unknown key.
    fn check(&self, token: &str, nonce: &Nonce, now: u64) -> Result<IdToken, Error> {
        self.names.expect(|issuer| self.check_from(issuer, token, nonce, now))
    }

    fn check_from(&self, issuer: Issuer, token: &str, nonce: &Nonce, now: u64) -> Result<IdToken, Error> {
        let expected = Expected::new(issuer, &self.flow.app.client_id, nonce.as_str());
        let (mut set, fetched) = {
            let keys = lock(&self.keys);
            (Arc::clone(&keys.set), keys.fetched)
        };
        if now.abs_diff(fetched) > KEY_AGE {
            set = self.fresh_keys(&set, now)?.ok_or(Error::IdToken(id_token::Failure::UnknownKey))?;
        }
        match id_token::verify(&set, token, now, &expected) {
            Err(id_token::Failure::UnknownKey) => {
                let fresh = self.fresh_keys(&set, now)?.ok_or(Error::IdToken(id_token::Failure::UnknownKey))?;
                id_token::verify(&fresh, token, now, &expected).map_err(Error::IdToken)
            }
            checked => checked.map_err(Error::IdToken),
        }
    }

    /// Keys newer than `seen`, from the provider or from another sign-in that has just fetched them. `None` when the
    /// provider was asked less than `KEY_WAIT` seconds ago.
    fn fresh_keys(&self, seen: &Arc<KeySet>, now: u64) -> Result<Option<Arc<KeySet>>, Error> {
        let _turn = lock(&self.fetching);
        {
            let mut keys = lock(&self.keys);
            if !Arc::ptr_eq(&keys.set, seen) {
                return Ok(Some(Arc::clone(&keys.set)));
            }
            if now.abs_diff(keys.asked) < KEY_WAIT {
                return Ok(None);
            }
            keys.asked = now;
        }
        let set = Arc::new(fetch_keys(&self.flow.document, &self.flow.options)?);
        let mut keys = lock(&self.keys);
        keys.set = Arc::clone(&set);
        keys.fetched = now;
        Ok(Some(set))
    }
}

impl Flow {
    fn start(&self, request: &http::request::Request, now: u64) -> Result<http::response::Response, Error> {
        // One name for each browser, so sign-ins in two tabs do not disturb each other.
        let browser = match browser_of(request, self.app.cookie()) {
            Some(browser) => browser,
            None => base64url::encode(&random()?),
        };
        // Three buffers: the state is in the address, and must say nothing about the other two.
        let verifier = Verifier::new(&random()?).map_err(Error::Request)?;
        let state = State::new(&random()?).map_err(Error::Request)?;
        let nonce = Nonce::new(&random()?).map_err(Error::Request)?;
        let asked = AuthorizationRequest {
            client_id: &self.app.client_id,
            redirect_uri: &self.app.redirect_uri,
            scope: Some(&self.app.scope),
            state: &state,
            verifier: &verifier,
            resource: None,
            nonce: self.app.asks_for_an_id_token().then_some(&nonce),
            extra: self.app.extra,
        };
        let address = oauth::authorization_url(&self.document.authorization_endpoint, &asked).map_err(Error::Request)?;
        let same_site = if self.app.comes_back_in_a_form() { SameSite::None } else { SameSite::Lax };
        let cookie = SetCookie::new(self.app.cookie(), &browser).max_age(LIFETIME).same_site(same_site);
        self.waiting.put(Pending { browser, verifier, state, nonce, started: now }, now);
        let answer = http::response::Response::new(302)
            .header("Location", &address)
            .and_then(|answer| answer.header("Cache-Control", "no-store"))
            .map_err(|_| Error::Request(oauth::Refused::Endpoint))?;
        cookie.add_to(answer).map_err(|_| Error::Settings("the cookie could not be written"))
    }

    fn finish(&self, request: &http::request::Request, body: &[u8], now: u64) -> Result<Back, Error> {
        let form = self.app.comes_back_in_a_form();
        let query = if form { std::str::from_utf8(body).unwrap_or("") } else { request.query.as_deref().unwrap_or("") };
        // Taken out first: from here on this state, nonce and verifier are used up.
        let pending = browser_of(request, self.app.cookie())
            .zip(state_of(query))
            .and_then(|(browser, state)| self.waiting.take(&browser, &state, now))
            .ok_or(Error::NotStarted)?;
        let issuer = self.document.iss_parameter.then_some(self.document.issuer.as_str());
        let code = match oauth::check_redirect(query, &pending.state, issuer).map_err(Error::Redirect)? {
            RedirectResult::Code(code) => code,
            RedirectResult::Error { error, .. } => return Err(Error::Denied(error)),
        };
        let token = self.change(&code, &pending.verifier, now)?;
        let name = oauth::redirect_parameter(query, "user").filter(|_| form).and_then(|user| apple::name(&user));
        Ok(Back { token, nonce: pending.nonce, unsigned: Profile { name, email: None, email_verified: None } })
    }

    /// Changes the code for tokens at the token endpoint.
    fn change(&self, code: &str, verifier: &Verifier, now: u64) -> Result<Token, Error> {
        self.tokens(now, |secret| oauth::code_request_body(code, &self.app.client_id, &self.app.redirect_uri, verifier, secret))
    }

    fn renew(&self, refresh_token: &str, now: u64) -> Result<Token, Error> {
        let mut token = self.tokens(now, |secret| oauth::refresh_request_body(refresh_token, &self.app.client_id, secret))?;
        token.refresh_token.get_or_insert_with(|| refresh_token.to_string());
        token.id_token = None;
        Ok(token)
    }

    fn revoke(&self, token: &str, now: u64) -> Result<(), Error> {
        let url = self.document.revocation_endpoint.as_deref().ok_or(Error::NotOffered)?;
        match self.post(url, now, |secret| oauth::revocation_request_body(token, &self.app.client_id, secret))? {
            (200, _) => Ok(()),
            (status, text) => Err(denied(status, &text)),
        }
    }

    /// Asks the token endpoint for tokens.
    fn tokens(&self, now: u64, body: impl FnOnce(Option<&str>) -> Result<String, oauth::Refused>) -> Result<Token, Error> {
        let (status, text) = self.post(&self.document.token_endpoint, now, body)?;
        // GitHub says no with a 200 as well.
        if status == 200 && oauth::parse_error_response(&text).is_err() {
            return oauth::parse_token_response(&text).map_err(Error::Token);
        }
        Err(denied(status, &text))
    }

    /// Posts a form as this app. `body` gets the secret when it goes in the form.
    fn post(&self, url: &str, now: u64, body: impl FnOnce(Option<&str>) -> Result<String, oauth::Refused>) -> Result<(u16, String), Error> {
        let secret = match &self.app.client_secret {
            Secret::None => None,
            Secret::Text(secret) => Some(secret.clone()),
            Secret::Apple(key) => Some(key.secret(&self.app.client_id, &self.app.issuer, now)),
        };
        let secret = secret.as_deref();
        let body = body(secret.filter(|_| self.document.client_auth == ClientAuth::Parameters)).map_err(Error::Request)?;
        let mut request = form_request(url).map_err(Error::Http)?;
        if let (Some(secret), ClientAuth::Basic) = (secret, self.document.client_auth) {
            let basic = oauth::basic_authorization(&self.app.client_id, secret).map_err(Error::Request)?;
            request = request.header("Authorization", &basic).map_err(Error::Http)?;
        }
        self.send(request.body(body.as_bytes()))
    }

    /// What `url` tells the holder of this access token.
    fn ask(&self, url: &str, token: &Token) -> Result<(u16, String), Error> {
        let request = client::request::Request::new("GET", url)
            .and_then(|r| r.header("Accept", "application/json"))
            .and_then(|r| r.header("Authorization", &format!("Bearer {}", token.access_token)))
            .map_err(Error::Http)?;
        self.send(request)
    }

    fn send(&self, request: client::request::Request) -> Result<(u16, String), Error> {
        let request = match self.agent {
            Some(agent) => request.header("User-Agent", agent).map_err(Error::Http)?,
            None => request,
        };
        send(&request, &self.options)
    }
}

/// Why the provider said no. RFC 6749 section 5.2: the reason is in the body. Something in front of the provider may
/// answer otherwise.
fn denied(status: u16, text: &str) -> Error {
    oauth::parse_error_response(text).map_or(Error::Status(status), |refused| Error::TokenDenied(refused.error))
}

/// 256 bits from the OS.
fn random() -> Result<[u8; oauth::MIN_RANDOM], Error> {
    crypto::random::array().map_err(Error::Random)
}

/// The name of the browser in the cookie `name`, when it sent exactly one that could be ours.
fn browser_of(request: &http::request::Request, name: &str) -> Option<String> {
    let cookies = Cookies::from_request(request);
    match cookies.all(name).as_slice() {
        [one] if base64url::decode(one).is_ok_and(|bytes| bytes.len() == oauth::MIN_RANDOM) => Some(one.to_string()),
        _ => None,
    }
}

/// The first `state` of a query. `oauth::check_redirect` reads the query in full and refuses a second one.
fn state_of(query: &str) -> Option<String> {
    query.split('&').find_map(|part| part.strip_prefix("state=")).and_then(http::router::percent_decode)
}

fn fetch_keys(document: &Document, options: &Options) -> Result<KeySet, Error> {
    key_set(&document.jwks_uri, options)
}

fn key_set(url: &str, options: &Options) -> Result<KeySet, Error> {
    KeySet::from_json(&get(url, options)?).map_err(Error::Keys)
}

fn form_request(url: &str) -> Result<client::request::Request, client::Error> {
    client::request::Request::new("POST", url)
        .and_then(|request| request.header("Content-Type", "application/x-www-form-urlencoded"))
        .and_then(|request| request.header("Accept", "application/json"))
}

/// The text at `url`. Anything but a 200 is an error, a redirect too.
fn get(url: &str, options: &Options) -> Result<String, Error> {
    let request = client::request::Request::new("GET", url).and_then(|r| r.header("Accept", "application/json")).map_err(Error::Http)?;
    match send(&request, options)? {
        (200, text) => Ok(text),
        (status, _) => Err(Error::Status(status)),
    }
}

fn send(request: &client::request::Request, options: &Options) -> Result<(u16, String), Error> {
    let answer = client::send(request, options).map_err(Error::Http)?;
    let text = String::from_utf8(answer.body).map_err(|_| Error::NotText)?;
    Ok((answer.status, text))
}

#[cfg(test)]
mod tests;
