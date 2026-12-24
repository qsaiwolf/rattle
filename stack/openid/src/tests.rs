// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

//! Whole sign-ins against a provider on loopback that speaks real TLS and checks what it is sent: the code is good
//! once, for the redirect address, the challenge and the client it was given for. The browser is a cookie and an
//! address. Everything goes over sockets but `start` and `finish`, which take the request the app's server read.

use super::*;
use auth::id_token::Failure;
use crypto::sha2::sha256;
use http::request::Request;
use http::response::Response;
use http::router::Router;
use server::{Call, Handler, Stopper};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;

mod account;
mod apple;
mod certificates;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod desktop;
mod known;

const NOW: u64 = 1_800_000_000;
const CLIENT: &str = "the app";
const SECRET: &str = "s3cret & more";
/// `the%20app:s3cret%20%26%20more`, in base64.
const BASIC: &str = "Basic dGhlJTIwYXBwOnMzY3JldCUyMCUyNiUyMG1vcmU=";
const BACK: &str = "https://app.example/sign-in/back";
/// A provider that has every address this crate can use.
const OFFERS: &str = r#""userinfo_endpoint":"{at}/userinfo","revocation_endpoint":"{at}/revoke","#;

/// How the provider behaves, changed by each test.
struct Behaviour {
    /// Put before the endpoints in the document, with `{at}` for the provider's address.
    document: &'static str,
    /// The key that signs, and the name it goes by in the token.
    signs: (u8, &'static str),
    /// The keys that the provider shows.
    shows: Vec<(u8, &'static str)>,
    /// Put in each key, with `{at}` for the provider's address.
    key_members: &'static str,
    /// Whether this is the app's secret, for the provider at this address.
    secret: fn(&str, &str) -> bool,
    /// The test's desktop registration has only a public client ID.
    public: bool,
    token_gate: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
    /// The scope that the app has to ask for.
    scope: &'static str,
    /// A part of the claims, and what stands there instead, with `{at}` in both.
    claims: (&'static str, &'static str),
    issued_at: u64,
    /// What each endpoint answers in place of its own answer; `{at}` works in the document.
    documents: Option<(u16, String)>,
    keys: Option<(u16, &'static str)>,
    token: Option<(u16, &'static str)>,
    revoked: Option<(u16, &'static str)>,
    /// What it gives for a good code, in place of its own tokens.
    tokens: Option<&'static str>,
    /// What it tells about the person who holds the access token, and about their addresses.
    person: (u16, &'static str),
    emails: (u16, &'static str),
    /// Each renewal ends the refresh token and gives a new one.
    rotates: bool,
}

/// What the provider remembers of a code it gave.
struct Given {
    code: String,
    challenge: String,
    redirect_uri: String,
    nonce: String,
}

struct Inside {
    issuer: String,
    behaviour: Mutex<Behaviour>,
    given: Mutex<Vec<Given>>,
    codes: AtomicUsize,
    key_fetches: AtomicUsize,
    /// The `Authorization` field and the body of each token request.
    token_requests: Mutex<Vec<(Option<String>, String)>>,
    profile_requests: AtomicUsize,
    /// The `User-Agent` field of each request for a token, a person or their addresses.
    agents: Mutex<Vec<Option<String>>>,
    /// How many refresh tokens it gave, and the one that is good.
    refresh: Mutex<(usize, Option<String>)>,
}

struct Provider {
    inside: Arc<Inside>,
    stopper: Stopper,
    served: Option<JoinHandle<std::io::Result<()>>>,
}

impl Drop for Provider {
    fn drop(&mut self) {
        self.stopper.stop(Duration::from_secs(5));
        let _ = self.served.take().map(JoinHandle::join);
    }
}

/// The value of `name` in a query or a form.
fn field(text: &str, name: &str) -> Option<String> {
    text.split('&').find_map(|part| part.strip_prefix(name)?.strip_prefix('=')).and_then(http::router::percent_decode)
}

fn json(status: u16, text: &str) -> Response {
    let mut response = Response::new(status);
    response.body = text.as_bytes().to_vec();
    response.header("Content-Type", "application/json").unwrap()
}

/// Whether the request shows the app's id, and its secret in one of the two places.
fn is_the_app(authorization: Option<&str>, body: &str, secret: impl Fn(&str) -> bool) -> bool {
    let shown = authorization == Some(BASIC) || field(body, "client_secret").is_some_and(|shown| secret(&shown));
    shown && field(body, "client_id").as_deref() == Some(CLIENT)
}

impl Inside {
    fn document(&self) -> Response {
        let behaviour = lock(&self.behaviour);
        if let Some((status, text)) = &behaviour.documents {
            return json(*status, &text.replace("{at}", &self.issuer));
        }
        let at = &self.issuer;
        let extra = behaviour.document.replace("{at}", at);
        json(200, &format!(
            r#"{{{extra}"issuer":"{at}","authorization_endpoint":"{at}/authorize","token_endpoint":"{at}/token","jwks_uri":"{at}/jwks","response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["ES256","RS256"]}}"#
        ))
    }

    fn keys(&self) -> Response {
        self.key_fetches.fetch_add(1, Ordering::SeqCst);
        let behaviour = lock(&self.behaviour);
        if let Some((status, text)) = behaviour.keys {
            return json(status, text);
        }
        let more = behaviour.key_members.replace("{at}", &self.issuer);
        let keys: Vec<String> = behaviour.shows.iter().map(|(n, kid)| {
            let point = certificates::key(*n).public_key();
            let (x, y) = (base64url::encode(&point[1..33]), base64url::encode(&point[33..]));
            format!(r#"{{{more}"kty":"EC","crv":"P-256","kid":"{kid}","x":"{x}","y":"{y}"}}"#)
        }).collect();
        json(200, &format!(r#"{{"keys":[{}]}}"#, keys.join(",")))
    }

    fn token(&self, authorization: Option<&str>, body: &str) -> Response {
        lock(&self.token_requests).push((authorization.map(str::to_string), body.to_string()));
        let mut behaviour = lock(&self.behaviour);
        if let Some((entered, resume)) = behaviour.token_gate.take() {
            entered.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(20)).unwrap();
        }
        if let Some((status, text)) = behaviour.token {
            return json(status, text);
        }
        let no = |code: &str| json(400, &format!(r#"{{"error":"{code}"}}"#));
        let client_matches = if behaviour.public {
            authorization.is_none() && field(body, "client_secret").is_none()
                && field(body, "client_id").as_deref() == Some(CLIENT)
        } else {
            is_the_app(authorization, body, |shown| (behaviour.secret)(&self.issuer, shown))
        };
        if !client_matches {
            return no("invalid_client");
        }
        if field(body, "grant_type").as_deref() == Some("refresh_token") {
            if field(body, "refresh_token") != lock(&self.refresh).1 {
                return no("invalid_grant");
            }
            let more = if behaviour.rotates { format!(r#","refresh_token":"{}""#, self.new_refresh_token()) } else { String::new() };
            return json(200, &format!(r#"{{"access_token":"a newer one","token_type":"Bearer","id_token":"unchecked"{more}}}"#));
        }
        let code = field(body, "code").unwrap_or_default();
        let mut given = lock(&self.given);
        let Some(at) = given.iter().position(|one| one.code == code) else {
            return no("invalid_grant");
        };
        let one = given.remove(at);
        let challenge = base64url::encode(&sha256(field(body, "code_verifier").unwrap_or_default().as_bytes()));
        let good = challenge == one.challenge
            && field(body, "redirect_uri").as_deref() == Some(&one.redirect_uri)
            && field(body, "grant_type").as_deref() == Some("authorization_code");
        if !good {
            return no("invalid_grant");
        }
        if let Some(text) = behaviour.tokens {
            return json(200, text);
        }
        let claims = format!(
            r#"{{"iss":"{}","sub":"24400320","aud":"{CLIENT}","nonce":"{}","exp":{},"iat":{}}}"#,
            self.issuer, one.nonce, behaviour.issued_at + 3600, behaviour.issued_at
        );
        let (old, new) = behaviour.claims;
        let (old, new) = (old.replace("{at}", &self.issuer), new.replace("{at}", &self.issuer));
        assert!(claims.contains(&old), "{old}");
        let (n, kid) = behaviour.signs;
        let header = if kid.is_empty() { r#"{"alg":"ES256"}"#.to_string() } else { format!(r#"{{"alg":"ES256","kid":"{kid}"}}"#) };
        let input = format!("{}.{}", base64url::encode(header.as_bytes()), base64url::encode(claims.replace(&old, &new).as_bytes()));
        let signature = base64url::encode(&certificates::key(n).sign(input.as_bytes()).to_bytes());
        let refresh = self.new_refresh_token();
        json(200, &format!(r#"{{"access_token":"an access token","token_type":"Bearer","expires_in":3600,"refresh_token":"{refresh}","id_token":"{input}.{signature}"}}"#))
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn authorize_desktop(&self, request: &Request) -> Response {
        let query = request.query.as_deref().unwrap();
        let ask = |name: &str| field(query, name).unwrap();
        assert_eq!(ask("response_type"), "code");
        assert_eq!(ask("client_id"), CLIENT);
        assert_eq!(ask("scope"), "openid email");
        assert_eq!(ask("code_challenge_method"), "S256");
        let redirect_uri = ask("redirect_uri");
        let code = format!("code-{}", self.codes.fetch_add(1, Ordering::SeqCst));
        let given = Given { code: code.clone(), challenge: ask("code_challenge"), redirect_uri: redirect_uri.clone(), nonce: ask("nonce") };
        lock(&self.given).push(given);
        let state = ask("state");
        let issuer = self.issuer.replace(":", "%3A").replace("/", "%2F");
        Response::new(302).header("Location", &format!("{redirect_uri}?code={code}&state={state}&iss={issuer}")).unwrap()
    }

    fn new_refresh_token(&self) -> String {
        let mut refresh = lock(&self.refresh);
        refresh.0 += 1;
        let token = format!("refresh & {}", refresh.0);
        refresh.1 = Some(token.clone());
        token
    }

    fn profile(&self, authorization: Option<&str>, which: fn(&Behaviour) -> (u16, &'static str)) -> Response {
        self.profile_requests.fetch_add(1, Ordering::SeqCst);
        if authorization != Some("Bearer an access token") {
            return json(401, "");
        }
        let (status, text) = which(&lock(&self.behaviour));
        json(status, text)
    }

    fn note_agent(&self, call: &Call) {
        lock(&self.agents).push(call.request.header("User-Agent").map(str::to_string));
    }

    fn revoke(&self, authorization: Option<&str>, body: &str) -> Response {
        if let Some((status, text)) = lock(&self.behaviour).revoked {
            return json(status, text);
        }
        let secret = lock(&self.behaviour).secret;
        if !is_the_app(authorization, body, |shown| secret(&self.issuer, shown)) {
            return json(401, r#"{"error":"invalid_client"}"#);
        }
        // RFC 7009, section 2.2: a token that it does not know is no error.
        let mut refresh = lock(&self.refresh);
        refresh.1 = refresh.1.take().filter(|good| field(body, "token").as_ref() != Some(good));
        Response::new(200)
    }
}

impl Provider {
    fn new() -> Provider {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let inside = Arc::new(Inside {
            issuer: format!("https://{}", listener.local_addr().unwrap()),
            behaviour: Mutex::new(Behaviour {
                document: "",
                signs: (7, "k1"),
                shows: vec![(7, "k1")],
                key_members: "",
                secret: |_, shown| shown == SECRET,
                public: false,
                token_gate: None,
                scope: "openid email",
                claims: ("", ""),
                issued_at: NOW,
                documents: None,
                keys: None,
                token: None,
                revoked: None,
                tokens: None,
                person: (200, r#"{"sub":"24400320"}"#),
                emails: (404, ""),
                rotates: false,
            }),
            given: Mutex::new(Vec::new()),
            codes: AtomicUsize::new(0),
            key_fetches: AtomicUsize::new(0),
            token_requests: Mutex::new(Vec::new()),
            profile_requests: AtomicUsize::new(0),
            agents: Mutex::new(Vec::new()),
            refresh: Mutex::new((0, None)),
        });
        let [keys, token, profile, emails, revoke] = [(); 5].map(|()| Arc::clone(&inside));
        let router = ["", "/common/v2.0", "/organizations/v2.0", known::ONE_TENANT].iter().fold(Router::new(), |router, start| {
            let documents = Arc::clone(&inside);
            router.route("GET", &format!("{start}/.well-known/openid-configuration"), Box::new(move |_: &Call| documents.document()) as Handler)
        });
        let router = router
            .route("GET", "/jwks", Box::new(move |_: &Call| keys.keys()) as Handler)
            .route("POST", "/token", Box::new(move |call: &Call| {
                token.note_agent(call);
                token.token(call.request.header("Authorization"), std::str::from_utf8(call.body).unwrap())
            }) as Handler)
            .route("GET", "/userinfo", Box::new(move |call: &Call| {
                profile.note_agent(call);
                profile.profile(call.request.header("Authorization"), |b| b.person)
            }) as Handler)
            .route("GET", "/emails", Box::new(move |call: &Call| {
                emails.note_agent(call);
                emails.profile(call.request.header("Authorization"), |b| b.emails)
            }) as Handler)
            .route("POST", "/revoke", Box::new(move |call: &Call| {
                revoke.revoke(call.request.header("Authorization"), std::str::from_utf8(call.body).unwrap())
            }) as Handler);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let router = {
            let provider = Arc::clone(&inside);
            router.route("GET", "/authorize", Box::new(move |call: &Call| provider.authorize_desktop(call.request)) as Handler)
        };
        let tls = https::Tls::new(vec![certificates::server()], certificates::key(9)).unwrap();
        let running = https::server(listener, tls).unwrap();
        let stopper = running.stopper();
        Provider { inside, stopper, served: Some(std::thread::spawn(move || running.serve(router))) }
    }

    fn set(&self, change: impl FnOnce(&mut Behaviour)) {
        change(&mut lock(&self.inside.behaviour));
    }

    fn app(&self) -> App {
        App {
            issuer: self.inside.issuer.clone(),
            token_issuer: TokenIssuer::Same,
            client_id: CLIENT.to_string(),
            client_secret: Secret::Text(SECRET.to_string()),
            redirect_uri: BACK.to_string(),
            scope: "openid email".to_string(),
            extra: &[],
        }
    }

    fn connect(&self) -> Result<SignIn, Error> {
        SignIn::connect(self.app(), certificates::roots(1), NOW)
    }

    /// The person agrees on the provider's page: the query that their browser takes back to the app.
    fn agree(&self, address: &str) -> String {
        let query = address.strip_prefix(&format!("{}/authorize?", self.inside.issuer)).expect(address);
        let ask = |name: &str| field(query, name).unwrap_or_else(|| panic!("no {name} in {query}"));
        assert_eq!((ask("response_type"), ask("client_id"), ask("scope")), ("code".into(), CLIENT.into(), lock(&self.inside.behaviour).scope.into()));
        assert_eq!((ask("code_challenge_method"), ask("redirect_uri")), ("S256".into(), BACK.into()));
        let code = format!("code-{}", self.inside.codes.fetch_add(1, Ordering::SeqCst));
        let given = Given { code: code.clone(), challenge: ask("code_challenge"), redirect_uri: ask("redirect_uri"), nonce: field(query, "nonce").unwrap_or_default() };
        // Only an ID token has a place for it.
        assert_eq!(given.nonce.is_empty(), !ask("scope").split(' ').any(|scope| scope == "openid"));
        lock(&self.inside.given).push(given);
        format!("code={code}&state={}", ask("state"))
    }

    fn key_fetches(&self) -> usize {
        self.inside.key_fetches.load(Ordering::SeqCst)
    }

    fn token_requests(&self) -> usize {
        lock(&self.inside.token_requests).len()
    }
}

/// A browser's request, with each of `cookies` in a field of its own.
fn request(query: Option<&str>, cookies: &[&str]) -> Request {
    Request {
        method: "GET".to_string(),
        path: "/".to_string(),
        query: query.map(str::to_string),
        version: (1, 1),
        headers: cookies.iter().map(|cookie| ("Cookie".to_string(), cookie.to_string())).collect(),
    }
}

fn header<'a>(response: &'a Response, name: &str) -> &'a str {
    let found: Vec<&str> = response.headers().iter().filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect();
    assert_eq!(found.len(), 1, "{name}");
    found[0]
}

/// Starts a sign-in: the provider's address and the browser's cookie, as `name=value`.
fn started(sign_in: &SignIn, cookies: &[&str], now: u64) -> (String, String) {
    let answer = sign_in.start(&request(None, cookies), now).unwrap();
    let cookie = header(&answer, "Set-Cookie").split(';').next().unwrap().to_string();
    (header(&answer, "Location").to_string(), cookie)
}

/// A whole sign-in of a new browser.
fn whole(provider: &Provider, sign_in: &SignIn, now: u64) -> Result<SignedIn, Error> {
    let (address, cookie) = started(sign_in, &[], now);
    sign_in.finish(&request(Some(&provider.agree(&address)), &[&cookie]), b"", now)
}

fn refused(result: Result<SignedIn, Error>) -> Error {
    result.expect_err("signed in")
}

#[test]
fn a_person_signs_in() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    let answer = sign_in.start(&request(None, &[]), NOW).unwrap();
    assert_eq!((answer.status, header(&answer, "Cache-Control")), (302, "no-store"));
    let cookie = header(&answer, "Set-Cookie");
    let (value, rest) = cookie.split_once(';').unwrap();
    assert_eq!(value.strip_prefix("__Host-openid=").unwrap().len(), 43);
    for attribute in ["Path=/", "Max-Age=600", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(rest.split("; ").any(|a| a.trim_start() == attribute), "{attribute} in {cookie}");
    }
    let back = provider.agree(header(&answer, "Location"));
    let person = sign_in.finish(&request(Some(&back), &[value]), b"", NOW + 60).unwrap();
    assert_eq!((person.id.issuer(), person.id.subject()), (provider.inside.issuer.as_str(), "24400320"));
    assert_eq!(person.token.access_token, "an access token");
    // The secret went in the Authorization field, and nowhere else.
    let requests = lock(&provider.inside.token_requests);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].0.as_deref(), Some(BASIC));
    assert_eq!(field(&requests[0].1, "client_secret"), None);
}

#[test]
fn the_secret_goes_where_the_provider_reads_it() {
    let provider = Provider::new();
    provider.set(|b| b.document = r#""token_endpoint_auth_methods_supported":["client_secret_post"],"#);
    whole(&provider, &provider.connect().unwrap(), NOW).unwrap();
    // An app without a secret sends none; this provider then says no.
    let public = SignIn::connect(App { client_secret: Secret::None, ..provider.app() }, certificates::roots(1), NOW).unwrap();
    assert_eq!(refused(whole(&provider, &public, NOW)), Error::TokenDenied("invalid_client".into()));
    let requests = lock(&provider.inside.token_requests);
    assert_eq!((requests[0].0.as_deref(), field(&requests[0].1, "client_secret").as_deref()), (None, Some(SECRET)));
    assert_eq!((requests[1].0.as_deref(), field(&requests[1].1, "client_secret")), (None, None));
}

#[test]
fn a_provider_whose_certificate_does_not_lead_to_the_roots_is_not_spoken_to() {
    let provider = Provider::new();
    let other = SignIn::connect(provider.app(), certificates::roots(2), NOW);
    assert!(matches!(other, Err(Error::Http(client::Error::Tls(_)))));
    assert_eq!(provider.key_fetches(), 0);
}

#[test]
fn settings_that_cannot_work_are_refused_before_anything_is_sent() {
    let provider = Provider::new();
    let connect = |app: App| SignIn::connect(app, certificates::roots(1), NOW).err().unwrap();
    for scope in ["", "email", "openid2 email", "OpenID"] {
        assert!(matches!(connect(App { scope: scope.into(), ..provider.app() }), Error::Settings(_)), "{scope}");
    }
    for issuer in [provider.inside.issuer.replace("https", "http"), format!("{}?a=b", provider.inside.issuer), String::new()] {
        assert!(matches!(connect(App { issuer: issuer.clone(), ..provider.app() }), Error::Settings(_)), "{issuer}");
    }
}

#[test]
fn a_bad_document_or_key_set_is_refused_at_the_start() {
    let provider = Provider::new();
    provider.set(|b| b.documents = Some((404, "{}".to_string())));
    assert_eq!(provider.connect().err(), Some(Error::Status(404)));
    // A redirect would name another address: it is an answer like any other that is not a 200.
    provider.set(|b| b.documents = Some((302, "{}".to_string())));
    assert_eq!(provider.connect().err(), Some(Error::Status(302)));
    provider.set(|b| b.documents = Some((200, r#"{"issuer":"https://other.example"}"#.to_string())));
    assert!(matches!(provider.connect().err(), Some(Error::Discovery(_))));
    provider.set(|b| b.documents = None);
    provider.set(|b| b.keys = Some((200, "[]")));
    assert!(matches!(provider.connect().err(), Some(Error::Keys(_))));
    provider.set(|b| b.keys = Some((500, "")));
    assert_eq!(provider.connect().err(), Some(Error::Status(500)));
}

#[test]
fn an_id_token_that_does_not_check_out_signs_nobody_in() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    for (claims, failure) in [
        (("\"iss\":\"https://", "\"iss\":\"https://not-"), Failure::Issuer),
        (("\"aud\":\"the app\"", "\"aud\":\"another app\""), Failure::Audience),
        (("\"nonce\":\"", "\"nonce\":\"x"), Failure::Nonce),
        (("\"exp\":1800003600", "\"exp\":1799990000"), Failure::Expired),
        (("\"sub\":\"24400320\",", ""), Failure::Claims),
    ] {
        provider.set(|b| b.claims = claims);
        assert_eq!(refused(whole(&provider, &sign_in, NOW)), Error::IdToken(failure), "{claims:?}");
    }
    provider.set(|b| b.claims = ("", ""));
    // Signed with another key under the known name.
    provider.set(|b| b.signs = (8, "k1"));
    assert_eq!(refused(whole(&provider, &sign_in, NOW)), Error::IdToken(Failure::BadSignature));
    assert_eq!(provider.key_fetches(), 1, "a bad signature is no reason to ask for the keys again");
}

#[test]
fn a_new_key_of_the_provider_is_fetched_once() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    provider.set(|b| (b.signs, b.shows) = ((8, "k2"), vec![(7, "k1"), (8, "k2")]));
    // Too soon after the last fetch: the token is refused and the provider is not asked.
    assert_eq!(refused(whole(&provider, &sign_in, NOW + KEY_WAIT - 1)), Error::IdToken(Failure::UnknownKey));
    assert_eq!(provider.key_fetches(), 1);
    whole(&provider, &sign_in, NOW + KEY_WAIT).unwrap();
    whole(&provider, &sign_in, NOW + KEY_WAIT).unwrap();
    assert_eq!(provider.key_fetches(), 2);
    // A name that the provider does not have either: one fetch, then none until the wait is over.
    provider.set(|b| b.signs = (6, "k3"));
    let later = NOW + 2 * KEY_WAIT;
    for _ in 0..3 {
        assert_eq!(refused(whole(&provider, &sign_in, later)), Error::IdToken(Failure::UnknownKey));
    }
    assert_eq!(provider.key_fetches(), 3);
}

#[test]
fn a_key_that_the_provider_withdrew_is_not_used_for_longer_than_a_day() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    // The provider shows another key now; the old one signs on.
    provider.set(|b| b.shows = vec![(8, "k2")]);
    provider.set(|b| b.claims = ("\"exp\":1800003600", "\"exp\":1800900000"));
    whole(&provider, &sign_in, NOW + KEY_AGE).unwrap();
    assert_eq!(provider.key_fetches(), 1);
    assert_eq!(refused(whole(&provider, &sign_in, NOW + KEY_AGE + 1)), Error::IdToken(Failure::UnknownKey));
    assert_eq!(provider.key_fetches(), 2);
}

#[test]
fn stale_keys_fail_closed_after_a_failed_refresh() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    provider.set(|b| b.claims = ("\"exp\":1800003600", "\"exp\":1800900000"));
    provider.set(|b| (b.shows, b.keys) = (vec![(8, "k2")], Some((503, ""))));
    // First call past KEY_AGE tries to refresh and reports 503.
    let expired = NOW + KEY_AGE + 1;
    assert_eq!(refused(whole(&provider, &sign_in, expired)), Error::Status(503));
    assert_eq!(provider.key_fetches(), 2);
    // While inside KEY_WAIT cooldown, the expired old key k1 must NOT be trusted.
    assert_eq!(refused(whole(&provider, &sign_in, expired + 1)), Error::IdToken(Failure::UnknownKey));
    assert_eq!(provider.key_fetches(), 2);
    // Once KEY_WAIT elapses and the provider recovers with k1, verification succeeds again.
    provider.set(|b| (b.shows, b.keys) = (vec![(7, "k1")], None));
    whole(&provider, &sign_in, expired + KEY_WAIT).unwrap();
    assert_eq!(provider.key_fetches(), 3);
}

#[test]
fn a_failed_fetch_of_the_keys_is_told_and_not_repeated_at_once() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    provider.set(|b| (b.signs, b.keys) = ((8, "k2"), Some((503, ""))));
    let later = NOW + KEY_WAIT;
    assert_eq!(refused(whole(&provider, &sign_in, later)), Error::Status(503));
    assert_eq!(refused(whole(&provider, &sign_in, later)), Error::IdToken(Failure::UnknownKey));
    assert_eq!(provider.key_fetches(), 2);
    // The keys it had are still good.
    provider.set(|b| b.signs = (7, "k1"));
    whole(&provider, &sign_in, later).unwrap();
}

#[test]
fn a_sign_in_is_finished_once() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    let (address, cookie) = started(&sign_in, &[], NOW);
    let back = provider.agree(&address);
    sign_in.finish(&request(Some(&back), &[&cookie]), b"", NOW).unwrap();
    assert_eq!(refused(sign_in.finish(&request(Some(&back), &[&cookie]), b"", NOW)), Error::NotStarted);
    assert_eq!(provider.token_requests(), 1);
    // A sign-in that failed is used up too.
    let (address, cookie) = started(&sign_in, &[], NOW);
    let back = provider.agree(&address);
    let state = field(&back, "state").unwrap();
    assert_eq!(refused(sign_in.finish(&request(Some(&format!("state={state}")), &[&cookie]), b"", NOW)), Error::Redirect(oauth::RedirectRefused::Missing));
    assert_eq!(refused(sign_in.finish(&request(Some(&back), &[&cookie]), b"", NOW)), Error::NotStarted);
    assert_eq!(provider.token_requests(), 1);
}

#[test]
fn only_the_browser_that_started_can_finish() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    let (address, cookie) = started(&sign_in, &[], NOW);
    let (_, other) = started(&sign_in, &[], NOW);
    assert_ne!(cookie, other);
    let back = provider.agree(&address);
    let doubled = format!("{cookie}; {other}");
    // A person who follows a stranger's link: no cookie, their own, one that is not ours, or two.
    for cookies in [vec![], vec![other.as_str()], vec!["__Host-openid=x"], vec!["openid=x"], vec![doubled.as_str()], vec![cookie.as_str(), other.as_str()]] {
        assert_eq!(refused(sign_in.finish(&request(Some(&back), &cookies), b"", NOW)), Error::NotStarted, "{cookies:?}");
    }
    for query in [None, Some(""), Some("code=code-0"), Some("code=code-0&state="), Some("code=code-0&state=x")] {
        assert_eq!(refused(sign_in.finish(&request(query, &[&cookie]), b"", NOW)), Error::NotStarted, "{query:?}");
    }
    assert_eq!(provider.token_requests(), 0);
    // None of that used it up.
    sign_in.finish(&request(Some(&back), &[&cookie]), b"", NOW).unwrap();
}

#[test]
fn two_tabs_of_one_browser_sign_in_side_by_side() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    let (first, cookie) = started(&sign_in, &[], NOW);
    let (second, same) = started(&sign_in, &[&cookie], NOW + 1);
    assert_eq!(cookie, same);
    let secrets = |address: &str| ["state", "nonce", "code_challenge"].map(|name| field(address, name).unwrap());
    let (one, two) = (secrets(&first), secrets(&second));
    for (i, value) in one.iter().enumerate() {
        assert!(!two.contains(value) && !one[..i].contains(value), "{value}");
    }
    let (first, second) = (provider.agree(&first), provider.agree(&second));
    sign_in.finish(&request(Some(&second), &[&cookie]), b"", NOW + 2).unwrap();
    sign_in.finish(&request(Some(&first), &[&cookie]), b"", NOW + 2).unwrap();
}

#[test]
fn a_cookie_that_is_not_ours_is_replaced() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    for bad in ["__Host-openid=", "__Host-openid=abc", "__Host-openid=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXkA"] {
        let (_, cookie) = started(&sign_in, &[bad], NOW);
        assert_ne!(cookie, bad);
        assert_eq!(cookie.len(), "__Host-openid=".len() + 43);
    }
}

#[test]
fn a_sign_in_waits_ten_minutes() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    for (late, ok) in [(LIFETIME, true), (LIFETIME + 1, false)] {
        let (address, cookie) = started(&sign_in, &[], NOW);
        let back = provider.agree(&address);
        let result = sign_in.finish(&request(Some(&back), &[&cookie]), b"", NOW + late);
        assert_eq!(result.err(), (!ok).then_some(Error::NotStarted), "{late}");
    }
}

#[test]
fn a_flood_drops_the_oldest_and_never_grows_past_the_limit() {
    let pending = |n: u32, started: u64| {
        let random = sha256(&n.to_be_bytes());
        Pending {
            browser: format!("browser {n}"),
            verifier: Verifier::new(&random).unwrap(),
            state: State::new(&random).unwrap(),
            nonce: Nonce::new(&random).unwrap(),
            started,
        }
    };
    let state = |n: u32| State::new(&sha256(&n.to_be_bytes())).unwrap().as_str().to_string();
    let take = |waiting: &Waiting, n: u32, now: u64| waiting.take(&format!("browser {n}"), &state(n), now).is_some();
    let waiting = Waiting::new(3);
    for n in 0..5 {
        waiting.put(pending(n, NOW), NOW);
        assert!(waiting.len() <= 3);
    }
    assert_eq!([0, 1, 2, 3, 4].map(|n| take(&waiting, n, NOW)), [false, false, true, true, true]);
    assert_eq!(waiting.len(), 0);
    // Those that are too old go when the next one comes, not only when the list is full.
    waiting.put(pending(5, NOW), NOW);
    waiting.put(pending(6, NOW + LIFETIME + 1), NOW + LIFETIME + 1);
    assert_eq!(waiting.len(), 1);
}

#[test]
fn a_person_or_a_provider_that_says_no() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    let (address, cookie) = started(&sign_in, &[], NOW);
    let state = field(&provider.agree(&address), "state").unwrap();
    let query = format!("error=access_denied&error_description=no&state={state}");
    assert_eq!(refused(sign_in.finish(&request(Some(&query), &[&cookie]), b"", NOW)), Error::Denied("access_denied".into()));
    assert_eq!(provider.token_requests(), 0);
    for (answer, error) in [
        ((400, r#"{"error":"invalid_grant"}"#), Error::TokenDenied("invalid_grant".into())),
        ((502, "<html>"), Error::Status(502)),
        ((307, ""), Error::Status(307)),
        ((200, "[]"), Error::Token(oauth::ReadRefused::Json)),
        ((200, r#"{"access_token":"a","token_type":"Bearer"}"#), Error::NoIdToken),
        ((200, r#"{"access_token":"a","token_type":"Bearer","id_token":"a.b.c"}"#), Error::IdToken(Failure::Malformed)),
    ] {
        provider.set(|b| b.token = Some(answer));
        assert_eq!(refused(whole(&provider, &sign_in, NOW)), error, "{answer:?}");
    }
}

#[test]
fn the_issuer_in_the_address_is_checked_when_the_provider_says_it_sends_one() {
    let provider = Provider::new();
    provider.set(|b| b.document = r#""authorization_response_iss_parameter_supported":true,"#);
    let sign_in = provider.connect().unwrap();
    let encoded = provider.inside.issuer.replace(':', "%3A").replace('/', "%2F");
    for (more, ok) in [(String::new(), false), ("&iss=https%3A%2F%2Fother.example".into(), false), (format!("&iss={encoded}"), true)] {
        let (address, cookie) = started(&sign_in, &[], NOW);
        let back = provider.agree(&address) + &more;
        let result = sign_in.finish(&request(Some(&back), &[&cookie]), b"", NOW);
        assert_eq!(result.err(), (!ok).then_some(Error::Redirect(oauth::RedirectRefused::Issuer)), "{more}");
    }
}

#[test]
fn many_sign_ins_at_once_ask_for_a_new_key_once() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    provider.set(|b| (b.signs, b.shows) = ((8, "k2"), vec![(8, "k2")]));
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| whole(&provider, &sign_in, NOW + KEY_WAIT).unwrap());
        }
    });
    assert_eq!(provider.key_fetches(), 2);
}

#[test]
fn a_sign_in_that_waited_for_another_ones_fetch_takes_its_keys() {
    let provider = Provider::new();
    let sign_in = provider.connect().unwrap();
    let old = Arc::clone(&lock(&sign_in.keys).set);
    provider.set(|b| (b.signs, b.shows) = ((8, "k2"), vec![(8, "k2")]));
    whole(&provider, &sign_in, NOW + KEY_WAIT).unwrap();
    // This one saw the old keys before the fetch, and gets its turn after it.
    let fresh = sign_in.fresh_keys(&old, NOW + KEY_WAIT).unwrap().unwrap();
    assert!(Arc::ptr_eq(&fresh, &lock(&sign_in.keys).set));
    assert!(sign_in.fresh_keys(&fresh, NOW + KEY_WAIT).unwrap().is_none());
    assert_eq!(provider.key_fetches(), 2);
}

/// A provider that offers everything, and a person who signed in there with `claims` more in the ID token.
fn signed_in(claims: &'static str) -> (Provider, SignIn, SignedIn) {
    let provider = Provider::new();
    provider.set(|b| (b.document, b.claims) = (OFFERS, ("\"sub\":", claims)));
    let sign_in = provider.connect().unwrap();
    let person = whole(&provider, &sign_in, NOW).unwrap();
    (provider, sign_in, person)
}

fn told(name: Option<&str>, email: Option<&str>, email_verified: Option<bool>) -> Profile {
    Profile { name: name.map(str::to_string), email: email.map(str::to_string), email_verified }
}

#[test]
fn the_name_and_the_address_come_from_the_provider_and_may_be_missing() {
    let (provider, sign_in, person) = signed_in("\"sub\":");
    for (answer, profile) in [
        (r#"{"sub":"24400320","name":"Ada L.","email":"ada@example.com","email_verified":true}"#, told(Some("Ada L."), Some("ada@example.com"), Some(true))),
        (r#"{"sub":"24400320","name":"Ada L.","email":"ada@example.com","email_verified":"false"}"#, told(Some("Ada L."), Some("ada@example.com"), Some(false))),
        (r#"{"sub":"24400320","email":"ada@example.com","email_verified":"true"}"#, told(None, Some("ada@example.com"), Some(true))),
        (r#"{"sub":"24400320","name":null,"email":"ada@example.com","email_verified":1}"#, told(None, Some("ada@example.com"), None)),
        // No address: then nobody checked it either.
        (r#"{"sub":"24400320","name":"Ada L.","email":"","email_verified":true}"#, told(Some("Ada L."), None, None)),
        (r#"{"sub":"24400320"}"#, told(None, None, None)),
    ] {
        provider.set(|b| b.person = (200, answer));
        assert_eq!(sign_in.profile(&person), Ok(profile), "{answer}");
    }
    let verified = json::Value::Bool(true);
    assert_eq!(Profile::read(|name| (name == "email_verified").then_some(&verified)), told(None, None, None));
}

#[test]
fn an_id_token_that_tells_all_saves_the_request() {
    let (provider, sign_in, person) = signed_in(r#""name":"Ada L.","email":"ada@example.com","email_verified":true,"sub":"#);
    assert_eq!(sign_in.profile(&person), Ok(told(Some("Ada L."), Some("ada@example.com"), Some(true))));
    assert_eq!(provider.inside.profile_requests.load(Ordering::SeqCst), 0);
}

#[test]
fn an_address_keeps_the_word_of_whoever_named_it() {
    let (provider, sign_in, person) = signed_in(r#""email":"new@example.com","sub":"#);
    provider.set(|b| b.person = (200, r#"{"sub":"24400320","name":"Ada L.","email":"old@example.com","email_verified":true}"#));
    assert_eq!(sign_in.profile(&person), Ok(told(Some("Ada L."), Some("new@example.com"), None)));
}

#[test]
fn a_profile_that_is_not_this_persons_is_refused() {
    let (provider, sign_in, person) = signed_in("\"sub\":");
    for (answer, error) in [
        ((200, r#"{"sub":"24400321","name":"Eve"}"#), Error::Profile),
        ((200, r#"{"name":"Eve"}"#), Error::Profile),
        ((200, "[]"), Error::Profile),
        ((200, "a.signed.answer"), Error::Profile),
        ((401, ""), Error::Status(401)),
        ((302, r#"{"sub":"24400320"}"#), Error::Status(302)),
    ] {
        provider.set(|b| b.person = answer);
        assert_eq!(sign_in.profile(&person), Err(error), "{answer:?}");
    }
}

#[test]
fn a_provider_without_a_profile_address_tells_what_is_in_the_id_token() {
    let provider = Provider::new();
    provider.set(|b| b.claims = ("\"sub\":", r#""name":"Ada L.","sub":"#));
    let sign_in = provider.connect().unwrap();
    let person = whole(&provider, &sign_in, NOW).unwrap();
    assert_eq!(sign_in.profile(&person), Ok(told(Some("Ada L."), None, None)));
    assert_eq!(sign_in.revoke("a token", NOW), Err(Error::NotOffered));
}

#[test]
fn a_renewal_leaves_the_refresh_token_to_use_next() {
    let (provider, sign_in, person) = signed_in("\"sub\":");
    let first = person.token.refresh_token.unwrap();
    // No new one comes: the old one stays.
    let renewed = sign_in.renew(&first, NOW).unwrap();
    assert_eq!((renewed.access_token.as_str(), renewed.refresh_token.as_deref()), ("a newer one", Some(first.as_str())));
    assert_eq!(renewed.id_token, None, "nobody checked it");
    // A new one comes: it takes the place of the old one, which is dead.
    provider.set(|b| b.rotates = true);
    let second = sign_in.renew(&first, NOW).unwrap().refresh_token.unwrap();
    assert_ne!(first, second);
    assert_eq!(sign_in.renew(&first, NOW), Err(Error::TokenDenied("invalid_grant".into())));
    let third = sign_in.renew(&second, NOW).unwrap().refresh_token.unwrap();
    assert_ne!(second, third);
    provider.set(|b| b.token = Some((503, "")));
    assert_eq!(sign_in.renew(&third, NOW), Err(Error::Status(503)));
}

#[test]
fn a_token_that_was_given_back_is_dead() {
    let (provider, sign_in, person) = signed_in("\"sub\":");
    let refresh = person.token.refresh_token.unwrap();
    // The provider could not do it: the token is alive still.
    for (answer, error) in [
        ((503, ""), Error::Status(503)),
        ((302, ""), Error::Status(302)),
        ((400, r#"{"error":"unsupported_token_type"}"#), Error::TokenDenied("unsupported_token_type".into())),
    ] {
        provider.set(|b| b.revoked = Some(answer));
        assert_eq!(sign_in.revoke(&refresh, NOW), Err(error), "{answer:?}");
    }
    provider.set(|b| b.revoked = None);
    sign_in.revoke("another token", NOW).unwrap();
    sign_in.renew(&refresh, NOW).unwrap();
    sign_in.revoke(&refresh, NOW).unwrap();
    assert_eq!(sign_in.renew(&refresh, NOW), Err(Error::TokenDenied("invalid_grant".into())));
    // Twice is no error.
    sign_in.revoke(&refresh, NOW).unwrap();
}

#[test]
fn an_app_whose_secret_goes_in_the_form_renews_and_gives_back_too() {
    let provider = Provider::new();
    provider.set(|b| b.document = r#""token_endpoint_auth_methods_supported":["client_secret_post"],"revocation_endpoint":"{at}/revoke","#);
    let sign_in = provider.connect().unwrap();
    let refresh = whole(&provider, &sign_in, NOW).unwrap().token.refresh_token.unwrap();
    sign_in.renew(&refresh, NOW).unwrap();
    sign_in.revoke(&refresh, NOW).unwrap();
    assert_eq!(sign_in.renew(&refresh, NOW), Err(Error::TokenDenied("invalid_grant".into())));
}

#[test]
fn no_secret_is_shown() {
    let provider = Provider::new();
    let shown = format!("{:?}", provider.app());
    assert!(shown.contains(CLIENT) && !shown.contains("s3cret"), "{shown}");
    let person = whole(&provider, &provider.connect().unwrap(), NOW).unwrap();
    let shown = format!("{person:?}");
    assert!(!shown.contains("an access token") && !shown.contains("24400320"), "{shown}");
    let shown = format!("{:?}", told(Some("Ada L."), Some("ada@example.com"), Some(true)));
    assert_eq!(shown, "Profile(hidden)");
}
