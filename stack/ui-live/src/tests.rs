use crate::Live;
use client::websocket::{connect, connect_with};
use client::Options;
use http::router::Router;
use json::Value;
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use ui::diff::{apply, Patch};
use ui::element::{Element, Node};
use ui_state::runtime::{App, Outbox};
use ws::blocking::Socket;
use ws::decode::Message;

struct Counter;

enum Msg {
    Add,
    Boom,
}

impl App for Counter {
    type State = u32;
    type Msg = Msg;

    fn update(count: &mut u32, msg: Msg, _: &mut Outbox<Msg>) {
        match msg {
            Msg::Add => *count += 1,
            Msg::Boom => panic!("the handler failed"),
        }
    }

    fn view(count: &u32) -> Element {
        let button = |on: &str, label: &str| {
            Element::node(Node::new("button").unwrap().attr("data-on-click", on).unwrap().child(Element::text(label)).unwrap())
        };
        let shown = Element::node(Node::new("span").unwrap().child(Element::text(&count.to_string())).unwrap());
        Element::node(Node::new("div").unwrap().with_children([button("add", "+"), shown, button("boom", "!")]).unwrap())
    }

    fn message(name: &str) -> Option<Msg> {
        match name {
            "add" => Some(Msg::Add),
            "boom" => Some(Msg::Boom),
            _ => None,
        }
    }
}

const ADD: [usize; 1] = [0];
const BOOM: [usize; 1] = [2];

fn serve(live: Live<Counter>) -> (String, Arc<Live<Counter>>) {
    let live = Arc::new(live);
    let router = Router::new().route("GET", "/live", live.handler());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    thread::spawn(move || server::serve(listener, router));
    (address, live)
}

/// A browser, as far as the wire goes: its session, the `seq` it saw and
/// the tree it shows, kept by applying each frame as `live.js` does.
struct Browser {
    socket: Socket<Box<dyn http::response::Wire>>,
    session: String,
    seq: u32,
    shown: Element,
}

impl Browser {
    fn open(address: &str, session: Option<&str>) -> Browser {
        let mut socket = connect(&format!("ws://{address}/live"), &[], &Options::default()).unwrap().socket;
        socket.get_ref().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let hello = match session {
            Some(id) => format!(r#"{{"session":"{id}"}}"#),
            None => "{}".to_owned(),
        };
        socket.send_text(&hello).unwrap();
        let mut browser = Browser { socket, session: String::new(), seq: u32::MAX, shown: Element::text("") };
        let frame = browser.next().expect("the first frame");
        browser.session = frame.get("session").and_then(Value::as_str).expect("a session").to_owned();
        browser
    }

    /// Reads one frame and applies it; `None` once the server has closed.
    fn next(&mut self) -> Option<Value> {
        let Ok(Some(Message::Text(text))) = self.socket.recv() else { return None };
        let frame = json::decode(&text).unwrap();
        self.seq = frame.get("seq").and_then(Value::as_f64).unwrap() as u32;
        match (frame.get("tree"), frame.get("patches")) {
            (Some(tree), None) => self.shown = element(tree),
            (None, Some(Value::Array(patches))) => apply(&mut self.shown, &patches.iter().map(patch).collect::<Vec<_>>()).unwrap(),
            _ => panic!("a frame with neither a tree nor patches: {text}"),
        }
        Some(frame)
    }

    /// Clicks the element at `path`, saying the `seq` it saw.
    fn click_as_of(&mut self, path: &[usize], seq: u32) -> Option<Value> {
        let mut bytes = seq.to_le_bytes().to_vec();
        for word in [0, path.len() as u32].into_iter().chain(path.iter().map(|&i| i as u32)) {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.extend_from_slice(&[0; 8]);
        self.socket.send_binary(&bytes).ok()?;
        self.next()
    }

    fn click(&mut self, path: &[usize]) -> Option<Value> {
        self.click_as_of(path, self.seq)
    }
}

fn element(value: &Value) -> Element {
    match value {
        Value::String(text) => Element::text(text),
        Value::Array(parts) => {
            let [Value::String(tag), Value::Object(attrs), Value::Array(children)] = &parts[..] else { panic!("not a node") };
            let mut node = Node::new(tag).unwrap();
            for (name, value) in attrs {
                node = node.attr(name, value.as_str().unwrap()).unwrap();
            }
            Element::node(node.with_children(children.iter().map(element)).unwrap())
        }
        _ => panic!("not a tree"),
    }
}

fn patch(value: &Value) -> Patch {
    let Value::Array(parts) = value else { panic!("not a patch") };
    let number = |v: &Value| v.as_f64().unwrap() as usize;
    let path = match &parts[1] {
        Value::Array(steps) => steps.iter().map(number).collect(),
        _ => panic!("not a path"),
    };
    let attrs = |v: &Value| match v {
        Value::Object(attrs) => attrs.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned())).collect(),
        _ => panic!("not attributes"),
    };
    match parts[0].as_str().unwrap() {
        "replace" => Patch::Replace { path, with: element(&parts[2]) },
        "text" => Patch::SetText { path, text: parts[2].as_str().unwrap().to_owned() },
        "attrs" => Patch::SetAttrs { path, attrs: attrs(&parts[2]) },
        "insert" => Patch::Insert { path, index: number(&parts[2]), child: element(&parts[3]) },
        "remove" => Patch::Remove { path, index: number(&parts[2]) },
        "move" => Patch::Move { path, from: number(&parts[2]), to: number(&parts[3]) },
        other => panic!("unknown patch {other}"),
    }
}

#[test]
fn a_counter_survives_a_dropped_socket_and_resyncs() {
    let (address, live) = serve(Live::new(|| 0));
    let mut browser = Browser::open(&address, None);
    assert_eq!(browser.shown, Counter::view(&0));
    for _ in 0..2 {
        let frame = browser.click(&ADD).unwrap();
        assert!(frame.get("patches").is_some(), "an event in step gets patches");
    }
    assert_eq!(browser.shown, Counter::view(&2));
    let session = browser.session.clone();
    // Dropped: no close frame, as when a network goes away.
    drop(browser);
    let mut again = Browser::open(&address, Some(&session));
    assert_eq!(again.session, session);
    assert_eq!(again.shown, Counter::view(&2), "the whole view of the state it left");
    again.click(&ADD).unwrap();
    assert_eq!(again.shown, Counter::view(&3));
    assert_eq!(live.sessions(), 1);
}

#[test]
fn a_stale_event_gets_the_whole_tree_and_does_not_run() {
    let (address, _live) = serve(Live::new(|| 0));
    let mut browser = Browser::open(&address, None);
    let first = browser.seq;
    browser.click(&ADD).unwrap();
    let frame = browser.click_as_of(&ADD, first).unwrap();
    assert!(frame.get("tree").is_some(), "a stale event gets the tree");
    assert_eq!(browser.shown, Counter::view(&1), "and is not run");
    browser.click(&ADD).unwrap();
    assert_eq!(browser.shown, Counter::view(&2));
}

#[test]
fn an_unknown_or_expired_session_gets_a_new_one() {
    let (address, _live) = serve(Live::new(|| 0));
    let made_up = "0123456789abcdef0123456789abcdef";
    let browser = Browser::open(&address, Some(made_up));
    assert_ne!(browser.session, made_up);
    assert_eq!(browser.shown, Counter::view(&0));

    let (address, live) = serve(Live::new(|| 0).limits(Duration::ZERO, 10));
    let mut browser = Browser::open(&address, None);
    browser.click(&ADD).unwrap();
    let session = browser.session.clone();
    drop(browser);
    thread::sleep(Duration::from_millis(200));
    let again = Browser::open(&address, Some(&session));
    assert_ne!(again.session, session, "an expired session is not given back");
    assert_eq!(again.shown, Counter::view(&0));
    assert_eq!(live.sessions(), 1, "the expired one is gone");
}

#[test]
fn a_second_connection_takes_the_session_over() {
    let (address, _live) = serve(Live::new(|| 0));
    let mut first = Browser::open(&address, None);
    let mut second = Browser::open(&address, Some(&first.session.clone()));
    assert_eq!(first.click(&ADD), None, "the first connection is closed");
    second.click(&ADD).unwrap();
    assert_eq!(second.shown, Counter::view(&1), "and its click never ran");
}

#[test]
fn a_handler_that_panics_ends_only_its_session() {
    let (address, live) = serve(Live::new(|| 0));
    let mut other = Browser::open(&address, None);
    let mut browser = Browser::open(&address, None);
    browser.click(&ADD).unwrap();
    assert_eq!(browser.click(&BOOM), None, "the session ends");
    assert_eq!(live.sessions(), 1);
    other.click(&ADD).unwrap();
    assert_eq!(other.shown, Counter::view(&1));
}

#[test]
fn another_site_cannot_open_the_socket_and_sessions_are_capped() {
    let (address, _live) = serve(Live::new(|| 0).limits(Duration::from_secs(60), 1));
    let url = format!("ws://{address}/live");
    let elsewhere = connect_with(&url, &[], &[("origin", "http://evil.example")], &Options::default());
    assert!(elsewhere.is_err(), "a page of another site is refused");
    let here = format!("http://{address}");
    let _browser = Browser::open(&address, None);
    let mut full = connect_with(&url, &[], &[("origin", &here)], &Options::default()).unwrap().socket;
    full.send_text("{}").unwrap();
    assert_eq!(full.recv().ok().flatten(), None, "no room for a second session");
}

#[test]
fn the_client_imports_only_what_the_renderer_it_is_served_with_exports() {
    let wanted = |text: &str, from: &str| -> Vec<String> {
        let list = text.split(from).nth(1).and_then(|rest| rest.split('}').next()).expect(from);
        list.split(',').map(|name| name.trim().to_string()).collect()
    };
    let imported = wanted(crate::CLIENT, "import {");
    let exported = wanted(crate::UI, "\nexport {");
    assert!(imported.len() >= 5, "{imported:?}");
    for name in &imported {
        assert!(exported.contains(name), "live.js imports {name}, which ui.js does not export: {exported:?}");
    }
    assert!(crate::CLIENT.contains("from \"./ui.js\""));
}

#[test]
fn new_ids_are_distinct_hex_and_failed_send_removes_created_session() {
    use std::io::{self, Read, Write};
    use ws::connection::Connection;
    use ws::decode::Limits;

    let a = crate::id::new().unwrap();
    let b = crate::id::new().unwrap();
    assert_ne!(a, b);
    assert!(crate::id::is_id(&a), "{a}");
    assert!(crate::id::is_id(&b), "{b}");

    // Client-masked text frame carrying `{}` (zero mask key).
    struct FailWrite {
        input: io::Cursor<[u8; 8]>,
    }
    impl Read for FailWrite {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for FailWrite {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed before first frame"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let live = Live::<Counter>::new(|| 0).limits(Duration::from_secs(60), 1);
    let stream = FailWrite { input: io::Cursor::new([0x81, 0x82, 0, 0, 0, 0, b'{', b'}']) };
    let mut socket = Socket::new(stream, Connection::server(Limits::new(crate::MAX_MESSAGE)), Vec::new());
    live.drive(&mut socket);
    assert_eq!(live.sessions(), 0, "a failed initial send must remove the newly created session");
}
