// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0
//
// live.js with no browser and no server: a fake WebSocket, fake timers and a
// fake page, so that "a retry is waiting", a restored input and a queued event
// are facts the test can see and run, not seconds of real waiting.
//
// Run: node stack/ui-live/test_live.mjs
import assert from "node:assert/strict";
import {copyFileSync, mkdtempSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import test, {after} from "node:test";
import {fileURLToPath, pathToFileURL} from "node:url";

// live.js imports ui.js beside it, as the page serves it. Here the two are
// copied into a scratch folder, with a ui.js that records syncField and
// otherwise does nothing: the last two tests send events and empty frames.
const folder = mkdtempSync(join(tmpdir(), "ui-live-client-"));
const here = fileURLToPath(new URL(".", import.meta.url));
copyFileSync(join(here, "src/live.js"), join(folder, "live.js"));
writeFileSync(join(folder, "ui.js"),
    "export const apply = () => {};\n" +
    "export const build = () => {};\n" +
    "export const childSpace = () => {};\n" +
    "export const inputValue = () => \"\";\n" +
    "export const syncField = (field) => { (globalThis.__synced ??= []).push(field); };\n");
const realTimers = {set: globalThis.setTimeout, clear: globalThis.clearTimeout};
const realNode = globalThis.Node;
globalThis.Node = {ELEMENT_NODE: 1};
after(() => {
    globalThis.setTimeout = realTimers.set;
    globalThis.clearTimeout = realTimers.clear;
    if (realNode === undefined) delete globalThis.Node;
    else globalThis.Node = realNode;
    rmSync(folder, {recursive: true, force: true});
});

class FakeSocket {
    static instances = [];
    static OPEN = 1;
    constructor(url) {
        this.url = url;
        this.readyState = FakeSocket.OPEN;
        this.sent = [];
        FakeSocket.instances.push(this);
    }
    send(data) { this.sent.push(data); }
    close() {
        this.readyState = 3;
        this.onclose?.();
    }
}
globalThis.WebSocket = FakeSocket;

let timers;
function reset() {
    FakeSocket.instances = [];
    timers = new Map();
    globalThis.__synced = [];
    let next = 1;
    globalThis.setTimeout = (fn, ms) => { const id = next++; timers.set(id, {fn, ms}); return id; };
    globalThis.clearTimeout = (id) => { timers.delete(id); };
}
function runTimers() {
    const pending = [...timers.values()];
    timers.clear();
    for (const {fn} of pending) fn();
}
// The reconnect tests below only listen on the host: they send no event.
const host = {addEventListener() {}, removeEventListener() {}};

const {connect} = await import(pathToFileURL(join(folder, "live.js")).href);
const url = "ws://example.org/live";

test("a dropped connection opens another one", () => {
    reset();
    connect(host, url, {retry: 250});
    assert.equal(FakeSocket.instances.length, 1);
    FakeSocket.instances[0].onclose();
    assert.equal(timers.size, 1, "the retry is waiting");
    assert.equal([...timers.values()][0].ms, 250, "the retry waits the delay that was asked for");
    runTimers();
    assert.equal(FakeSocket.instances.length, 2, "the retry opened a connection");
});

test("stop() before the retry runs cancels it", () => {
    reset();
    const stop = connect(host, url, {retry: 1000});
    FakeSocket.instances[0].onclose();
    stop();
    assert.equal(timers.size, 0, "stop() left a retry waiting");
    runTimers();
    assert.equal(FakeSocket.instances.length, 1, "a stopped connection opened another one");
});

test("a retry whose timer already fired opens nothing after stop()", () => {
    reset();
    const stop = connect(host, url, {retry: 1000});
    FakeSocket.instances[0].onclose();
    const queued = [...timers.values()][0].fn;
    stop();
    queued();  // the timer fired just before stop() ran, and clearTimeout cannot take it back
    assert.equal(FakeSocket.instances.length, 1, "a stopped connection opened another one");
});

test("stop() twice is fine, and the closed socket schedules nothing", () => {
    reset();
    const stop = connect(host, url, {retry: 1000});
    stop();
    stop();
    assert.equal(timers.size, 0);
});

test("a connection made after stop() reconnects on its own", () => {
    reset();
    connect(host, url, {retry: 1000})();
    connect(host, url, {retry: 1000});
    assert.equal(FakeSocket.instances.length, 2);
    FakeSocket.instances[1].onclose();
    runTimers();
    assert.equal(FakeSocket.instances.length, 3, "the second connection stopped reconnecting");
});

function eventHost() {
    const attrs = new Set(["data-on-input", "data-on-keydown"]);
    const listeners = new Map();
    const field = {
        nodeType: 1,
        parentNode: null,
        hasAttribute: (name) => attrs.has(name),
    };
    const host = {
        nodeType: 1,
        childNodes: [field],
        ownerDocument: {},
        addEventListener(type, fn) { listeners.set(type, fn); },
        removeEventListener(type, fn) { if (listeners.get(type) === fn) listeners.delete(type); },
        contains: (node) => node === field,
        send(event) {
            const listener = listeners.get(event.type);
            assert.ok(listener, `no listener for ${event.type}`);
            listener({target: field, ...event});
        },
    };
    field.parentNode = host;
    return {host, field};
}

test("a queued keydown on the edited field does not defer restoring its refused value", () => {
    reset();
    const {host, field} = eventHost();
    const stop = connect(host, url, {retry: 1000});
    const socket = FakeSocket.instances[0];
    host.send({type: "input"});
    host.send({type: "keydown", key: "Enter"});
    assert.equal(socket.sent.length, 1, "only the input is in flight");
    socket.onmessage({data: JSON.stringify({seq: 0, patches: []})});
    assert.deepEqual(globalThis.__synced, [field], "a keydown is not a newer edit of the field");
    socket.onmessage({data: JSON.stringify({seq: 0, patches: []})});
    assert.deepEqual(globalThis.__synced, [field], "the keydown answer restores nothing twice");
    stop();
});

test("a newer queued input on the same field still defers restoring it", () => {
    reset();
    const {host, field} = eventHost();
    const stop = connect(host, url, {retry: 1000});
    const socket = FakeSocket.instances[0];
    host.send({type: "input"});
    host.send({type: "input"});
    assert.equal(socket.sent.length, 1, "the next input waits for the answer");
    socket.onmessage({data: JSON.stringify({seq: 0, patches: []})});
    assert.deepEqual(globalThis.__synced, [], "the newer input keeps its draft");
    socket.onmessage({data: JSON.stringify({seq: 0, patches: []})});
    assert.deepEqual(globalThis.__synced, [field], "the last input's answer restores the server's view");
    stop();
});

test("closing because the session moved stops reconnecting", () => {
    reset();
    connect(host, url, {retry: 250});
    assert.equal(FakeSocket.instances.length, 1);
    FakeSocket.instances[0].onclose({code: 1000, reason: "the session moved"});
    assert.equal(timers.size, 0, "a moved session scheduled a retry");
    runTimers();
    assert.equal(FakeSocket.instances.length, 1, "a moved session opened another socket");

    // Ordinary closes (different code or reason) still reconnect.
    for (const event of [{code: 1000, reason: "bye"}, {code: 1006, reason: "the session moved"}]) {
        reset();
        connect(host, url, {retry: 250});
        FakeSocket.instances[0].onclose(event);
        assert.equal(timers.size, 1, `close ${JSON.stringify(event)} stopped reconnecting`);
    }
});
