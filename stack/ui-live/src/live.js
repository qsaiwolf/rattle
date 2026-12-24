// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0
//
// The browser side of ui-live: one WebSocket, the server's frames applied
// with ui-web's own `apply`, and events sent back. No wasm, no app code.
// After a dropped connection it opens a new one with its session and gets
// the whole view again. One event is in flight at a time: the next one's
// path is found in the tree the answer left, so it names the same element
// on the server. An input sends what ui-web's own would (a Form's checkbox
// its state), and after its answer the field shows the server's view, as
// in ui-web, unless a newer edit of it is still to be sent.
import {apply, build, childSpace, inputValue, syncField} from "./ui.js";

const KINDS = ["click", "input", "submit", "keydown"];

export function connect(host, url, {retry = 1000} = {}) {
    let session = null;
    let seq = 0;
    let socket = null;
    let waiting = false;
    let stopped = false;
    let timer = null;
    let edited = null;
    const queue = [];
    const encoder = new TextEncoder();

    function open() {
        timer = null;
        if (stopped) return;
        socket = new WebSocket(url);
        socket.binaryType = "arraybuffer";
        socket.onopen = () => socket.send(JSON.stringify(session ? {session} : {}));
        socket.onmessage = message => receive(JSON.parse(message.data));
        socket.onclose = event => {
            waiting = false;
            if (event && event.code === 1000 && event.reason === "the session moved") {
                stopped = true;
            }
            if (!stopped) timer = setTimeout(open, retry);
        };
    }

    function receive(frame) {
        if (frame.session) session = frame.session;
        seq = frame.seq;
        if (frame.tree !== undefined) host.replaceChildren(build(host.ownerDocument, frame.tree, childSpace(host)));
        else for (const change of frame.patches) apply(host, change);
        // A refused edit can leave the model unchanged with no patches, so restore
        // the field unless a newer input for it is still waiting to be sent.
        if (edited && host.contains(edited) && !queue.some(queued => queued.type === "input" && queued.target === edited)) syncField(edited);
        edited = null;
        waiting = false;
        next();
    }

    // The child indices from the app's root to `target`, or null if it has
    // left the tree or nothing on its way up listens for `type`.
    function path(target, type) {
        const steps = [];
        let handled = false;
        for (let node = target; node !== host; node = node.parentNode) {
            if (!node || node.nodeType !== Node.ELEMENT_NODE) return null;
            handled ||= node.hasAttribute("data-on-" + type);
            if (node.parentNode !== host) steps.push(Array.prototype.indexOf.call(node.parentNode.childNodes, node));
        }
        return handled ? steps.reverse() : null;
    }

    function next() {
        if (waiting || !queue.length || socket?.readyState !== WebSocket.OPEN) return;
        const {type, target, text, x, y} = queue.shift();
        const steps = path(target, type);
        if (!steps) return next();
        // seq, kind, child count, child indices, then coordinates or text,
        // as `ui_web::event` reads them, all little-endian.
        const payload = encoder.encode(text);
        const offset = 12 + 4 * steps.length;
        const bytes = new Uint8Array(offset + (type === "click" ? 8 : payload.length));
        const words = new DataView(bytes.buffer);
        words.setUint32(0, seq, true);
        words.setUint32(4, KINDS.indexOf(type), true);
        words.setUint32(8, steps.length, true);
        steps.forEach((step, i) => words.setUint32(12 + 4 * i, step, true));
        if (type === "click") {
            words.setInt32(offset, x, true);
            words.setInt32(offset + 4, y, true);
        } else {
            bytes.set(payload, offset);
        }
        socket.send(bytes);
        edited = type === "input" ? target : null;
        waiting = true;
    }

    function handle(event) {
        if (!path(event.target, event.type)) return;
        // The server's answer comes too late to cancel the event, so a
        // handled submit never leaves the page.
        if (event.type === "submit") event.preventDefault();
        const text = event.type === "input" ? inputValue(event.target) : event.type === "keydown" ? event.key : "";
        queue.push({type: event.type, target: event.target, text, x: event.clientX | 0, y: event.clientY | 0});
        next();
    }

    for (const type of KINDS) host.addEventListener(type, handle);
    open();
    return function stop() {
        stopped = true;
        clearTimeout(timer);
        timer = null;
        for (const type of KINDS) host.removeEventListener(type, handle);
        socket.close();
    };
}
