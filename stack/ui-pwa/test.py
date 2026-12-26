# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""Install a ui-pwa app in headless Chrome, use it offline, then update it.

Drives Chrome over --remote-debugging-pipe with the standard library alone:
1. serve a site whose worker the ui_pwa program wrote, and wait until the
   worker controls the page;
2. stop the server: a reload still shows the app, and a navigation to a page
   that was never cached gets the shell;
3. change app.js, write the worker again and serve it: the page is offered
   the update without reloading, and only applying it shows the new text and
   leaves one cache.
"""

from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import functools
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = Path(__file__).resolve().parent
STACK = HERE.parent
sys.path.insert(0, str(STACK))
from chrome import Chrome  # noqa: E402

INDEX = """<!doctype html>
<link rel="manifest" href="manifest.webmanifest">
<main id="out">loading</main>
<script type="module">
import { register } from "./pwa.js";
import { text } from "./app.js";
document.getElementById("out").textContent = text;
register("./sw.js", (apply) => { window.apply = apply; });
</script>
"""


class Site:
    """A folder served on one port, which can be stopped and served again."""

    def __init__(self, folder):
        self.folder = folder
        self.port = 0
        self.start()

    def start(self):
        handler = functools.partial(Quiet, directory=str(self.folder))
        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def write_worker(program, site):
    subprocess.run([program, str(site), "Open Rattle PWA test", "index.html",
                    "index.html", "app.js", "pwa.js"], check=True, stdout=subprocess.DEVNULL)


LEGACY_CACHE = "ui-pwa-0123456789abcdef"
LEGACY_WORKER = f"""const PREFIX = "ui-pwa-";
const CACHE = "{LEGACY_CACHE}";
const FILES = ["./index.html", "./app.js", "./pwa.js"];
const SHELL = "./index.html";
self.addEventListener("install", (event) => {{
  event.waitUntil(caches.open(CACHE).then((cache) =>
    cache.addAll(FILES.map((file) => new Request(file, {{ cache: "reload" }})))));
}});
self.addEventListener("activate", (event) => {{
  event.waitUntil(caches.keys().then((keys) => Promise.all(keys
    .filter((key) => key !== CACHE && key.startsWith(PREFIX))
    .map((key) => caches.delete(key)))).then(() => self.clients.claim()));
}});
self.addEventListener("fetch", (event) => {{
  const request = event.request;
  if (request.method !== "GET" || new URL(request.url).origin !== self.location.origin) return;
  event.respondWith(caches.open(CACHE).then(async (cache) => {{
    const kept = await cache.match(request);
    if (kept) return kept;
    try {{
      return await fetch(request);
    }} catch (error) {{
      const shell = request.mode === "navigate" && await cache.match(SHELL);
      if (shell) return shell;
      throw error;
    }}
  }}));
}});
"""


def check_mixed_version(program, tmp):
    """A new scoped worker under /a/ must preserve a legacy unscoped cache used by /b/."""
    mixed = tmp / "mixed"
    app_a = mixed / "a"
    app_b = mixed / "b"
    app_a.mkdir(parents=True)
    app_b.mkdir(parents=True)

    for folder, label in ((app_a, "a-v1"), (app_b, "b-v1")):
        (folder / "index.html").write_text(INDEX)
        (folder / "app.js").write_text(f'export const text = "{label}";\n')
        shutil.copy(HERE / "pwa.js", folder / "pwa.js")

    write_worker(program, app_a)
    (app_b / "manifest.webmanifest").write_text(
        '{"name":"Legacy App B","start_url":"./","scope":"./","display":"standalone"}'
    )
    (app_b / "sw.js").write_text(LEGACY_WORKER)

    server = Site(mixed)
    chrome = Chrome(tmp / "profile-mixed")
    try:
        origin = f"http://127.0.0.1:{server.port}"
        chrome.page("Runtime.enable")
        chrome.page("Page.navigate", {"url": f"{origin}/b/index.html"})
        chrome.wait("document.getElementById('out')?.textContent", "b-v1", "legacy /b/ load")
        chrome.wait("navigator.serviceWorker.ready.then(() => !!navigator.serviceWorker.controller)",
                    True, "legacy /b/ worker controls page")

        server.stop()
        chrome.page("Page.reload")
        chrome.wait("document.getElementById('out')?.textContent", "b-v1", "legacy /b/ offline reload")

        server.start()
        chrome.page("Page.navigate", {"url": f"{origin}/a/index.html"})
        chrome.wait("document.getElementById('out')?.textContent", "a-v1", "scoped /a/ load")
        chrome.wait("navigator.serviceWorker.ready.then(() => !!navigator.serviceWorker.controller)",
                    True, "scoped /a/ worker controls page")
        chrome.wait(f'caches.keys().then((k) => k.includes("{LEGACY_CACHE}"))',
                    True, "legacy /b/ cache kept after /a/ activates")
        chrome.wait("caches.keys().then((k) => k.length)", 2, "both scoped /a/ and legacy /b/ caches kept")

        server.stop()
        chrome.page("Page.navigate", {"url": f"{origin}/b/index.html"})
        chrome.wait("document.getElementById('out')?.textContent", "b-v1", "legacy /b/ offline after /a/ upgrade")
        chrome.page("Page.navigate", {"url": f"{origin}/b/never-cached"})
        chrome.wait("document.getElementById('out')?.textContent", "b-v1", "legacy /b/ offline shell after /a/ upgrade")
        chrome.page("Page.navigate", {"url": f"{origin}/a/index.html"})
        chrome.wait("document.getElementById('out')?.textContent", "a-v1", "scoped /a/ offline")
        print("ok mixed-version /a/ upgrade preserves legacy /b/ offline cache")
    finally:
        chrome.close()
        server.stop()


def check_legacy_after_scoped(program, tmp):
    """A legacy worker activating under /b/ after /a/ upgraded must preserve /a/'s cache."""
    mixed = tmp / "reverse-mixed"
    app_a = mixed / "a"
    app_b = mixed / "b"
    app_a.mkdir(parents=True)
    app_b.mkdir(parents=True)

    for folder, label in ((app_a, "a-v1"), (app_b, "b-v1")):
        (folder / "index.html").write_text(INDEX)
        (folder / "app.js").write_text(f'export const text = "{label}";\n')
        shutil.copy(HERE / "pwa.js", folder / "pwa.js")

    write_worker(program, app_a)
    (app_b / "manifest.webmanifest").write_text(
        '{"name":"Legacy App B","start_url":"./","scope":"./","display":"standalone"}'
    )
    (app_b / "sw.js").write_text(LEGACY_WORKER)

    server = Site(mixed)
    chrome = Chrome(tmp / "profile-reverse-mixed")
    try:
        origin = f"http://127.0.0.1:{server.port}"
        chrome.page("Runtime.enable")
        chrome.page("Page.navigate", {"url": f"{origin}/a/index.html"})
        chrome.wait("document.getElementById('out')?.textContent", "a-v1", "scoped /a/ load")
        chrome.wait("navigator.serviceWorker.ready.then(() => !!navigator.serviceWorker.controller)",
                    True, "scoped /a/ worker controls page")

        chrome.page("Page.navigate", {"url": f"{origin}/b/index.html"})
        chrome.wait("document.getElementById('out')?.textContent", "b-v1", "legacy /b/ load")
        chrome.wait("navigator.serviceWorker.ready.then(() => !!navigator.serviceWorker.controller)",
                    True, "legacy /b/ worker controls page")
        chrome.wait("caches.keys().then((k) => k.length)", 2, "both scoped /a/ and legacy /b/ caches kept")

        server.stop()
        chrome.page("Page.navigate", {"url": f"{origin}/a/index.html"})
        chrome.wait("document.getElementById('out')?.textContent", "a-v1", "scoped /a/ offline after legacy /b/ activation")
        chrome.page("Page.navigate", {"url": f"{origin}/a/never-cached"})
        chrome.wait("document.getElementById('out')?.textContent", "a-v1", "scoped /a/ offline shell after legacy /b/ activation")
        print("ok legacy /b/ activation preserves upgraded /a/ offline cache")
    finally:
        chrome.close()
        server.stop()


def main():
    # Chrome's children may still write to its profile for a moment after it was killed.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        tmp = Path(tmp)
        out = tmp / "out"
        subprocess.run([str(STACK / "test.sh"), "ui-pwa"], check=True, stdout=subprocess.DEVNULL,
                       env={**os.environ, "STACK_OUT": str(out)})
        program = out / "ui_pwa"
        site = tmp / "site"
        site.mkdir()
        (site / "index.html").write_text(INDEX)
        (site / "app.js").write_text('export const text = "v1";\n')
        shutil.copy(HERE / "pwa.js", site / "pwa.js")
        write_worker(program, site)

        server = Site(site)
        chrome = Chrome(tmp / "profile")
        try:
            origin = f"http://127.0.0.1:{server.port}"
            chrome.page("Runtime.enable")
            chrome.page("Page.navigate", {"url": f"{origin}/index.html"})
            chrome.wait("document.getElementById('out')?.textContent", "v1", "first load")
            chrome.evaluate("window.stay = true")
            chrome.wait("navigator.serviceWorker.ready.then(() => !!navigator.serviceWorker.controller)",
                        True, "worker controls the page")
            chrome.wait("window.stay === true", True, "no reload on the first install")
            print("ok installed and controlling")

            server.stop()
            chrome.page("Page.reload")
            chrome.wait("document.getElementById('out')?.textContent", "v1", "offline reload")
            chrome.page("Page.navigate", {"url": f"{origin}/never-cached"})
            chrome.wait("document.getElementById('out')?.textContent", "v1", "offline shell fallback")
            print("ok offline reload and shell fallback")

            (site / "app.js").write_text('export const text = "v2";\n')
            write_worker(program, site)
            server.start()
            chrome.page("Page.navigate", {"url": f"{origin}/index.html"})
            chrome.wait("document.getElementById('out')?.textContent", "v1", "cached until applied")
            chrome.evaluate("window.stay = true")
            chrome.evaluate("navigator.serviceWorker.getRegistration().then((r) => r.update()).then(() => true)")
            chrome.wait("typeof window.apply", "function", "update offered")
            chrome.wait("window.stay === true", True, "no reload before apply")
            chrome.evaluate("window.apply(), true")
            chrome.wait("document.getElementById('out')?.textContent", "v2", "applied update")
            chrome.wait("caches.keys().then((k) => k.length)", 1, "old cache deleted")
            print("ok update offered, applied, old cache deleted")
        finally:
            chrome.close()
            server.stop()

        check_mixed_version(program, tmp)
        check_legacy_after_scoped(program, tmp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
