# ui-pwa

Makes a site an installable app that keeps working offline: a web app manifest and a service worker written from the list of the site's files, and `pwa.js`, which registers the worker and offers each new version. Tracking: [#352](https://github.com/openrattleorg/rattle/issues/352).

```sh
stack/test.sh ui-pwa                            # builds $STACK_OUT/ui_pwa too
cp stack/ui-pwa/pwa.js site/
$STACK_OUT/ui_pwa site "Notes" index.html index.html app.js pwa.js app.wasm
```

In the page:

```html
<link rel="manifest" href="manifest.webmanifest">
<script type="module">
  import { register } from "./pwa.js";
  register("./sw.js", (apply) => showUpdateButton(apply));
</script>
```

From code, set more than the defaults (standalone, opens `./`):

```rust
use ui_pwa::{write, Display, Icon, Manifest};
let mut app = Manifest::new("Notes");
app.theme_color = Some("#1f6feb".into());
app.icons.push(Icon { src: "icon-192.png".into(), sizes: "192x192".into(), kind: "image/png".into() });
write(Path::new("site"), &app, "index.html", &["index.html", "app.js", "pwa.js", "icon-192.png"])?;
```

| The worker | Why |
|---|---|
| Caches every listed file and the manifest when it installs, bypassing the HTTP cache | An install never keeps a stale copy |
| Answers same-origin `GET`s from its cache first, everything else from the network | Other origins and writes never come from a cache |
| Gives a navigation it cannot fetch the shell page | A link opened offline still shows the app |
| Is named by a digest of every file's name and bytes, each with its length | Any change, and only a change, makes a new version |
| Deletes only older `ui-pwa2-` caches for its own scope when it takes over | Other apps' caches (including legacy `ui-pwa-` ones) are left alone, and legacy activators cannot delete this worker's cache |
| Waits until `apply()` is called, then the page reloads once | An update never interrupts what the user is doing |

`write` makes `manifest.webmanifest` itself, so it need not be among the files. If it is, the one that is written counts, not one that lies there already.

A path that is empty, absolute, climbs with `..`, or needs escaping in a URL is refused, and nothing is written. Each file is written beside its place and then moved there, so a host never serves half a worker.

## Run the tests

```sh
stack/test.sh ui-pwa
python3 stack/ui-pwa/test.py     # installs it in headless Chrome, goes offline, updates it
stack/controls.py ui-pwa
```
