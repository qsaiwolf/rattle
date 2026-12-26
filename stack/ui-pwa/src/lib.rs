// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

//! `ui-pwa`: an installable web app, with its manifest and a service worker
//! that keeps it working offline. Issue #352.
//!
//! Owns: the web app manifest, the service worker's text, the version that
//! names its cache, and writing both into a site's folder. Never absorbs:
//! the pages themselves (`ui-server`), registering the worker in the page
//! and offering updates (`pwa.js` beside this crate), or serving files.
//!
//! The properties it keeps, tested in `tests.rs`:
//! - the version is a digest of every listed file's name and bytes, so a
//!   change to any one of them gives a new worker, which the browser installs
//!   beside the old one and `pwa.js` offers as an update;
//! - the worker caches every listed file when it installs, answers them from
//!   that cache, falls back to the shell page for a navigation it cannot
//!   fetch, and on activation deletes only the caches of its own older
//!   versions;
//! - a listed path that could reach outside the site's folder, or that would
//!   need escaping in a URL, is refused, and nothing is written;
//! - each file is written beside its place and then moved there, so a host
//!   never serves half a worker.

use std::fs;
use std::path::{Path, PathBuf};

use json::Value;

/// The worker's file name in the site's folder. Its folder is its scope.
pub const WORKER: &str = "sw.js";
/// The manifest's file name in the site's folder.
pub const MANIFEST: &str = "manifest.webmanifest";
/// Every cache the worker makes starts with this. It does not share the legacy
/// `"ui-pwa-"` prefix so an older worker activating later on the same origin
/// (during a staggered rollout or rollback) cannot delete this worker's cache.
pub const CACHE_PREFIX: &str = "ui-pwa2-";

/// How the installed app is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Display {
    /// A window of its own, without the browser's address bar.
    Standalone,
    /// The whole screen.
    Fullscreen,
    /// A window of its own with a few browser controls.
    MinimalUi,
    /// An ordinary browser tab.
    Browser,
}

impl Display {
    fn name(self) -> &'static str {
        match self {
            Display::Standalone => "standalone",
            Display::Fullscreen => "fullscreen",
            Display::MinimalUi => "minimal-ui",
            Display::Browser => "browser",
        }
    }
}

/// An icon the system shows for the installed app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Icon {
    /// Its URL, relative to the manifest.
    pub src: String,
    /// Such as "192x192", or "any" for a vector image.
    pub sizes: String,
    /// Its media type, such as "image/png".
    pub kind: String,
}

/// The web app manifest: what the system needs to install the app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub name: String,
    pub short_name: Option<String>,
    /// The page the installed app opens, relative to the manifest.
    pub start_url: String,
    /// The links that stay inside the app, relative to the manifest.
    pub scope: String,
    pub display: Display,
    pub theme_color: Option<String>,
    pub background_color: Option<String>,
    pub icons: Vec<Icon>,
}

impl Manifest {
    /// A standalone app named `name` that opens `./` and keeps every link
    /// under the manifest's folder.
    pub fn new(name: &str) -> Self {
        Manifest {
            name: name.to_owned(),
            short_name: None,
            start_url: "./".to_owned(),
            scope: "./".to_owned(),
            display: Display::Standalone,
            theme_color: None,
            background_color: None,
            icons: Vec::new(),
        }
    }

    /// The manifest as JSON. A field left as `None` is left out.
    pub fn to_json(&self) -> String {
        let text = |s: &str| Value::String(s.to_owned());
        let mut entries = vec![("name".to_owned(), text(&self.name))];
        if let Some(short) = &self.short_name {
            entries.push(("short_name".to_owned(), text(short)));
        }
        entries.push(("start_url".to_owned(), text(&self.start_url)));
        entries.push(("scope".to_owned(), text(&self.scope)));
        entries.push(("display".to_owned(), text(self.display.name())));
        if let Some(color) = &self.theme_color {
            entries.push(("theme_color".to_owned(), text(color)));
        }
        if let Some(color) = &self.background_color {
            entries.push(("background_color".to_owned(), text(color)));
        }
        if !self.icons.is_empty() {
            let icons = self
                .icons
                .iter()
                .map(|icon| {
                    Value::Object(vec![
                        ("src".to_owned(), text(&icon.src)),
                        ("sizes".to_owned(), text(&icon.sizes)),
                        ("type".to_owned(), text(&icon.kind)),
                    ].into())
                })
                .collect();
            entries.push(("icons".to_owned(), Value::Array(icons)));
        }
        json::encode(&Value::Object(entries.into()))
    }
}

/// Why nothing was written.
#[derive(Debug, PartialEq, Eq)]
pub enum PwaError {
    /// No file was listed: a worker with nothing to cache keeps nothing offline.
    NoFiles,
    /// The shell page is not one of the listed files.
    ShellNotListed { shell: String },
    /// A path that is empty, absolute, climbs with `..`, or holds a character
    /// other than a letter, a digit or one of `-._~/`.
    BadPath { path: String },
    /// The same path listed twice.
    Twice { path: String },
    /// A listed file could not be read.
    Read { path: String, error: String },
    /// A file could not be written.
    Write { path: PathBuf, error: String },
}

/// Whether `path` names a file inside the site's folder that needs no
/// escaping in a URL.
pub fn plain_path(path: &str) -> bool {
    let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '/');
    !path.is_empty()
        && path.chars().all(safe)
        && !path.starts_with('/')
        && path.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
}

/// The version of a set of files: the first 16 hex digits of the SHA-256 of
/// each file's name and bytes in order, each preceded by its length, so no
/// two different sets read the same.
pub fn version(files: &[(String, Vec<u8>)]) -> String {
    let mut all = Vec::new();
    for (path, bytes) in files {
        all.extend_from_slice(&(path.len() as u64).to_le_bytes());
        all.extend_from_slice(path.as_bytes());
        all.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        all.extend_from_slice(bytes);
    }
    crypto::sha256(&all)[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// The worker's text for `version`, caching `files` (paths relative to the
/// worker) and answering a navigation it cannot fetch with `shell`.
pub fn worker(version: &str, files: &[String], shell: &str) -> String {
    let quoted = |s: &str| json::encode(&Value::String(s.to_owned()));
    let list = json::encode(&Value::Array(files.iter().map(|f| Value::String(format!("./{f}"))).collect()));
    format!(
        "// Written by ui-pwa (issue #352). Do not edit: it is written again with each version.\n\
const BASE = {prefix};\n\
const SCOPE = self.registration.scope;\n\
const PREFIX = BASE + SCOPE.length + \":\" + SCOPE + \"-\";\n\
const CACHE = PREFIX + {version};\n\
const FILES = {list};\n\
const SHELL = {shell};\n\
self.addEventListener(\"install\", (event) => {{\n\
  event.waitUntil(caches.open(CACHE).then((cache) =>\n\
    cache.addAll(FILES.map((file) => new Request(file, {{ cache: \"reload\" }})))));\n\
}});\n\
self.addEventListener(\"activate\", (event) => {{\n\
  event.waitUntil(caches.keys().then((keys) => Promise.all(keys\n\
    .filter((key) => key !== CACHE && key.startsWith(PREFIX))\n\
    .map((key) => caches.delete(key)))).then(() => self.clients.claim()));\n\
}});\n\
self.addEventListener(\"message\", (event) => {{\n\
  if (event.data === \"ui-pwa:apply\") self.skipWaiting();\n\
}});\n\
self.addEventListener(\"fetch\", (event) => {{\n\
  const request = event.request;\n\
  if (request.method !== \"GET\" || new URL(request.url).origin !== self.location.origin) return;\n\
  event.respondWith(caches.open(CACHE).then(async (cache) => {{\n\
    const kept = await cache.match(request);\n\
    if (kept) return kept;\n\
    try {{\n\
      return await fetch(request);\n\
    }} catch (error) {{\n\
      const shell = request.mode === \"navigate\" && await cache.match(SHELL);\n\
      if (shell) return shell;\n\
      throw error;\n\
    }}\n\
  }}));\n\
}});\n",
        version = quoted(version),
        shell = quoted(&format!("./{shell}")),
        prefix = quoted(CACHE_PREFIX),
    )
}

/// Write `manifest.webmanifest` and `sw.js` into `dir` for the listed
/// files (paths relative to `dir`), with `shell` the page a navigation gets
/// when the network is gone. Returns the two files written.
pub fn write(dir: &Path, manifest: &Manifest, shell: &str, files: &[&str]) -> Result<Vec<PathBuf>, PwaError> {
    if files.is_empty() {
        return Err(PwaError::NoFiles);
    }
    let manifest_text = manifest.to_json();
    // The manifest is cached too, listed or not, and the bytes that are written here are part of the version.
    let fresh = (MANIFEST.to_owned(), manifest_text.clone().into_bytes());
    let mut cached: Vec<(String, Vec<u8>)> = Vec::new();
    for &path in files {
        if !plain_path(path) || path == WORKER {
            return Err(PwaError::BadPath { path: path.to_owned() });
        }
        if cached.iter().any(|(seen, _)| seen == path) {
            return Err(PwaError::Twice { path: path.to_owned() });
        }
        if path == MANIFEST {
            cached.push(fresh.clone());
            continue;
        }
        let full = dir.join(path);
        if fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(PwaError::BadPath { path: path.to_owned() });
        }
        let bytes = fs::read(&full).map_err(|e| PwaError::Read { path: path.to_owned(), error: e.to_string() })?;
        cached.push((path.to_owned(), bytes));
    }
    if !files.contains(&shell) {
        return Err(PwaError::ShellNotListed { shell: shell.to_owned() });
    }
    if !files.contains(&MANIFEST) {
        cached.push(fresh);
    }
    let names: Vec<String> = cached.iter().map(|(name, _)| name.clone()).collect();
    let worker_text = worker(&version(&cached), &names, shell);
    let mut written = Vec::new();
    for (name, text) in [(MANIFEST, manifest_text), (WORKER, worker_text)] {
        let path = dir.join(name);
        put(&path, text.as_bytes())?;
        written.push(path);
    }
    Ok(written)
}

/// Write `bytes` beside `path` and move them into place.
fn put(path: &Path, bytes: &[u8]) -> Result<(), PwaError> {
    use std::io::Write;
    let error = |e: std::io::Error| PwaError::Write { path: path.to_path_buf(), error: e.to_string() };
    let mut beside = path.as_os_str().to_owned();
    beside.push(".partial");
    let beside = PathBuf::from(beside);
    if let Ok(meta) = fs::symlink_metadata(&beside) {
        if !meta.file_type().is_file() {
            return Err(PwaError::BadPath { path: beside.to_string_lossy().into_owned() });
        }
        fs::remove_file(&beside).map_err(error)?;
    }
    let mut out = fs::OpenOptions::new().write(true).create_new(true).open(&beside).map_err(error)?;
    let res = out.write_all(bytes).and_then(|()| out.sync_all()).and_then(|()| {
        drop(out);
        fs::rename(&beside, path)
    });
    res.map_err(|e| {
        let _ = fs::remove_file(&beside);
        error(e)
    })
}

#[cfg(test)]
mod tests;
