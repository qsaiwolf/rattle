// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A fresh empty folder under the system's temporary folder.
fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ui-pwa-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn files(list: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
    list.iter().map(|(p, b)| ((*p).to_owned(), b.as_bytes().to_vec())).collect()
}

#[test]
fn the_manifest_names_the_app_and_leaves_out_what_is_unset() {
    let manifest = Manifest::new("Notes");
    assert_eq!(
        manifest.to_json(),
        r#"{"name":"Notes","start_url":"./","scope":"./","display":"standalone"}"#
    );
}

#[test]
fn the_manifest_carries_colors_icons_and_escapes_text() {
    let mut manifest = Manifest::new("Say \"hi\"");
    manifest.short_name = Some("Hi".into());
    manifest.display = Display::MinimalUi;
    manifest.theme_color = Some("#123456".into());
    manifest.background_color = Some("#ffffff".into());
    manifest.icons.push(Icon { src: "icon.png".into(), sizes: "192x192".into(), kind: "image/png".into() });
    let text = manifest.to_json();
    let value = json::decode(&text).unwrap();
    assert_eq!(value.get("name").and_then(Value::as_str), Some("Say \"hi\""));
    assert_eq!(value.get("short_name").and_then(Value::as_str), Some("Hi"));
    assert_eq!(value.get("display").and_then(Value::as_str), Some("minimal-ui"));
    assert_eq!(value.get("theme_color").and_then(Value::as_str), Some("#123456"));
    assert_eq!(value.get("background_color").and_then(Value::as_str), Some("#ffffff"));
    assert!(text.contains(r#""icons":[{"src":"icon.png","sizes":"192x192","type":"image/png"}]"#), "{text}");
}

#[test]
fn the_version_is_stable_and_changes_with_any_byte_or_name() {
    let a = files(&[("index.html", "<p>1</p>"), ("app.js", "x")]);
    assert_eq!(version(&a), version(&a.clone()));
    assert_eq!(version(&a).len(), 16);
    assert_ne!(version(&a), version(&files(&[("index.html", "<p>2</p>"), ("app.js", "x")])));
    assert_ne!(version(&a), version(&files(&[("index.html", "<p>1</p>"), ("app2.js", "x")])));
}

#[test]
fn the_version_tells_apart_files_that_concatenate_alike() {
    // Without the lengths both would hash "ab" + "c".
    let one = files(&[("a", "bc")]);
    let two = files(&[("ab", "c")]);
    assert_ne!(version(&one), version(&two));
    let three = files(&[("a", "b"), ("c", "")]);
    let four = files(&[("a", "bc"), ("", "")]);
    assert_ne!(version(&three), version(&four));
    // Without the bytes' length, one file's bytes could hold the next file.
    let mut held = b"b".to_vec();
    held.extend_from_slice(&1u64.to_le_bytes());
    held.extend_from_slice(b"c");
    let split = vec![("a".to_owned(), b"b".to_vec()), ("c".to_owned(), Vec::new())];
    assert_ne!(version(&split), version(&[("a".to_owned(), held)]));
    // Without the path's length, a path could hold the next length.
    let mut long = 90u64.to_le_bytes().to_vec();
    long.extend_from_slice(&[0; 90]);
    let shifted = vec![("ab\0\0\0\0\0\0\0".to_owned(), vec![0; 90])];
    assert_ne!(version(&[("a".to_owned(), long)]), version(&shifted));
}

#[test]
fn a_path_outside_the_folder_or_needing_escape_is_refused() {
    for bad in ["", "/etc/passwd", "../up.html", "a/../../b", "a//b", "./a", "a\\b", "a?b", "a#b", "a b", "a%20b", "é.js", "a/"] {
        assert!(!plain_path(bad), "{bad:?} was let through");
    }
    for good in ["index.html", "js/app.js", "a-b_c.d~e", "img/icons/192.png"] {
        assert!(plain_path(good), "{good:?} was refused");
    }
}

#[test]
fn write_puts_a_manifest_and_a_worker_that_caches_every_file() {
    let dir = folder("write");
    fs::write(dir.join("index.html"), "<p>hi</p>").unwrap();
    fs::create_dir_all(dir.join("js")).unwrap();
    fs::write(dir.join("js/app.js"), "go()").unwrap();
    let written = write(&dir, &Manifest::new("Hi"), "index.html", &["index.html", "js/app.js"]).unwrap();
    assert_eq!(written, vec![dir.join(MANIFEST), dir.join(WORKER)]);
    assert_eq!(fs::read_to_string(dir.join(MANIFEST)).unwrap(), Manifest::new("Hi").to_json());
    let sw = fs::read_to_string(dir.join(WORKER)).unwrap();
    assert!(sw.contains(r#"const FILES = ["./index.html","./js/app.js","./manifest.webmanifest"];"#), "{sw}");
    assert!(sw.contains(r#"const SHELL = "./index.html";"#), "{sw}");
    let before = sw.clone();
    // No file is left beside its place.
    assert!(!dir.join("sw.js.partial").exists() && !dir.join("manifest.webmanifest.partial").exists());
    // A changed file gives a new cache name; the same files give the same one.
    write(&dir, &Manifest::new("Hi"), "index.html", &["index.html", "js/app.js"]).unwrap();
    assert_eq!(fs::read_to_string(dir.join(WORKER)).unwrap(), before);
    fs::write(dir.join("js/app.js"), "go(2)").unwrap();
    write(&dir, &Manifest::new("Hi"), "index.html", &["index.html", "js/app.js"]).unwrap();
    let after = fs::read_to_string(dir.join(WORKER)).unwrap();
    assert_ne!(cache_name(&after), cache_name(&before));
    // So does a changed manifest, since it is cached too.
    write(&dir, &Manifest::new("Hello"), "index.html", &["index.html", "js/app.js"]).unwrap();
    assert_ne!(cache_name(&fs::read_to_string(dir.join(WORKER)).unwrap()), cache_name(&after));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_listed_manifest_is_the_one_that_is_written() {
    let dir = folder("listed");
    fs::write(dir.join("index.html"), "<p>hi</p>").unwrap();
    let worker_of = |name: &str, files: &[&str]| {
        write(&dir, &Manifest::new(name), "index.html", files).unwrap();
        fs::read_to_string(dir.join(WORKER)).unwrap()
    };
    // There is none in the folder yet, and an older one the second time.
    let first = worker_of("Hi", &["index.html", MANIFEST]);
    assert!(first.contains(r#"const FILES = ["./index.html","./manifest.webmanifest"];"#), "{first}");
    assert_eq!(worker_of("Hi", &["index.html", MANIFEST]), first);
    assert_eq!(worker_of("Hi", &["index.html"]), first);
    let changed = worker_of("Hello", &["index.html", MANIFEST]);
    assert_ne!(cache_name(&changed), cache_name(&first));
    assert_eq!(worker_of("Hello", &["index.html", MANIFEST]), changed);
    let twice = write(&dir, &Manifest::new("Hi"), "index.html", &["index.html", MANIFEST, MANIFEST]);
    assert_eq!(twice, Err(PwaError::Twice { path: MANIFEST.into() }));
    fs::remove_dir_all(&dir).unwrap();
}

fn cache_name(worker: &str) -> &str {
    let prefix = "const CACHE = PREFIX + \"";
    let start = worker.find(prefix).unwrap() + prefix.len();
    let rest = &worker[start..];
    &rest[..rest.find('"').unwrap()]
}

#[test]
fn write_refuses_and_writes_nothing_when_a_listing_is_wrong() {
    let dir = folder("refuse");
    fs::write(dir.join("index.html"), "<p>hi</p>").unwrap();
    let m = Manifest::new("Hi");
    assert_eq!(write(&dir, &m, "index.html", &[]), Err(PwaError::NoFiles));
    assert_eq!(write(&dir, &m, "index.html", &["/index.html"]), Err(PwaError::BadPath { path: "/index.html".into() }));
    assert_eq!(write(&dir, &m, "sw.js", &["index.html", "sw.js"]), Err(PwaError::BadPath { path: "sw.js".into() }));
    assert_eq!(write(&dir, &m, "index.html", &["index.html", "index.html"]), Err(PwaError::Twice { path: "index.html".into() }));
    assert_eq!(write(&dir, &m, "home.html", &["index.html"]), Err(PwaError::ShellNotListed { shell: "home.html".into() }));
    assert!(matches!(write(&dir, &m, "index.html", &["index.html", "gone.js"]), Err(PwaError::Read { path, .. }) if path == "gone.js"));
    assert!(!dir.join(WORKER).exists() && !dir.join(MANIFEST).exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_worker_deletes_only_its_own_older_caches_and_keeps_other_origins_out() {
    let sw = worker("0123456789abcdef", &["index.html".into()], "index.html");
    assert!(sw.contains(r#"const BASE = "ui-pwa2-";"#), "{sw}");
    assert!(!CACHE_PREFIX.starts_with("ui-pwa-"), "must not match legacy activator prefix: {CACHE_PREFIX}");
    assert!(sw.contains(r#"const SCOPE = self.registration.scope;"#), "{sw}");
    assert!(sw.contains(r#"const PREFIX = BASE + SCOPE.length + ":" + SCOPE + "-";"#), "{sw}");
    assert!(sw.contains(r#"const CACHE = PREFIX + "0123456789abcdef";"#), "{sw}");
    assert!(sw.contains(r#"key !== CACHE && key.startsWith(PREFIX)"#), "{sw}");
    assert!(!sw.contains(r#"/^[0-9a-f]+$/"#), "legacy unscoped caches must be preserved: {sw}");
    assert!(sw.contains(r#"request.method !== "GET" || new URL(request.url).origin !== self.location.origin"#), "{sw}");
    assert!(sw.contains(r#"event.data === "ui-pwa:apply""#), "{sw}");
    assert!(sw.contains(r#"cache: "reload""#), "{sw}");
    // Two scopes where one is a string prefix of the other must produce disjoint cache prefixes.
    let scope_prefix = |s: &str| format!("{CACHE_PREFIX}{}:{s}-", s.len());
    let a = scope_prefix("https://example.test/a/");
    let ab_cache = format!("{}0123456789abcdef", scope_prefix("https://example.test/a/-b/"));
    assert!(!ab_cache.starts_with(&a), "{ab_cache} matched {a}");
    // A legacy activator deleting `ui-pwa-*` must never match a scoped cache.
    assert!(!ab_cache.starts_with("ui-pwa-"), "{ab_cache} matched legacy ui-pwa- prefix");
}
