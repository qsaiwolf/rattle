//! Tests for `durable`: replay across restarts, a torn last record dropped
//! at every byte of it, refused corruption, the limits, the dead list,
//! compaction and the lock.

use crate::durable::{Durable, Error, MAX_KIND, MAX_PENDING, MAX_PAYLOAD};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A fresh directory for one test's queue files. The name comes from a
/// nanosecond timestamp and a counter, and the directory is created
/// atomically: if a directory left behind by an earlier run already has
/// the name, another is tried. So no cleanup is needed and a leftover
/// `.lock` file from an interrupted earlier run cannot refuse the open.
fn tempdir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut attempt = 0u32;
    loop {
        let dir = std::env::temp_dir().join(format!(
            "jobs-durable-{name}-{nanos}-{}-{attempt}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => attempt += 1,
            Err(e) => panic!("cannot create {}: {e}", dir.display()),
        }
    }
}

/// FNV-1a 32 over the length's bytes and the body, as the records use.
fn checksum(len: &[u8], body: &[u8]) -> u32 {
    let mut hash = 2_166_136_261u32;
    for &b in len.iter().chain(body.iter()) {
        hash ^= b as u32;
        hash = hash.wrapping_mul(16_777_619);
    }
    hash
}

/// The bytes of one record: its length, the complement, its checksum and its
/// body.
fn record(body: &[u8]) -> Vec<u8> {
    let len = (body.len() as u32).to_le_bytes();
    let mut out = Vec::new();
    out.extend_from_slice(&len);
    out.extend_from_slice(&len.map(|b| !b));
    out.extend_from_slice(&checksum(&len, body).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// An enqueue record.
fn enqueue_record(id: u64, max_attempts: u32, kind: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(1);
    body.extend_from_slice(&id.to_le_bytes());
    body.extend_from_slice(&max_attempts.to_le_bytes());
    body.extend_from_slice(&(kind.len() as u32).to_le_bytes());
    body.extend_from_slice(kind.as_bytes());
    body.extend_from_slice(payload);
    record(&body)
}

/// A done (tag 2) or failed (tag 3) record.
fn mark_record(tag: u8, id: u64) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(tag);
    body.extend_from_slice(&id.to_le_bytes());
    record(&body)
}

#[test]
fn jobs_survive_a_restart_and_undecided_ones_come_back() {
    let dir = tempdir("restart");
    let path = dir.join("queue.log");

    let mut q = Durable::open(&path).unwrap();
    let a = q.enqueue("mail", b"to: bob", 3).unwrap();
    let b = q.enqueue("report", b"month", 2).unwrap();
    assert_eq!((a, b), (1, 2));
    assert_eq!(q.pending(), 2);

    // Take one and leave it unresolved: after a restart it is handed out
    // again (at-least-once).
    let taken = q.take().unwrap();
    assert_eq!(taken.id, a);
    assert_eq!(taken.kind, "mail");
    assert_eq!(taken.payload, b"to: bob".to_vec());
    assert_eq!(taken.failed, 0);
    assert_eq!(q.pending(), 1);
    drop(q);

    let mut q = Durable::open(&path).unwrap();
    assert_eq!(q.pending(), 2);
    let first = q.take().unwrap();
    assert_eq!(first.id, a);
    q.done(a).unwrap();
    let second = q.take().unwrap();
    assert_eq!(second.id, b);
    q.fail(b).unwrap();
    assert_eq!(q.pending(), 1);
    drop(q);

    let mut q = Durable::open(&path).unwrap();
    assert_eq!(q.pending(), 1);
    assert!(q.dead().is_empty());
    let again = q.take().unwrap();
    assert_eq!(again.id, b);
    assert_eq!(again.failed, 1);
    q.fail(b).unwrap();
    // The second failure of two: dead, and not handed out again.
    assert_eq!(q.pending(), 0);
    assert!(q.take().is_none());
    let dead = q.dead();
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].id, b);
    assert_eq!(dead[0].failed, 2);
    drop(q);

    let q = Durable::open(&path).unwrap();
    assert_eq!(q.pending(), 0);
    assert_eq!(q.dead().len(), 1);
}

#[test]
fn a_torn_last_record_is_dropped_at_every_truncation() {
    let dir = tempdir("torn");
    let path = dir.join("queue.log");

    // Three records: two enqueues and a done. The file size after each
    // enqueue gives the records' boundaries.
    let mut q = Durable::open(&path).unwrap();
    q.enqueue("a", b"1", 2).unwrap();
    let first = std::fs::metadata(&path).unwrap().len() as usize;
    q.enqueue("b", b"2", 2).unwrap();
    let second = std::fs::metadata(&path).unwrap().len() as usize;
    q.take().unwrap();
    q.done(1).unwrap();
    drop(q);
    let bytes = std::fs::read(&path).unwrap();
    let full = bytes.len();
    assert!(first < second && second < full);

    // Cut the file at every byte: the records entirely before the cut
    // survive, the record the cut lands in is torn and dropped, and
    // everything after it is gone with the truncation.
    for cut in 0..full {
        std::fs::write(&path, &bytes[..cut]).unwrap();
        let q = Durable::open(&path).unwrap();
        let want = if cut < first { 0 } else if cut < second { 1 } else { 2 };
        assert_eq!(q.pending(), want, "cut at {cut}");
        assert!(q.dead().is_empty(), "cut at {cut}");
        drop(q);
    }

    // The complete file: the done record survives and job 1 is done.
    std::fs::write(&path, &bytes).unwrap();
    let mut q = Durable::open(&path).unwrap();
    assert_eq!(q.pending(), 1);
    let job = q.take().unwrap();
    assert_eq!(job.id, 2);
}

#[test]
fn corruption_is_refused() {
    let dir = tempdir("corrupt");
    let path = dir.join("queue.log");

    let mut q = Durable::open(&path).unwrap();
    q.enqueue("a", b"1", 2).unwrap();
    q.enqueue("b", b"2", 2).unwrap();
    q.take().unwrap();
    q.done(1).unwrap();
    drop(q);
    let bytes = std::fs::read(&path).unwrap();

    // A flipped byte in the first record breaks its checksum.
    let mut flipped = bytes.clone();
    flipped[14] ^= 0xFF;
    std::fs::write(&path, &flipped).unwrap();
    assert!(matches!(Durable::open(&path), Err(Error::Corrupt)));

    // A flipped byte in the last record: the record is complete but its
    // checksum fails, which is corruption rather than a tear.
    let mut flipped = bytes.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0xFF;
    std::fs::write(&path, &flipped).unwrap();
    assert!(matches!(Durable::open(&path), Err(Error::Corrupt)));

    // A damaged length in the first record, which would otherwise look like a
    // record cut short and lose the ones after it.
    let mut longer = bytes.clone();
    longer[1] = 1;
    std::fs::write(&path, &longer).unwrap();
    assert!(matches!(Durable::open(&path), Err(Error::Corrupt)));
    assert_eq!(std::fs::read(&path).unwrap(), longer, "a refused file is left as it was");

    // Hand-made files: an unknown tag, a done for an unknown job, a done
    // twice, a kind length past the end of the body, a kind that is not
    // UTF-8, and a record with no body at all.
    let cases: Vec<Vec<u8>> = vec![
        record(&[9]),
        mark_record(2, 99),
        [enqueue_record(1, 2, "a", b"1"), mark_record(2, 1), mark_record(2, 1)].concat(),
        record(&[1, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 99, 0, 0, 0]),
        record(&[1, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0xFF]),
        record(&[]),
    ];
    for case in cases {
        std::fs::write(&path, &case).unwrap();
        assert!(matches!(Durable::open(&path), Err(Error::Corrupt)), "{case:?}");
    }
}

#[test]
fn only_one_opener_holds_the_queue() {
    let dir = tempdir("lock");
    let path = dir.join("queue.log");
    let q = Durable::open(&path).unwrap();
    assert!(matches!(Durable::open(&path), Err(Error::Locked)));
    drop(q);
    assert!(Durable::open(&path).is_ok());
}

#[test]
fn the_limits_are_enforced() {
    let dir = tempdir("limits");
    let path = dir.join("queue.log");
    let mut q = Durable::open(&path).unwrap();

    assert!(matches!(q.enqueue("a", &vec![0; MAX_PAYLOAD + 1], 1), Err(Error::TooBig)));
    assert!(q.enqueue("a", &vec![0; MAX_PAYLOAD], 1).is_ok());
    assert!(matches!(q.enqueue(&"k".repeat(MAX_KIND + 1), b"", 1), Err(Error::TooBig)));
    assert!(q.enqueue(&"k".repeat(MAX_KIND), b"", 1).is_ok());

    // max_attempts is clamped to at least 1.
    let path2 = dir.join("clamp.log");
    let mut q2 = Durable::open(&path2).unwrap();
    q2.enqueue("c", b"", 0).unwrap();
    assert_eq!(q2.take().unwrap().max_attempts, 1);

    // MAX_PENDING jobs not done and not dead: the next one is Full, and a
    // done job frees its place.
    let path3 = dir.join("full.log");
    let mut q3 = Durable::open(&path3).unwrap();
    for _ in 0..MAX_PENDING {
        q3.enqueue("j", b"", 1).unwrap();
    }
    assert!(matches!(q3.enqueue("j", b"", 1), Err(Error::Full)));
    let id = q3.take().unwrap().id;
    q3.done(id).unwrap();
    assert!(q3.enqueue("j", b"", 1).is_ok());
}

#[test]
fn resolving_a_job_that_was_not_taken_is_refused() {
    let dir = tempdir("nojob");
    let path = dir.join("queue.log");
    let mut q = Durable::open(&path).unwrap();
    let id = q.enqueue("a", b"1", 2).unwrap();
    assert!(matches!(q.done(id), Err(Error::NoJob)));
    assert!(matches!(q.fail(id), Err(Error::NoJob)));
    assert!(matches!(q.done(999), Err(Error::NoJob)));
    q.take().unwrap();
    q.done(id).unwrap();
    assert!(matches!(q.done(id), Err(Error::NoJob)));
    assert!(matches!(q.fail(id), Err(Error::NoJob)));
    assert!(q.take().is_none());
    assert_eq!(q.pending(), 0);
}

#[test]
fn compaction_drops_done_jobs_and_keeps_the_rest() {
    let dir = tempdir("compact");
    let path = dir.join("queue.log");

    let mut q = Durable::open(&path).unwrap();
    let ids: Vec<u64> = (0..5).map(|i| q.enqueue(&format!("job {i}"), &[i as u8], 2).unwrap()).collect();
    // Job 0 is done, job 1 fails twice and is dead, jobs 2 to 4 wait.
    q.take().unwrap();
    q.done(ids[0]).unwrap();
    q.take().unwrap();
    q.fail(ids[1]).unwrap();
    q.take().unwrap();
    q.fail(ids[1]).unwrap();
    assert_eq!(q.pending(), 3);
    assert_eq!(q.dead().len(), 1);

    let before = std::fs::metadata(&path).unwrap().len();
    q.compact().unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() < before);
    assert_eq!(q.pending(), 3);
    assert_eq!(q.dead().len(), 1);
    drop(q);

    let mut q = Durable::open(&path).unwrap();
    assert_eq!(q.pending(), 3);
    let dead = q.dead();
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].id, ids[1]);
    assert_eq!(dead[0].failed, 2);
    // The waiting jobs come back in order, with their payloads.
    for (i, id) in ids[2..].iter().enumerate() {
        let job = q.take().unwrap();
        assert_eq!(job.id, *id);
        assert_eq!(job.kind, format!("job {}", i + 2));
        assert_eq!(job.payload, vec![(i + 2) as u8]);
        assert_eq!(job.failed, 0);
    }
    assert!(q.take().is_none());

    // A new enqueue still works and gets a fresh id.
    let fresh = q.enqueue("new", b"x", 1).unwrap();
    assert!(fresh > *ids.last().unwrap());

    // Jobs in flight when compacting are pending again after a reopen.
    q.compact().unwrap();
    drop(q);
    let q = Durable::open(&path).unwrap();
    assert_eq!(q.pending(), 4);
}

#[test]
fn a_leftover_compact_file_is_ignored_and_overwritten() {
    let dir = tempdir("stale");
    let path = dir.join("queue.log");
    let mut q = Durable::open(&path).unwrap();
    q.enqueue("a", b"1", 1).unwrap();
    drop(q);

    // A crash between writing the new file and renaming it leaves this.
    let mut name = path.as_os_str().to_os_string();
    name.push(".compact");
    let tmp = PathBuf::from(name);
    std::fs::write(&tmp, b"garbage from an interrupted compaction").unwrap();

    // Opening the queue ignores it, and compacting overwrites it.
    let mut q = Durable::open(&path).unwrap();
    assert_eq!(q.pending(), 1);
    q.compact().unwrap();
    assert!(!tmp.exists());
    drop(q);

    let q = Durable::open(&path).unwrap();
    assert_eq!(q.pending(), 1);
}

#[test]
fn a_record_added_after_a_torn_one_is_read_again() {
    let dir = tempdir("after-torn");
    let path = dir.join("queue.log");
    let mut q = Durable::open(&path).unwrap();
    q.enqueue("a", b"1", 1).unwrap();
    q.enqueue("b", b"2", 1).unwrap();
    drop(q);
    let bytes = std::fs::read(&path).unwrap();

    // A crash cut the second record, or left the file ending in zeros.
    let cut = bytes[..bytes.len() - 3].to_vec();
    let zeros = [cut.clone(), vec![0; 40]].concat();
    let zero_tail = [bytes.clone(), vec![0; 40]].concat();
    for (file, before) in [(cut, 1), (zero_tail, 2)] {
        std::fs::write(&path, &file).unwrap();
        let mut q = Durable::open(&path).unwrap();
        assert_eq!(q.pending(), before);
        q.enqueue("c", b"3", 1).unwrap();
        drop(q);
        assert_eq!(Durable::open(&path).unwrap().pending(), before + 1);
    }
    // Zeros that do not follow a record boundary are damage.
    std::fs::write(&path, &zeros).unwrap();
    assert!(matches!(Durable::open(&path), Err(Error::Corrupt)));
}

#[test]
fn ids_are_not_reused_after_compaction() {
    let dir = tempdir("ids");
    let path = dir.join("queue.log");
    let mut q = Durable::open(&path).unwrap();
    q.enqueue("a", b"", 1).unwrap();
    let last = q.enqueue("b", b"", 1).unwrap();
    for id in [1, last] {
        q.take().unwrap();
        q.done(id).unwrap();
    }
    q.compact().unwrap();
    drop(q);
    let mut q = Durable::open(&path).unwrap();
    assert_eq!(q.enqueue("c", b"", 1).unwrap(), last + 1);
}

#[test]
fn a_done_job_no_longer_holds_its_payload() {
    let dir = tempdir("release");
    let path = dir.join("queue.log");
    let mut q = Durable::open(&path).unwrap();
    q.enqueue("kind", &[7; 4096], 1).unwrap();
    let job = q.take().unwrap();
    q.done(job.id).unwrap();
    assert_eq!(q.held_bytes(), 0);
    drop(q);
    assert_eq!(Durable::open(&path).unwrap().held_bytes(), 0);
}

#[test]
fn a_queue_left_by_a_dead_process_can_be_opened() {
    // The child is this same test, run again with the path set: it opens the
    // queue and ends without dropping it, as a crash does.
    if let Some(path) = std::env::var_os("JOBS_HOLD_QUEUE") {
        let mut q = Durable::open(std::path::Path::new(&path)).unwrap();
        q.enqueue("kind", b"payload", 1).unwrap();
        std::process::exit(7);
    }
    let dir = tempdir("crash");
    let path = dir.join("queue.log");
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "durable_tests::a_queue_left_by_a_dead_process_can_be_opened"])
        .env("JOBS_HOLD_QUEUE", &path)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(7));
    assert_eq!(Durable::open(&path).unwrap().pending(), 1);
}

#[test]
fn a_refused_queue_keeps_no_lock_while_children_start() {
    let dir = tempdir("refused-lock");
    let path = dir.join("queue.log");
    std::fs::write(&path, mark_record(5, 1)).unwrap();
    let starting = std::sync::atomic::AtomicBool::new(true);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..200 {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("--list")
                    .stdout(std::process::Stdio::null())
                    .status()
                    .unwrap();
            }
            starting.store(false, Ordering::Relaxed);
        });
        let mut locked = 0;
        while starting.load(Ordering::Relaxed) {
            match Durable::open(&path) {
                Err(Error::Corrupt) => {}
                Err(Error::Locked) => locked += 1,
                other => panic!("neither corrupt nor locked: {:?}", other.err()),
            }
        }
        assert_eq!(locked, 0, "a refused open left the lock behind");
    });
}

#[test]
fn a_released_job_is_taken_again_without_a_failure() {
    let dir = tempdir("release-taken");
    let path = dir.join("queue.log");
    let mut q = Durable::open(&path).unwrap();
    let id = q.enqueue("kind", b"payload", 1).unwrap();
    q.enqueue("later", b"", 1).unwrap();
    assert!(matches!(q.release(id), Err(Error::NoJob)), "not taken yet");
    q.take().unwrap();
    let before = std::fs::read(&path).unwrap();
    q.release(id).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let job = q.take().unwrap();
    assert_eq!((job.id, job.failed), (id, 0));
    q.done(id).unwrap();
    assert!(matches!(q.release(id), Err(Error::NoJob)), "already done");
    assert!(matches!(q.release(99), Err(Error::NoJob)));
}

#[test]
fn a_forgotten_dead_job_stays_gone() {
    let dir = tempdir("forget");
    let path = dir.join("queue.log");
    let mut q = Durable::open(&path).unwrap();
    let dead = q.enqueue("dead", b"x", 1).unwrap();
    let waiting = q.enqueue("waiting", b"y", 1).unwrap();
    assert!(matches!(q.forget(waiting), Err(Error::NoJob)), "not dead");
    q.take().unwrap();
    assert!(matches!(q.forget(dead), Err(Error::NoJob)), "taken, not dead");
    q.fail(dead).unwrap();
    q.forget(dead).unwrap();
    assert!(q.dead().is_empty());
    assert!(matches!(q.forget(dead), Err(Error::NoJob)));
    drop(q);
    let mut q = Durable::open(&path).unwrap();
    assert!(q.dead().is_empty());
    assert_eq!(q.pending(), 1);
    q.compact().unwrap();
    drop(q);
    let mut q = Durable::open(&path).unwrap();
    assert!(q.dead().is_empty());
    assert_eq!(q.enqueue("next", b"", 1).unwrap(), waiting + 1);
}

#[test]
fn a_forget_record_for_a_job_that_is_not_dead_is_refused() {
    let dir = tempdir("forget-bad");
    let path = dir.join("queue.log");
    for records in [
        [enqueue_record(1, 1, "a", b""), mark_record(5, 1)].concat(),
        [enqueue_record(1, 1, "a", b""), mark_record(2, 1), mark_record(5, 1)].concat(),
        mark_record(5, 1),
    ] {
        std::fs::write(&path, &records).unwrap();
        assert!(matches!(Durable::open(&path), Err(Error::Corrupt)));
    }
}

#[test]
fn a_long_tail_of_zeros_is_cut_off() {
    let dir = tempdir("zeros");
    let path = dir.join("queue.log");
    let record = enqueue_record(1, 1, "a", b"");
    let zeros = vec![0u8; 3 * MAX_PAYLOAD];
    std::fs::write(&path, [record.clone(), zeros.clone()].concat()).unwrap();
    let q = Durable::open(&path).unwrap();
    assert_eq!(q.pending(), 1);
    drop(q);
    assert_eq!(std::fs::read(&path).unwrap(), record);
    // One byte that is not zero, however far, is damage.
    std::fs::write(&path, [record, zeros, vec![1]].concat()).unwrap();
    assert!(matches!(Durable::open(&path), Err(Error::Corrupt)));
}

#[cfg(unix)]
#[test]
fn compaction_does_not_follow_a_symlink() {
    let dir = tempdir("compact-link");
    let path = dir.join("queue.log");
    let mut q = Durable::open(&path).unwrap();
    q.enqueue("a", b"1", 1).unwrap();
    let other = dir.join("other");
    std::fs::write(&other, b"precious").unwrap();
    let mut name = path.as_os_str().to_os_string();
    name.push(".compact");
    let tmp = PathBuf::from(name);
    std::os::unix::fs::symlink(&other, &tmp).unwrap();
    assert!(q.compact().is_err());
    assert_eq!(std::fs::read(&other).unwrap(), b"precious");
    // The queue still works, and compacts once the link is gone.
    q.enqueue("b", b"2", 1).unwrap();
    std::fs::remove_file(&tmp).unwrap();
    q.compact().unwrap();
    drop(q);
    assert_eq!(Durable::open(&path).unwrap().pending(), 2);
}

#[cfg(unix)]
#[test]
fn compaction_preserves_journal_permissions_and_reuses_leftover_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir("compact-mode");
    let path = dir.join("queue.log");
    let mut q = Durable::open(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    q.enqueue("a", b"secret", 1).unwrap();
    q.compact().unwrap();
    let mode = std::fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // A longer, wider-permission leftover regular `.compact` file is truncated,
    // restricted back to the journal's mode, and replaced cleanly.
    let mut name = path.as_os_str().to_os_string();
    name.push(".compact");
    let tmp = PathBuf::from(name);
    std::fs::write(&tmp, vec![b'x'; 4096]).unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
    q.compact().unwrap();
    let reused_mode = std::fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(reused_mode, 0o600);
    drop(q);
    assert_eq!(Durable::open(&path).unwrap().pending(), 1);
}
