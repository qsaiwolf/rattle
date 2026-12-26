//! A queue kept on one append-only file, so jobs survive restarts.
//!
//! A job is a kind and a byte payload given by the caller, with a bound on
//! how many times it may fail. The file holds one record per event —
//! enqueue, done and failed — each with a length and a checksum:
//!
//! ```text
//! record := u32le body_len | u32le !body_len | u32le checksum | body[body_len]
//! checksum := FNV-1a 32 over the length's bytes and the body
//! body := u8 tag | ...
//!   tag 1 (enqueue): u64le id | u32le max_attempts | u32le kind_len | kind | payload
//!   tag 2 (done):    u64le id
//!   tag 3 (failed):  u64le id
//!   tag 4 (next id): u64le id, written by `compact` so ids are not reused
//!   tag 5 (forget): u64le id of a dead job
//! ```
//!
//! Every record is written and fsynced before the call that added it
//! returns. On open the file is replayed: a torn last record (the file ends
//! in the middle of it) or a tail of zeros after the last one, as a crash
//! during a write can leave, is cut off the file; any other damage is
//! refused. The complement of the
//! length tells a damaged length from a record cut short. A job not marked done is
//! handed out again, so delivery is at-least-once: a job taken and not
//! resolved comes back after a restart. A job that fails `max_attempts`
//! times is dead and stays on the dead list until `forget` removes it.
//! `release` puts a taken job back without counting a failure; the file
//! does not record what is taken, so it writes nothing. `compact` rewrites the file
//! with the jobs not done and renames the new file over the old one; if it
//! is interrupted the old file is still there and the leftover new file is
//! ignored on the next open. One process at a time is enforced with a lock
//! the system holds on the file `<path>.lock`. It goes away with the
//! process, however the process ends, so a crash does not block the next
//! open. The file itself stays: removing it would let two openers lock two
//! different files. A job that is done is dropped from memory at once, but
//! its records stay in the file until `compact`, so call it now and then.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// The largest payload `enqueue` accepts: 1 MiB.
pub const MAX_PAYLOAD: usize = 1024 * 1024;
/// The largest kind `enqueue` accepts: 4 KiB.
pub const MAX_KIND: usize = 4096;
/// How many jobs not done and not dead may be queued at once.
pub const MAX_PENDING: usize = 1000;

/// The largest body a record can have: an enqueue with a maximal kind and
/// payload.
const MAX_BODY: usize = 17 + MAX_KIND + MAX_PAYLOAD;

/// Why a durable queue operation failed.
#[derive(Debug)]
pub enum Error {
    /// An I/O error on the queue's file or its lock file.
    Io(std::io::Error),
    /// A record is damaged: a wrong length or checksum, or contents that
    /// do not follow from the records before it.
    Corrupt,
    /// The queue is already open, here or in another process.
    Locked,
    /// The kind or the payload is over its limit.
    TooBig,
    /// `MAX_PENDING` jobs are not done and not dead.
    Full,
    /// The id is unknown, already done or dead, or the job was not taken.
    NoJob,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Corrupt => write!(f, "the queue file is corrupt"),
            Error::Locked => write!(f, "another process holds the queue lock"),
            Error::TooBig => write!(f, "kind or payload over the limit"),
            Error::Full => write!(f, "too many jobs not done and not dead"),
            Error::NoJob => write!(f, "no such job"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Error {
        Error::Io(e)
    }
}

/// A job in the durable queue, as `enqueue` stored it and as `take` and
/// `dead` hand it out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    /// The id `enqueue` returned.
    pub id: u64,
    /// The kind, as given at enqueue.
    pub kind: String,
    /// The payload, as given at enqueue.
    pub payload: Vec<u8>,
    /// How many failures the job may have before it is dead (at least 1).
    pub max_attempts: u32,
    /// How many failures have been reported so far.
    pub failed: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    InFlight,
    Done,
    Dead,
}

struct Entry {
    job: Job,
    state: State,
}

impl Entry {
    /// Marks the job done. Only its id is needed from here on, to keep the
    /// entries in order, so the kind and the payload are freed.
    fn finish(&mut self) {
        self.state = State::Done;
        self.job.kind = String::new();
        self.job.payload = Vec::new();
    }
}

/// A durable queue on one append-only file. Dropping it releases the lock;
/// reopen the path to continue after a restart.
pub struct Durable {
    path: PathBuf,
    /// Holds the lock on `<path>.lock` for as long as the queue lives.
    lock: File,
    file: File,
    entries: Vec<Entry>,
    next_id: u64,
    broken: bool,
}

impl Durable {
    /// Opens (or creates) the queue's file at `path` and replays it. Fails
    /// with `Error::Locked` if the queue is already open, `Error::Corrupt`
    /// if the file is corrupt before its last record, and `Error::Io` on
    /// other I/O errors.
    pub fn open(path: &Path) -> Result<Durable, Error> {
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(with_suffix(path, ".lock"))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::Locked),
            Err(TryLockError::Error(e)) => return Err(Error::Io(e)),
        }
        match Self::open_locked(path) {
            Ok((file, entries, next_id)) => Ok(Durable {
                path: path.to_path_buf(),
                lock,
                file,
                entries,
                next_id,
                broken: false,
            }),
            Err(e) => {
                // As in `drop`: a child process started at this moment holds
                // a copy of the handle until its program runs, and with it
                // the lock.
                let _ = lock.unlock();
                Err(e)
            }
        }
    }

    /// Opens the file and replays it, with the lock already held. Returns
    /// the file, its entries and the next id.
    fn open_locked(path: &Path) -> Result<(File, Vec<Entry>, u64), Error> {
        let mut reader = OpenOptions::new().read(true).write(true).create(true).open(path)?;
        let (entries, next_id, kept) = replay(&mut reader)?;
        // A torn record left in place would sit in front of the next one.
        if reader.metadata()?.len() > kept {
            reader.set_len(kept)?;
            reader.sync_all()?;
        }
        drop(reader);
        sync_directory(path)?;
        let file = OpenOptions::new().append(true).open(path)?;
        Ok((file, entries, next_id))
    }

    /// Adds a job and fsyncs it before returning its id. `max_attempts` is
    /// clamped to at least 1. Fails with `Error::TooBig` if the kind or the
    /// payload is over its limit, `Error::Full` if `MAX_PENDING` jobs are
    /// not done and not dead, and `Error::Io` on an I/O error (after which
    /// the queue is broken: drop it and reopen the path).
    pub fn enqueue(&mut self, kind: &str, payload: &[u8], max_attempts: u32) -> Result<u64, Error> {
        if self.broken {
            return Err(broken_error());
        }
        if kind.len() > MAX_KIND || payload.len() > MAX_PAYLOAD {
            return Err(Error::TooBig);
        }
        let unfinished = self.entries.iter().filter(|e| !matches!(e.state, State::Done | State::Dead)).count();
        if unfinished >= MAX_PENDING {
            return Err(Error::Full);
        }
        let id = self.next_id;
        let job = Job {
            id,
            kind: kind.to_string(),
            payload: payload.to_vec(),
            max_attempts: max_attempts.max(1),
            failed: 0,
        };
        self.append(&enqueue_body(&job))?;
        self.entries.push(Entry { job, state: State::Pending });
        self.next_id += 1;
        Ok(id)
    }

    /// Takes the next pending job, in enqueue order, and marks it in
    /// flight, or returns `None` if no job is waiting. A job taken and not
    /// resolved comes back after a restart: delivery is at-least-once.
    pub fn take(&mut self) -> Option<Job> {
        if self.broken {
            return None;
        }
        let index = self.entries.iter().position(|e| e.state == State::Pending)?;
        self.entries[index].state = State::InFlight;
        Some(self.entries[index].job.clone())
    }

    /// Marks a taken job done and fsyncs the record. The id must be one
    /// `take` handed out and not yet resolved, else `Error::NoJob`.
    pub fn done(&mut self, id: u64) -> Result<(), Error> {
        if self.broken {
            return Err(broken_error());
        }
        let index = self.taken(id)?;
        self.append(&mark_body(2, id))?;
        self.entries[index].finish();
        Ok(())
    }

    /// Reports a failure of a taken job and fsyncs the record. When the job
    /// has now failed `max_attempts` times it is dead and stays on the dead
    /// list; otherwise it is pending again. The id must be one `take`
    /// handed out and not yet resolved, else `Error::NoJob`.
    pub fn fail(&mut self, id: u64) -> Result<(), Error> {
        if self.broken {
            return Err(broken_error());
        }
        let index = self.taken(id)?;
        self.append(&mark_body(3, id))?;
        let entry = &mut self.entries[index];
        entry.job.failed += 1;
        entry.state = if entry.job.failed == entry.job.max_attempts { State::Dead } else { State::Pending };
        Ok(())
    }

    /// The bytes of kinds and payloads held in memory.
    #[cfg(test)]
    pub(crate) fn held_bytes(&self) -> usize {
        self.entries.iter().map(|e| e.job.kind.len() + e.job.payload.len()).sum()
    }

    /// Puts a taken job back without counting a failure, for a worker that
    /// cannot run it now or has gone away. It keeps its place: `take` hands
    /// it out before the jobs enqueued after it. The id must be one `take` handed
    /// out and not yet resolved, else `Error::NoJob`. Nothing is written:
    /// the file does not record what is taken.
    pub fn release(&mut self, id: u64) -> Result<(), Error> {
        if self.broken {
            return Err(broken_error());
        }
        let index = self.taken(id)?;
        self.entries[index].state = State::Pending;
        Ok(())
    }

    /// Removes a dead job from the dead list and fsyncs the record, so it
    /// does not come back after a restart. The id must be a dead job's,
    /// else `Error::NoJob`. Its bytes stay in the file until `compact`.
    pub fn forget(&mut self, id: u64) -> Result<(), Error> {
        if self.broken {
            return Err(broken_error());
        }
        let index = match find(&self.entries, id) {
            Some(index) if self.entries[index].state == State::Dead => index,
            _ => return Err(Error::NoJob),
        };
        self.append(&mark_body(5, id))?;
        self.entries.remove(index);
        Ok(())
    }

    /// How many jobs are waiting to be taken, not counting the ones in
    /// flight or dead.
    pub fn pending(&self) -> usize {
        self.entries.iter().filter(|e| e.state == State::Pending).count()
    }

    /// The dead list: the jobs that failed `max_attempts` times, in id
    /// order.
    pub fn dead(&self) -> Vec<Job> {
        self.entries.iter().filter(|e| e.state == State::Dead).map(|e| e.job.clone()).collect()
    }

    /// Rewrites the file with only the jobs not done — each as its enqueue
    /// record and its failure records — and renames the new file over the
    /// old one, so done jobs stop taking space. If it is interrupted, the
    /// old file is still there and the leftover new file is ignored on the
    /// next open. After a successful compaction the done jobs are
    /// forgotten.
    pub fn compact(&mut self) -> Result<(), Error> {
        if self.broken {
            return Err(broken_error());
        }
        let tmp = with_suffix(&self.path, ".compact");
        let mut out = open_compact(&tmp, &self.path)?;
        let write_res = (|| -> std::io::Result<()> {
            for entry in &self.entries {
                if entry.state == State::Done {
                    continue;
                }
                out.write_all(&record(&enqueue_body(&entry.job)))?;
                for _ in 0..entry.job.failed {
                    out.write_all(&record(&mark_body(3, entry.job.id)))?;
                }
            }
            out.write_all(&record(&mark_body(4, self.next_id)))?;
            out.sync_all()
        })();
        drop(out);
        if let Err(e) = write_res {
            // Keep `tmp` in place rather than unlinking it after acquisition:
            // the next `compact` reuses and truncates it, and a concurrent queue
            // that opened the same path under a different lock never loses it.
            return Err(Error::Io(e));
        }
        std::fs::rename(&tmp, &self.path)?;
        if let Err(e) = sync_directory(&self.path) {
            self.broken = true;
            return Err(Error::Io(e));
        }
        match OpenOptions::new().append(true).open(&self.path) {
            Ok(file) => {
                self.file = file;
                self.entries.retain(|e| e.state != State::Done);
                Ok(())
            }
            Err(e) => {
                self.broken = true;
                Err(Error::Io(e))
            }
        }
    }

    /// The entry of a job `take` handed out and not yet resolved.
    fn taken(&self, id: u64) -> Result<usize, Error> {
        match find(&self.entries, id) {
            Some(index) if self.entries[index].state == State::InFlight => Ok(index),
            _ => Err(Error::NoJob),
        }
    }

    /// Writes one record and fsyncs the file. On an I/O error the queue is
    /// broken — the file may end in a torn record — so further calls fail
    /// until the queue is dropped and reopened.
    fn append(&mut self, body: &[u8]) -> Result<(), Error> {
        let bytes = record(body);
        let result = match self.file.write_all(&bytes) {
            Ok(()) => self.file.sync_all(),
            Err(e) => Err(e),
        };
        match result {
            Ok(()) => Ok(()),
            Err(e) => {
                self.broken = true;
                Err(Error::Io(e))
            }
        }
    }
}

impl Drop for Durable {
    fn drop(&mut self) {
        // Said out loud: closing the handle alone may release it late.
        let _ = self.lock.unlock();
    }
}

/// `path` with `suffix` appended to its file name.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(unix)]
fn no_follow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64")
    ))]
    {
        0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64"))
    ))]
    {
        0x20000
    }
}

/// Opens `path` for writing a compacted journal without following symlinks
/// and without removing any pre-existing file. On Unix, a newly created file
/// inherits the permission bits of `source` so compaction never widens access.
fn open_compact(path: &Path, source: &Path) -> std::io::Result<File> {
    let mut create = OpenOptions::new();
    create.write(true).create_new(true);
    #[cfg(unix)]
    let source_mode = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        create.custom_flags(no_follow_flag());
        let mode = std::fs::symlink_metadata(source).ok().map(|m| m.permissions().mode() & 0o777);
        if let Some(mode) = mode {
            create.mode(mode);
        }
        mode
    };
    #[cfg(not(unix))]
    let _ = source;
    match create.open(path) {
        Ok(file) => Ok(file),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = std::fs::symlink_metadata(path)?;
            if !meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "compact path is not a regular file",
                ));
            }
            let mut reuse = OpenOptions::new();
            reuse.write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                reuse.custom_flags(no_follow_flag());
            }
            let file = reuse.open(path)?;
            #[cfg(unix)]
            if let Some(mode) = source_mode {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            }
            Ok(file)
        }
        Err(e) => Err(e),
    }
}

/// Makes the creation or renaming of `path` durable. Only Unix can open a
/// directory to do that.
fn sync_directory(path: &Path) -> std::io::Result<()> {
    if cfg!(unix) {
        let directory = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

/// The index of the entry with `id`, the entries being in id order.
fn find(entries: &[Entry], id: u64) -> Option<usize> {
    entries.binary_search_by_key(&id, |e| e.job.id).ok()
}

/// Reads until `buf` is full or the file ends; returns how many bytes were
/// read.
fn read_up_to(file: &mut File, buf: &mut [u8]) -> Result<usize, Error> {
    let mut done = 0;
    while done < buf.len() {
        match file.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(done)
}

/// FNV-1a 32 over the length's bytes and the body.
fn checksum_of(len: &[u8], body: &[u8]) -> u32 {
    let mut hash = 2_166_136_261u32;
    for &b in len.iter().chain(body.iter()) {
        hash ^= b as u32;
        hash = hash.wrapping_mul(16_777_619);
    }
    hash
}

/// The body of an enqueue record for `job`.
fn enqueue_body(job: &Job) -> Vec<u8> {
    let mut body = Vec::with_capacity(17 + job.kind.len() + job.payload.len());
    body.push(1);
    body.extend_from_slice(&job.id.to_le_bytes());
    body.extend_from_slice(&job.max_attempts.to_le_bytes());
    body.extend_from_slice(&(job.kind.len() as u32).to_le_bytes());
    body.extend_from_slice(job.kind.as_bytes());
    body.extend_from_slice(&job.payload);
    body
}

/// The body of a done (tag 2), failed (tag 3), next id (tag 4) or forget
/// (tag 5) record.
fn mark_body(tag: u8, id: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(9);
    body.push(tag);
    body.extend_from_slice(&id.to_le_bytes());
    body
}

/// The bytes of one record: its length, its checksum and its body.
fn record(body: &[u8]) -> Vec<u8> {
    let len = (body.len() as u32).to_le_bytes();
    let mut out = Vec::with_capacity(12 + body.len());
    out.extend_from_slice(&len);
    out.extend_from_slice(&len.map(|b| !b));
    out.extend_from_slice(&checksum_of(&len, body).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// The error for a call on a queue whose previous append failed.
fn broken_error() -> Error {
    Error::Io(std::io::Error::other("the queue is broken after an I/O error; drop it and reopen the path"))
}

/// Applies one record body to the replayed state.
fn apply(entries: &mut Vec<Entry>, last_id: &mut u64, body: &[u8]) -> Result<(), Error> {
    match body[0] {
        1 => {
            if body.len() < 17 {
                return Err(Error::Corrupt);
            }
            let id = u64::from_le_bytes([body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8]]);
            let max_attempts = u32::from_le_bytes([body[9], body[10], body[11], body[12]]);
            let kind_len = u32::from_le_bytes([body[13], body[14], body[15], body[16]]) as usize;
            if max_attempts == 0 || kind_len > MAX_KIND {
                return Err(Error::Corrupt);
            }
            if 17 + kind_len > body.len() {
                return Err(Error::Corrupt);
            }
            let kind = std::str::from_utf8(&body[17..17 + kind_len]).map_err(|_| Error::Corrupt)?.to_string();
            let payload = body[17 + kind_len..].to_vec();
            if payload.len() > MAX_PAYLOAD || id <= *last_id || id == u64::MAX {
                return Err(Error::Corrupt);
            }
            *last_id = id;
            entries.push(Entry {
                job: Job { id, kind, payload, max_attempts, failed: 0 },
                state: State::Pending,
            });
            Ok(())
        }
        2 | 3 => {
            if body.len() != 9 {
                return Err(Error::Corrupt);
            }
            let id = u64::from_le_bytes([body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8]]);
            let index = find(entries, id).ok_or(Error::Corrupt)?;
            let entry = &mut entries[index];
            if entry.state != State::Pending {
                return Err(Error::Corrupt);
            }
            if body[0] == 2 {
                entry.finish();
            } else {
                entry.job.failed += 1;
                if entry.job.failed == entry.job.max_attempts {
                    entry.state = State::Dead;
                }
            }
            Ok(())
        }
        4 => {
            if body.len() != 9 {
                return Err(Error::Corrupt);
            }
            let next_id = u64::from_le_bytes([body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8]]);
            if next_id <= *last_id || next_id == u64::MAX {
                return Err(Error::Corrupt);
            }
            *last_id = next_id - 1;
            Ok(())
        }
        5 => {
            if body.len() != 9 {
                return Err(Error::Corrupt);
            }
            let id = u64::from_le_bytes([body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8]]);
            match find(entries, id) {
                Some(index) if entries[index].state == State::Dead => {
                    entries.remove(index);
                    Ok(())
                }
                _ => Err(Error::Corrupt),
            }
        }
        _ => Err(Error::Corrupt),
    }
}

/// Whether `bytes` and all the rest of the file are zeros, as a file that
/// grew in a crash before its data was written. The tail may be any length:
/// it is read in pieces.
fn only_zeros_left(file: &mut File, bytes: &[u8]) -> Result<bool, Error> {
    if bytes.iter().any(|&b| b != 0) {
        return Ok(false);
    }
    let mut piece = [0u8; 8192];
    loop {
        let read = read_up_to(file, &mut piece)?;
        if piece[..read].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        if read < piece.len() {
            return Ok(true);
        }
    }
}

/// Replays the file: the entries in id order, the next id and how many bytes
/// the complete records take. A torn last record is left out of that count;
/// any other damage is `Error::Corrupt`.
fn replay(file: &mut File) -> Result<(Vec<Entry>, u64, u64), Error> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut last_id = 0u64;
    let mut kept = 0u64;
    loop {
        let mut header = [0u8; 12];
        if read_up_to(file, &mut header)? < header.len() {
            // A clean end of file, or a torn header of the last record.
            return Ok((entries, last_id + 1, kept));
        }
        let len = [header[0], header[1], header[2], header[3]];
        let body_len = u32::from_le_bytes(len) as usize;
        if header[4..8] != len.map(|b| !b) || body_len == 0 || body_len > MAX_BODY {
            if only_zeros_left(file, &header)? {
                return Ok((entries, last_id + 1, kept));
            }
            return Err(Error::Corrupt);
        }
        let checksum = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        let mut body = vec![0u8; body_len];
        if read_up_to(file, &mut body)? < body_len {
            // A torn body of the last record.
            return Ok((entries, last_id + 1, kept));
        }
        if checksum != checksum_of(&len, &body) {
            return Err(Error::Corrupt);
        }
        apply(&mut entries, &mut last_id, &body)?;
        kept += (header.len() + body_len) as u64;
    }
}
