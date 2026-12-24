//! Session ids. An id is all it takes to drive a session, so it has to be
//! unguessable: 128 bits from the system's random source.

/// The length of an id: 32 hex digits.
pub const LEN: usize = 32;

/// A new id: 128 random bits from the OS CSPRNG via `crypto::random` (fails closed).
pub fn new() -> Result<String, crypto::random::Error> {
    let bytes = crypto::random::array::<16>()?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Whether `id` could be one of ours: anything else is never looked up.
pub fn is_id(id: &str) -> bool {
    id.len() == LEN && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
