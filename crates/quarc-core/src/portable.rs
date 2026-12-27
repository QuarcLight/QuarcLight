//! Transfer a validated pair with a separately supplied trusted UUID and revision.
use super::*;
use crate::envelope::{seal, unseal, Password, Rejected};
use zeroize::Zeroizing;

fn document(bytes: &[u8]) -> io::Result<&str> {
    require(bytes.len() <= 4096)?;
    std::str::from_utf8(bytes).map_err(|_| bad())
}

// Reject malformed coordinates before allocating AAD or starting Argon2.
fn context(owner: &str, rev: &str) -> Result<String, Rejected> {
    validate_id(owner).map_err(|_| Rejected)?;
    require(digest(rev)).map_err(|_| Rejected)?;
    Ok(format!("{owner}{rev}"))
}

/// Check both canonical JSON documents against independently supplied coordinates.
/// The selected content ID is opaque. No file or vault lookup occurs here.
pub fn validate_pair(
    body: &[u8],
    raw: &[u8],
    owner: &str,
    rev: &str,
) -> io::Result<(Identity, Option<Profile>)> {
    let body = document(body)?;
    let raw = document(raw)?;
    require(revision(raw).as_str() == rev)?;
    let pair = decode_pair(body, raw)?;
    require(pair.0.id.as_str() == owner)?;
    Ok(pair)
}

/// Export an exact source checkpoint. The caller serializes local writers.
pub fn export_verified(
    root: &Path,
    expected: &ref2::Checkpoint,
    password: &Password,
) -> Result<Vec<u8>, Rejected> {
    let _pins = crate::safe_io::pin(root).map_err(|_| Rejected)?;
    ref2::verify(root, expected).map_err(|_| Rejected)?;
    let blob = export(root, expected.target().ok_or(Rejected)?, password)?;
    ref2::verify(root, expected).map_err(|_| Rejected)?;
    Ok(blob)
}

/// A fresh local history for an existing identity. Retain the operation UUID,
/// checkpoint and trusted destination parent independently before importing.
pub struct ImportPlan(ref2::Prepared);
impl ImportPlan {
    pub fn new(owner: &str, revision: &str, operation: &str) -> io::Result<Self> {
        Ok(Self(ref2::Prepared::initial(owner, operation, revision)?))
    }

    pub fn checkpoint(&self) -> &ref2::Checkpoint {
        self.0.checkpoint()
    }
}

#[cfg(windows)]
#[path = "profile_import.rs"]
mod import;
#[cfg(windows)]
pub use import::ImportError;

pub fn export(root: &Path, rev: &str, password: &Password) -> Result<Vec<u8>, Rejected> {
    let (id, instance) = open(root, rev).map_err(|_| Rejected)?;
    let body = id.encode().map_err(|_| Rejected)?;
    let raw = manifest(
        &id,
        &body,
        instance.as_ref(),
        &BlobId(sha256(body.as_bytes())),
    )
    .map_err(|_| Rejected)?;
    if revision(&raw).as_str() != rev {
        return Err(Rejected);
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(2 + body.len() + raw.len()));
    buf.extend_from_slice(&(body.len() as u16).to_be_bytes());
    buf.extend_from_slice(body.as_bytes());
    buf.extend_from_slice(raw.as_bytes());
    seal(&buf, password, context(id.id.as_str(), rev)?.as_bytes())
}

/// Writes only to a new directory under an application-controlled, private parent.
/// The caller publishes a ref separately. Interrupted staging is never a ready pair.
pub fn restore(
    parent: &Path,
    blob: &[u8],
    uuid_expected: &str,
    rev: &str,
    password: &Password,
) -> Result<std::path::PathBuf, Rejected> {
    let (id, instance) = decrypt_pair(blob, uuid_expected, rev, password)?;
    restore_pair(parent, rev, id, instance)
}

fn decrypt_pair(
    blob: &[u8],
    uuid_expected: &str,
    rev: &str,
    password: &Password,
) -> Result<(Identity, Option<Profile>), Rejected> {
    let buf = unseal(blob, password, context(uuid_expected, rev)?.as_bytes())?;
    let n = u16::from_be_bytes(
        buf.get(..2)
            .ok_or(Rejected)?
            .try_into()
            .map_err(|_| Rejected)?,
    ) as usize;
    let body = buf.get(2..2 + n).ok_or(Rejected)?;
    validate_pair(body, &buf[2 + n..], uuid_expected, rev).map_err(|_| Rejected)
}

fn restore_pair(
    parent: &Path,
    rev: &str,
    id: Identity,
    instance: Option<Profile>,
) -> Result<std::path::PathBuf, Rejected> {
    let _pins = crate::safe_io::pin(parent).map_err(|_| Rejected)?;
    let op = uuid().map_err(|_| Rejected)?;
    let stage = parent.join(format!(".{op}.pending"));
    let dest = parent.join(op);
    #[cfg(windows)]
    let guard = crate::safe_io::private_dir(&stage).map_err(|_| Rejected)?;
    #[cfg(windows)]
    let proof = guard.proof();
    #[cfg(not(windows))]
    crate::safe_io::private_dir(&stage).map_err(|_| Rejected)?;
    let result = (|| {
        if save(&stage, &id, instance.as_ref()).map_err(|_| Rejected)? != rev {
            return Err(Rejected);
        }
        open(&stage, rev).map_err(|_| Rejected)?;
        #[cfg(windows)]
        {
            drop(guard);
            let handle = proof.publish_handle(&stage).map_err(|_| Rejected)?;
            import::verify_pair_at(&handle, id.id.as_str(), rev).map_err(|_| Rejected)?;
            crate::safe_io::rename_at(
                &handle,
                _pins.last().ok_or(Rejected)?,
                dest.file_name().and_then(|s| s.to_str()).ok_or(Rejected)?,
            )
            .map_err(|_| Rejected)?;
        }
        #[cfg(not(windows))]
        fs::rename(&stage, &dest).map_err(|_| Rejected)?;
        Ok(dest)
    })();
    if result.is_err() {
        // Only exact, owned pair names are removed. If a file is locked or the
        // directory is not empty, leave protected residue for explicit recovery.
        // Private ACLs were set before the first plaintext write.
        #[cfg(windows)]
        let stage_pins = proof.pin(&stage);
        #[cfg(not(windows))]
        let stage_pins = crate::safe_io::pin(&stage);
        if let Ok(_stage_pins) = stage_pins {
            #[cfg(windows)]
            {
                let _ =
                    crate::safe_io::remove_stage_file_at(&_stage_pins, &format!("{rev}.qlprofile"));
                let _ = crate::safe_io::remove_stage_file_at(
                    &_stage_pins,
                    &format!("{rev}.qlmanifest"),
                );
            }
            #[cfg(not(windows))]
            {
                let _ = crate::safe_io::remove_stage_file(&stage.join(format!("{rev}.qlprofile")));
                let _ = crate::safe_io::remove_stage_file(&stage.join(format!("{rev}.qlmanifest")));
            }
        }
        #[cfg(windows)]
        let _ = proof.remove_empty(&stage);
        #[cfg(not(windows))]
        let _ = fs::remove_dir(&stage);
    }
    result
}
#[cfg(test)]
#[path = "portable_tests.rs"]
mod tests;
