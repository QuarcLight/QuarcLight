//! Protected key records never belong in portable data.
use zeroize::Zeroizing;

#[derive(Debug, PartialEq, Eq)]
pub struct VaultUnavailable;

pub struct Secret(Zeroizing<[u8; 32]>);
impl Secret {
    pub fn generate() -> Result<Self, VaultUnavailable> {
        let mut b = Zeroizing::new([0; 32]);
        getrandom::getrandom(&mut *b).map_err(|_| VaultUnavailable)?;
        Ok(Self(b))
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0[..]
    }
}

pub trait SecretStore {
    fn protect(&self, key: &Secret) -> Result<Vec<u8>, VaultUnavailable>;
    fn unlock(&self, record: &[u8]) -> Result<Secret, VaultUnavailable>;
}
pub struct SystemStore;
impl SecretStore for SystemStore {
    fn protect(&self, key: &Secret) -> Result<Vec<u8>, VaultUnavailable> {
        let mut input = Zeroizing::new([0u8; 37]);
        input[..5].copy_from_slice(b"QLVK\x01");
        input[5..].copy_from_slice(key.bytes());
        let mut result = dpapi(&input[..], false)?;
        Ok(std::mem::take(&mut *result))
    }
    fn unlock(&self, record: &[u8]) -> Result<Secret, VaultUnavailable> {
        let bytes = dpapi(record, true)?;
        if bytes.len() != 37 || !bytes.starts_with(b"QLVK\x01") {
            return Err(VaultUnavailable);
        }
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(&bytes[5..]);
        Ok(Secret(secret))
    }
}
#[cfg(not(windows))]
fn dpapi(_: &[u8], _: bool) -> Result<Zeroizing<Vec<u8>>, VaultUnavailable> {
    Err(VaultUnavailable)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn dpapi(input: &[u8], decrypt: bool) -> Result<Zeroizing<Vec<u8>>, VaultUnavailable> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };
    use zeroize::Zeroize;
    if input.is_empty() || input.len() > 4096 {
        return Err(VaultUnavailable);
    }
    let mut copy = Zeroizing::new(input.to_vec());
    let src = CRYPT_INTEGER_BLOB {
        cbData: input.len() as u32,
        pbData: copy.as_mut_ptr(),
    };
    let mut dst = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: src points into a bounded live buffer for this synchronous call.
    // All optional pointers are null. Only user scope with no prompts is permitted.
    let ok = unsafe {
        if decrypt {
            CryptUnprotectData(
                &src,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut dst,
            )
        } else {
            CryptProtectData(
                &src,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut dst,
            )
        }
    };
    if ok == 0 || dst.pbData.is_null() {
        return Err(VaultUnavailable);
    }
    // SAFETY: successful DPAPI transfers an exclusive LocalAlloc buffer of
    // cbData initialized bytes. Copy, wipe and release exactly once.
    unsafe {
        let out = std::slice::from_raw_parts_mut(dst.pbData, dst.cbData as usize);
        let result = if (1..=4096).contains(&out.len()) {
            Ok(Zeroizing::new(out.to_vec()))
        } else {
            Err(VaultUnavailable)
        };
        out.zeroize();
        LocalFree(dst.pbData.cast());
        result
    }
}

/// Immutable protected records. Retain returned IDs separately from portable data.
/// Rotation creates a new record, leaving the previous key recoverable.
pub struct LocalVault<'a> {
    private_root: &'a std::path::Path,
}
impl<'a> LocalVault<'a> {
    pub fn new(private_root: &'a std::path::Path) -> Self {
        Self { private_root }
    }
    pub fn store(&self, key: &Secret) -> Result<String, VaultUnavailable> {
        self.store_with(key, &SystemStore)
    }
    fn store_with(
        &self,
        key: &Secret,
        backend: &dyn SecretStore,
    ) -> Result<String, VaultUnavailable> {
        let record = backend.protect(key)?;
        let check = backend.unlock(&record)?;
        if check.bytes() != key.bytes() {
            return Err(VaultUnavailable);
        }
        crate::qlfs::storage::persist_record(self.private_root, &record)
            .map_err(|_| VaultUnavailable)
    }
    pub fn load(&self, id: &str) -> Result<Secret, VaultUnavailable> {
        let record = crate::qlfs::storage::read_record(self.private_root, id)
            .map_err(|_| VaultUnavailable)?;
        SystemStore.unlock(&record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_record() {
        assert!(SystemStore.unlock(b"not protected").is_err());
    }
    #[cfg(windows)]
    #[test]
    fn dpapi_roundtrip() {
        let key = Secret::generate().unwrap();
        let mut record = SystemStore.protect(&key).unwrap();
        assert!(!record.windows(32).any(|b| b == key.bytes()));
        assert!(SystemStore.unlock(&record).unwrap().bytes() == key.bytes());
        record.truncate(10);
        assert!(SystemStore.unlock(&record).is_err());
    }
    #[cfg(not(windows))]
    #[test]
    fn unavailable() {
        assert!(SystemStore.protect(&Secret::generate().unwrap()).is_err());
    }
}

#[cfg(all(windows, test))]
mod records {
    use super::*;
    use std::fs;
    struct Locked;
    impl SecretStore for Locked {
        fn protect(&self, _: &Secret) -> Result<Vec<u8>, VaultUnavailable> {
            Err(VaultUnavailable)
        }
        fn unlock(&self, _: &[u8]) -> Result<Secret, VaultUnavailable> {
            Err(VaultUnavailable)
        }
    }
    #[test]
    fn persist_reopen_rotate_corrupt() {
        let root = std::env::temp_dir().join(crate::platform::uuid().unwrap());
        fs::create_dir(&root).unwrap();
        let v = LocalVault::new(&root);
        let key = Secret::generate().unwrap();
        assert_eq!(v.store_with(&key, &Locked), Err(VaultUnavailable));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        let id = v.store(&key).unwrap();
        let new = v.store(&Secret::generate().unwrap()).unwrap();
        assert_ne!(id, new);
        let again = LocalVault::new(&root);
        assert!(again.load(&id).unwrap().bytes() == key.bytes());
        assert!(again.load("../bad").is_err());
        let path = root.join(format!("{id}.qlkey"));
        let bytes = fs::read(&path).unwrap();
        assert!(!bytes.windows(32).any(|w| w == key.bytes()));
        let mut changed = bytes.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(SystemStore.unlock(&changed).is_err());
        for bad in [
            changed,
            bytes[..10].to_vec(),
            vec![0; 4097],
            fs::read(root.join(format!("{new}.qlkey"))).unwrap(),
        ] {
            fs::write(&path, bad).unwrap();
            assert!(again.load(&id).is_err());
        }
        assert!(again.load(&new).is_ok());
        fs::remove_dir_all(root).unwrap();
    }
}
