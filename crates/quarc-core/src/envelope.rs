//! QLFS small-pair envelope. No streaming and no CLI secrets.
use crate::vault::Secret;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use zeroize::Zeroizing;

// magic, kind, version, XChaCha20-Poly1305, Argon2id v19, BE memory, passes, lanes.
const SUITE: &[u8] = b"QLFS\x01\x01\x01\x13\x00\x01\x00\x00\x03\x04";
const SALT: usize = 14;
const KEY_ID: usize = SALT + 16;
const WRAP: usize = KEY_ID + 16;
const DATA: usize = WRAP + 24;
const HEADER: usize = DATA + 24;
const BODY: usize = HEADER + 48;
const MAX: usize = 8194;
#[derive(Debug, PartialEq, Eq)]
pub struct Rejected;
type Result<T> = std::result::Result<T, Rejected>;

pub struct Password(Zeroizing<Vec<u8>>);
impl Password {
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        let p = Zeroizing::new(bytes);
        if !(1..=1024).contains(&p.len()) {
            return Err(Rejected);
        }
        Ok(Self(p))
    }
}
trait KeyProvider {
    fn derive(&self, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>>;
}
impl KeyProvider for Password {
    fn derive(&self, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let params = Params::new(65536, 3, 4, Some(32)).map_err(|_| Rejected)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = Zeroizing::new([0; 32]);
        let mut blocks = Vec::new();
        blocks.try_reserve_exact(65536).map_err(|_| Rejected)?;
        blocks.resize(65536, Block::default());
        let mut scratch = Zeroizing::new(blocks);
        argon
            .hash_password_into_with_memory(&self.0, salt, &mut *out, &mut *scratch)
            .map_err(|_| Rejected)?;
        Ok(out)
    }
}

fn aad(header: &[u8], context: &[u8], role: u8) -> Vec<u8> {
    [
        b"quarclight.profile-pair.v1\0".as_slice(),
        &[role],
        context,
        header,
    ]
    .concat()
}
fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305> {
    XChaCha20Poly1305::new_from_slice(key).map_err(|_| Rejected)
}

pub(crate) fn seal(data: &[u8], password: &Password, context: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() || data.len() > MAX {
        return Err(Rejected);
    }
    // The fixed suite prefix is public format metadata, never KDF input.
    // Generate the salt separately so its randomness and length are explicit.
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|_| Rejected)?;
    let key = password.derive(&salt)?;
    let mut h = vec![0; HEADER];
    h[..SALT].copy_from_slice(SUITE);
    h[SALT..KEY_ID].copy_from_slice(&salt);
    getrandom::getrandom(&mut h[KEY_ID..]).map_err(|_| Rejected)?;
    let dek = Secret::generate().map_err(|_| Rejected)?;
    let wrapped = cipher(&*key)?
        .encrypt(
            XNonce::from_slice(&h[WRAP..DATA]),
            Payload {
                msg: dek.bytes(),
                aad: &aad(&h, context, 1),
            },
        )
        .map_err(|_| Rejected)?;
    h.extend(wrapped);
    let ciphertext = cipher(dek.bytes())?
        .encrypt(
            XNonce::from_slice(&h[DATA..HEADER]),
            Payload {
                msg: data,
                aad: &aad(&h, context, 2),
            },
        )
        .map_err(|_| Rejected)?;
    h.extend(ciphertext);
    Ok(h)
}

fn validate_envelope_shape(blob: &[u8]) -> Result<()> {
    if !(BODY + 17..=BODY + MAX + 16).contains(&blob.len()) || !blob.starts_with(SUITE) {
        return Err(Rejected);
    }
    Ok(())
}

pub(crate) fn unseal(
    blob: &[u8],
    password: &Password,
    context: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    validate_envelope_shape(blob)?;
    let key = password.derive(&blob[SALT..KEY_ID])?;
    let dek = Zeroizing::new(
        cipher(&*key)?
            .decrypt(
                XNonce::from_slice(&blob[WRAP..DATA]),
                Payload {
                    msg: &blob[HEADER..BODY],
                    aad: &aad(&blob[..HEADER], context, 1),
                },
            )
            .map_err(|_| Rejected)?,
    );
    cipher(&dek)?
        .decrypt(
            XNonce::from_slice(&blob[DATA..HEADER]),
            Payload {
                msg: &blob[BODY..],
                aad: &aad(&blob[..BODY], context, 2),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Rejected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn bounds() {
        // Malformed framing must be rejected before touching any KDF input.
        // Exercise every invalid size and magic mutation without doing crypto
        // on deliberately bogus buffers; authenticated() tests end-to-end.
        for len in 0..=BODY + MAX + 17 {
            let buf = vec![0; len];
            assert!(validate_envelope_shape(&buf).is_err());
        }
        let p = Password::new(vec![1]).unwrap();
        let mut buf = vec![0; BODY + 17];
        buf[..SALT].copy_from_slice(SUITE);
        assert!(validate_envelope_shape(&buf).is_ok());
        for i in 0..SALT {
            for v in [0, 255] {
                if v != SUITE[i] {
                    buf[i] = v;
                    assert!(validate_envelope_shape(&buf).is_err());
                    buf[i] = SUITE[i];
                }
            }
        }
        assert!(validate_envelope_shape(&vec![0; BODY + MAX + 17]).is_err());
        assert!(seal(&vec![0; MAX + 1], &p, b"").is_err());
    }
    #[test]
    fn authenticated() {
        let p = Password::new(vec![12; 32]).unwrap();
        let a = seal(&[1; 90], &p, b"ctx").unwrap();
        let b = seal(&[1; 90], &p, b"ctx").unwrap();
        for r in [SALT..KEY_ID, KEY_ID..WRAP, WRAP..DATA, DATA..HEADER] {
            assert!(a[r.clone()] != b[r]);
        }
        for i in [0, SALT, KEY_ID, WRAP, DATA, HEADER, BODY, a.len() - 1] {
            let mut x = a.clone();
            x[i] ^= 1;
            assert!(unseal(&x, &p, b"ctx").is_err());
        }
        let mut x = a.clone();
        x[BODY..BODY + 32].rotate_left(16);
        assert!(x != a && unseal(&x, &p, b"ctx").is_err());
        assert!(unseal(&a[..a.len() - 1], &p, b"ctx").is_err());
        assert!(unseal(&a, &p, b"other").is_err());
        assert!(unseal(&a, &Password::new(vec![13]).unwrap(), b"ctx").is_err());
    }
    #[test]
    #[ignore = "run explicitly in release mode on a quiet machine"]
    fn measure_argon() {
        let p = Password::new(vec![1; 32]).unwrap();
        let mut times = Vec::new();
        for _ in 0..5 {
            let mut salt = [0u8; 16];
            getrandom::getrandom(&mut salt).unwrap();
            let now = Instant::now();
            std::hint::black_box(p.derive(&salt).unwrap());
            times.push(now.elapsed().as_micros());
        }
        eprintln!("argon_us={times:?}");
    }
    #[test]
    #[ignore = "release only"]
    fn measure_aead() {
        let key = Secret::generate().unwrap();
        let c = cipher(key.bytes()).unwrap();
        let data = [0u8; 8192];
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).unwrap();
        let now = Instant::now();
        for i in 0u64..10000 {
            nonce[16..].copy_from_slice(&i.to_be_bytes());
            std::hint::black_box(c.encrypt(XNonce::from_slice(&nonce), &data[..]).unwrap());
        }
        eprintln!("aead_10000_us={}", now.elapsed().as_micros());
    }
}
