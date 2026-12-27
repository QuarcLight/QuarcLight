//! Offline-only official Minecraft metadata validation. No download or entitlement.
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Number, Value};
use sha1::{Digest, Sha1};
use std::{
    fmt,
    io::{self, Read},
    path::Path,
};

const LIMIT: usize = 4 * 1024 * 1024;
const MAX_CLIENT_BYTES: u64 = 1024 * 1024 * 1024;
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid or ambiguous metadata")
}
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Strict;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON without duplicate object keys")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Strict, E> {
                Ok(Strict(Value::Bool(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Strict, E> {
                Ok(Strict(Value::Number(Number::from(v))))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Strict, E> {
                Ok(Strict(Value::Number(Number::from(v))))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Strict, E> {
                Number::from_f64(v)
                    .map(|n| Strict(Value::Number(n)))
                    .ok_or_else(|| E::custom("invalid number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Strict, E> {
                Ok(Strict(Value::String(v.to_owned())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Strict, E> {
                Ok(Strict(Value::String(v)))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_none<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
                let mut values = Vec::new();
                while let Some(Strict(v)) = seq.next_element()? {
                    values.push(v)
                }
                Ok(Strict(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Strict, A::Error> {
                let mut values = Map::new();
                while let Some(key) = m.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    let Strict(v) = m.next_value()?;
                    values.insert(key, v);
                }
                Ok(Strict(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}
fn parse(bytes: &[u8]) -> io::Result<Value> {
    if bytes.len() > LIMIT {
        return Err(invalid());
    }
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let Strict(v) = Strict::deserialize(&mut decoder).map_err(|_| invalid())?;
    decoder.end().map_err(|_| invalid())?;
    Ok(v)
}
fn digest(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn valid_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    version: String,
    url: String,
    bytes: u64,
    expected_sha1: String,
}
impl InstallPlan {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    pub fn expected_sha1(&self) -> &str {
        &self.expected_sha1
    }
    pub fn url(&self) -> &str {
        &self.url
    }
    pub fn to_json(&self) -> String {
        serde_json::json!({"version":self.version,"artifact":"client.jar","url":self.url,"bytes":self.bytes,"expected_sha1":self.expected_sha1,"authorized":false}).to_string()
    }
}
pub fn plan_from_bytes(
    version: &str,
    manifest: &[u8],
    descriptor: &[u8],
) -> io::Result<InstallPlan> {
    parse_plan(version, manifest, descriptor, false)
}
pub(crate) fn parse_plan(
    version: &str,
    manifest: &[u8],
    descriptor: &[u8],
    vanilla: bool,
) -> io::Result<InstallPlan> {
    if !valid_version(version) || descriptor.len() > LIMIT {
        return Err(invalid());
    }
    let manifest = parse(manifest)?;
    let versions = manifest
        .get("versions")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    let mut selected = versions
        .iter()
        .filter(|v| v.get("id").and_then(Value::as_str) == Some(version));
    let item = selected.next().ok_or_else(invalid)?;
    if selected.next().is_some() {
        return Err(invalid());
    }
    let sha = item
        .get("sha1")
        .and_then(Value::as_str)
        .filter(|v| digest(v))
        .ok_or_else(invalid)?;
    let expected_url = format!("https://piston-meta.mojang.com/v1/packages/{sha}/{version}.json");
    if item.get("url").and_then(Value::as_str) != Some(expected_url.as_str())
        || format!("{:x}", Sha1::digest(descriptor)) != sha
    {
        return Err(invalid());
    }
    let parsed = parse(descriptor)?;
    if vanilla
        && (item["type"] != "release"
            || parsed["type"] != "release"
            || parsed.get("inheritsFrom").is_some()
            || parsed["minimumLauncherVersion"] != 21
            || parsed["javaVersion"]["component"] != "java-runtime-delta"
            || parsed["javaVersion"]["majorVersion"] != 21)
    {
        return Err(invalid());
    }
    if parsed.get("id").and_then(Value::as_str) != Some(version) {
        return Err(invalid());
    }
    let client = parsed.pointer("/downloads/client").ok_or_else(invalid)?;
    let sha = client
        .get("sha1")
        .and_then(Value::as_str)
        .filter(|v| digest(v))
        .ok_or_else(invalid)?;
    let url = format!("https://piston-data.mojang.com/v1/objects/{sha}/client.jar");
    if client.get("url").and_then(Value::as_str) != Some(url.as_str()) {
        return Err(invalid());
    }
    let bytes = client
        .get("size")
        .and_then(Value::as_u64)
        .filter(|n| (1..=MAX_CLIENT_BYTES).contains(n))
        .ok_or_else(invalid)?;
    Ok(InstallPlan {
        version: version.to_owned(),
        url,
        bytes,
        expected_sha1: sha.to_owned(),
    })
}

pub fn offline_plan(root: &Path, version: &str) -> io::Result<InstallPlan> {
    let _pins = crate::safe_io::pin(root)?;
    let read = |name: &str| -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        crate::safe_io::reader(&root.join(name))?
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut data)?;
        if data.len() > LIMIT {
            return Err(invalid());
        }
        Ok(data)
    };
    plan_from_bytes(version, &read("manifest.json")?, &read("version.json")?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha1::{Digest, Sha1};
    fn manifest_for(desc: &[u8]) -> Vec<u8> {
        let sha = format!("{:x}", Sha1::digest(desc));
        format!(r#"{{"versions":[{{"id":"1.21.1","sha1":"{sha}","url":"https://piston-meta.mojang.com/v1/packages/{sha}/1.21.1.json"}}]}}"#).into_bytes()
    }
    fn descriptor(size_fields: &str) -> Vec<u8> {
        let sha = "a".repeat(40);
        format!(r#"{{"id":"1.21.1","downloads":{{"client":{{{size_fields},"sha1":"{sha}","url":"https://piston-data.mojang.com/v1/objects/{sha}/client.jar"}}}}}}"#).into_bytes()
    }
    #[test]
    fn valid_offline_plan() {
        let d = descriptor(r#""size":42"#);
        let p = plan_from_bytes("1.21.1", &manifest_for(&d), &d).unwrap();
        assert_eq!(p.bytes, 42);
        assert_eq!(p.version, "1.21.1");
    }
    #[test]
    fn rejects_duplicate_even_when_digest_matches() {
        let d = descriptor(r#""size":42,"size":43"#);
        assert!(plan_from_bytes("1.21.1", &manifest_for(&d), &d).is_err());
    }
    #[test]
    fn rejects_duplicate_unknown_nested_fields() {
        let d = descriptor(r#""size":42,"extra":{"unknown":1,"unknown":2}"#);
        assert!(plan_from_bytes("1.21.1", &manifest_for(&d), &d).is_err());
    }
    #[test]
    fn rejects_tampered_descriptor_and_wrong_origin() {
        let d = descriptor(r#""size":42"#);
        assert!(plan_from_bytes("1.21.1", &manifest_for(&d), b"{}").is_err());
        let wrong = String::from_utf8(d)
            .unwrap()
            .replace("piston-data.mojang.com", "example.invalid")
            .into_bytes();
        assert!(plan_from_bytes("1.21.1", &manifest_for(&wrong), &wrong).is_err());
    }
    #[test]
    fn rejects_oversize_and_invalid_versions() {
        let d = descriptor(r#""size":42"#);
        assert!(plan_from_bytes("../bad", &manifest_for(&d), &d).is_err());
        assert!(plan_from_bytes("1.21.1", &vec![b' '; 4 * 1024 * 1024 + 1], &d).is_err());
    }
}
