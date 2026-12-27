use crate::platform::{sha256, uuid};
use crate::profile::{self, validate_id, Profile};
#[cfg(any(not(windows), test))]
use std::fs;
use std::{
    io::{self, Error, ErrorKind, Read, Write},
    path::Path,
};

macro_rules! id {
    ($($name:ident),*)=>{$(
        #[derive(Clone,Debug,Eq,PartialEq)]
        pub struct $name(String);
        impl $name { pub fn as_str(&self)->&str {&self.0} }
    )*}
}
id!(
    ProfileId,
    InstanceId,
    WorldId,
    OperationId,
    BlobId,
    RevisionId
);

impl InstanceId {
    pub fn parse(value: &str) -> io::Result<Self> {
        validate_id(value)?;
        Ok(Self(value.into()))
    }
}
impl OperationId {
    pub fn parse(value: &str) -> io::Result<Self> {
        validate_id(value)?;
        Ok(Self(value.into()))
    }
}
impl RevisionId {
    pub fn parse(value: &str) -> io::Result<Self> {
        require(digest(value))?;
        Ok(Self(value.into()))
    }
}
fn bad() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid QLFS document")
}
fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(bad())
    }
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[derive(Debug, PartialEq, Eq)]
pub struct Identity {
    pub id: ProfileId,
    pub nickname: String,
    pub locale: String,
    pub instance: Option<InstanceId>,
    pub selected: Option<BlobId>,
}

fn envelope(kind: &str, id: &str, payload: &str) -> String {
    format!(
        r#"{{"kind":"{kind}","payload":{{{payload}}},"schema":"urn:quarclight:qlfs:{kind}:1","schema_version":1,"uuid":"{id}"}}"#
    )
}

// Closed grammar: dynamic strings cannot contain escapes or delimiters.
// Each field is consumed once in order. Re-encoding checks the entire document.
struct Cursor<'a>(&'a str);
impl<'a> Cursor<'a> {
    fn field(&mut self, key: &str) -> io::Result<&'a str> {
        let (_, tail) = self.0.split_once(&format!("\"{key}\":")).ok_or_else(bad)?;
        let (v, rest) = tail.split_once([',', '}']).ok_or_else(bad)?;
        self.0 = rest;
        Ok(v)
    }
    fn string(&mut self, key: &str) -> io::Result<&'a str> {
        let raw = self.field(key)?;
        raw.strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(bad)
    }
}
fn quoted(s: Option<&str>) -> String {
    s.map_or_else(|| "null".into(), |s| format!("\"{s}\""))
}
fn optional(s: &str) -> io::Result<Option<&str>> {
    if s == "null" {
        Ok(None)
    } else {
        Ok(Some(
            s.strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .ok_or_else(bad)?,
        ))
    }
}
impl Identity {
    fn encode(&self) -> io::Result<String> {
        validate_id(self.id.as_str())?;
        require(
            (1..=32).contains(&self.nickname.chars().count())
                && self
                    .nickname
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '-'),
        )?;
        require(matches!(self.locale.as_str(), "ru" | "en"))?;
        if let Some(i) = &self.instance {
            validate_id(i.as_str())?;
        }
        if let Some(b) = &self.selected {
            require(digest(b.as_str()))?;
        }
        let link = quoted(self.instance.as_ref().map(InstanceId::as_str));
        let look = quoted(self.selected.as_ref().map(BlobId::as_str));
        Ok(envelope(
            "profile",
            self.id.as_str(),
            &format!(
                r#""instance":{link},"locale":"{}","nickname":"{}","selected":{look}"#,
                self.locale, self.nickname
            ),
        ))
    }
    fn parse(raw: &str) -> io::Result<Self> {
        require(raw.len() <= 4096)?;
        let mut c = Cursor(raw);
        let instance = optional(c.field("instance")?)?.map(|v| InstanceId(v.into()));
        let locale = c.string("locale")?.into();
        let nickname = c.string("nickname")?.into();
        let selected = optional(c.field("selected")?)?.map(|v| BlobId(v.into()));
        let id = ProfileId(c.string("uuid")?.into());
        let value = Self {
            id,
            instance,
            locale,
            nickname,
            selected,
        };
        require(value.encode()? == raw)?;
        Ok(value)
    }
}

fn manifest(
    identity: &Identity,
    bytes: &str,
    instance: Option<&Profile>,
    hash: &BlobId,
) -> io::Result<String> {
    let descriptor = if let Some(p) = instance {
        require(identity.instance.as_ref().map(InstanceId::as_str) == Some(p.id()))?;
        let (game, loader, java, min, max) = p.runtime();
        format!(
            r#"{{"game":"{game}","id":"{}","java":{java},"loader":"{loader}","max_mib":{max},"min_mib":{min},"name":"{}"}}"#,
            p.id(),
            p.name()
        )
    } else {
        require(identity.instance.is_none())?;
        "null".into()
    };
    let source = if instance.is_some() { "ql2" } else { "local" };
    Ok(envelope(
        "manifest",
        identity.id.as_str(),
        &format!(
            r#""digest":"{}","instance":{descriptor},"ownership":"user","provenance":"{source}","size":{}"#,
            hash.as_str(),
            bytes.len()
        ),
    ))
}
fn revision(raw: &str) -> RevisionId {
    let mut buf = b"quarclight.qlmanifest.v1\0".to_vec();
    buf.extend_from_slice(raw.as_bytes());
    RevisionId(sha256(&buf))
}
fn read(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    crate::safe_io::reader(path)?
        .take(4097)
        .read_to_string(&mut text)?;
    require(text.len() <= 4096)?;
    Ok(text)
}
fn open(root: &Path, rev: &str) -> io::Result<(Identity, Option<Profile>)> {
    require(digest(rev))?;
    let _pins = crate::safe_io::pin(root)?;
    let raw = read(&root.join(format!("{rev}.qlmanifest")))?;
    require(revision(&raw).as_str() == rev)?;
    let body = read(&root.join(format!("{rev}.qlprofile")))?;
    decode_pair(&body, &raw)
}
fn decode_pair(body: &str, raw: &str) -> io::Result<(Identity, Option<Profile>)> {
    let identity = Identity::parse(body)?;
    let instance = if identity.instance.is_some() {
        let mut c = Cursor(raw);
        let game = c.string("game")?;
        let id = c.string("id")?;
        let java = c.field("java")?;
        let loader = c.string("loader")?;
        let max = c.field("max_mib")?;
        let min = c.field("min_mib")?;
        let name = c.string("name")?;
        Some(Profile::decode(id, &[name, game, loader, java, min, max])?)
    } else {
        None
    };
    require(
        manifest(
            &identity,
            body,
            instance.as_ref(),
            &BlobId(sha256(body.as_bytes())),
        )? == raw,
    )?;
    Ok((identity, instance))
}

fn publish(root: &Path, name: &str, content: &str, op: &OperationId) -> io::Result<()> {
    let target = root.join(name);
    match storage::install(root, name, content.as_bytes(), op, |_| Ok(())) {
        Err(e) if e.kind() == ErrorKind::AlreadyExists => require(read(&target)? == content),
        other => other,
    }
}
fn save(root: &Path, id: &Identity, instance: Option<&Profile>) -> io::Result<String> {
    let _pins = crate::safe_io::pin(root)?;
    let body = id.encode()?;
    let raw = manifest(id, &body, instance, &BlobId(sha256(body.as_bytes())))?;
    let rev = revision(&raw).0;
    let op = OperationId(uuid()?);
    publish(root, &format!("{rev}.qlprofile"), &body, &op)?;
    publish(root, &format!("{rev}.qlmanifest"), &raw, &op)?;
    Ok(rev)
}

#[path = "storage.rs"]
pub mod storage;

#[path = "ref2.rs"]
pub mod ref2;

#[path = "stream_cas.rs"]
pub mod stream_cas;

#[path = "chunk_engine.rs"]
pub mod chunk_engine;

#[path = "manifest.rs"]
pub mod manifest;

#[path = "restore_intent.rs"]
pub mod restore_intent;
#[path = "snapshot.rs"]
pub mod snapshot;
#[path = "tree.rs"]
pub mod tree;

pub const HELP:&str="identity head ROOT UUID\nidentity head-verified ROOT UUID GENERATION REV_OR_DASH\nidentity reconcile ROOT UUID GENERATION REV\nidentity witness-legacy ROOT UUID GENERATION REV\nidentity advance ROOT UUID GENERATION PREVIOUS_OR_DASH REV\nidentity create ROOT NICK ru|en\nidentity inspect|validate ROOT REV\nidentity rename ROOT REV NICK\nidentity transfer ROOT REV DEST\nidentity migrate QL2_ROOT UUID DEST NICK ru|en";
pub fn execute(args: &[&str]) -> io::Result<String> {
    if args
        .first()
        .is_some_and(|action| action.starts_with("ref2-"))
    {
        return ref2::cli(args);
    }
    match args {
        ["head", root, id] => storage::current(Path::new(root), id),
        ["witness-legacy", root, id, generation, target] => {
            storage::witness_legacy(Path::new(root), id, generation, target)
        }
        ["head-verified", root, id, generation, target] => {
            storage::current_verified(Path::new(root), id, generation, target)
        }
        ["reconcile", root, id, generation, target] => {
            storage::reconcile(Path::new(root), id, generation, target)
        }
        ["advance", root, id, g, prev, target] => {
            storage::advance(Path::new(root), id, g, prev, target)
        }
        ["create", root, name, locale] | ["migrate", _, _, root, name, locale] => {
            let instance = if args[0] == "migrate" {
                Some(profile::inspect(Path::new(args[1]), args[2])?)
            } else {
                None
            };
            let id = Identity {
                id: ProfileId(uuid()?),
                nickname: name.to_string(),
                locale: locale.to_string(),
                selected: None,
                instance: instance.as_ref().map(|v| InstanceId(v.id().into())),
            };
            save(Path::new(root), &id, instance.as_ref())
        }
        ["rename", root, rev, name] => {
            let (mut id, p) = open(Path::new(root), rev)?;
            id.nickname = name.to_string();
            save(Path::new(root), &id, p.as_ref())
        }
        ["transfer", root, rev, dest] => {
            let (id, p) = open(Path::new(root), rev)?;
            save(Path::new(dest), &id, p.as_ref())
        }
        ["validate" | "inspect", root, rev] => {
            let (id, _) = open(Path::new(root), rev)?;
            if args[0] == "inspect" {
                id.encode()
            } else {
                Ok("valid".into())
            }
        }
        _ => Err(Error::new(ErrorKind::InvalidInput, "identity usage")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Identity {
        Identity {
            id: ProfileId("12345678-1234-4000-8888-123456789abc".into()),
            nickname: "Егор".into(),
            locale: "ru".into(),
            instance: None,
            selected: None,
        }
    }
    #[test]
    fn canonical_only() {
        let x = fixture();
        let s = x.encode().unwrap();
        assert_eq!(Identity::parse(&s).unwrap(), x);
        for bad in [
            s.replace("\"kind\":", "\"kind\":\"profile\",\"kind\":"),
            s.replace("\"nickname\":", "\"nickname\":\"abc\",\"nickname\":"),
            s.replace("version\":1", "version\":2"),
            s.replace("\"payload\":", "\"secret\":\"canary\",\"payload\":"),
            s.replace("Егор", "../x"),
            "[".repeat(4097),
        ] {
            assert!(Identity::parse(&bad).is_err());
        }
        for (i, _) in s.char_indices() {
            assert!(Identity::parse(&s[..i]).is_err());
        }
    }
    #[test]
    fn sha_vector() {
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
    #[test]
    fn transfer_and_migration() {
        let root = std::env::temp_dir().join(uuid().unwrap());
        fs::create_dir(&root).unwrap();
        let dest = root.join("other");
        fs::create_dir(&dest).unwrap();
        let r = root.to_str().unwrap();
        let d = dest.to_str().unwrap();
        let p = Profile::parse(&["demo", "1.21.1", "vanilla", "21", "512", "4096"]).unwrap();
        profile::create(&root, &p).unwrap();
        let rev = execute(&["migrate", r, p.id(), d, "demo", "ru"]).unwrap();
        assert_eq!(profile::inspect(&root, p.id()).unwrap(), p);
        let (id, migrated) = open(&dest, &rev).unwrap();
        assert_eq!(migrated.as_ref(), Some(&p));
        let other = execute(&["create", d, "demo", "ru"]).unwrap();
        assert_ne!(open(&dest, &other).unwrap().0.id, id.id);
        let renamed = execute(&["rename", d, &rev, "новый"]).unwrap();
        assert_ne!(rev, renamed);
        assert_eq!(execute(&["transfer", d, &renamed, r]).unwrap(), renamed);
        assert_eq!(open(&root, &renamed).unwrap().0.id, id.id);
        assert_eq!(open(&dest, &rev).unwrap().0.nickname, "demo");
        let path = dest.join(format!("{rev}.qlprofile"));
        fs::write(&path, id.encode().unwrap().replace("demo", "test")).unwrap();
        assert!(open(&dest, &rev).is_err());
        assert!(open(&dest, "../x").is_err());
        fs::write(dest.join(format!("{other}.qlmanifest")), "bad").unwrap();
        assert!(open(&dest, &other).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}

#[path = "bundle.rs"]
pub mod bundle;
#[path = "portable.rs"]
pub mod portable;
#[path = "private_world.rs"]
pub mod private_world;
#[path = "worldgit.rs"]
pub mod worldgit;

#[cfg(windows)]
#[path = "fsck.rs"]
pub mod fsck;

#[cfg(windows)]
#[path = "fsck_layout.rs"]
mod fsck_layout;

#[path = "gc_plan.rs"]
pub mod gc_plan;
