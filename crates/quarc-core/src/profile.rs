#[cfg(any(not(windows), test))]
use std::fs;
#[cfg(not(windows))]
use std::fs::File;
#[cfg(not(windows))]
use std::io::Write;
use std::io::{self, Error, ErrorKind, Read};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, PartialEq, Eq)]
pub struct Profile {
    id: String,
    name: String,
    version: String,
    loader: String,
    java: u16,
    min: u32,
    max: u32,
}

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid or unsupported profile")
}

use crate::platform::uuid;

pub(crate) fn validate_id(id: &str) -> io::Result<()> {
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => b"89ab".contains(&b),
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
    {
        return Err(Error::new(ErrorKind::InvalidInput, "expected UUIDv4"));
    }
    Ok(())
}

// Accidental damage detection only.
fn checksum(text: &str) -> u32 {
    let mut crc = !0u32;
    for byte in text.bytes() {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

impl Profile {
    pub fn parse(fields: &[&str]) -> io::Result<Self> {
        Self::decode(&uuid()?, fields)
    }
    pub(crate) fn decode(id: &str, fields: &[&str]) -> io::Result<Self> {
        let &[name, version, loader, java, min, max] = fields else {
            return Err(invalid());
        };
        validate_id(id)?;
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
            || version.is_empty()
            || version.len() > 64
            || !version.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !matches!(
                loader,
                "vanilla" | "fabric" | "forge" | "neoforge" | "quilt"
            )
        {
            return Err(invalid());
        }
        let java = java.parse().map_err(|_| invalid())?;
        let min = min.parse().map_err(|_| invalid())?;
        let max = max.parse().map_err(|_| invalid())?;
        if !(8..=99).contains(&java) || min < 256 || max < min || max > 131072 {
            return Err(invalid());
        }
        Ok(Self {
            id: id.into(),
            name: name.into(),
            version: version.into(),
            loader: loader.into(),
            java,
            min,
            max,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn directory(&self) -> PathBuf {
        PathBuf::from(format!("game-{}", self.id))
    }

    pub(crate) fn runtime(&self) -> (&str, &str, u16, u32, u32) {
        (&self.version, &self.loader, self.java, self.min, self.max)
    }
    pub fn record(&self) -> String {
        let body = format!(
            "QL2 {} {} {} {} {} {} {}",
            self.id, self.name, self.version, self.loader, self.java, self.min, self.max
        );
        format!("{body} {:08x}\n", checksum(&body))
    }
}

#[cfg(not(windows))]
pub(crate) fn ordinary(path: &Path, directory: bool) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if (directory && meta.is_dir()) || (!directory && meta.is_file()) {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn filename(root: &Path, id: &str) -> PathBuf {
    root.join(format!("instance-{id}.ql2"))
}

/// The caller provides a dedicated, trusted, existing directory.
pub fn create(root: &Path, profile: &Profile) -> io::Result<()> {
    publish(root, profile, || {})
}
#[cfg(windows)]
fn publish(root: &Path, profile: &Profile, before_link: impl FnOnce()) -> io::Result<()> {
    crate::qlfs::storage::publish_legacy(
        root,
        &format!("instance-{}.ql2", profile.id()),
        profile.record().as_bytes(),
        before_link,
    )
}
#[cfg(not(windows))]
fn publish(root: &Path, profile: &Profile, before_link: impl FnOnce()) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let _pins = crate::safe_io::pin(root)?;
    let target = filename(root, profile.id());
    for _ in 0..128 {
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let temp = root.join(format!(".pending-{}-{seq}", std::process::id()));
        let mut file = match File::create_new(&temp) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let result = (|| {
            file.write_all(profile.record().as_bytes())?;
            file.sync_all()?;
            drop(file);
            before_link();
            // Atomic create-if-absent, even with multiple writers.
            fs::hard_link(&temp, &target)
        })();
        let _ = fs::remove_file(temp);
        return result;
    }
    Err(Error::other("staging files exhausted"))
}

pub fn inspect(root: &Path, id: &str) -> io::Result<Profile> {
    validate_id(id)?;
    let _pins = crate::safe_io::pin(root)?;
    let path = filename(root, id);

    let mut text = String::new();
    #[cfg(windows)]
    let file = crate::safe_io::legacy_reader(root, &path)?;
    #[cfg(not(windows))]
    let file = crate::safe_io::reader(&path)?;
    file.take(513).read_to_string(&mut text)?;
    let parts: Vec<_> = text.split_ascii_whitespace().collect();
    if parts.len() != 9 {
        return Err(invalid());
    }
    let profile = Profile::decode(id, &parts[2..8])?;
    if profile.record() != text {
        return Err(invalid());
    }
    Ok(profile)
}

pub type Entry = (String, io::Result<Profile>);
pub fn list(root: &Path) -> io::Result<Vec<Entry>> {
    let _pins = crate::safe_io::pin(root)?;
    let mut profiles = Vec::new();
    crate::safe_io::visit_names(root, &_pins, |name| {
        if let Some(id) = name
            .to_str()
            .and_then(|s| s.strip_prefix("instance-"))
            .and_then(|s| s.strip_suffix(".ql2"))
        {
            if validate_id(id).is_err() {
                return Ok(true);
            }
            profiles.push((id.to_owned(), inspect(root, id)));
        }
        Ok(true)
    })?;
    profiles.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(profiles)
}

#[derive(Debug)]
pub enum Event {
    Started,
    Published,
    Failed(ErrorKind),
}

pub fn register(
    root: &Path,
    fields: &[&str],
    mut emit: impl FnMut(&str, Event),
) -> io::Result<Profile> {
    let operation = uuid()?;
    emit(&operation, Event::Started);
    let result = Profile::parse(fields).and_then(|profile| {
        create(root, &profile)?;
        Ok(profile)
    });
    match &result {
        Ok(_) => emit(&operation, Event::Published),
        Err(err) => emit(&operation, Event::Failed(err.kind())),
    }
    result
}

pub fn validate(root: &Path, id: &str) -> io::Result<()> {
    inspect(root, id).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uuid_and_crc() {
        assert_eq!(checksum("123456789"), 0xcbf43926);
        let id = uuid().unwrap();
        validate_id(&id).unwrap();
        assert_ne!(uuid().unwrap(), id);
    }
    #[test]
    fn rejected_input_has_terminal_event() {
        let mut events = Vec::new();
        assert!(register(Path::new("."), &[], |id, event| events
            .push((id.to_owned(), event)))
        .is_err());
        assert_eq!(events[0].0, events[1].0);
        assert!(matches!(events[0].1, Event::Started));
        assert!(matches!(events[1].1, Event::Failed(ErrorKind::InvalidData)));
    }

    #[test]
    fn interrupted_publication() {
        const CHILD: &str = "QL_TEST_PENDING_ROOT";
        let profile = Profile::parse(&["same", "1.21.1", "vanilla", "21", "512", "2048"]).unwrap();
        if let Some(root) = std::env::var_os(CHILD) {
            publish(Path::new(&root), &profile, || std::process::exit(71)).unwrap();
            panic!("failpoint missed");
        }
        let root = std::env::temp_dir().join(uuid().unwrap());
        fs::create_dir(&root).unwrap();
        create(&root, &profile).unwrap();
        assert_eq!(
            create(&root, &profile).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "profile::tests::interrupted_publication"])
            .env(CHILD, &root)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(71));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
        assert_eq!(list(&root).unwrap().len(), 1);
        assert_eq!(inspect(&root, profile.id()).unwrap(), profile);
        fs::remove_dir_all(root).unwrap();
    }
}
