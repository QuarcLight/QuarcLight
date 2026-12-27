use super::*;
use std::fs;

struct Fixture {
    root: std::path::PathBuf,
    world: std::path::PathBuf,
    cas: std::path::PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("capture-{}", crate::platform::uuid().unwrap()));
        let world = root.join("world");
        let cas = root.join("cas");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&world).unwrap();
        fs::create_dir(&cas).unwrap();
        fs::write(world.join("level.dat"), b"synthetic level").unwrap();
        Self { root, world, cas }
    }
    fn store(&self) -> StreamingCas {
        StreamingCas::open(&self.cas).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn unknown_files_and_closed_session_round_trip() {
    let f = Fixture::new();
    let store = f.store();
    fs::create_dir_all(f.world.join("mods/mystery")).unwrap();
    let bytes = vec![27u8; 1024 * 1024 + 7];
    fs::write(f.world.join("mods/mystery/opaque.bin"), &bytes).unwrap();
    fs::write(f.world.join("session.lock"), b"closed").unwrap();
    fs::write(f.world.join("empty"), []).unwrap();
    let id = capture_public(&store, &f.world).unwrap();
    assert_eq!(capture_public(&store, &f.world).unwrap(), id);
    let mut index = vec![];
    store.copy_verified(&id, &mut index).unwrap();
    let t = TreeDescriptor::decode_trusted(&index[..], &id, TreeKind::World).unwrap();
    assert_eq!(t.entries().len(), 4);
    crate::qlfs::tree::restore_to_new_tree(
        &store,
        &index[..],
        &id,
        TreeKind::World,
        &f.root,
        "copy",
    )
    .unwrap();
    for path in [
        "level.dat",
        "mods/mystery/opaque.bin",
        "session.lock",
        "empty",
    ] {
        assert_eq!(
            fs::read(f.root.join("copy").join(path)).unwrap(),
            fs::read(f.world.join(path)).unwrap()
        );
    }
}

#[test]
fn refuses_live_writers_and_detects_added_names() {
    let f = Fixture::new();
    let store = f.store();
    let lock = f.world.join("session.lock");
    let writer = File::create(&lock).unwrap();
    assert!(capture_public(&store, &f.world).is_err());
    drop(writer);
    assert!(capture_with(&store, &f.world, || {
        assert!(File::create(&lock).is_err());
        assert!(fs::remove_file(f.world.join("level.dat")).is_err());
        fs::write(f.world.join("new"), b"late")
    })
    .is_err());
    assert_eq!(
        fs::read(f.world.join("level.dat")).unwrap(),
        b"synthetic level"
    );
    capture_public(&store, &f.world).unwrap();
}

#[test]
fn preflight_rejects_unrepresentable_and_sensitive_content() {
    let f = Fixture::new();
    let store = f.store();
    let level = f.world.join("level.dat");
    for name in [
        "x.QLKEY",
        "x.qlvault",
        "x.qlprofile",
        "bad name",
        ".qlcas-v1",
    ] {
        let p = f.world.join(name);
        fs::write(&p, b"never cached").unwrap();
        assert!(capture_public(&store, &f.world).is_err());
        fs::remove_file(p).unwrap();
    }
    let sensitive_dir = f.world.join("empty.qlvault");
    fs::create_dir(&sensitive_dir).unwrap();
    assert!(capture_public(&store, &f.world).is_err());
    fs::remove_dir(sensitive_dir).unwrap();
    fs::hard_link(&level, f.root.join("external")).unwrap();
    assert!(capture_public(&store, &f.world).is_err());
    fs::remove_file(f.root.join("external")).unwrap();
    fs::write(f.world.join("level.dat:hidden"), b"private").unwrap();
    assert!(capture_public(&store, &f.world).is_err());
    fs::remove_file(&level).unwrap();
    fs::write(f.world.join("LEVEL.DAT"), b"wrong case").unwrap();
    assert!(capture_public(&store, &f.world).is_err());
    assert_eq!(fs::read_dir(f.cas.join(".qlcas-v1")).unwrap().count(), 0);
}

#[test]
fn refuses_overlapping_roots() {
    let f = Fixture::new();
    let store = f.store();
    let inside = f.cas.join("child");
    fs::create_dir(&inside).unwrap();
    fs::write(inside.join("level.dat"), b"nested").unwrap();
    assert!(capture_public(&store, &inside).is_err());
    let nested = f.world.join("nested");
    fs::create_dir(&nested).unwrap();
    let inner = StreamingCas::open(&nested).unwrap();
    assert!(capture_public(&inner, &f.world).is_err());
}

#[test]
fn exact_inventory_limits_precede_any_cas_write() {
    let f = Fixture::new();
    let pins = safe_io::pin(&f.world).unwrap();
    let collect = |remaining, bytes, depth, prefix: &str| {
        let mut inventory = Inventory {
            dirs: vec![],
            files: vec![],
            empty_dirs: vec![],
            remaining,
            bytes,
        };
        inventory.collect(pins.last().unwrap().try_clone().unwrap(), prefix, depth)?;
        Ok::<_, io::Error>(inventory)
    };
    let prefix = "a".repeat(MAX_PATH_BYTES - "level.dat".len());
    let exact = collect(1, MAX_BLOB_BYTES - 15, MAX_DEPTH, &prefix).unwrap();
    assert_eq!(exact.bytes, MAX_BLOB_BYTES);
    assert_eq!(exact.remaining, 0);
    assert!(collect(0, 0, 1, "").is_err());
    assert!(collect(1, MAX_BLOB_BYTES - 14, 1, "").is_err());
    assert!(collect(1, 0, MAX_DEPTH + 1, "").is_err());
    assert!(collect(1, 0, 1, &format!("{prefix}/")).is_err());
    fs::create_dir(f.world.join("sub")).unwrap();
    fs::write(f.world.join("sub/data"), b"extra").unwrap();
    assert!(collect(2, 0, 1, "").is_err());
    let nested = collect(3, 0, MAX_DEPTH - 1, "").unwrap();
    assert_eq!((nested.remaining, nested.bytes), (0, 20));
    assert!(collect(3, 0, MAX_DEPTH, "").is_err());
}

#[test]
fn nested_stream_and_wrong_reread_are_rejected() {
    let f = Fixture::new();
    let pins = safe_io::pin(&f.world).unwrap();
    let mut inventory = Inventory {
        dirs: vec![],
        files: vec![],
        empty_dirs: vec![],
        remaining: MAX_DESCENDANTS,
        bytes: 0,
    };
    inventory
        .collect(pins.last().unwrap().try_clone().unwrap(), "", 1)
        .unwrap();
    let other = pump(&b"synthetic oops!"[..], io::sink(), 15).unwrap();
    assert!(inventory
        .check(&[TreeEntry {
            path: "level.dat".into(),
            file: other.clone(),
            manifest: other
        }])
        .is_err());
    fs::create_dir(f.world.join("sub")).unwrap();
    fs::write(f.world.join("sub/data"), b"regular").unwrap();
    fs::write(f.world.join("sub:extra"), b"secret").unwrap();
    assert!(capture_public(&f.store(), &f.world).is_err());
}

#[test]
fn lexical_root_guards_reject_each_condition() {
    let path = (0..MAX_ROOT_COMPONENTS).fold(std::path::PathBuf::new(), |p, _| p.join("x"));
    assert!(validate_capture_root(&path).is_ok());
    assert!(validate_capture_root(&path.join("x")).is_err());
    assert!(validate_capture_root(Path::new("world/.QLCAS-V1/nested")).is_err());
    assert!(validate_capture_root(Path::new("world/level")).is_ok());
}

#[test]
fn empty_directory_layout_round_trips_with_stable_identity() {
    let f = Fixture::new();
    let store = f.store();
    for path in ["config", "region/empty/nested", "mods/empty"] {
        fs::create_dir_all(f.world.join(path)).unwrap();
    }
    fs::write(f.world.join("region/data"), b"region").unwrap();
    let id = capture_public(&store, &f.world).unwrap();
    assert_eq!(capture_public(&store, &f.world).unwrap(), id);
    let mut index = Vec::new();
    store.copy_verified(&id, &mut index).unwrap();
    assert_eq!(index[4], 2);
    crate::qlfs::tree::restore_to_new_tree(
        &store,
        &index[..],
        &id,
        TreeKind::World,
        &f.root,
        "copy",
    )
    .unwrap();
    for path in ["config", "region/empty/nested", "mods/empty"] {
        let source = f.world.join(path);
        assert!(source.is_dir());
        assert_eq!(fs::read_dir(source).unwrap().count(), 0);
        assert_eq!(
            fs::read_dir(f.root.join("copy").join(path))
                .unwrap()
                .count(),
            0
        );
    }
    assert_eq!(
        fs::read(f.root.join("copy/region/data")).unwrap(),
        b"region"
    );
    assert!(capture_with(&store, &f.world, || {
        fs::write(f.world.join("config/late"), b"unexpected")
    })
    .is_err());
}

#[test]
fn private_namespace_must_never_be_a_public_source_or_cache() {
    let f = Fixture::new();
    let store = f.store();
    let private = f.world.join(".qlprivate-v1");
    let stage = safe_io::private_dir(&private).unwrap();
    let nested = private.join("nested");
    fs::create_dir(&nested).unwrap();
    fs::write(nested.join("level.dat"), b"synthetic private bytes").unwrap();
    assert!(capture_public(&store, &f.world).is_err());
    assert!(capture_public(&store, &nested).is_err());
    assert!(StreamingCas::open(&nested).is_err());
    assert!(!nested.join(".qlcas-v1").exists());
    drop(stage);
}
