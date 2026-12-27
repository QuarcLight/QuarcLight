use super::*;
use crate::{qlfs::stream_cas::StreamingCas, safe_io};
use std::{fs, path::PathBuf};

struct Fixture {
    root: PathBuf,
    public: PathBuf,
    vault: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("qlpw-{}", crate::platform::uuid().unwrap()));
        let public = root.join("public");
        let vault = root.join("vault");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&public).unwrap();
        fs::create_dir(&vault).unwrap();
        Self {
            root,
            public,
            vault,
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn separate_private_root_requires_owner_only_namespace_and_refuses_role_overlap() {
    let f = Fixture::new();
    let store = StreamingCas::open(&f.public).unwrap();
    assert!(PrivateWorldRoot::create(&f.public, &store, &f.vault).is_err());
    assert!(!f.public.join(ROOT_NAME).exists());
    assert!(PrivateWorldRoot::create(&f.vault, &store, &f.vault).is_err());
    assert!(!f.vault.join(ROOT_NAME).exists());
    assert!(PrivateWorldRoot::create(&f.root, &store, &f.public).is_err());
    assert!(!f.root.join(ROOT_NAME).exists());
    assert!(PrivateWorldRoot::open(&f.root, &store, &f.vault).is_err());
    let private = PrivateWorldRoot::create(&f.root, &store, &f.vault).unwrap();
    private.validate().unwrap();
    let exact = f.root.join(ROOT_NAME);
    let child = exact.join("nested");
    fs::create_dir(&child).unwrap();
    for path in [&exact, &child] {
        assert!(StreamingCas::open(path).is_err());
        assert!(StreamingCas::open_existing(path).is_err());
        assert!(!path.join(".qlcas-v1").exists());
    }
    assert!(PrivateWorldRoot::create(&exact, &store, &f.vault).is_err());
    assert_eq!(fs::read_dir(&exact).unwrap().count(), 1);
    drop(private);
    PrivateWorldRoot::open(&f.root, &store, &f.vault)
        .unwrap()
        .validate()
        .unwrap();
}

#[test]
fn existing_unprotected_directory_is_never_adopted_or_repaired() {
    let f = Fixture::new();
    let store = StreamingCas::open(&f.public).unwrap();
    let dir = f.root.join(ROOT_NAME);
    fs::create_dir(&dir).unwrap();
    let sentinel = dir.join("sentinel");
    fs::write(&sentinel, b"preserve").unwrap();
    assert!(PrivateWorldRoot::open(&f.root, &store, &f.vault).is_err());
    assert!(PrivateWorldRoot::create(&f.root, &store, &f.vault).is_err());
    assert_eq!(fs::read(&sentinel).unwrap(), b"preserve");
    assert!(safe_io::pin_private_dir(&dir).is_err());
}

#[test]
fn public_tree_cannot_name_private_namespace() {
    use crate::qlfs::tree::{TreeDescriptor, TreeKind};
    for path in [
        ".qlprivate-v1",
        "nested/.QLPRIVATE-V1",
        "nested/.qlprivate-v1/secret",
    ] {
        assert!(
            TreeDescriptor::new_with_empty_dirs(TreeKind::World, vec![], vec![path.into()])
                .is_err()
        );
    }
}

#[test]
fn public_restore_and_journals_cannot_enter_or_create_private_namespace() {
    use crate::qlfs::{
        restore_intent,
        tree::{self, TreeDescriptor, TreeKind},
        worldgit,
    };
    let f = Fixture::new();
    let public = StreamingCas::open(&f.public).unwrap();
    let private = PrivateWorldRoot::create(&f.root, &public, &f.vault).unwrap();
    let root = f.root.join(ROOT_NAME);
    let empty = TreeDescriptor::new(TreeKind::World, vec![]).unwrap();
    let mut raw = Vec::new();
    let id = empty.encode(&mut raw).unwrap();
    assert!(
        tree::restore_to_new_tree(&public, &raw[..], &id, TreeKind::World, &root, "copy").is_err()
    );
    assert!(!root.join("copy").exists());
    assert!(
        tree::recover_tree(&public, &raw[..], &id, TreeKind::World, &f.root, ROOT_NAME).is_err()
    );
    assert!(worldgit::WorldJournal::open(&public, &root).is_err());
    assert!(worldgit::create_journal(&root.join("journal")).is_err());
    assert!(restore_intent::create_journal(&root.join("intent")).is_err());
    assert!(
        restore_intent::RootBinding::selected(&root, "11111111-1111-4111-8111-111111111111")
            .is_err()
    );
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    private.validate().unwrap();
    let ordinary = f.root.join("ordinary");
    fs::create_dir(&ordinary).unwrap();
    assert!(tree::restore_to_new_tree(
        &public,
        &raw[..],
        &id,
        TreeKind::World,
        &ordinary,
        ROOT_NAME
    )
    .is_err());
    assert!(worldgit::create_journal(&ordinary.join(ROOT_NAME)).is_err());
    assert!(restore_intent::create_journal(&ordinary.join(ROOT_NAME)).is_err());
    assert!(!ordinary.join(ROOT_NAME).exists());
}

#[test]
fn namespace_identity_guard_checks_handles_and_ads_after_open() {
    let f = Fixture::new();
    let store = StreamingCas::open(&f.public).unwrap();
    let private = PrivateWorldRoot::create(&f.root, &store, &f.vault).unwrap();
    let actual = f.root.join(ROOT_NAME);
    let alias = f.root.join(".QLPRIVATE-V1");
    let pins = safe_io::pin(&alias).unwrap();
    assert_eq!(
        safe_io::directory_key(pins.last().unwrap()).unwrap(),
        safe_io::directory_key(safe_io::pin(&actual).unwrap().last().unwrap()).unwrap()
    );
    assert!(reject_private_ancestry(&pins).is_err());
    assert!(reject_private_ancestry(&safe_io::pin(&f.public).unwrap()).is_ok());
    fs::write(f.root.join(".qlprivate-v1:unexpected"), b"synthetic").unwrap();
    assert!(private.validate().is_err());
    drop(pins);
    drop(private);
    assert!(PrivateWorldRoot::open(&f.root, &store, &f.vault).is_err());
}
