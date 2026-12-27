use super::*;
use crate::qlfs::chunk_engine::{put_chunked_public, ChunkPolicy};
use std::fs;
fn setup() -> (std::path::PathBuf, StreamingCas) {
    let p = std::env::temp_dir().join(format!("ql5c-{}", crate::platform::uuid().unwrap()));
    fs::create_dir(&p).unwrap();
    let store = StreamingCas::open(&p).unwrap();
    (p, store)
}
fn add(store: &StreamingCas, path: &str, data: impl Read, len: u64) -> TreeEntry {
    let obj = put_chunked_public(store, data, ChunkPolicy::FixedV1, len).unwrap();
    let m = ChunkManifest::new(obj.summary().clone(), obj.chunks().to_vec()).unwrap();
    let mut bytes = Vec::new();
    let manifest = m.encode(&mut bytes).unwrap();
    store.put_verified_public(&bytes[..], &manifest).unwrap();
    TreeEntry {
        path: path.into(),
        file: obj.summary().whole.clone(),
        manifest,
    }
}
fn fixture(store: &StreamingCas, kind: TreeKind, empty: bool) -> (Vec<u8>, StreamBlob) {
    let files = if empty {
        vec![]
    } else {
        vec![
            add(store, "a/b/level.dat", &b"abc"[..], 3),
            add(store, "a/b/empty", io::empty(), 0),
            add(store, "a.txt", &b"x"[..], 1),
        ]
    };
    let mut raw = Vec::new();
    let anchor = TreeDescriptor::new(kind, files)
        .unwrap()
        .encode(&mut raw)
        .unwrap();
    (raw, anchor)
}
#[test]
fn roundtrip() {
    let (root, store) = setup();
    for kind in [TreeKind::World, TreeKind::Pack] {
        for empty in [false, true] {
            let (raw, anchor) = fixture(&store, kind, empty);
            let leaf = format!("{kind:?}-{empty}");
            let run = || restore_to_new_tree(&store, &raw[..], &anchor, kind, &root, &leaf);
            run().unwrap();
            let dest = root.join(&leaf);
            if empty {
                assert_eq!(fs::read_dir(&dest).unwrap().count(), 0)
            } else {
                assert_eq!(fs::read(dest.join("a/b/level.dat")).unwrap(), b"abc");
            }
            assert!(run().is_err());
            assert_eq!(
                fs::read_dir(&dest).unwrap().count(),
                if empty { 0 } else { 2 }
            );
        }
    }
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

fn assert_restored(dest: &Path) {
    assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"x");
    assert_eq!(fs::read(dest.join("a/b/level.dat")).unwrap(), b"abc");
    assert!(fs::read(dest.join("a/b/empty")).unwrap().is_empty());
}

#[test]
fn interruption_and_competing_destination() {
    let (root, store) = setup();
    let kind = TreeKind::Pack;
    let (raw, anchor) = fixture(&store, kind, false);
    let dest = root.join("out");
    for stop in [
        Phase::Staged,
        Phase::FileWritten,
        Phase::Prepared,
        Phase::Published,
    ] {
        let mut reached = false;
        let result = restore_with(&store, &raw[..], &anchor, kind, &root, "out", |phase, _| {
            if phase == stop {
                reached = true;
                return Err(io::Error::other("interrupted"));
            }
            Ok(())
        });
        assert!(reached);
        if stop == Phase::Published {
            assert!(matches!(result, Err(RestoreError::Uncertain(_))));
            assert_restored(&dest);
        } else {
            assert!(matches!(result, Err(RestoreError::NotCommitted(_))));
            assert!(!dest.try_exists().unwrap());
        }
    }
    for directory in [false, true] {
        let leaf = if directory { "race-dir" } else { "race-file" };
        let target = root.join(leaf);
        let marker = if directory {
            target.join("marker")
        } else {
            target.clone()
        };
        let result = restore_with(&store, &raw[..], &anchor, kind, &root, leaf, |phase, _| {
            if phase == Phase::Prepared {
                if directory {
                    fs::create_dir(&target)?;
                }
                fs::write(&marker, b"original")?;
            }
            Ok(())
        });
        assert!(matches!(result, Err(RestoreError::NotCommitted(_))));
        assert_eq!(fs::read(marker).unwrap(), b"original");
    }
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn reject_changed_stage_before_rename() {
    let (root, store) = setup();
    let kind = TreeKind::World;
    let (raw, anchor) = fixture(&store, kind, false);
    for change in ["extra", "overwrite", "link", "missing", "case"] {
        let mut changed = false;
        let result = restore_with(
            &store,
            &raw[..],
            &anchor,
            kind,
            &root,
            change,
            |phase, stage| {
                if phase == Phase::Prepared {
                    let file = stage.join("a/b/level.dat");
                    match change {
                        "extra" => fs::write(stage.join("a/b/extra"), b"x")?,
                        "overwrite" => fs::write(file, b"xyz")?,
                        "link" => fs::hard_link(file, root.join("alias"))?,
                        "missing" => fs::remove_file(file)?,
                        "case" => fs::rename(file, stage.join("a/b/Level.dat"))?,
                        _ => unreachable!(),
                    }
                    changed = true;
                }
                Ok(())
            },
        );
        assert!(changed);
        assert!(
            matches!(result, Err(RestoreError::NotCommitted(_))),
            "{change}: {result:?}"
        );
        assert!(!root.join(change).try_exists().unwrap());
    }
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn preflight_creates_nothing() {
    let (root, store) = setup();
    let kind = TreeKind::World;
    let (mut raw, anchor) = fixture(&store, kind, false);
    let output = root.join("output");
    fs::create_dir(&output).unwrap();
    let reject = |data: &[u8], trusted: &StreamBlob, expected, leaf: &str| {
        assert!(matches!(
            restore_to_new_tree(&store, data, trusted, expected, &output, leaf),
            Err(RestoreError::NotCommitted(_))
        ));
        assert_eq!(fs::read_dir(&output).unwrap().count(), 0);
    };
    for leaf in [
        "",
        ".",
        "..",
        "../outside",
        "x/y",
        "x\\y",
        "x:ads",
        "NUL.txt",
        "tail.",
    ] {
        reject(&raw, &anchor, kind, leaf);
    }
    reject(&raw, &anchor, TreeKind::Pack, "world");
    let (entry, manifest) = super::super::tests::entry("missing", b"absent");
    let tree = TreeDescriptor::new(kind, vec![entry.clone()]).unwrap();
    let mut bytes = Vec::new();
    let trusted = tree.encode(&mut bytes).unwrap();
    reject(&bytes, &trusted, kind, "world");
    store
        .put_verified_public(&manifest[..], &entry.manifest)
        .unwrap();
    reject(&bytes, &trusted, kind, "world");
    raw[0] ^= 1;
    reject(&raw, &anchor, kind, "world");
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "isolated synthetic Windows guest only"]
fn restore_powercut_fixture() {
    use std::env;
    let root = std::path::PathBuf::from(env::var("QLFS_TREE_ROOT").unwrap());
    let phase = env::var("QLFS_TREE_PHASE").unwrap();
    assert!(matches!(
        phase.as_str(),
        "Prepared" | "Published" | "Verified"
    ));
    assert_eq!(
        root.file_name().unwrap().to_str().unwrap(),
        format!("qlfs-tree-powercut-restore-{phase}")
    );
    let mode = env::var("QLFS_TREE_MODE").unwrap();
    let store = StreamingCas::open(&root).unwrap();
    let files = [
        ("level.dat", &b"QLTR fixture level"[..]),
        ("region/r.0.0.mca", &b"QLTR fixture region"[..]),
    ];
    let entries = files
        .iter()
        .map(|&(path, bytes)| {
            if mode == "write" {
                add(&store, path, bytes, bytes.len() as u64)
            } else {
                super::super::tests::entry(path, bytes).0
            }
        })
        .collect();
    let kind = TreeKind::World;
    let tree = TreeDescriptor::new(kind, entries).unwrap();
    let mut raw = Vec::new();
    let anchor = tree.encode(&mut raw).unwrap();
    let dest = root.join("restored");
    match mode.as_str() {
        "write" => {
            restore_with(
                &store,
                &raw[..],
                &anchor,
                kind,
                &root,
                "restored",
                |point, _| {
                    if format!("{point:?}") == phase {
                        println!(
                            "QLFS_TREE_READY {phase} {} {}",
                            anchor.digest(),
                            anchor.size()
                        );
                        io::stdout().flush()?;
                        std::thread::sleep(std::time::Duration::from_secs(180));
                        panic!("expected guest reset");
                    }
                    Ok(())
                },
            )
            .unwrap();
            panic!("missed reset boundary");
        }
        "verify" => {
            assert_eq!(env::var("QLFS_TREE_SHA").unwrap(), anchor.digest());
            assert_eq!(
                env::var("QLFS_TREE_LEN").unwrap(),
                anchor.size().to_string()
            );
            tree.verify_public_cas(&store).unwrap();
            let visible = dest.try_exists().unwrap();
            if phase == "Prepared" {
                assert!(!visible);
            }
            let outcome = recover_tree(&store, &raw[..], &anchor, kind, &root, "restored").unwrap();
            assert_eq!(
                outcome,
                if visible {
                    RecoveryOutcome::ExistingVerified
                } else {
                    RecoveryOutcome::Rebuilt
                }
            );
            println!("QLFS_TREE_REPLAY {phase} {outcome:?}");
            let pins = safe_io::pin(&dest).unwrap();
            verify(pins.last().unwrap(), &tree).unwrap();
            for (path, bytes) in files {
                assert_eq!(fs::read(dest.join(path)).unwrap(), bytes);
            }
            println!("QLFS_TREE_VERIFIED {phase}");
        }
        _ => panic!("invalid fixture mode"),
    }
}

#[test]
fn post_rename_verification_reports_uncertainty_and_preserves_output() {
    let (root, store) = setup();
    let kind = TreeKind::World;
    let (raw, anchor) = fixture(&store, kind, false);
    let result = restore_with(
        &store,
        &raw[..],
        &anchor,
        kind,
        &root,
        "world",
        |phase, dest| {
            if phase == Phase::Published {
                fs::write(dest.join("unexpected"), b"preserve")?;
            }
            Ok(())
        },
    );
    let error = result.unwrap_err();
    assert!(matches!(error, RestoreError::Uncertain(_)));
    assert!(std::error::Error::source(&error).is_some());
    assert!(error.to_string().contains("inspect published tree"));
    let dest = root.join("world");
    assert_restored(&dest);
    assert_eq!(fs::read(dest.join("unexpected")).unwrap(), b"preserve");
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn replay_missing_or_visible_tree_without_overwriting_conflicts() {
    let (root, store) = setup();
    let (raw, anchor) = fixture(&store, TreeKind::World, false);
    let replay = |leaf| recover_tree(&store, &raw[..], &anchor, TreeKind::World, &root, leaf);
    // An independently retained intent can rebuild a missing target even if
    // the old rename had returned success before the machine reset.
    assert_eq!(replay("recovered").unwrap(), RecoveryOutcome::Rebuilt);
    let restored = root.join("recovered");
    assert_restored(&restored);
    assert_eq!(
        replay("recovered").unwrap(),
        RecoveryOutcome::ExistingVerified
    );
    // Existing case-insensitive aliases must not be accepted as the exact
    // independently selected destination spelling.
    assert!(replay("Recovered").is_err());
    assert!(recover_tree(
        &store,
        &raw[..],
        &anchor,
        TreeKind::Pack,
        &root,
        "recovered"
    )
    .is_err());
    assert_restored(&restored);
    let count = fs::read_dir(&root).unwrap().count();
    fs::write(restored.join("a.txt"), b"user edited").unwrap();
    assert!(replay("recovered").is_err());
    assert_eq!(fs::read(restored.join("a.txt")).unwrap(), b"user edited");
    assert_eq!(fs::read_dir(&root).unwrap().count(), count);
    fs::write(root.join("blocked"), b"original").unwrap();
    assert!(replay("blocked").is_err());
    assert_eq!(fs::read(root.join("blocked")).unwrap(), b"original");
    assert_eq!(fs::read_dir(&root).unwrap().count(), count + 1);
    assert!(replay("../escape").is_err());
    assert!(!root.join("escape").exists());
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn named_streams_in_prepared_tree_prevent_publication() {
    let (root, store) = setup();
    let (raw, trusted) = fixture(&store, TreeKind::World, false);
    for (leaf, relative) in [
        ("file-ads", "a/b/level.dat:unbound"),
        ("dir-ads", "a/b:unbound"),
    ] {
        let mut changed = false;
        let result = restore_with(
            &store,
            &raw[..],
            &trusted,
            TreeKind::World,
            &root,
            leaf,
            |phase, stage| {
                if phase == Phase::Prepared {
                    fs::write(stage.join(relative), b"synthetic hidden stream")?;
                    changed = true;
                }
                Ok(())
            },
        );
        assert!(changed, "test did not create the alternate stream");
        assert!(
            matches!(result, Err(RestoreError::NotCommitted(_))),
            "{leaf}: {result:?}"
        );
        assert!(!root.join(leaf).exists());
    }
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn named_streams_in_existing_tree_prevent_recovery_acknowledgement() {
    let (root, store) = setup();
    let (raw, trusted) = fixture(&store, TreeKind::World, false);
    for (leaf, relative) in [
        ("file-ads", "a/b/level.dat:unbound"),
        ("dir-ads", "a/b:unbound"),
    ] {
        restore_to_new_tree(&store, &raw[..], &trusted, TreeKind::World, &root, leaf).unwrap();
        let dest = root.join(leaf);
        assert!(matches!(
            recover_tree(&store, &raw[..], &trusted, TreeKind::World, &root, leaf),
            Ok(RecoveryOutcome::ExistingVerified)
        ));
        fs::write(dest.join(relative), b"synthetic hidden stream").unwrap();
        assert_restored(&dest);
        let result = recover_tree(&store, &raw[..], &trusted, TreeKind::World, &root, leaf);
        assert!(
            matches!(result, Err(RestoreError::Uncertain(_))),
            "{leaf}: {result:?}"
        );
        assert_eq!(
            fs::read(dest.join(relative)).unwrap(),
            b"synthetic hidden stream"
        );
        assert_restored(&dest);
    }
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn v2_empty_leaf_verification_rejects_unbound_children_and_streams() {
    let (root, store) = setup();
    let t =
        TreeDescriptor::new_with_empty_dirs(TreeKind::World, vec![], vec!["parent/empty".into()])
            .unwrap();
    let mut raw = Vec::new();
    let id = t.encode(&mut raw).unwrap();
    for (leaf, path) in [
        ("child", "parent/empty/late"),
        ("ads", "parent/empty:unbound"),
    ] {
        let result = restore_with(
            &store,
            &raw[..],
            &id,
            TreeKind::World,
            &root,
            leaf,
            |phase, stage| {
                if phase == Phase::Prepared {
                    fs::write(stage.join(path), b"unexpected")?;
                }
                Ok(())
            },
        );
        assert!(
            matches!(result, Err(RestoreError::NotCommitted(_))),
            "{result:?}"
        );
        assert!(!root.join(leaf).exists());
    }
    let leaf = "valid";
    restore_to_new_tree(&store, &raw[..], &id, TreeKind::World, &root, leaf).unwrap();
    assert!(matches!(
        recover_tree(&store, &raw[..], &id, TreeKind::World, &root, leaf),
        Ok(RecoveryOutcome::ExistingVerified)
    ));
    let unexpected = root.join(leaf).join("parent/empty/late");
    fs::write(&unexpected, b"preserve").unwrap();
    assert!(matches!(
        recover_tree(&store, &raw[..], &id, TreeKind::World, &root, leaf),
        Err(RestoreError::Uncertain(_))
    ));
    assert_eq!(fs::read(unexpected).unwrap(), b"preserve");
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "dedicated synthetic Windows guest, externally controlled power reset"]
fn v2_empty_directory_powercut_fixture() {
    let root = std::path::PathBuf::from(std::env::var("QLTR2_ROOT").unwrap());
    let mode = std::env::var("QLTR2_MODE").unwrap();
    let phase = std::env::var("QLTR2_PHASE").unwrap();
    let store = StreamingCas::open(&root).unwrap();
    let payload = b"synthetic v2 world";
    // Derive reference identity independently of storage. Never re-insert
    // missing objects after the power cut: that would mask data loss.
    let mut chunks = Vec::new();
    let summary = crate::qlfs::chunk_engine::chunk_stream(
        &payload[..],
        ChunkPolicy::FixedV1,
        payload.len() as u64,
        |chunk, _| {
            chunks.push(chunk.clone());
            Ok(())
        },
    )
    .unwrap();
    let file = summary.whole.clone();
    let manifest = ChunkManifest::new(summary, chunks)
        .unwrap()
        .encode(io::sink())
        .unwrap();
    let entry = TreeEntry {
        path: "level.dat".into(),
        file,
        manifest,
    };
    if mode == "write" {
        assert_eq!(
            add(&store, "level.dat", &payload[..], payload.len() as u64),
            entry
        );
    }
    let t = TreeDescriptor::new_with_empty_dirs(
        TreeKind::World,
        vec![entry],
        vec!["datapacks".into(), "region/empty/nested".into()],
    )
    .unwrap();
    let mut raw = Vec::new();
    let id = t.encode(&mut raw).unwrap();
    match mode.as_str() {
        "write" => {
            restore_with(
                &store,
                &raw[..],
                &id,
                TreeKind::World,
                &root,
                "world",
                |point, _| {
                    if format!("{point:?}") == phase {
                        println!("QLTR2_READY {phase} {} {}", id.digest(), id.size());
                        io::stdout().flush()?;
                        std::thread::sleep(std::time::Duration::from_secs(180));
                    }
                    Ok(())
                },
            )
            .unwrap();
            panic!("expected externally controlled reset");
        }
        "verify" => {
            assert_eq!(id.digest(), std::env::var("QLTR2_EXPECTED_SHA").unwrap());
            assert_eq!(
                id.size(),
                std::env::var("QLTR2_EXPECTED_SIZE")
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
            );
            let outcome =
                recover_tree(&store, &raw[..], &id, TreeKind::World, &root, "world").unwrap();
            let dest = root.join("world");
            assert_eq!(
                fs::read(dest.join("level.dat")).unwrap(),
                b"synthetic v2 world"
            );
            for path in ["datapacks", "region/empty/nested"] {
                assert_eq!(fs::read_dir(dest.join(path)).unwrap().count(), 0);
            }
            assert!(matches!(
                recover_tree(&store, &raw[..], &id, TreeKind::World, &root, "world"),
                Ok(RecoveryOutcome::ExistingVerified)
            ));
            println!(
                "QLTR2_RECOVERED {phase} {outcome:?} {} {}",
                id.digest(),
                id.size()
            );
        }
        _ => panic!("invalid mode"),
    }
}
