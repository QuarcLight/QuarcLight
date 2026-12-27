use super::*;

fn dir() -> std::path::PathBuf {
    let p = std::env::temp_dir().join(uuid().unwrap());
    fs::create_dir(&p).unwrap();
    p
}

#[test]
fn restart_at_each_boundary() {
    const CHILD: &str = "QUARC_TEST_TX";
    if let Some(p) = std::env::var_os(CHILD) {
        let phase = std::env::var("QL_PHASE").unwrap();
        let get = |k| std::env::var(k).unwrap();
        advance_with(
            Path::new(&p),
            &get("QL_OWNER"),
            "1",
            &get("QL_OLD"),
            &get("QL_NEW"),
            |s| {
                if format!("{s:?}") == phase {
                    std::process::exit(74)
                }
                Ok(())
            },
        )
        .unwrap();
        panic!("checkpoint missed");
    }
    for phase in [
        Phase::Prepared,
        Phase::Staged,
        Phase::Verified,
        Phase::Published,
        Phase::Reconciled,
    ] {
        let p = dir();
        let r = p.to_str().unwrap();
        let a = execute(&["create", r, "Same", "en"]).unwrap();
        let id = open(&p, &a).unwrap().0.id;
        let owner = id.as_str();
        let b = execute(&["rename", r, &a, "Next"]).unwrap();
        advance(&p, owner, "0", "-", &a).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "qlfs::storage::recovery_tests::restart_at_each_boundary",
            ])
            .env(CHILD, &p)
            .env("QL_OWNER", owner)
            .env("QL_OLD", &a)
            .env("QL_NEW", &b)
            .env("QL_PHASE", format!("{phase:?}"))
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(74));
        if matches!(phase, Phase::Published | Phase::Reconciled) {
            assert_eq!(current(&p, owner).unwrap(), format!("2 {b}"));
            assert!(advance(&p, owner, "1", &a, &b).is_err());
        } else {
            assert_eq!(current(&p, owner).unwrap(), format!("1 {a}"));
            advance(&p, owner, "1", &a, &b).unwrap();
        }
        assert_eq!(open(&p, &a).unwrap().0.nickname, "Same");
        assert_eq!(current(&p, owner).unwrap(), format!("2 {b}"));
        fs::remove_dir_all(p).unwrap();
    }
}

#[cfg(windows)]
#[test]
fn locked_and_linked() {
    use std::os::windows::fs::OpenOptionsExt;
    let p = dir();
    for s in [
        r"\\server\share",
        r"\\?\C:\windows",
        r"C:\bad:stream",
        r"C:\test\..\test",
        r"C:\COM1.txt",
        "relative",
    ] {
        assert!(crate::safe_io::pin(Path::new(s)).is_err())
    }
    let blob = put_public(&p, b"fixed").unwrap();
    let f = p.join(format!("{}.blob", blob.as_str()));
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&f)
        .unwrap();
    assert!(public_copy(&p, &blob).is_err());
    drop(lock);
    fs::hard_link(&f, p.join("alias")).unwrap();
    assert!(public_copy(&p, &blob).is_err());
    assert_eq!(fs::read(f).unwrap(), b"fixed");
    let child = p.join("nested");
    fs::create_dir(&child).unwrap();
    let op = OperationId(uuid().unwrap());
    install(&child, "test", b"verified", &op, |s| {
        if s == Phase::Verified {
            assert!(fs::rename(&child, p.join("swap")).is_err());
            let tmp = child.join(format!(".{}.stage", op.as_str()));
            assert!(fs::rename(tmp, child.join("swap")).is_err());
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(fs::read(child.join("test")).unwrap(), b"verified");
    fs::remove_dir_all(p).unwrap();
}

#[cfg(windows)]
#[allow(unsafe_code)]
#[test]
fn junction_ancestor() {
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::{
        Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT},
        System::IO::DeviceIoControl,
    };
    let p = dir();
    let real = p.join("real");
    let link = p.join("junction");
    fs::create_dir_all(real.join("inner")).unwrap();
    fs::create_dir(&link).unwrap();
    let h = fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&link)
        .unwrap();
    let path: Vec<u16> = r"\??\"
        .encode_utf16()
        .chain(real.as_os_str().encode_wide())
        .collect();
    let n = (path.len() * 2) as u16;
    // REPARSE_DATA_BUFFER, mount-point tag, empty print name.
    let mut data = vec![3u16, 0xa000, 12 + n, 0, 0, n, n + 2, 0];
    data.extend(path);
    data.extend([0, 0]);
    let mut count = 0;
    // SAFETY: synchronous FSCTL_SET_REPARSE_POINT on an owned empty fixture.
    // Input is a live little-endian mount-point buffer. No output buffer required.
    assert_ne!(
        unsafe {
            DeviceIoControl(
                h.as_raw_handle(),
                0x900a4,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
                std::ptr::null_mut(),
                0,
                &mut count,
                std::ptr::null_mut(),
            )
        },
        0,
        "{}",
        io::Error::last_os_error()
    );
    drop(h);
    assert!(link.join("inner").is_dir());
    assert!(put_public(&link.join("inner"), b"bad").is_err());
    assert_eq!(fs::read_dir(real.join("inner")).unwrap().count(), 0);
    fs::remove_dir(link).unwrap();
    fs::remove_dir_all(p).unwrap();
}

#[cfg(windows)]
#[test]
#[ignore = "requires Windows symlink permission"]
fn symlink_ancestor() {
    let p = dir();
    let link = p.join("alias");
    let real = p.join("real");
    fs::create_dir_all(real.join("inner")).unwrap();
    std::os::windows::fs::symlink_dir(&real, &link).unwrap();
    assert!(put_public(&link.join("inner"), b"bad").is_err());
    assert_eq!(fs::read_dir(real.join("inner")).unwrap().count(), 0);
    fs::remove_dir(link).unwrap();
    fs::remove_dir_all(p).unwrap();
}

#[test]
fn missing_acknowledged_tail_must_not_roll_back() {
    let root = dir();
    let r = root.to_str().unwrap();
    let a = execute(&["create", r, "ReviewA", "en"]).unwrap();
    let id = open(&root, &a).unwrap().0.id;
    let b = execute(&["rename", r, &a, "ReviewB"]).unwrap();
    let c = execute(&["rename", r, &b, "ReviewC"]).unwrap();
    advance(&root, id.as_str(), "0", "-", &a).unwrap();
    advance(&root, id.as_str(), "1", &a, &b).unwrap();
    let tail = root.join(format!("{}.2.commit", id.as_str()));
    let hold = root.join("synthetic-tail-held");
    fs::rename(&tail, &hold).unwrap();
    let h = current(&root, id.as_str());
    assert!(
        h.is_err() || h.as_ref().is_ok_and(|head| head == &format!("2 {b}")),
        "acknowledged head silently rolled back: {h:?}"
    );
    assert!(
        advance(&root, id.as_str(), "1", &a, &c).is_err(),
        "stale writer must be refused after acknowledged tail loss"
    );
    assert!(open(&root, &b).is_ok());
    assert!(reconcile(&root, id.as_str(), "1", &a).is_err());
    assert_eq!(
        reconcile(&root, id.as_str(), "2", &b).unwrap(),
        format!("2 {b}")
    );
    assert_eq!(
        current_verified(&root, id.as_str(), "2", &b).unwrap(),
        format!("2 {b}")
    );
    let witness = root.join(format!("{}.2.witness", id.as_str()));
    fs::rename(&witness, root.join("synthetic-witness-held")).unwrap();
    assert!(current(&root, id.as_str()).is_err());
    assert_eq!(
        reconcile(&root, id.as_str(), "2", &b).unwrap(),
        format!("2 {b}")
    );
    fs::remove_file(root.join(format!("{}.2.commit", id.as_str()))).unwrap();
    fs::remove_file(root.join(format!("{}.2.witness", id.as_str()))).unwrap();
    assert!(
        current_verified(&root, id.as_str(), "2", &b).is_err(),
        "external checkpoint must detect loss of both local copies"
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(windows)]
#[test]
fn legacy_interrupted_link_remains_migratable_without_mutating_source() {
    let root = dir();
    let target = root.join("migrated");
    fs::create_dir(&target).unwrap();
    let old = Profile::parse(&["LegacyReview", "1.21.1", "vanilla", "21", "512", "2048"]).unwrap();
    profile::create(&root, &old).unwrap();
    let source = root.join(format!("instance-{}.ql2", old.id()));
    let pending = root.join(".pending-1234-0");
    let bytes = fs::read(&source).unwrap();
    fs::hard_link(&source, &pending).unwrap();
    let result = execute(&[
        "migrate",
        root.to_str().unwrap(),
        old.id(),
        target.to_str().unwrap(),
        "Review",
        "en",
    ]);
    assert!(
        result.is_ok(),
        "valid interrupted legacy pair must remain migratable: {result:?}"
    );
    assert_eq!(fs::read(&source).unwrap(), bytes);
    assert_eq!(fs::read(&pending).unwrap(), bytes);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(windows)]
#[test]
fn unrelated_qllink_is_not_treated_as_legacy_pending() {
    let root = dir();
    let old = Profile::parse(&["LegacyReview", "1.21.1", "vanilla", "21", "512", "2048"]).unwrap();
    profile::create(&root, &old).unwrap();
    let source = root.join(format!("instance-{}.ql2", old.id()));
    fs::hard_link(&source, root.join("unrelated-alias")).unwrap();
    assert!(profile::inspect(&root, old.id()).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn old_ref1_can_only_be_witnessed_with_trusted_checkpoint() {
    let root = dir();
    let r = root.to_str().unwrap();
    let a = execute(&["create", r, "LegacyRef", "en"]).unwrap();
    let id = open(&root, &a).unwrap().0.id;
    let b = execute(&["rename", r, &a, "Next"]).unwrap();
    advance(&root, id.as_str(), "0", "-", &a).unwrap();
    advance(&root, id.as_str(), "1", &a, &b).unwrap();
    for n in 1..=2 {
        fs::remove_file(root.join(format!("{}.{n}.witness", id.as_str()))).unwrap();
    }
    assert!(current(&root, id.as_str()).is_err());
    assert!(execute(&["witness-legacy", r, id.as_str(), "1", &a]).is_err());
    assert!(!root.join(format!("{}.1.witness", id.as_str())).exists());
    assert_eq!(
        execute(&["witness-legacy", r, id.as_str(), "2", &b]).unwrap(),
        format!("2 {b}")
    );
    assert_eq!(current(&root, id.as_str()).unwrap(), format!("2 {b}"));
    fs::remove_dir_all(root).unwrap();
}

// An externally controlled fixture. The observer retains the token outside the
// guest; no marker is written to the QLFS disk before the power cut.
#[cfg(windows)]
#[test]
#[ignore = "external crash lab; run with explicit synthetic-root environment"]
fn vm_powercut_fixture() {
    use std::time::Duration;
    let get = |name| std::env::var(name).unwrap();
    let root = std::path::PathBuf::from(get("QLFS_LAB_ROOT"));
    assert!(root.is_absolute());
    assert!(root
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("qlfs-powercut-"));
    let phase = get("QLFS_LAB_PHASE");
    assert!(matches!(
        phase.as_str(),
        "Prepared" | "Staged" | "Verified" | "CommitPublished" | "Published" | "Reconciled"
    ));
    match get("QLFS_LAB_MODE").as_str() {
        "write" => {
            // Never reuse a directory, or operate on existing user data.
            let _parent = crate::safe_io::pin(root.parent().unwrap()).unwrap();
            fs::create_dir(&root).unwrap();
            let r = root.to_str().unwrap();
            let a = execute(&["create", r, "Before", "en"]).unwrap();
            let id = open(&root, &a).unwrap().0.id;
            let b = execute(&["rename", r, &a, "After"]).unwrap();
            advance(&root, id.as_str(), "0", "-", &a).unwrap();
            advance_with(&root, id.as_str(), "1", &a, &b, |point| {
                if format!("{point:?}") == phase {
                    println!("QLFS_POWER_CUT_READY {phase} {} {a} {b}", id.as_str());
                    std::io::stdout().flush()?;
                    // The observer must actually kill this process or its VM.
                    // Timing out intentionally fails rather than pretending a crash.
                    std::thread::sleep(Duration::from_secs(180));
                    panic!("external interruption not observed");
                }
                Ok(())
            })
            .unwrap();
            panic!("requested checkpoint was not reached");
        }
        "verify" => {
            let id = get("QLFS_LAB_ID");
            let a = get("QLFS_LAB_OLD");
            let b = get("QLFS_LAB_NEW");
            assert_eq!(open(&root, &a).unwrap().0.nickname, "Before");
            assert_eq!(open(&root, &b).unwrap().0.nickname, "After");
            let old = format!("1 {a}");
            let new = format!("2 {b}");
            let observed = current(&root, &id);
            match phase.as_str() {
                "Prepared" | "Staged" | "Verified" => {
                    assert_eq!(current_verified(&root, &id, "1", &a).unwrap(), old);
                    assert_eq!(advance(&root, &id, "1", &a, &b).unwrap(), new);
                }
                "CommitPublished" => {
                    // Acknowledgement has not happened. If the half-published
                    // generation exists, it must fail closed until repaired with
                    // the externally retained intended revision.
                    match observed {
                        Ok(ref head) if head == &old => {
                            assert_eq!(advance(&root, &id, "1", &a, &b).unwrap(), new);
                        }
                        Ok(ref head) if head == &new => {}
                        Err(_) => {
                            assert!(advance(&root, &id, "1", &a, &b).is_err());
                            assert!(reconcile(&root, &id, "1", &a).is_err());
                            assert_eq!(reconcile(&root, &id, "2", &b).unwrap(), new);
                        }
                        other => panic!("unexpected journal head: {other:?}"),
                    }
                }
                "Published" | "Reconciled" => {
                    // Both records were published before this boundary. An
                    // acknowledged generation must not be reported as its predecessor.
                    match observed {
                        Ok(ref head) => assert_eq!(head, &new),
                        Err(_) => {
                            assert!(advance(&root, &id, "1", &a, &b).is_err());
                            assert_eq!(reconcile(&root, &id, "2", &b).unwrap(), new);
                        }
                    }
                }
                _ => unreachable!(),
            }
            assert_eq!(current_verified(&root, &id, "2", &b).unwrap(), new);
            assert!(advance(&root, &id, "1", &a, &b).is_err());
            assert_eq!(open(&root, &a).unwrap().0.nickname, "Before");
            println!("QLFS_POWER_CUT_VERIFIED {phase}");
        }
        _ => panic!("unknown lab mode"),
    }
}

#[cfg(windows)]
#[test]
fn terminate_process_at_all_journal_boundaries() {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
        sync::mpsc,
        time::Duration,
    };
    const FIXTURE: &str = "qlfs::storage::recovery_tests::vm_powercut_fixture";
    for phase in [
        "Prepared",
        "Staged",
        "Verified",
        "CommitPublished",
        "Published",
        "Reconciled",
    ] {
        let root = std::env::temp_dir().join(format!("qlfs-powercut-{}", uuid().unwrap()));
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", FIXTURE, "--ignored", "--nocapture"])
            .env("QLFS_LAB_ROOT", &root)
            .env("QLFS_LAB_MODE", "write")
            .env("QLFS_LAB_PHASE", phase)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pipe = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                if let Some(payload) = line.strip_prefix("QLFS_POWER_CUT_READY ") {
                    let _ = tx.send(payload.to_owned());
                    break;
                }
            }
        });
        let token = rx.recv_timeout(Duration::from_secs(30));
        // TerminateProcess targets this one disposable child, not the OS.
        let kill = child.kill();
        let status = child.wait().unwrap();
        reader.join().unwrap();
        kill.unwrap();
        assert!(!status.success());
        let token = token.expect("child never reached the selected boundary");
        let fields: Vec<_> = token.split_whitespace().collect();
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0], phase);
        let verify = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", FIXTURE, "--ignored", "--nocapture"])
            .env("QLFS_LAB_ROOT", &root)
            .env("QLFS_LAB_MODE", "verify")
            .env("QLFS_LAB_PHASE", phase)
            .env("QLFS_LAB_ID", fields[1])
            .env("QLFS_LAB_OLD", fields[2])
            .env("QLFS_LAB_NEW", fields[3])
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "{phase}: {}",
            String::from_utf8_lossy(&verify.stdout)
        );
        assert!(String::from_utf8_lossy(&verify.stdout)
            .contains(&format!("QLFS_POWER_CUT_VERIFIED {phase}")));
        fs::remove_dir_all(&root).unwrap();
    }
}

// Bounded corruption matrix, using only fresh synthetic journals.  Each scenario
// validates an independently retained final checkpoint, never changes an original
// profile, and proves that repair is not a generic rollback or corruption bypass.
#[test]
fn bounded_corruption_and_repair_matrix() {
    for scenario in [
        "missing_tail_commit",
        "missing_tail_witness",
        "missing_tail_pair",
        "missing_interior_commit",
        "missing_interior_pair",
        "truncated_commit",
        "truncated_witness",
        "different_witness",
        "malformed_generation",
        "missing_target_profile",
        "missing_target_manifest",
        "modified_target_profile",
    ] {
        let root = dir();
        let path = root.to_str().unwrap();
        let a = execute(&["create", path, "Before", "en"]).unwrap();
        let id = open(&root, &a).unwrap().0.id;
        let owner = id.as_str();
        let b = execute(&["rename", path, &a, "Middle"]).unwrap();
        let c = execute(&["rename", path, &b, "After"]).unwrap();
        advance(&root, owner, "0", "-", &a).unwrap();
        advance(&root, owner, "1", &a, &b).unwrap();
        advance(&root, owner, "2", &b, &c).unwrap();
        let old = format!("3 {c}");
        let generation = |g, suffix| root.join(format!("{owner}.{g}.{suffix}"));
        let profile = |rev: &str| root.join(format!("{rev}.qlprofile"));
        let manifest = |rev: &str| root.join(format!("{rev}.qlmanifest"));
        let baseline_a = fs::read(profile(&a)).unwrap();
        let baseline_b = fs::read(profile(&b)).unwrap();
        match scenario {
            "missing_tail_commit" => fs::remove_file(generation(3, "commit")).unwrap(),
            "missing_tail_witness" => fs::remove_file(generation(3, "witness")).unwrap(),
            "missing_tail_pair" => {
                fs::remove_file(generation(3, "commit")).unwrap();
                fs::remove_file(generation(3, "witness")).unwrap();
            }
            "missing_interior_commit" => fs::remove_file(generation(2, "commit")).unwrap(),
            "missing_interior_pair" => {
                fs::remove_file(generation(2, "commit")).unwrap();
                fs::remove_file(generation(2, "witness")).unwrap();
            }
            "truncated_commit" => fs::write(generation(3, "commit"), b"REF1").unwrap(),
            "truncated_witness" => fs::write(generation(3, "witness"), b"REF1").unwrap(),
            "different_witness" => {
                let other = fs::read(generation(2, "witness")).unwrap();
                fs::write(generation(3, "witness"), other).unwrap();
            }
            "malformed_generation" => {
                fs::write(root.join(format!("{owner}.03.commit")), b"REF1").unwrap();
            }
            "missing_target_profile" => fs::remove_file(profile(&c)).unwrap(),
            "missing_target_manifest" => fs::remove_file(manifest(&c)).unwrap(),
            "modified_target_profile" => fs::write(profile(&c), b"corrupted").unwrap(),
            _ => unreachable!(),
        }
        assert!(
            current_verified(&root, owner, "3", &c).is_err(),
            "{scenario}: damaged journal accepted the independently retained checkpoint"
        );
        if scenario == "missing_tail_pair" {
            // Both local copies are gone. Local state alone is not an independent
            // trust anchor; the external checkpoint must block it at the caller.
            assert_eq!(current(&root, owner).unwrap(), format!("2 {b}"));
            assert!(reconcile(&root, owner, "3", &c).is_err());
        } else {
            assert!(
                current(&root, owner).is_err(),
                "{scenario}: accepted damage"
            );
            assert!(advance(&root, owner, "2", &b, &c).is_err());
            assert!(reconcile(&root, owner, "2", &b).is_err());
            let actual = reconcile(&root, owner, "3", &c);
            if matches!(scenario, "missing_tail_commit" | "missing_tail_witness") {
                assert_eq!(actual.unwrap(), old);
                assert_eq!(current_verified(&root, owner, "3", &c).unwrap(), old);
            } else {
                assert!(actual.is_err(), "{scenario}: repaired untrusted corruption");
            }
        }
        assert_eq!(fs::read(profile(&a)).unwrap(), baseline_a);
        assert_eq!(fs::read(profile(&b)).unwrap(), baseline_b);
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn returned_io_failure_after_first_publication_remains_fail_closed() {
    let root = dir();
    let path = root.to_str().unwrap();
    let a = execute(&["create", path, "Before", "en"]).unwrap();
    let id = open(&root, &a).unwrap().0.id;
    let b = execute(&["rename", path, &a, "After"]).unwrap();
    advance(&root, id.as_str(), "0", "-", &a).unwrap();
    let result = advance_with(&root, id.as_str(), "1", &a, &b, |phase| {
        if phase == Phase::CommitPublished {
            return Err(io::Error::other("synthetic witness write failure"));
        }
        Ok(())
    });
    assert!(result.is_err());
    assert!(current(&root, id.as_str()).is_err());
    assert!(advance(&root, id.as_str(), "1", &a, &b).is_err());
    assert!(reconcile(&root, id.as_str(), "1", &a).is_err());
    assert_eq!(
        reconcile(&root, id.as_str(), "2", &b).unwrap(),
        format!("2 {b}")
    );
    fs::remove_dir_all(root).unwrap();
}

// Real disk exhaustion is deliberately opt-in. Run only on a disposable 128 MiB
// NTFS VHD inside the isolated Windows guest. The 256 MiB cap prevents misuse
// on a normal volume; the caller is responsible for verifying the lab volume.
#[cfg(windows)]
#[test]
#[ignore = "requires isolated small NTFS VHD and explicit guest environment"]
fn real_disk_full_fixture() {
    let root = std::path::PathBuf::from(std::env::var("QLFS_LAB_DISKFULL_ROOT").unwrap());
    assert!(root.is_absolute());
    assert!(root.to_str().unwrap().starts_with("Q:\\qlfs-diskfull-"));
    let _parent = crate::safe_io::pin(root.parent().unwrap()).unwrap();
    fs::create_dir(&root).unwrap();
    let path = root.to_str().unwrap();
    let a = execute(&["create", path, "BeforeFull", "en"]).unwrap();
    let id = open(&root, &a).unwrap().0.id;
    let b = execute(&["rename", path, &a, "AfterFull"]).unwrap();
    advance(&root, id.as_str(), "0", "-", &a).unwrap();
    let filler_path = root.join("synthetic-filler");
    let mut filler = fs::File::create_new(&filler_path).unwrap();
    let mut filled = 0usize;
    let chunk = vec![0x5a; 1 << 20];
    let is_full = |err: &io::Error| matches!(err.raw_os_error(), Some(112 | 39));
    let mut exhausted = false;
    while filled < 256 * 1024 * 1024 {
        match filler.write_all(&chunk) {
            Ok(()) => filled += chunk.len(),
            Err(e) if is_full(&e) => {
                exhausted = true;
                break;
            }
            Err(e) => panic!("unexpected filler error: {e}"),
        }
    }
    if let Err(e) = filler.sync_all() {
        assert!(is_full(&e));
        exhausted = true;
    }
    drop(filler);
    let observed = put_public(&root, &chunk);
    let unchanged = current_verified(&root, id.as_str(), "1", &a);
    // Only the exact known synthetic filler is removed. The original fixture
    // remains inspectable even if the disk-full assertion fails.
    fs::remove_file(&filler_path).unwrap();
    assert!(
        exhausted,
        "test volume never reached genuine disk exhaustion"
    );
    assert!(
        observed.is_err(),
        "a full-size blob unexpectedly published on the full volume"
    );
    assert_eq!(unchanged.unwrap(), format!("1 {a}"));
    assert_eq!(open(&root, &a).unwrap().0.nickname, "BeforeFull");
    let blob = put_public(&root, &chunk).unwrap();
    assert_eq!(public_copy(&root, &blob).unwrap(), chunk);
    assert_eq!(
        advance(&root, id.as_str(), "1", &a, &b).unwrap(),
        format!("2 {b}")
    );
    assert!(advance(&root, id.as_str(), "1", &a, &b).is_err());
    println!("QLFS_DISK_FULL_VERIFIED bytes_written={filled}");
}
