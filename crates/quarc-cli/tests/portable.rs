use quarc_core::{
    envelope::Password,
    qlfs::portable::{export, restore},
};
use std::{fs, process::Command};

#[test]
fn cli_pair_roundtrip_and_failure_isolation() {
    let root = std::env::temp_dir().join(format!(
        "ql-portable-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let output = root.join("restore");
    fs::create_dir(&output).unwrap();
    let canary = b"synthetic-password-canary";
    let password = Password::new(canary.to_vec()).unwrap();
    let run = |args: &[&str]| {
        let r = Command::new(env!("CARGO_BIN_EXE_quarc"))
            .args(args)
            .output()
            .unwrap();
        assert!(r.status.success());
        for stream in [&r.stdout, &r.stderr] {
            assert!(!stream.windows(canary.len()).any(|s| s == canary));
        }
        String::from_utf8(r.stdout).unwrap().trim().to_owned()
    };
    let path = root.to_str().unwrap();
    let rev = run(&["identity", "create", path, "QuartzTester", "en"]);
    let json = run(&["identity", "inspect", path, &rev]);
    let id = json
        .split_once("\"uuid\":\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let blob = export(&root, &rev, &password).unwrap();
    for pattern in [canary.as_slice(), id.as_bytes(), b"QuartzTester"] {
        assert!(!blob.windows(pattern.len()).any(|s| s == pattern));
    }
    let mut broken = blob.clone();
    *broken.last_mut().unwrap() ^= 1;
    assert!(restore(&output, &broken, id, &rev, &password).is_err());
    assert_eq!(fs::read_dir(&output).unwrap().count(), 0);
    let blocked = root.join("blocked");
    fs::write(&blocked, b"original").unwrap();
    assert!(restore(&blocked, &blob, id, &rev, &password).is_err());
    assert_eq!(fs::read(blocked).unwrap(), b"original");
    std::thread::scope(|s| {
        let task = || restore(&output, &blob, id, &rev, &password).unwrap();
        let other = s.spawn(task);
        let a = task();
        let b = other.join().unwrap();
        assert_ne!(a, b);
        for dest in [a, b] {
            assert_eq!(
                run(&["identity", "inspect", dest.to_str().unwrap(), &rev]),
                json
            );
            for ext in ["qlprofile", "qlmanifest"] {
                let f = format!("{rev}.{ext}");
                assert_eq!(
                    fs::read(root.join(&f)).unwrap(),
                    fs::read(dest.join(f)).unwrap()
                );
            }
        }
    });
    fs::remove_dir_all(root).unwrap();
}

#[cfg(windows)]
#[test]
fn blocked_restore_never_leaves_readable_plaintext_pending_files() {
    use quarc_core::qlfs::execute;
    use std::{
        os::windows::fs::OpenOptionsExt,
        sync::atomic::{AtomicBool, Ordering},
        thread,
        time::Duration,
    };
    let root = std::env::temp_dir().join(format!(
        "ql-pending-review-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let input = root.join("input");
    let dest = root.join("dest");
    fs::create_dir_all(&input).unwrap();
    fs::create_dir_all(&dest).unwrap();
    let rev = execute(&["create", input.to_str().unwrap(), "SyntheticReview", "en"]).unwrap();
    let profile = execute(&["inspect", input.to_str().unwrap(), &rev]).unwrap();
    let uuid = profile
        .split_once("\"uuid\":\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let pw = Password::new(b"synthetic test phrase".to_vec()).unwrap();
    let encrypted = export(&input, &rev, &pw).unwrap();
    let mut reproduced = false;
    for _ in 0..3 {
        let done = AtomicBool::new(false);
        let locked = AtomicBool::new(false);
        let result = thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    if let Ok(entries) = fs::read_dir(&dest) {
                        for entry in entries.flatten() {
                            if entry.file_name().to_string_lossy().ends_with(".pending") {
                                if let Ok(_handle) = fs::OpenOptions::new()
                                    .read(true)
                                    .share_mode(3)
                                    .custom_flags(0x02000000)
                                    .open(entry.path())
                                {
                                    locked.store(true, Ordering::Release);
                                    while !done.load(Ordering::Acquire) {
                                        thread::sleep(Duration::from_millis(1));
                                    }
                                    return;
                                }
                            }
                        }
                    }
                    thread::yield_now();
                }
            });
            let res = restore(&dest, &encrypted, uuid, &rev, &pw);
            done.store(true, Ordering::Release);
            res
        });
        if locked.load(Ordering::Acquire) && result.is_err() {
            reproduced = true;
            for entry in fs::read_dir(&dest).unwrap().flatten() {
                if entry.file_name().to_string_lossy().ends_with(".pending") {
                    assert!(
                        !entry.path().join(format!("{rev}.qlprofile")).exists(),
                        "failed restore left plaintext profile"
                    );
                    assert!(
                        !entry.path().join(format!("{rev}.qlmanifest")).exists(),
                        "failed restore left plaintext manifest"
                    );
                }
            }
            break;
        }
    }
    assert!(reproduced, "expected real directory-sharing violation");
    assert!(input.join(format!("{rev}.qlprofile")).exists());
    fs::remove_dir_all(root).unwrap();
}
