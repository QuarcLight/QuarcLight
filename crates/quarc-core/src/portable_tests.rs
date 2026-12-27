use super::*;
const OWNER: &str = "11111111-1111-4111-8111-111111111111";
const OP: &str = "22222222-2222-4222-8222-222222222222";
const REV: &str = "db8f4484a58452c3edfa9dab72fbb5b7272ce8e923f42ceb0f06203f865abf44";
const LINK: &str = "ae07861c267bb601a1804a10f4feae2309f8f443b56d22750d02a7c4b0cd5691";
fn sample() -> Identity {
    Identity {
        id: ProfileId(OWNER.into()),
        nickname: "Quartz".into(),
        locale: "en".into(),
        instance: None,
        selected: None,
    }
}

#[test]
fn golden_pair_and_resealed_fields() {
    assert_eq!(context(OWNER, REV).unwrap(), format!("{OWNER}{REV}"));
    assert!(context("bad", REV).is_err());
    assert!(context(OWNER, "bad").is_err());
    assert!(document(&[b'x'; 4096]).is_ok());
    assert!(document(&[b'x'; 4097]).is_err());
    let body = sample().encode().unwrap();
    let pair =
        |body: &str| manifest(&sample(), body, None, &BlobId(sha256(body.as_bytes()))).unwrap();
    let raw = pair(&body);
    for malformed in [
        raw.replace("\"ownership\"", "\"secret\":\"fixture\",\"ownership\""),
        raw.replace("\"instance\":null", "\"instance\":null,\"instance\":null"),
        raw.replace("version\":1", "version\":9"),
        format!("{raw}\n"),
        "x".repeat(4097),
    ] {
        assert!(validate_pair(
            body.as_bytes(),
            malformed.as_bytes(),
            OWNER,
            revision(&malformed).as_str()
        )
        .is_err());
    }
    assert!(ImportPlan::new(OWNER, REV, "../unsafe").is_err());
    assert!(ImportPlan::new(OWNER, "bad", OP).is_err());
    assert!(ref2::Checkpoint::parse(OWNER, "01", REV, LINK).is_err());
    assert_eq!(revision(&raw).as_str(), REV);
    assert_eq!(
        validate_pair(body.as_bytes(), raw.as_bytes(), OWNER, REV)
            .unwrap()
            .0,
        sample()
    );
    for bad in [
        body.replace("Quartz", "C:/run"),
        body.replace("Quartz", "x --exec"),
        body.replace("\"locale\":", "\"cookie\":\"fixture\",\"locale\":"),
        body.replace("\"locale\":", "\"locale\":\"en\",\"locale\":"),
        body.replace("version\":1", "version\":2"),
        format!("{body} "),
        "x".repeat(4097),
    ] {
        let raw = pair(&bad);
        assert!(validate_pair(
            bad.as_bytes(),
            raw.as_bytes(),
            OWNER,
            revision(&raw).as_str()
        )
        .is_err());
    }
    assert!(validate_pair(body.as_bytes(), raw.as_bytes(), OP, REV).is_err());
    assert!(validate_pair(body.as_bytes(), raw.as_bytes(), OWNER, LINK).is_err());
    assert!(validate_pair(&[255], raw.as_bytes(), OWNER, REV).is_err());
    for end in 0..raw.len() {
        assert!(validate_pair(body.as_bytes(), &raw.as_bytes()[..end], OWNER, REV).is_err());
    }
    let plan = ImportPlan::new(OWNER, REV, OP).unwrap();
    assert_eq!(plan.checkpoint().record_hash(), LINK);
}
#[cfg(windows)]
mod windows {
    use super::super::import::Phase;
    use super::*;
    use crate::vault::{LocalVault, Secret};
    use std::path::PathBuf;

    fn scratch() -> PathBuf {
        let root = std::env::temp_dir().join(format!("qlprofile-{}", uuid().unwrap()));
        fs::create_dir(&root).unwrap();
        root
    }
    fn plan() -> ImportPlan {
        ImportPlan::new(OWNER, REV, OP).unwrap()
    }

    #[test]
    fn migrated_instance_keeps_identity_and_local_vault_separate() {
        let root = scratch();
        let source = root.join("source");
        let private = crate::safe_io::private_dir(&source).unwrap();
        let vault = LocalVault::new(&source);
        let key = Secret::generate().unwrap();
        let key_id = vault.store(&key).unwrap();
        let instance = Profile::parse(&["Quartz", "1.21", "vanilla", "21", "512", "2048"]).unwrap();
        profile::create(&source, &instance).unwrap();
        let src = source.to_str().unwrap();
        let first = execute(&["migrate", src, instance.id(), src, "Old", "ru"]).unwrap();
        let owner = open(&source, &first).unwrap().0.id;
        let rev = execute(&["rename", src, &first, "New"]).unwrap();
        let base = ref2::Checkpoint::genesis(owner.as_str()).unwrap();
        let prepared = ref2::prepare(&source, &base, &uuid().unwrap(), &rev).unwrap();
        let expected = ref2::commit(&source, &prepared, prepared.checkpoint()).unwrap();
        let password = Password::new(b"synthetic transfer".to_vec()).unwrap();
        assert!(export_verified(&source, &base, &password).is_err());
        let blob = export_verified(&source, &expected, &password).unwrap();
        assert!(decrypt_pair(
            &blob,
            owner.as_str(),
            &rev,
            &Password::new(vec![2]).unwrap()
        )
        .is_err());
        assert!(decrypt_pair(&blob, owner.as_str(), &first, &password).is_err());
        assert!(decrypt_pair(&blob, OP, &rev, &password).is_err());
        assert!(decrypt_pair(&blob, "../bad", &rev, &password).is_err());
        assert!(decrypt_pair(&blob, owner.as_str(), "bad", &password).is_err());
        let legacy = restore(&root, &blob, owner.as_str(), &rev, &password).unwrap();
        assert_eq!(open(&legacy, &rev).unwrap().0.id, owner);
        let plan = ImportPlan::new(owner.as_str(), &rev, OP).unwrap();
        assert!(matches!(
            plan.import(&root, &blob, &password, &expected),
            Err(ImportError::Rejected)
        ));
        let dest = plan
            .import(&root, &blob, &password, plan.checkpoint())
            .unwrap();
        assert_eq!(plan.verify_import(&root, plan.checkpoint()).unwrap(), dest);
        let (got, config) = open(&dest, &rev).unwrap();
        assert_eq!(got.id, owner);
        assert_eq!(got.nickname, "New");
        assert_eq!(config.unwrap().record(), instance.record());
        assert_eq!(
            profile::inspect(&source, instance.id()).unwrap().record(),
            instance.record()
        );
        assert_eq!(open(&source, &first).unwrap().0.nickname, "Old");
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 4);
        assert!(LocalVault::new(&dest).load(&key_id).is_err());
        assert_eq!(vault.load(&key_id).unwrap().bytes(), key.bytes());
        drop(private);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sealed_secret_and_wrong_password_leave_no_output() {
        let root = scratch();
        let pass = Password::new(vec![1]).unwrap();
        let body = sample()
            .encode()
            .unwrap()
            .replace("\"locale\":", "\"token\":\"fake\",\"locale\":");
        let raw = manifest(&sample(), &body, None, &BlobId(sha256(body.as_bytes()))).unwrap();
        let rev = revision(&raw);
        let plan = ImportPlan::new(OWNER, rev.as_str(), OP).unwrap();
        let data = [
            &(body.len() as u16).to_be_bytes()[..],
            body.as_bytes(),
            raw.as_bytes(),
        ]
        .concat();
        let blob = seal(&data, &pass, format!("{OWNER}{}", rev.as_str()).as_bytes()).unwrap();
        assert!(matches!(
            plan.import(&root, &blob, &pass, plan.checkpoint()),
            Err(ImportError::Rejected)
        ));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn interruption_retry_and_rollback() {
        let root = scratch();
        let plan = plan();
        let pair = (sample(), None);
        let dest = root.join(OWNER);
        for stop in [
            Phase::Prepared,
            Phase::Staged,
            Phase::Verified,
            Phase::Published,
        ] {
            let mut reached = false;
            let result = plan.publish(&root, &pair, |phase, _| {
                if phase == stop {
                    reached = true;
                    return Err(io::Error::other("interrupted"));
                }
                Ok(())
            });
            assert!(reached, "{result:?}");
            let error = result.as_ref().unwrap_err();
            assert!(std::error::Error::source(error).is_some());
            assert!(!error.to_string().is_empty());
            if stop == Phase::Published {
                assert!(matches!(result, Err(ImportError::Uncertain(_))));
            } else {
                assert!(matches!(result, Err(ImportError::NotPublished(_))));
                assert!(!dest.try_exists().unwrap());
            }
        }
        assert_eq!(plan.verify_import(&root, plan.checkpoint()).unwrap(), dest);
        assert!(matches!(
            plan.publish(&root, &pair, |_, _| Ok(())),
            Err(ImportError::Conflict)
        ));
        let wrong = ref2::Checkpoint::parse(OWNER, "1", REV, REV).unwrap();
        assert!(plan.verify_import(&root, &wrong).is_err());
        let witness = dest.join(format!("{OWNER}.1.ref2.witness"));
        fs::write(&witness, b"bad").unwrap();
        assert!(plan.verify_import(&root, plan.checkpoint()).is_err());
        fs::remove_file(&witness).unwrap();
        assert!(plan.verify_import(&root, plan.checkpoint()).is_err());
        assert!(!witness.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tampered_stage_and_destination_race() {
        let root = scratch();
        let plan = plan();
        let dest = root.join(OWNER);
        for change in ["extra", "pair", "journal", "link", "race"] {
            let mut changed = false;
            let result = plan.publish(&root, &(sample(), None), |phase, stage| {
                if phase == Phase::Verified {
                    let body = stage.join(format!("{REV}.qlprofile"));
                    match change {
                        "extra" => fs::write(stage.join("extra.qlkey"), b"fixture")?,
                        "pair" => fs::write(body, b"bad")?,
                        "journal" => {
                            fs::write(stage.join(format!("{OWNER}.1.ref2.commit")), b"bad")?
                        }
                        "link" => fs::hard_link(body, root.join("alias"))?,
                        "race" => fs::create_dir(&dest)?,
                        _ => unreachable!(),
                    }
                    changed = true;
                }
                Ok(())
            });
            assert!(changed, "{result:?}");
            if change == "race" {
                assert!(matches!(result, Err(ImportError::Conflict)), "{result:?}");
                assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
                assert!(crate::safe_io::pin_private_dir(&dest).is_err());
            } else {
                assert!(
                    matches!(result, Err(ImportError::NotPublished(_))),
                    "{result:?}"
                );
                assert!(!dest.exists());
            }
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "synthetic isolated Windows import reset fixture"]
    fn profile_powercut_fixture() {
        use std::{env, time::Duration};
        let root = PathBuf::from(env::var("QLPF_ROOT").unwrap());
        let phase = env::var("QLPF_PHASE").unwrap();
        assert!(matches!(
            phase.as_str(),
            "Prepared" | "Staged" | "Verified" | "Published"
        ));
        assert_eq!(
            root.file_name().unwrap().to_str().unwrap(),
            format!("qlpf-powercut-{phase}")
        );
        let plan = plan();
        let pair = (sample(), None);
        let expected = ref2::Checkpoint::parse(
            OWNER,
            "1",
            &env::var("QLPF_REV").unwrap(),
            &env::var("QLPF_LINK").unwrap(),
        )
        .unwrap();
        assert_eq!(plan.checkpoint(), &expected);
        match env::var("QLPF_MODE").unwrap().as_str() {
            "write" => {
                plan.publish(&root, &pair, |point, _| {
                    if format!("{point:?}") == phase {
                        println!("QLPF_READY {phase} {REV} {LINK}");
                        io::stdout().flush()?;
                        std::thread::sleep(Duration::from_secs(180));
                        panic!("reset expected");
                    }
                    Ok(())
                })
                .unwrap();
                panic!("missed phase");
            }
            "verify" => {
                let visible = root.join(OWNER).try_exists().unwrap();
                if phase != "Published" {
                    assert!(!visible);
                }
                if !visible {
                    plan.publish(&root, &pair, |_, _| Ok(())).unwrap();
                }
                let dest = plan.verify_import(&root, &expected).unwrap();
                assert_eq!(open(&dest, REV).unwrap().0, sample());
                println!("QLPF_RECOVERED {phase} initially_visible={visible}");
            }
            _ => panic!("invalid mode"),
        }
    }
}
