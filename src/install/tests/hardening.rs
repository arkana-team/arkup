use super::*;
use std::time::{Duration, Instant};

#[test]
#[ignore = "requires unprivileged mount namespaces and util-linux"]
fn bind_mount_views_keep_their_own_handles_and_budget() {
    const TEST: &str =
        "install::tests::hardening::bind_mount_views_keep_their_own_handles_and_budget";
    if std::env::var_os("ARKUP_PRIVATE_MOUNT_TEST").is_none() {
        let status = Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "--propagation",
                "private",
            ])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--ignored"])
            .env("ARKUP_PRIVATE_MOUNT_TEST", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let writable = root.join("writable");
    let readonly = root.join("readonly");
    fs::create_dir(&writable).unwrap();
    fs::create_dir(&readonly).unwrap();
    assert!(
        Command::new("mount")
            .arg("--bind")
            .arg(&writable)
            .arg(&readonly)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("mount")
            .args(["-o", "remount,bind,ro"])
            .arg(&readonly)
            .status()
            .unwrap()
            .success()
    );

    let fresh = tempfile::tempdir().unwrap();
    fs::create_dir(fresh.path().join("root")).unwrap();
    fs::create_dir(fresh.path().join("source")).unwrap();
    fs::write(fresh.path().join("source/payload"), b"new").unwrap();
    let options = fd_test_pack(fresh.path(), vec![]);
    let error = apply_with_scratch(&options, &readonly).unwrap_err();
    assert!(format!("{error:#}").contains("host scratch mount is read-only"));
    assert_eq!(fs::read_dir(&options.root).unwrap().count(), 0);

    let mut plan = DescriptorPlan::new(root);
    plan.resolve("writable/file", false, None).unwrap();
    let required = plan.required();
    plan.resolve("readonly/file", false, None).unwrap();
    assert_eq!(plan.required(), required + 1);

    plan.resolve("writable/new/file", true, None).unwrap();
    let required = plan.required();
    assert!(
        plan.resolve("readonly/new/file", false, None)
            .unwrap()
            .is_some()
    );
    assert_eq!(plan.required(), required + 1);

    fs::write(writable.join("conf"), "edited").unwrap();
    let config = UpdateEntry {
        path: "writable/conf".into(),
        kind: EntryKind::File,
        mode: 0o644,
        config: true,
        size: Some(3),
        sha256: Some(hex::encode(Sha256::digest(b"new"))),
        target: None,
    };
    let path = plan.resolve(&config.path, true, None).unwrap().unwrap();
    plan.project_entry(&config, path, None, &[]).unwrap();
    let error = plan
        .resolve("readonly/conf.arkup-new/child", false, None)
        .unwrap_err();
    assert!(format!("{error:#}").contains("parent is not a directory"));

    // One view can also have a nested mount hiding the underlying file.
    let mounted_file = readonly.join("hidden");
    fs::write(writable.join("hidden"), "underlying").unwrap();
    assert!(
        Command::new("mount")
            .arg("--bind")
            .arg(writable.join("conf"))
            .arg(&mounted_file)
            .status()
            .unwrap()
            .success()
    );
    let delete = UpdateEntry {
        path: "writable/hidden".into(),
        kind: EntryKind::Delete,
        mode: 0,
        config: false,
        size: None,
        sha256: None,
        target: None,
    };
    let path = plan.resolve(&delete.path, false, None).unwrap().unwrap();
    plan.project_entry(&delete, path, None, &[]).unwrap();
    assert!(
        plan.resolve("writable/hidden/child", false, None)
            .unwrap()
            .is_none()
    );
    let error = plan
        .resolve("readonly/hidden/child", false, None)
        .unwrap_err();
    assert!(format!("{error:#}").contains("parent is not a directory"));
    assert!(
        Command::new("umount")
            .arg(&mounted_file)
            .status()
            .unwrap()
            .success()
    );

    let backups = root.join(BACKUP_DIRECTORY);
    let alias = root.join("backup-alias");
    fs::create_dir_all(&backups).unwrap();
    fs::create_dir(&alias).unwrap();
    assert!(
        Command::new("mount")
            .arg("--bind")
            .arg(&backups)
            .arg(&alias)
            .status()
            .unwrap()
            .success()
    );
    let mut state_plan = DescriptorPlan::new(root);
    state_plan
        .plan_state(&format!("{INSTALLED_DIRECTORY}/test.json"))
        .unwrap();
    let error = state_plan
        .resolve("backup-alias/redirect/file", true, Some(&[]))
        .unwrap_err();
    assert!(error.to_string().contains("protected updater state"));
    assert!(
        Command::new("umount")
            .arg(&alias)
            .status()
            .unwrap()
            .success()
    );

    let mut cache = DirectoryCache::default();
    let first = cache.share(File::open(&writable).unwrap()).unwrap();
    let second = cache.share(File::open(&readonly).unwrap()).unwrap();
    assert!(!Arc::ptr_eq(&first, &second));
    let error = open_at(
        &second,
        OsStr::new("file"),
        libc::O_CREAT | libc::O_WRONLY,
        0o600,
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EROFS));
    drop((first, second, cache));

    // A later leaf has no writable location for retaining its original inode.
    // All live originals must be secured before installing even the first file.
    let source = root.join("source");
    fs::create_dir_all(source.join("readonly")).unwrap();
    fs::write(source.join("a-first"), "new").unwrap();
    fs::write(root.join("a-first"), "old").unwrap();
    fs::write(source.join("readonly/conf"), "incoming").unwrap();
    let mut options = fd_test_pack(root, vec![]);
    options.root = root.to_owned();
    let error = apply(&options).unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "cannot prepare rollback for {}",
            readonly.join("conf").display()
        )
    );
    assert_eq!(fs::read(root.join("a-first")).unwrap(), b"old");
    assert_eq!(fs::metadata(root.join("a-first")).unwrap().nlink(), 1);
    assert!(!root.join(INSTALLED_DIRECTORY).exists());
    assert!(fs::read_dir(&backups).unwrap().next().is_none());
    assert!(!fs::read_dir(root).unwrap().flatten().any(|e| {
        e.file_name()
            .to_string_lossy()
            .starts_with(".arkup-rollback-")
    }));

    assert!(
        Command::new("umount")
            .arg(&readonly)
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn record_read_rejects_escaping_parent_and_symlink_leaf_before_parsing() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    let external = temp.path().join("external");
    let installed = external.join("lib/arkup/installed");
    fs::create_dir_all(&installed).unwrap();
    fs::create_dir(&root).unwrap();
    fs::create_dir(temp.path().join("source")).unwrap();
    fs::write(temp.path().join("source/tool"), "payload").unwrap();
    let external_record = installed.join("fd-test.json");
    fs::write(&external_record, b"invalid external JSON").unwrap();
    symlink(&external, root.join("var")).unwrap();
    let options = fd_test_pack(temp.path(), vec![]);
    let error = apply(&options).unwrap_err();
    assert!(
        format!("{error:#}").contains("outside the target root"),
        "{error:#}"
    );
    fs::remove_file(root.join("var")).unwrap();
    fs::create_dir_all(root.join(INSTALLED_DIRECTORY)).unwrap();
    symlink(
        external_record,
        root.join(INSTALLED_DIRECTORY).join("fd-test.json"),
    )
    .unwrap();
    let error = apply(&options).unwrap_err();
    assert!(
        format!("{error:#}").contains("installed record must be a regular file"),
        "{error:#}"
    );
}

fn wait_for_lock(root: &Path, worker: &std::thread::JoinHandle<Result<UpdateManifest>>) {
    let lock_path = root.join(STATE_DIRECTORY).join("arkup.lock");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let opened = fs::read_dir("/proc/self/fd")
            .unwrap()
            .flatten()
            .filter(|fd| fs::read_link(fd.path()).is_ok_and(|p| p == lock_path))
            .count();
        if opened == 2 {
            break;
        }
        assert!(
            Instant::now() < deadline && !worker.is_finished(),
            "updater did not reach lock"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn queued_apply_fixture(temp: &Path) -> (ApplyOptions, File) {
    let root = temp.join("root");
    let source = temp.join("source");
    fs::create_dir_all(root.join(STATE_DIRECTORY)).unwrap();
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file"), "new").unwrap();
    let lock = acquire_lock(&File::open(root.join(STATE_DIRECTORY)).unwrap()).unwrap();
    (fd_test_pack(temp, vec![]), lock)
}

#[test]
fn concurrent_applies_keep_raised_headroom_until_each_finishes() {
    if !fd_test_child(
        "install::tests::hardening::concurrent_applies_keep_raised_headroom_until_each_finishes",
        256,
    ) {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let (first, first_lock) = queued_apply_fixture(&temp.path().join("first"));
    let (second, second_lock) = queued_apply_fixture(&temp.path().join("second"));
    let first_root = first.root.clone();
    let second_root = second.root.clone();
    let limits = libc::rlimit {
        rlim_cur: 32,
        rlim_max: 256,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) }, 0);
    let a = std::thread::spawn(move || apply(&first));
    wait_for_lock(&first_root, &a);
    let (started, ready) = std::sync::mpsc::channel();
    let b = std::thread::spawn(move || {
        started.send(()).unwrap();
        apply(&second)
    });
    ready.recv().unwrap();
    // With independent target locks, both could previously take their FD
    // baselines and wait simultaneously. The second must still be serialized.
    let second_path = second_root.join(STATE_DIRECTORY).join("arkup.lock");
    let until = Instant::now() + Duration::from_millis(200);
    while Instant::now() < until {
        assert_eq!(
            fs::read_dir("/proc/self/fd")
                .unwrap()
                .flatten()
                .filter(|fd| fs::read_link(fd.path()).is_ok_and(|p| p == second_path))
                .count(),
            1
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(first_lock);
    a.join().unwrap().unwrap();
    wait_for_lock(&second_root, &b);
    assert!(
        FileDescriptorLimit::current_limits().unwrap().rlim_cur
            >= FILE_DESCRIPTOR_RESERVE as libc::rlim_t
    );
    drop(second_lock);
    b.join().unwrap().unwrap();
    assert_eq!(FileDescriptorLimit::current_limits().unwrap().rlim_cur, 32);
    for root in [first_root, second_root] {
        assert_eq!(fs::read(root.join("file")).unwrap(), b"new");
    }
}

#[test]
fn failed_snapshot_after_lock_leaves_installed_directory_absent() {
    let temp = tempfile::tempdir().unwrap();
    let (options, lock) = queued_apply_fixture(temp.path());
    let root = options.root.clone();
    let archive = options.archive.clone();
    let worker = std::thread::spawn(move || apply(&options));
    wait_for_lock(&root, &worker);
    fs::write(archive, "changed while waiting").unwrap();
    drop(lock);
    let error = worker.join().unwrap().unwrap_err();
    assert!(format!("{error:#}").contains("changed after verification"));
    assert!(!root.join(INSTALLED_DIRECTORY).exists());
    assert!(!root.join(BACKUP_DIRECTORY).exists());
    assert!(!root.join("file").exists());
}

#[test]
fn waiting_updater_replans_alias_before_creating_backup() {
    if !fd_test_child(
        "install::tests::hardening::waiting_updater_replans_alias_before_creating_backup",
        128,
    ) {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("z-alias")).unwrap();
    fs::write(source.join("a-first"), "new").unwrap();
    fs::write(source.join("z-alias/tool"), "payload").unwrap();
    fs::create_dir_all(root.join(STATE_DIRECTORY)).unwrap();
    fs::write(root.join("a-first"), "old").unwrap();
    let deep = (0..80).fold(root.clone(), |parent, _| parent.join("d"));
    fs::create_dir_all(&deep).unwrap();
    symlink(".", root.join("z-alias")).unwrap();
    let options = fd_test_pack(temp.path(), vec![]);
    let lock = acquire_lock(&File::open(root.join(STATE_DIRECTORY)).unwrap()).unwrap();
    let worker = std::thread::spawn(move || apply(&options));
    wait_for_lock(&root, &worker);
    // The blocked updater retains its authenticated input, but has not
    // allocated an anonymous snapshot while the lock is held.
    let open_paths: Vec<_> = fs::read_dir("/proc/self/fd")
        .unwrap()
        .flatten()
        .filter_map(|fd| fs::read_link(fd.path()).ok())
        .collect();
    assert!(open_paths.contains(&temp.path().join("test.aup")));
    assert!(!open_paths.iter().any(|path| path.starts_with("/var/tmp")));
    fs::remove_file(root.join("z-alias")).unwrap();
    symlink(&deep, root.join("z-alias")).unwrap();
    drop(lock);
    let error = worker.join().unwrap().unwrap_err();
    assert!(
        format!("{error:#}").contains("process hard limit is 128"),
        "{error:#}"
    );
    assert_eq!(fs::read(root.join("a-first")).unwrap(), b"old");
    assert!(!root.join(BACKUP_DIRECTORY).exists());
    assert!(!root.join(INSTALLED_DIRECTORY).exists());
}

#[test]
fn config_delete_with_deep_parent_raises_and_restores_soft_limit() {
    if !fd_test_child(
        "install::tests::hardening::config_delete_with_deep_parent_raises_and_restores_soft_limit",
        512,
    ) {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    let source = temp.path().join("source/etc/link");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    let deep = (0..40).fold(root.clone(), |parent, _| parent.join("d"));
    fs::create_dir_all(&deep).unwrap();
    symlink(&deep, root.join("etc/link")).unwrap();
    fs::write(source.join("old"), b"managed").unwrap();
    let mut options = fd_test_pack(temp.path(), vec![]);
    apply(&options).unwrap();
    fs::remove_file(source.join("old")).unwrap();
    second_fd_test_pack(temp.path(), &mut options, vec!["etc/link/old".into()]);
    let _held: Vec<_> = (0..32).map(|_| File::open("/dev/null").unwrap()).collect();
    let mut limits = libc::rlimit {
        rlim_cur: 32,
        rlim_max: 512,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) }, 0);
    apply(&options).unwrap();
    assert!(!deep.join("old").exists());
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) },
        0
    );
    assert_eq!(limits.rlim_cur, 32);
}

#[test]
fn modified_config_sidecar_blocks_later_delete_parent_before_mutation() {
    for is_symlink in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let source = temp.path().join("source");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(source.join("etc")).unwrap();
        symlink("etc", root.join("z-alias")).unwrap();
        if is_symlink {
            symlink("local", root.join("etc/conf")).unwrap();
        } else {
            fs::write(root.join("etc/conf"), "edited").unwrap();
        }
        fs::write(root.join("a-first"), "old").unwrap();
        fs::write(source.join("a-first"), "new").unwrap();
        fs::write(source.join("etc/conf"), "incoming").unwrap();
        let options = fd_test_pack(temp.path(), vec!["z-alias/conf.arkup-new/child".into()]);
        let error = apply(&options).unwrap_err();
        assert!(
            format!("{error:#}").contains("parent is not a directory"),
            "{error:#}"
        );
        assert_eq!(fs::read(root.join("a-first")).unwrap(), b"old");
        assert!(!root.join("etc/conf.arkup-new").exists());
        assert!(!root.join("var").exists());
    }
}

#[test]
fn unsupported_leaves_rejected_for_files_links_and_deletes_before_mutation() {
    for kind in [EntryKind::File, EntryKind::Symlink, EntryKind::Delete] {
        for directory in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let source = temp.path().join("source");
            fs::create_dir(&source).unwrap();
            fs::create_dir(&root).unwrap();
            let blocked = root.join("z-blocked");
            let _socket = if directory {
                fs::create_dir(&blocked).unwrap();
                None
            } else {
                Some(std::os::unix::net::UnixListener::bind(&blocked).unwrap())
            };
            fs::write(source.join("a-first"), "new").unwrap();
            let mut deletions = vec![];
            match kind {
                EntryKind::File => fs::write(source.join("z-blocked"), "new").unwrap(),
                EntryKind::Symlink => symlink("a-first", source.join("z-blocked")).unwrap(),
                EntryKind::Delete => deletions.push("z-blocked".into()),
            }
            let error = apply(&fd_test_pack(temp.path(), deletions)).unwrap_err();
            assert!(
                format!("{error:#}").contains("unsupported destination"),
                "{error:#}"
            );
            assert!(!root.join("a-first").exists());
            assert!(!root.join("var").exists());
        }
    }
}

#[test]
fn config_delete_compares_projected_alias_payload_hash_with_record() {
    for matches_record in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        fs::create_dir_all(source.join("etc")).unwrap();
        fs::create_dir(&root).unwrap();
        fs::write(source.join("etc/conf"), "installed").unwrap();
        let mut options = fd_test_pack(temp.path(), vec![]);
        apply(&options).unwrap();

        fs::remove_file(source.join("etc/conf")).unwrap();
        fs::write(root.join("etc/conf"), "edited on disk").unwrap();
        fs::create_dir(source.join("alias")).unwrap();
        symlink("etc", root.join("alias")).unwrap();
        let content = if matches_record {
            "installed"
        } else {
            "changed"
        };
        fs::write(source.join("alias/conf"), content).unwrap();
        second_fd_test_pack(temp.path(), &mut options, vec!["etc/conf".into()]);
        apply(&options).unwrap();
        let conf = root.join("etc/conf");
        if matches_record {
            assert!(!conf.exists());
        } else {
            assert_eq!(fs::read(conf).unwrap(), content.as_bytes());
        }
    }
}

#[test]
fn preflight_protects_direct_and_indirect_state_symlinks() {
    for payload in ["var", "links/current", "alias/current"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let source = temp.path().join("source");
        fs::create_dir_all(root.join("links")).unwrap();
        fs::create_dir(root.join("data")).unwrap();
        fs::create_dir(root.join("other")).unwrap();
        symlink("links/current", root.join("var")).unwrap();
        symlink("../data", root.join("links/current")).unwrap();
        symlink("links", root.join("alias")).unwrap();
        fs::create_dir_all(source.join(payload).parent().unwrap()).unwrap();
        symlink("other", source.join(payload)).unwrap();
        fs::write(source.join("a-first"), "new").unwrap();
        fs::write(root.join("a-first"), "original").unwrap();

        let error = apply(&fd_test_pack(temp.path(), vec![])).unwrap_err();
        assert!(
            format!("{error:#}").contains("active updater state"),
            "{payload}: {error:#}"
        );
        assert_eq!(fs::read(root.join("a-first")).unwrap(), b"original");
        assert_eq!(
            fs::read_link(root.join("var")).unwrap(),
            Path::new("links/current")
        );
        assert_eq!(
            fs::read_link(root.join("links/current")).unwrap(),
            Path::new("../data")
        );
        assert!(!root.join(STATE_DIRECTORY).exists());
    }
}

#[test]
fn rollback_uses_pinned_backup_after_var_is_retargeted() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let relative = Path::new("lib/arkup/backups/transaction");
    fs::create_dir_all(root.join("original").join(relative)).unwrap();
    fs::create_dir_all(root.join("other").join(relative)).unwrap();
    symlink("original", root.join("var")).unwrap();
    let backups = Arc::new(File::open(root.join("var").join(relative)).unwrap());
    let mut journal = Vec::new();
    let mut created = Vec::new();
    let mut cache = DirectoryCache::default();

    // Exercise the recovery layer independently of preflight's refusal.
    for name in ["a-first", "var", "z-last"] {
        if name != "var" {
            fs::write(root.join(name), name).unwrap();
        }
        let destination = resolve_destination(root, name, &mut created, false).unwrap();
        let backup = snapshot_existing(&destination, name, &backups, &mut cache).unwrap();
        let staged = destination.stage_symlink(Path::new("other")).unwrap();
        staged.persist(&destination).unwrap();
        journal.push(AppliedChange {
            destination,
            backup,
        });
    }
    let bad = UpdateEntry {
        path: "failure".into(),
        kind: EntryKind::File,
        mode: 0o600,
        config: false,
        size: Some(1),
        sha256: Some(hex::encode(Sha256::digest(b"x"))),
        target: None,
    };
    let result = apply_file_with_cache(
        root,
        &bad,
        &mut io::empty(),
        None,
        &backups,
        &mut journal,
        &mut DirectoryContext {
            created_directories: &mut created,
            cache: &mut cache,
        },
    );
    assert!(result.is_err());
    assert_eq!(fs::read_link(root.join("var")).unwrap(), Path::new("other"));
    rollback(journal, &created).unwrap();
    assert_eq!(
        fs::read_link(root.join("var")).unwrap(),
        Path::new("original")
    );
    assert_eq!(fs::read(root.join("a-first")).unwrap(), b"a-first");
    assert_eq!(fs::read(root.join("z-last")).unwrap(), b"z-last");
    assert_eq!(
        fs::read_dir(root.join("other").join(relative))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn locked_apply_fits_exact_descriptor_budget() {
    if !fd_test_child(
        "install::tests::hardening::locked_apply_fits_exact_descriptor_budget",
        128,
    ) {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join("root")).unwrap();
    fs::create_dir(temp.path().join("source")).unwrap();
    fs::write(temp.path().join("source/tool"), "payload").unwrap();
    let options = fd_test_pack(temp.path(), vec![]);
    let inherited = fs::read_dir("/proc/self/fd").unwrap().count() - 1;
    // root, var, lib, arkup, installed, backups.
    let slots = 128 - inherited - FILE_DESCRIPTOR_RESERVE - 6;
    let _held: Vec<_> = (0..slots)
        .map(|_| File::open("/dev/null").unwrap())
        .collect();
    let extra = File::open("/dev/null").unwrap();
    let error = apply(&options).unwrap_err();
    assert!(
        format!("{error:#}").contains("129 open file descriptors"),
        "{error:#}"
    );
    assert!(!options.root.join("var").exists());
    drop(extra);
    apply(&options).unwrap();
    assert_eq!(fs::read(options.root.join("tool")).unwrap(), b"payload");
}

#[test]
fn missing_kernel_mount_id_reports_apply_requirement() {
    let mut stat = statx(at::CWD, ".", AtFlags::empty(), DirectoryIdentity::FIELDS).unwrap();
    stat.stx_mask &= !StatxFlags::MNT_ID.bits();
    let error = DirectoryIdentity::from_stat(&stat).unwrap_err();
    assert!(error.to_string().contains("Linux 5.8 or newer"));
}

// Linux on-disk ACL with a named user. Changing its uid keeps the mode bits
// identical while granting access to a different principal.
fn access_acl(named_user: u32) -> Vec<u8> {
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm, uid) in [
        (1u16, 6u16, u32::MAX),
        (2, 4, named_user),
        (4, 0, u32::MAX),
        (16, 4, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perm.to_le_bytes());
        acl.extend(uid.to_le_bytes());
    }
    acl
}

fn install_test_payload(
    root: &Path,
    path: &str,
    reader: &mut dyn Read,
    changes: &mut Vec<AppliedChange>,
) -> Result<()> {
    let entry = UpdateEntry {
        path: path.into(),
        kind: EntryKind::File,
        mode: 0o644,
        config: false,
        size: Some(3),
        sha256: Some(hex::encode(Sha256::digest(b"new"))),
        target: None,
    };
    apply_file(
        root,
        &entry,
        reader,
        None,
        &root.join("backup"),
        changes,
        &mut Vec::new(),
    )
}

#[test]
fn rollback_recovers_independent_copy_after_open_writer_changes_displaced_file() {
    check_open_writer_recovery(false);
}

#[test]
#[ignore = "requires root with CAP_CHOWN and CAP_SETFCAP"]
fn rollback_reconstructs_capabilities_after_open_writer_changes_displaced_file() {
    check_open_writer_recovery(true);
}

fn check_open_writer_recovery(with_capability: bool) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("backup")).unwrap();
    let path = root.join("first");
    fs::write(&path, b"original").unwrap();
    let mut writer = File::options().write(true).open(&path).unwrap();
    let mut caps = [0u8; 20];
    if with_capability {
        std::os::unix::fs::fchown(&writer, Some(65534), Some(65533)).unwrap();
        caps[3] = 2; // Linux v2 capabilities.
        caps[5] = 4; // CAP_NET_BIND_SERVICE.
        at::fsetxattr(
            &writer,
            "security.capability",
            &caps,
            at::XattrFlags::empty(),
        )
        .unwrap();
    }
    let acl = access_acl(42);
    at::fsetxattr(
        &writer,
        "system.posix_acl_access",
        &acl,
        at::XattrFlags::empty(),
    )
    .unwrap();
    at::fsetxattr(&writer, "user.saved", b"value", at::XattrFlags::empty()).unwrap();
    let before = writer.metadata().unwrap();
    let mut journal = Vec::new();
    install_test_payload(root, "first", &mut &b"new"[..], &mut journal).unwrap();
    if with_capability {
        use std::os::unix::process::CommandExt;
        fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
        let dir = fs::read_dir(root)
            .unwrap()
            .flatten()
            .find(|e| e.file_name().as_bytes().starts_with(b".arkup-rollback-"))
            .unwrap()
            .path();
        let image = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .find(|e| e.metadata().unwrap().ino() != before.ino())
            .unwrap()
            .path();
        let prepared = File::open(&image).unwrap();
        assert_eq!(prepared.metadata().unwrap().uid(), 65534);
        assert_ne!(prepared.metadata().unwrap().mode() & 0o200, 0);
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        let mut value = [0u8; 64];
        let n = at::fgetxattr(&prepared, "security.capability", &mut value[..]).unwrap();
        assert_eq!(&value[..n], caps);
        // The owner can traverse the public parent but cannot open the fully
        // finalized private inode before publication.
        let status = Command::new("sh")
            .args([
                "-c",
                r#"test -x "$1" && ! (exec 3>>"$2") 2>/dev/null"#,
                "sh",
            ])
            .arg(root)
            .arg(&image)
            .uid(65534)
            .gid(65533)
            .status()
            .unwrap();
        assert!(status.success());
    }
    writer.write_all(b"damaged").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"new");
    let error = install_test_payload(root, "later", &mut io::empty(), &mut journal).unwrap_err();
    assert!(error.to_string().contains("size mismatch"));
    rollback(journal, &[]).unwrap();
    writer.write_all(b"still writing").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"original");
    let restored = File::open(&path).unwrap();
    let stat = restored.metadata().unwrap();
    assert_ne!(stat.ino(), before.ino());
    assert_eq!(
        (
            stat.uid(),
            stat.gid(),
            stat.mode(),
            stat.modified().unwrap()
        ),
        (
            before.uid(),
            before.gid(),
            before.mode(),
            before.modified().unwrap()
        )
    );
    let mut buf = [0; 128];
    if with_capability {
        let n = at::fgetxattr(&restored, "security.capability", &mut buf[..]).unwrap();
        assert_eq!(&buf[..n], caps);
    }
    let n = at::fgetxattr(&restored, "system.posix_acl_access", &mut buf[..]).unwrap();
    assert_eq!(&buf[..n], acl);
    let n = at::fgetxattr(&restored, "user.saved", &mut buf[..]).unwrap();
    assert_eq!(&buf[..n], b"value");
}

#[test]
fn rollback_isolates_even_an_idle_writer_and_restores_nodump() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("backup")).unwrap();
    let path = root.join("first");
    fs::write(&path, b"original").unwrap();
    let mut writer = File::options().write(true).open(&path).unwrap();
    let flags = at::ioctl_getflags(&writer).unwrap() | at::IFlags::NODUMP;
    at::ioctl_setflags(&writer, flags).unwrap();
    let mut journal = Vec::new();
    install_test_payload(root, "first", &mut &b"new"[..], &mut journal).unwrap();
    assert!(install_test_payload(root, "later", &mut io::empty(), &mut journal).is_err());
    rollback(journal, &[]).unwrap();
    // The old inode passed every content/metadata check until publication.
    writer.write_all(b"late writer").unwrap();
    let restored = File::open(&path).unwrap();
    assert_ne!(
        restored.metadata().unwrap().ino(),
        writer.metadata().unwrap().ino()
    );
    assert_eq!(fs::read(path).unwrap(), b"original");
    assert!(
        at::ioctl_getflags(restored)
            .unwrap()
            .contains(at::IFlags::NODUMP)
    );
}

#[test]
#[ignore = "requires TMPDIR on a filesystem with fs-verity enabled"]
fn unreproducible_verity_inode_rejects_update_before_payload_writes() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    let root = temp.path().join("root");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&root).unwrap();
    for name in ["a-first", "z-verified"] {
        fs::write(source.join(name), b"new").unwrap();
        fs::write(root.join(name), b"old").unwrap();
    }
    let original = File::open(root.join("z-verified")).unwrap();
    // linux/fsverity.h fsverity_enable_arg, version 1, SHA-256, no salt or signature.
    let mut arg = [0u32; 32];
    let block_size = at::fstatfs(&original).unwrap().f_bsize.min(4096) as u32;
    arg[..3].copy_from_slice(&[1, 1, block_size]);
    let result = unsafe {
        libc::ioctl(
            original.as_raw_fd(),
            libc::_IOW::<[u32; 32]>(b'f'.into(), 133),
            &arg,
        )
    };
    assert_eq!(
        result,
        0,
        "enable fs-verity: {}",
        io::Error::last_os_error()
    );
    let first = fs::metadata(root.join("a-first")).unwrap();
    let err = apply(&fd_test_pack(temp.path(), vec![])).unwrap_err();
    assert!(
        format!("{err:#}").contains("cannot reproduce inode attributes"),
        "{err:#}"
    );
    assert_eq!(
        fs::metadata(root.join("a-first")).unwrap().ino(),
        first.ino()
    );
    assert_eq!(fs::read(root.join("a-first")).unwrap(), b"old");
    assert!(!root.join(INSTALLED_DIRECTORY).exists());
    assert!(!root.join(BACKUP_DIRECTORY).exists());
    assert!(
        !fs::read_dir(&root)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().as_bytes().starts_with(b".arkup-rollback-"))
    );
}

#[test]
fn rollback_reports_outstanding_writer_on_unchanged_multiply_linked_inode() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("backup")).unwrap();
    fs::write(root.join("first"), b"original").unwrap();
    fs::hard_link(root.join("first"), root.join("alias")).unwrap();
    let mut writer = File::options()
        .write(true)
        .open(root.join("alias"))
        .unwrap();
    let mut journal = Vec::new();
    install_test_payload(root, "first", &mut &b"new"[..], &mut journal).unwrap();
    let error = rollback(journal, &[]).unwrap_err().to_string();
    assert!(error.contains("cannot exclude writers"), "{error}");
    let home = fs::read_dir(root)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().as_bytes().starts_with(b".arkup-rollback-"))
        .unwrap();
    let retained = fs::read_dir(home.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(error.contains(retained.to_str().unwrap()));
    assert!(error.contains(root.join("backup/first").to_str().unwrap()));
    writer.write_all(b"altered!").unwrap();
    assert_eq!(fs::read(retained).unwrap(), b"altered!");
    assert_eq!(fs::read(root.join("first")).unwrap(), b"new");
    assert_eq!(fs::read(root.join("backup/first")).unwrap(), b"original");
}

#[test]
fn rollback_reports_recovery_paths_for_acl_drift_through_another_hard_link() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    fs::write(root.join("first"), b"original").unwrap();
    let alias = root.join("untouched");
    fs::hard_link(root.join("first"), &alias).unwrap();
    let file = File::open(alias).unwrap();
    let acl = access_acl(42);
    at::fsetxattr(
        &file,
        "system.posix_acl_access",
        &acl,
        at::XattrFlags::empty(),
    )
    .unwrap();
    let before = file.metadata().unwrap();
    let mut journal = Vec::new();
    install_test_payload(root, "first", &mut &b"new"[..], &mut journal).unwrap();
    at::fsetxattr(
        &file,
        "system.posix_acl_access",
        &access_acl(43),
        at::XattrFlags::empty(),
    )
    .unwrap();
    assert_eq!(file.metadata().unwrap().mode(), before.mode());
    assert_eq!(
        file.metadata().unwrap().modified().unwrap(),
        before.modified().unwrap()
    );
    let error = rollback(journal, &[]).unwrap_err().to_string();
    assert!(error.contains("split hard links"), "{error}");
    let retained_dir = fs::read_dir(root)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().as_bytes().starts_with(b".arkup-rollback-"))
        .unwrap();
    let retained = fs::read_dir(retained_dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(fs::metadata(&retained).unwrap().ino(), before.ino());
    let evidence = fs::read_dir(&backup)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().as_bytes().starts_with(b".arkup-recovery-"))
        .unwrap()
        .path();
    for path in [&evidence, &retained, &backup.join("first")] {
        assert!(error.contains(path.to_str().unwrap()), "{error}");
    }
    let snapshot: serde_json::Value = serde_json::from_slice(&fs::read(evidence).unwrap()).unwrap();
    assert_eq!(snapshot["metadata"]["xattrs"][0][1], serde_json::json!(acl));
    assert_eq!(fs::read(backup.join("first")).unwrap(), b"original");
    assert_eq!(fs::read(root.join("first")).unwrap(), b"new");
}

#[test]
#[ignore = "requires root, private mount namespaces, mkfs.fat and a loop device"]
fn vfat_existing_efi_file_can_be_updated_and_rolled_back() {
    const TEST: &str =
        "install::tests::hardening::vfat_existing_efi_file_can_be_updated_and_rolled_back";
    if std::env::var_os("ARKUP_PRIVATE_FAT_TEST").is_none() {
        assert!(
            Command::new("unshare")
                .args(["--mount", "--propagation", "private"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--ignored"])
                .env("ARKUP_PRIVATE_FAT_TEST", "1")
                .status()
                .unwrap()
                .success()
        );
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("esp.img");
    File::create_new(&image).unwrap().set_len(64 << 20).unwrap();
    assert!(
        Command::new("mkfs.fat")
            .args(["-F", "32"])
            .arg(&image)
            .status()
            .unwrap()
            .success()
    );
    let root = temp.path().join("root");
    let esp = root.join("boot/efi");
    fs::create_dir_all(&esp).unwrap();
    assert!(
        Command::new("mount")
            .args(["-t", "vfat", "-o", "loop,fmask=0133,dmask=0022"])
            .arg(&image)
            .arg(&esp)
            .status()
            .unwrap()
            .success()
    );
    let relative = "boot/efi/EFI/BOOT/BOOTX64.EFI";
    let target = root.join(relative);
    let source = temp.path().join("source").join(relative);
    for (path, data) in [(&target, b"old"), (&source, b"new")] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }
    fs::set_permissions(&source, fs::Permissions::from_mode(0o644)).unwrap();
    let options = fd_test_pack(temp.path(), vec![]);
    apply(&options).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"new");

    fs::create_dir(root.join("backup")).unwrap();
    let original = File::open(&target).unwrap();
    // Preserve DOS hidden and archive attributes as well as the contents.
    let attrs = 0x22u32;
    assert_eq!(
        unsafe {
            libc::ioctl(
                original.as_raw_fd(),
                libc::_IOW::<u32>(b'r'.into(), 0x11),
                &attrs,
            )
        },
        0
    );
    drop(original);
    fs::write(&target, b"old").unwrap();
    let mut journal = Vec::new();
    install_test_payload(&root, relative, &mut &b"new"[..], &mut journal).unwrap();
    assert!(install_test_payload(&root, "later", &mut io::empty(), &mut journal).is_err());
    rollback(journal, &[]).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"old");
    let restored = File::open(&target).unwrap();
    let mut flags = 0u32;
    assert_eq!(
        unsafe {
            libc::ioctl(
                restored.as_raw_fd(),
                libc::_IOR::<u32>(b'r'.into(), 0x10),
                &mut flags,
            )
        },
        0
    );
    assert_eq!(flags, attrs);
    drop(restored);
    assert_eq!(fs::read_dir(target.parent().unwrap()).unwrap().count(), 1);
    assert!(Command::new("umount").arg(&esp).status().unwrap().success());

    // FAT modes come from the mount. A publicly writable recovery copy
    // cannot be protected from another writer before publication.
    let other = temp.path().join("permissive-root");
    let mountpoint = other.join("boot/efi");
    fs::create_dir_all(&mountpoint).unwrap();
    assert!(
        Command::new("mount")
            .args(["-t", "vfat", "-o", "loop,umask=0000"])
            .arg(&image)
            .arg(&mountpoint)
            .status()
            .unwrap()
            .success()
    );
    let error = apply(&ApplyOptions {
        root: other.clone(),
        ..options
    })
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("without group or other write permission"),
        "{error:#}"
    );
    assert_eq!(fs::read(other.join(relative)).unwrap(), b"old");
    assert!(!other.join(BACKUP_DIRECTORY).exists());
    assert!(
        Command::new("umount")
            .arg(&mountpoint)
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn destination_open_file_rejects_nonregular_and_symlink_before_open() {
    let temp = tempfile::tempdir().unwrap();
    let parent = open_directory(
        &File::open("/").unwrap(),
        temp.path().strip_prefix("/").unwrap(),
    )
    .unwrap();
    let fifo_name = CString::new(temp.path().join("pipe").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
    fs::write(temp.path().join("regular"), b"ok").unwrap();
    symlink("regular", temp.path().join("link")).unwrap();

    let fifo_error = open_regular_file_at(&parent, OsStr::new("pipe")).unwrap_err();
    assert!(
        format!("{fifo_error:#}").contains("destination must be a regular file"),
        "{fifo_error:#}"
    );
    assert!(open_regular_file_at(&parent, OsStr::new("link")).is_err());

    let mut content = String::new();
    open_regular_file_at(&parent, OsStr::new("regular"))
        .unwrap()
        .read_to_string(&mut content)
        .unwrap();
    assert_eq!(content, "ok");
}
