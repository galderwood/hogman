use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::launchd::{launchd_label, render_launchd_plist, xml_escape_plist_string};
use super::systemd::{escape_systemd_arg, render_systemd_unit, systemd_unit_name};
use super::windows::{format_schtasks_command, windows_task_name};
use super::*;

fn make_temp_dir(label: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("hm-svc-{label}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn create_test_binary(dir: &Path, name: &str, mode: u32) -> PathBuf {
    let bin = dir.join(name);
    std::fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = mode;
    bin
}

#[derive(Default)]
struct MockRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
    responses: Mutex<VecDeque<io::Result<CmdOutput>>>,
    bootout_poll: (Duration, Duration),
}

impl MockRunner {
    fn with_outputs(outputs: Vec<io::Result<CmdOutput>>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            responses: Mutex::new(outputs.into()),
            bootout_poll: (Duration::ZERO, Duration::ZERO),
        }
    }

    fn with_bootout_poll(mut self, max_wait: Duration, interval: Duration) -> Self {
        self.bootout_poll = (max_wait, interval);
        self
    }

    fn ok(stdout: &str) -> io::Result<CmdOutput> {
        Ok(CmdOutput {
            success: true,
            exit_code: Some(0),
            stdout: stdout.to_owned(),
            stderr: String::new(),
        })
    }

    fn err(code: i32, stderr: &str) -> io::Result<CmdOutput> {
        Ok(CmdOutput {
            success: false,
            exit_code: Some(code),
            stdout: String::new(),
            stderr: stderr.to_owned(),
        })
    }

    fn recorded_calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, program: &str, args: &[String]) -> io::Result<CmdOutput> {
        self.calls
            .lock()
            .unwrap()
            .push((program.to_owned(), args.to_vec()));
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Self::ok(""))
    }

    fn bootout_poll_budget(&self) -> (Duration, Duration) {
        self.bootout_poll
    }
}

#[cfg(unix)]
#[test]
fn verify_executable_binary_enforces_4401_permissions_ownership_and_symlinks() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = make_temp_dir("bin-check");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // Valid 0755 & 0700 binaries succeed and return canonical absolute paths.
    let ok_755 = create_test_binary(&bin_dir, "hogman-755", 0o755);
    let canon = verify_executable_binary(&ok_755).expect("0755 user binary must pass");
    assert!(canon.is_absolute());
    let ok_700 = create_test_binary(&bin_dir, "hogman-700", 0o700);
    verify_executable_binary(&ok_700).expect("0700 user binary must pass");

    // 1. Refuse group-writable 0775.
    let bad_775 = create_test_binary(&bin_dir, "hogman-775", 0o775);
    let err_775 = verify_executable_binary(&bad_775).expect_err("must refuse 0775");
    assert!(err_775.to_string().contains("writable"), "{err_775}");

    // 2. Refuse world-writable 0777.
    let bad_777 = create_test_binary(&bin_dir, "hogman-777", 0o777);
    let err_777 = verify_executable_binary(&bad_777).expect_err("must refuse 0777");
    assert!(err_777.to_string().contains("writable"), "{err_777}");

    // 3. Refuse relative path.
    let rel_err =
        verify_executable_binary(Path::new("./hogman")).expect_err("must refuse relative");
    assert!(rel_err.to_string().contains("absolute"), "{rel_err}");

    // 4. Refuse symlink pointing to a group- or world-writable binary.
    let link_to_775 = bin_dir.join("link-775");
    std::os::unix::fs::symlink(&bad_775, &link_to_775).unwrap();
    assert!(
        verify_executable_binary(&link_to_775).is_err(),
        "symlink to 0775 binary MUST be refused"
    );

    let link_to_777 = bin_dir.join("link-777");
    std::os::unix::fs::symlink(&bad_777, &link_to_777).unwrap();
    assert!(
        verify_executable_binary(&link_to_777).is_err(),
        "symlink to 0777 binary MUST be refused"
    );

    // 5. Refuse non-regular file (directory).
    let dir_err = verify_executable_binary(&bin_dir).expect_err("must refuse directory");
    assert!(dir_err.to_string().contains("regular file"), "{dir_err}");

    // 6. Refuse non-executable file (0644).
    let bad_644 = create_test_binary(&bin_dir, "hogman-644", 0o644);
    assert!(verify_executable_binary(&bad_644).is_err());

    // 7. Refuse foreign UID ownership via explicit UID gate.
    let my_uid = crate::peer_uid::current_uid().unwrap();
    let other_uid = if my_uid == 99_999 { 99_998 } else { 99_999 };
    let uid_err = verify_executable_binary_for_uid(&ok_755, other_uid)
        .expect_err("must refuse binary not owned by expected UID or root");
    assert!(uid_err.to_string().contains("owned by UID"), "{uid_err}");

    // 8. Refuse binary inside world-writable directory without sticky bit (0777).
    let ww_dir = tmp.join("world-writable");
    std::fs::create_dir_all(&ww_dir).unwrap();
    std::fs::set_permissions(&ww_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let nested = ww_dir.join("sub");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
    let nested_bin = create_test_binary(&nested, "hogman", 0o755);
    let anc_err = verify_executable_binary(&nested_bin)
        .expect_err("must refuse binary beneath world-writable ancestor without sticky bit");
    assert!(anc_err.to_string().contains("world-writable"), "{anc_err}");

    // 8b. B5: Refuse group-writable 0775 immediate parent directory AND 0775 ancestor directory!
    let gw_parent = tmp.join("gw-parent");
    std::fs::create_dir_all(&gw_parent).unwrap();
    std::fs::set_permissions(&gw_parent, std::fs::Permissions::from_mode(0o775)).unwrap();
    let gw_parent_bin = create_test_binary(&gw_parent, "hogman", 0o755);
    let gw_parent_err = verify_executable_binary(&gw_parent_bin)
        .expect_err("B5: must refuse binary inside group-writable 0775 immediate parent directory");
    assert!(
        gw_parent_err
            .to_string()
            .contains("group- or world-writable"),
        "unexpected error: {gw_parent_err}"
    );

    let gw_anc = tmp.join("gw-ancestor");
    std::fs::create_dir_all(&gw_anc).unwrap();
    std::fs::set_permissions(&gw_anc, std::fs::Permissions::from_mode(0o775)).unwrap();
    let gw_sub = gw_anc.join("safe-sub");
    std::fs::create_dir_all(&gw_sub).unwrap();
    std::fs::set_permissions(&gw_sub, std::fs::Permissions::from_mode(0o700)).unwrap();
    let gw_anc_bin = create_test_binary(&gw_sub, "hogman", 0o755);
    let gw_anc_err = verify_executable_binary(&gw_anc_bin)
        .expect_err("B5: must refuse binary beneath group-writable 0775 ancestor directory");
    assert!(
        gw_anc_err.to_string().contains("group- or world-writable"),
        "unexpected error: {gw_anc_err}"
    );
    let _ = std::fs::set_permissions(&gw_parent, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::set_permissions(&gw_anc, std::fs::Permissions::from_mode(0o700));

    // 9. Refuse control characters in path.
    assert!(verify_executable_binary(Path::new("/tmp/bad\nbin")).is_err());

    // 10. Refuse non-root-owned 1777 sticky ancestor directory (and foreign-UID ancestor dir!).
    if my_uid != 0 {
        let user_sticky = tmp.join("user-sticky");
        std::fs::create_dir_all(&user_sticky).unwrap();
        std::fs::set_permissions(&user_sticky, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let sticky_sub = user_sticky.join("sub");
        std::fs::create_dir_all(&sticky_sub).unwrap();
        std::fs::set_permissions(&sticky_sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sticky_bin = create_test_binary(&sticky_sub, "hogman", 0o755);
        let sticky_err = verify_executable_binary(&sticky_bin)
            .expect_err("must refuse binary beneath non-root-owned 1777 sticky ancestor dir");
        assert!(
            sticky_err.to_string().contains("root-owned sticky"),
            "unexpected error: {sticky_err}"
        );
        let _ = std::fs::set_permissions(&user_sticky, std::fs::Permissions::from_mode(0o700));
    }
    // Policy check: foreign-UID non-parent ancestor directory MUST be refused even with 0755 or 1777;
    // symlink ancestor MUST be refused; root-owned 1777 sticky ancestor is allowed.
    let sample_bin = Path::new("/opt/other/sub/hogman");
    let foreign_err = verify_ancestor_dir_policy(
        sample_bin,
        Path::new("/opt/other"),
        false,
        true,
        false,
        other_uid,
        0o755,
        my_uid,
    )
    .expect_err("must refuse non-parent ancestor owned by foreign UID");
    assert!(
        foreign_err.to_string().contains("ancestor directory")
            && foreign_err.to_string().contains("owned by UID"),
        "unexpected error: {foreign_err}"
    );
    let foreign_sticky_err = verify_ancestor_dir_policy(
        sample_bin,
        Path::new("/opt/other"),
        false,
        true,
        false,
        other_uid,
        0o1777,
        my_uid,
    )
    .expect_err("must refuse 1777 ancestor owned by foreign UID");
    assert!(
        foreign_sticky_err.to_string().contains("owned by UID"),
        "unexpected error: {foreign_sticky_err}"
    );
    assert!(
        verify_ancestor_dir_policy(
            sample_bin,
            Path::new("/opt/sym"),
            false,
            false,
            true,
            0,
            0o755,
            my_uid,
        )
        .is_err(),
        "must refuse symlink ancestor directory"
    );
    verify_ancestor_dir_policy(
        sample_bin,
        Path::new("/tmp"),
        false,
        true,
        false,
        0,
        0o1777,
        my_uid,
    )
    .expect("root-owned 1777 sticky ancestor (/tmp) must be allowed");

    // Cleanup (restore permissions first so remove_dir_all succeeds cleanly).
    let _ = std::fs::set_permissions(&ww_dir, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn launchd_plist_escaping_and_lifecycle_work_in_isolated_tempdir() {
    let tmp = make_temp_dir("launchd");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);
    let hostd_bin = create_test_binary(&bin_dir, "hogman-hostd", 0o755);
    let agents_dir = tmp.join("LaunchAgents");
    let state_dir = tmp.join("state");

    // XML escaping & control char rejection.
    assert_eq!(
        xml_escape_plist_string("test", "a&b<c>d\"e'f").unwrap(),
        "a&amp;b&lt;c&gt;d&quot;e&apos;f"
    );
    assert!(xml_escape_plist_string("test", "bad\nline").is_err());
    assert!(xml_escape_plist_string("test", "bad\rline").is_err());
    assert!(xml_escape_plist_string("test", "bad\0nul").is_err());
    assert!(render_launchd_plist(ServiceKind::Daemon, &["/a\nb".to_owned()]).is_err());
    assert!(
        render_launchd_plist(
            ServiceKind::Hostd,
            &["/usr/local/bin/hogman-hostd".to_owned()]
        )
        .is_err(),
        "Hostd plist rendering MUST fail closed (unified into hogman daemon)"
    );

    let env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: state_dir.clone(),
        service_dir_override: Some(agents_dir.clone()),
        uid: Some(501),
    };

    // Install daemon.
    let runner = MockRunner::with_outputs(vec![
        MockRunner::err(3, "Could not find service"),
        MockRunner::ok(""),
    ]);
    let out = install_service(
        &env,
        &runner,
        &ServiceInstallRequest {
            kind: ServiceKind::Daemon,
            binary_path: hogman_bin.clone(),
        },
    )
    .expect("install launchd daemon");

    let daemon_label = launchd_label(ServiceKind::Daemon);
    let plist_file = agents_dir.join(format!("{daemon_label}.plist"));
    assert!(matches!(
        out,
        ServiceInstallOutcome::Installed {
            kind: ServiceKind::Daemon,
            platform: ServicePlatform::Launchd,
            ref label,
            started: true,
            ..
        } if label == daemon_label
    ));
    let plist_text = std::fs::read_to_string(&plist_file).unwrap();
    assert!(plist_text.contains(&format!("<string>{daemon_label}</string>")));
    assert!(plist_text.contains("<key>RunAtLoad</key>\n    <true/>"));
    assert!(plist_text.contains("<key>KeepAlive</key>\n    <true/>"));
    assert!(plist_text.contains("<string>--state-dir</string>"));
    assert!(plist_text.contains("<string>daemon</string>"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&plist_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "launchd plist must be 0600");
    }
    let calls = runner.recorded_calls();
    assert_eq!(calls[1].0, "/bin/launchctl");
    assert_eq!(calls[1].1[0], "bootstrap");
    assert_eq!(calls[1].1[1], "gui/501");

    // Status parses running PID.
    let status_runner = MockRunner::with_outputs(vec![MockRunner::ok(
        "gui/501/network.hogman.daemon = {\n  state = running\n  pid = 4242\n}\n",
    )]);
    let st = service_status(&env, &status_runner, ServiceKind::Daemon).unwrap();
    assert!(st.installed);
    assert!(st.running);
    assert!(st.enabled);
    assert_eq!(st.pid, Some(4242));

    // Installing, starting, or restarting retired ServiceKind::Hostd fails closed with the
    // unified daemon migration error.
    let hostd_install_err = install_service(
        &env,
        &MockRunner::default(),
        &ServiceInstallRequest {
            kind: ServiceKind::Hostd,
            binary_path: hostd_bin,
        },
    )
    .expect_err("install_service(Hostd) must be refused");
    assert!(
        hostd_install_err
            .to_string()
            .contains("unified into `hogman daemon`"),
        "{hostd_install_err}"
    );
    assert!(
        start_service(&env, &MockRunner::default(), ServiceKind::Hostd)
            .unwrap_err()
            .to_string()
            .contains("unified into `hogman daemon`")
    );
    assert!(
        restart_service(&env, &MockRunner::default(), ServiceKind::Hostd)
            .unwrap_err()
            .to_string()
            .contains("unified into `hogman daemon`")
    );

    // Refuse overwriting a symlink at plist target.
    #[cfg(unix)]
    {
        let decoy = tmp.join("decoy.txt");
        std::fs::write(&decoy, b"keep").unwrap();
        std::fs::remove_file(&plist_file).unwrap();
        std::os::unix::fs::symlink(&decoy, &plist_file).unwrap();
        let sym_err = install_service(
            &env,
            &MockRunner::default(),
            &ServiceInstallRequest {
                kind: ServiceKind::Daemon,
                binary_path: hogman_bin.clone(),
            },
        )
        .expect_err("must refuse overwriting symlink plist");
        assert!(sym_err.to_string().contains("symlink"), "{sym_err}");
        assert_eq!(std::fs::read(&decoy).unwrap(), b"keep");
        std::fs::remove_file(&plist_file).unwrap();
    }

    // Legacy hostd plist can still be inspected, stopped, and uninstalled cleanly.
    let legacy_hostd_plist = agents_dir.join(format!("{}.plist", launchd_label(ServiceKind::Hostd)));
    std::fs::write(&legacy_hostd_plist, b"<plist/>").unwrap();
    let un_runner = MockRunner::with_outputs(vec![MockRunner::ok("")]);
    let un = uninstall_service(&env, &un_runner, ServiceKind::Hostd).unwrap();
    assert!(un.removed);
    assert!(!legacy_hostd_plist.exists());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn systemd_unit_rendering_lifecycle_and_quiet_skip_without_user_bus() {
    let tmp = make_temp_dir("systemd");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);
    let hostd_bin = create_test_binary(&bin_dir, "hogman-hostd", 0o755);
    let unit_dir = tmp.join("systemd-user");
    let state_dir = tmp.join("state");

    // Escaping tests.
    assert_eq!(
        escape_systemd_arg("a", "/usr/local/bin/hogman").unwrap(),
        "/usr/local/bin/hogman"
    );
    assert_eq!(
        escape_systemd_arg("a", "/opt/my app/100%/hog\"man").unwrap(),
        "\"/opt/my app/100%%/hog\\\"man\""
    );
    assert_eq!(
        escape_systemd_arg("a", "/opt/$HOME/bin/${USER}/hogman").unwrap(),
        "\"/opt/$$HOME/bin/$${USER}/hogman\""
    );
    assert!(escape_systemd_arg("a", "bad\narg").is_err());
    assert!(escape_systemd_arg("a", "bad\rarg").is_err());
    assert!(escape_systemd_arg("a", "bad\0arg").is_err());

    let unit_preview = render_systemd_unit(
        ServiceKind::Daemon,
        &["/usr/local/bin/hogman".to_owned(), "daemon".to_owned()],
    )
    .unwrap();
    assert!(unit_preview.contains("UMask=0077"));
    assert!(unit_preview.contains("NoNewPrivileges=yes"));
    assert!(unit_preview.contains("PrivateTmp=yes"));
    assert!(unit_preview.contains("Restart=on-failure"));
    assert!(unit_preview.contains("RestartSec=5"));

    // 1. Quiet skip when systemd --user is unavailable (e.g. minimal container/CI).
    let env_headless = ServiceEnv {
        platform: ServicePlatform::Systemd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: state_dir.clone(),
        service_dir_override: Some(unit_dir.clone()),
        uid: Some(1000),
    };
    let no_systemd = MockRunner::with_outputs(vec![MockRunner::err(
        1,
        "Failed to connect to bus: No medium found",
    )]);
    let skip_out = install_service(
        &env_headless,
        &no_systemd,
        &ServiceInstallRequest {
            kind: ServiceKind::Daemon,
            binary_path: hogman_bin.clone(),
        },
    )
    .expect("quiet skip must return Ok(Skipped)");
    match skip_out {
        ServiceInstallOutcome::Skipped { hint, .. } => {
            assert_eq!(
                hint,
                format!(
                    "systemd --user is not available here; run '{}' in the foreground when needed.",
                    ServiceKind::Daemon.foreground_command()
                )
            );
        }
        other => panic!("expected Skipped, got {other:?}"),
    }
    assert!(
        !unit_dir
            .join(systemd_unit_name(ServiceKind::Daemon))
            .exists(),
        "skipped install must not leave unit files behind"
    );

    // 2. Full daemon install + legacy hostd refusal/status/uninstall when user systemd bus is active.
    let env_active = ServiceEnv {
        xdg_runtime_dir: Some(tmp.join("run")),
        ..env_headless
    };
    assert!(
        install_service(
            &env_active,
            &MockRunner::default(),
            &ServiceInstallRequest {
                kind: ServiceKind::Hostd,
                binary_path: hostd_bin,
            },
        )
        .unwrap_err()
        .to_string()
        .contains("unified into `hogman daemon`")
    );
    assert!(
        render_systemd_unit(
            ServiceKind::Hostd,
            &["/usr/local/bin/hogman-hostd".to_owned()]
        )
        .is_err()
    );

    // Install daemon unit and verify `--state-dir` is always baked into ExecStart!
    let daemon_runner = MockRunner::with_outputs(vec![
        MockRunner::ok("PATH=/usr/bin"),
        MockRunner::ok(""),
        MockRunner::ok(""),
    ]);
    let inst = install_service(
        &env_active,
        &daemon_runner,
        &ServiceInstallRequest {
            kind: ServiceKind::Daemon,
            binary_path: hogman_bin.clone(),
        },
    )
    .expect("install systemd daemon");
    let expected_wants = systemd::wants_symlink_path(&env_active, ServiceKind::Daemon).unwrap();
    assert!(matches!(
        inst,
        ServiceInstallOutcome::Installed {
            started: true,
            wants_symlink_path: Some(ref w),
            ..
        } if w == &expected_wants.display().to_string()
    ));
    let daemon_unit_path = unit_dir.join(systemd_unit_name(ServiceKind::Daemon));
    let daemon_unit_text = std::fs::read_to_string(&daemon_unit_path).unwrap();
    assert!(daemon_unit_text.contains("--state-dir"));
    assert!(daemon_unit_text.contains("daemon"));
    assert!(daemon_unit_text.contains("UMask=0077"));
    assert!(!daemon_unit_text.contains("ConditionPathExists="));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&daemon_unit_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "systemd unit must be 0644");
    }

    // Legacy hostd unit can still be inspected and uninstalled cleanly.
    let hostd_unit_path = unit_dir.join(systemd_unit_name(ServiceKind::Hostd));
    std::fs::write(&hostd_unit_path, b"[Unit]\nDescription=Legacy\n").unwrap();
    let status_runner = MockRunner::with_outputs(vec![
        MockRunner::ok("PATH=/usr/bin"),
        MockRunner::ok("active\nenabled\n7777\n"),
    ]);
    let st = service_status(&env_active, &status_runner, ServiceKind::Hostd).unwrap();
    assert!(st.installed && st.running && st.enabled);
    assert_eq!(st.pid, Some(7777));

    let un_runner = MockRunner::with_outputs(vec![
        MockRunner::ok("PATH=/usr/bin"),
        MockRunner::ok(""),
        MockRunner::ok(""),
    ]);
    let un = uninstall_service(&env_active, &un_runner, ServiceKind::Hostd).unwrap();
    assert!(un.removed);
    assert!(!hostd_unit_path.exists());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn windows_schtasks_uses_direct_argv_without_cmd_or_elevation() {
    let tmp = make_temp_dir("windows");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);

    #[cfg(not(feature = "dev-client"))]
    {
        assert_eq!(windows_task_name(ServiceKind::Daemon), r"\HogmanDaemon");
        assert_eq!(windows_task_name(ServiceKind::Hostd), r"\HogmanHostd");
    }
    #[cfg(feature = "dev-client")]
    {
        assert_eq!(windows_task_name(ServiceKind::Daemon), r"\HogmanDevDaemon");
        assert_eq!(windows_task_name(ServiceKind::Hostd), r"\HogmanDevHostd");
    }
    assert_eq!(
        format_schtasks_command(&[
            r"C:\Program Files\hogman\hogman.exe".to_owned(),
            "--state-dir".to_owned(),
            r"C:\ProgramData\hogman\state\".to_owned(),
            "daemon".to_owned(),
        ])
        .unwrap(),
        r#""C:\Program Files\hogman\hogman.exe" --state-dir "C:\ProgramData\hogman\state\\" daemon"#
    );
    assert_eq!(
        format_schtasks_command(&[
            r"C:\hogman\hogman.exe".to_owned(),
            r"C:\trailing\\".to_owned(),
        ])
        .unwrap(),
        r#""C:\hogman\hogman.exe" "C:\trailing\\\\""#
    );
    assert!(format_schtasks_command(&["C:\\bad\"quote\\hogman.exe".to_owned()]).is_err());
    assert!(format_schtasks_command(&["C:\\bad\nline\\hogman.exe".to_owned()]).is_err());

    let env = ServiceEnv {
        platform: ServicePlatform::Windows,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: tmp.join("state"),
        service_dir_override: None,
        uid: None,
    };

    let runner = MockRunner::with_outputs(vec![MockRunner::ok(""), MockRunner::ok("")]);
    let inst = install_service(
        &env,
        &runner,
        &ServiceInstallRequest {
            kind: ServiceKind::Daemon,
            binary_path: hogman_bin,
        },
    )
    .expect("install windows scheduled task");
    assert!(matches!(
        inst,
        ServiceInstallOutcome::Installed { started: true, .. }
    ));

    let calls = runner.recorded_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "schtasks.exe");
    assert!(
        !calls[0]
            .1
            .iter()
            .any(|a| a.eq_ignore_ascii_case("cmd") || a == "/c")
    );
    assert!(!calls[0].1.iter().any(|a| a.eq_ignore_ascii_case("HIGHEST")));
    let daemon_task = windows_task_name(ServiceKind::Daemon);
    assert!(calls[0].1.contains(&"ONLOGON".to_owned()));
    assert!(calls[0].1.contains(&daemon_task.to_owned()));
    let tr_idx = calls[0]
        .1
        .iter()
        .position(|a| a == "/TR")
        .expect("/TR present");
    assert!(
        calls[0].1[tr_idx + 1].contains("--state-dir"),
        "Windows /TR must always bake --state-dir: {}",
        calls[0].1[tr_idx + 1]
    );
    assert_eq!(calls[1].0, "schtasks.exe");
    assert_eq!(calls[1].1, vec!["/Run", "/TN", daemon_task]);

    let status_runner = MockRunner::with_outputs(vec![MockRunner::ok(&format!(
        "TaskName: {daemon_task}\nStatus: Running\n"
    ))]);
    let st = service_status(&env, &status_runner, ServiceKind::Daemon).unwrap();
    assert!(st.installed && st.running && st.enabled);

    let un_runner = MockRunner::with_outputs(vec![MockRunner::ok(""), MockRunner::ok("")]);
    let un = uninstall_service(&env, &un_runner, ServiceKind::Daemon).unwrap();
    assert!(un.removed);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn b6_systemd_uninstall_unlinks_wants_symlink_and_warns_when_systemctl_fails_or_bus_unreachable() {
    let tmp = make_temp_dir("b6-systemd-uninstall");
    let unit_dir = tmp.join("systemd-user");
    let wants_dir = unit_dir.join("default.target.wants");
    std::fs::create_dir_all(&wants_dir).unwrap();

    let env_bus_down = ServiceEnv {
        platform: ServicePlatform::Systemd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: tmp.join("state"),
        service_dir_override: Some(unit_dir.clone()),
        uid: Some(1000),
    };

    // Case 1: User systemd bus unreachable -> uninstall STILL unlinks wants symlink & unit file,
    // and surfaces an explicit warning rather than claiming "disabled and removed".
    let daemon_unit = unit_dir.join(systemd_unit_name(ServiceKind::Daemon));
    let daemon_wants = wants_dir.join(systemd_unit_name(ServiceKind::Daemon));
    std::fs::write(&daemon_unit, b"[Unit]\nDescription=test\n").unwrap();
    std::os::unix::fs::symlink(&daemon_unit, &daemon_wants).unwrap();

    let down_runner = MockRunner::with_outputs(vec![MockRunner::err(
        1,
        "Failed to connect to bus: No medium found",
    )]);
    let out_down = uninstall_service(&env_bus_down, &down_runner, ServiceKind::Daemon)
        .expect("uninstall succeeds while surfacing warning");
    assert!(out_down.removed);
    assert!(!daemon_unit.exists(), "unit file must be removed");
    assert!(
        std::fs::symlink_metadata(&daemon_wants).is_err(),
        "default.target.wants symlink MUST be unlinked even when systemd bus is unreachable"
    );
    assert!(
        !out_down.warnings.is_empty(),
        "must record warning when systemd bus is unreachable"
    );
    assert!(
        !out_down.detail.starts_with("disabled and removed"),
        "must NEVER claim 'disabled and removed' when bus is unreachable: {}",
        out_down.detail
    );

    // Case 2: Systemd bus reachable, but `systemctl --user disable --now` fails -> still unlinks
    // wants symlink & unit file and surfaces an explicit warning!
    let hostd_unit = unit_dir.join(systemd_unit_name(ServiceKind::Hostd));
    let hostd_wants = wants_dir.join(systemd_unit_name(ServiceKind::Hostd));
    std::fs::write(&hostd_unit, b"[Unit]\nDescription=test\n").unwrap();
    std::os::unix::fs::symlink(&hostd_unit, &hostd_wants).unwrap();

    let env_bus_up = ServiceEnv {
        xdg_runtime_dir: Some(tmp.join("run")),
        ..env_bus_down
    };
    let fail_disable_runner = MockRunner::with_outputs(vec![
        MockRunner::ok("PATH=/usr/bin"),              // show-environment
        MockRunner::err(1, "Unit failed to disable"), // disable --now fails!
        MockRunner::ok(""),                           // daemon-reload
    ]);
    let out_fail = uninstall_service(&env_bus_up, &fail_disable_runner, ServiceKind::Hostd)
        .expect("uninstall succeeds while surfacing disable warning");
    assert!(out_fail.removed);
    assert!(!hostd_unit.exists());
    assert!(std::fs::symlink_metadata(&hostd_wants).is_err());
    assert!(
        out_fail
            .warnings
            .iter()
            .any(|w| w.contains("disable --now")),
        "expected disable warning, got {:?}",
        out_fail.warnings
    );
    assert!(
        !out_fail.detail.starts_with("disabled and removed"),
        "must NEVER claim 'disabled and removed' when disable failed: {}",
        out_fail.detail
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn c2_windows_sddl_security_verifier_and_tr_escaping_and_verbatim_prefix() {
    let me = "S-1-5-21-1000-2000-3000-1001";
    let foreign = "S-1-5-21-1000-2000-3000-1002";

    // 1. Safe owner (current user, SYSTEM, Administrators, TrustedInstaller) + read-only Users/Everyone passes!
    let safe_user =
        format!("O:{me}G:DUD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;{me})(A;ID;0x1200a9;;;BU)");
    verify_windows_sddl_security(&safe_user, me, false).expect("safe user-owned binary must pass");

    let safe_program_files = format!(
        "O:{WINDOWS_TRUSTED_INSTALLER_SID}G:SYD:PAI(A;OICI;FA;;;{WINDOWS_TRUSTED_INSTALLER_SID})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)(A;OICI;GRGX;;;WD)(A;OICIIO;GA;;;CO)"
    );
    verify_windows_sddl_security(&safe_program_files, me, false)
        .expect("standard Program Files TrustedInstaller + Users RX SDDL must pass");

    let safe_admin = "O:BAG:SYD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;AU)";
    verify_windows_sddl_security(safe_admin, me, false)
        .expect("Admin-owned with AU file-read only must pass");

    // 2. Untrusted/foreign owner SID rejected!
    let foreign_owner = format!("O:{foreign}G:DUD:P(A;;FA;;;SY)(A;;FA;;;BA)");
    assert!(
        verify_windows_sddl_security(&foreign_owner, me, false).is_err(),
        "foreign owner SID must be rejected"
    );

    // 3. Missing owner rejected when allow_missing_owner=false, allowed when true.
    let no_owner = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    assert!(verify_windows_sddl_security(no_owner, me, false).is_err());
    verify_windows_sddl_security(no_owner, me, true).expect("allow_missing_owner=true passes");

    // 4. Missing / empty / NO_DACL rejected!
    assert!(verify_windows_sddl_security(&format!("O:{me}G:DU"), me, false).is_err());
    assert!(verify_windows_sddl_security(&format!("O:{me}D:P"), me, false).is_err());
    assert!(verify_windows_sddl_security(&format!("O:{me}D:NO_DACL"), me, false).is_err());

    // 5. Everyone (WD / S-1-1-0) with GW / FA / 0x00040000 (WRITE_DAC) rejected!
    for bad_right in ["GW", "FA", "0x00040000", "0x10000000", "0x40000000"] {
        let sddl = format!("O:{me}D:P(A;;FA;;;{me})(A;;{bad_right};;;WD)");
        assert!(
            verify_windows_sddl_security(&sddl, me, false).is_err(),
            "Everyone with {bad_right} must be rejected"
        );
    }
    let wd_sid = format!("O:{me}D:P(A;;FA;;;{me})(A;;0x00080000;;;S-1-1-0)");
    assert!(verify_windows_sddl_security(&wd_sid, me, false).is_err());

    // 6. Users (BU / S-1-5-32-545) with FW / WD / WO / SD / CC / DC / LC / RP / LCRC / RPRC / WP / SW / hex write bits rejected!
    for bad_right in [
        "FW",
        "WD",
        "WO",
        "SD",
        "CC",
        "DC",
        "LC",
        "RP",
        "LCRC",
        "RPRC",
        "DT",
        "CR",
        "WP",
        "SW",
        "0x00000002",
        "0x00000004",
        "0x00000010",
        "0x00000040",
        "0x00000100",
        "0x00010000",
    ] {
        let sddl = format!("O:{me}D:P(A;;FA;;;{me})(A;;{bad_right};;;BU)");
        assert!(
            verify_windows_sddl_security(&sddl, me, false).is_err(),
            "Users (BU) with {bad_right} must be rejected"
        );
    }

    // 6b. Callback object allow ACE (`ZA`) MUST be enforced as an Allow ACE!
    let za_write = format!("O:{me}D:P(A;;FA;;;{me})(ZA;;FW;;;BU)");
    assert!(
        verify_windows_sddl_security(&za_write, me, false).is_err(),
        "ZA callback object allow ACE with write rights MUST be rejected"
    );
    let za_lcrc = format!("O:{me}D:P(A;;FA;;;{me})(ZA;;LCRC;;;WD)");
    assert!(
        verify_windows_sddl_security(&za_lcrc, me, false).is_err(),
        "ZA callback object allow ACE with LCRC MUST be rejected"
    );
    let za_ro = format!("O:{me}D:P(A;;FA;;;{me})(ZA;;FRFX;;;BU)");
    verify_windows_sddl_security(&za_ro, me, false)
        .expect("ZA callback object allow ACE with read/execute only passes");

    // 6c. Creator Owner (`CO`) `IO` flag MUST be parsed in exact 2-char chunks (no substring false-positive)!
    let co_fake_io = format!("O:{me}D:P(A;;FA;;;{me})(A;XIOY;GA;;;CO)");
    assert!(
        verify_windows_sddl_security(&co_fake_io, me, false).is_err(),
        "CO ACE with 'IO' straddling 2-char flag boundary ('XIOY') MUST be rejected"
    );
    let co_no_io = format!("O:{me}D:P(A;;FA;;;{me})(A;OICI;GA;;;CO)");
    assert!(
        verify_windows_sddl_security(&co_no_io, me, false).is_err(),
        "CO ACE without IO flag MUST be rejected"
    );

    // 7. Authenticated Users (AU / S-1-5-11) with GA / modify rejected!
    for bad_sddl in [
        format!("O:{me}D:P(A;;FA;;;{me})(A;;GA;;;AU)"),
        format!("O:{me}D:P(A;;FA;;;{me})(OA;;0x001301bf;;;S-1-5-11)"),
    ] {
        assert!(
            verify_windows_sddl_security(&bad_sddl, me, false).is_err(),
            "Authenticated Users write/GA ACE must be rejected: {bad_sddl}"
        );
    }

    // 8. Foreign user SID granted write access rejected!
    let foreign_write = format!("O:{me}D:P(A;;FA;;;{me})(A;;FW;;;{foreign})");
    assert!(verify_windows_sddl_security(&foreign_write, me, false).is_err());

    // 9. Windows verbatim `\\?\` prefix stripping AND `%` rejection in `/TR`!
    assert_eq!(
        strip_windows_verbatim_prefix_str(r"\\?\C:\Program Files\hogman\hogman.exe"),
        r"C:\Program Files\hogman\hogman.exe"
    );
    assert_eq!(
        strip_windows_verbatim_prefix_str(r"\\?\UNC\filesrv\share\hogman.exe"),
        r"\\filesrv\share\hogman.exe"
    );
    assert_eq!(
        strip_windows_verbatim_prefix_str("/usr/local/bin/hogman"),
        "/usr/local/bin/hogman"
    );
    assert_eq!(
        format_schtasks_command(&[
            r"\\?\C:\Program Files\hogman\hogman.exe".to_owned(),
            "--state-dir".to_owned(),
            r"\\?\C:\ProgramData\hogman\state".to_owned(),
            "daemon".to_owned(),
        ])
        .unwrap(),
        r#""C:\Program Files\hogman\hogman.exe" --state-dir "C:\ProgramData\hogman\state" daemon"#
    );
    assert!(
        format_schtasks_command(&[r"C:\ProgramData\%USERNAME%\hogman.exe".to_owned()]).is_err(),
        "Windows /TR MUST reject '%' to prevent Task Scheduler %VAR% expansion"
    );
    assert!(
        format_schtasks_command(&[
            r"C:\hogman\hogman.exe".to_owned(),
            "--state-dir".to_owned(),
            r"C:\ProgramData\100%\state".to_owned(),
        ])
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn system_command_runner_enforces_timeout_and_kills_hung_child() {
    use std::time::{Duration, Instant};

    // Fast command succeeds and captures stdout cleanly.
    let fast_runner = SystemCommandRunner::with_timeout(Duration::from_secs(5));
    let ok = fast_runner
        .run("/bin/echo", &["hello-timeout-check".to_owned()])
        .expect("/bin/echo must succeed");
    assert!(ok.success);
    assert_eq!(ok.exit_code, Some(0));
    assert_eq!(ok.stdout.trim(), "hello-timeout-check");

    // Hung subprocess (`/bin/sleep 10`) must be killed & reaped promptly at the configured timeout.
    let short_runner = SystemCommandRunner::with_timeout(Duration::from_millis(150));
    let started = Instant::now();
    let err = short_runner
        .run("/bin/sleep", &["10".to_owned()])
        .expect_err("/bin/sleep 10 must time out");
    let elapsed = started.elapsed();

    assert_eq!(
        err.kind(),
        io::ErrorKind::TimedOut,
        "expected io::ErrorKind::TimedOut, got {err:?}"
    );
    assert!(
        err.to_string().contains("timed out"),
        "timeout error must mention 'timed out': {err}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "SystemCommandRunner must kill and reap hung child promptly (took {elapsed:?})"
    );
}

#[test]
fn drain_pipe_fails_closed_on_overflow_and_bounded_pipe_wait_times_out() {
    use std::time::{Duration, Instant};

    // Exact limit succeeds without overflow.
    let exact = vec![b'a'; 64];
    let ok = drain_pipe_with_limit(io::Cursor::new(exact.clone()), 64);
    assert!(!ok.overflowed);
    assert_eq!(ok.total_bytes, 64);
    assert_eq!(ok.bytes, exact);

    // Exceeding limit by 1 byte drains the entire stream and flags overflow (D-56: never silently
    // return truncated output).
    let oversize = vec![b'b'; 129];
    let over = drain_pipe_with_limit(io::Cursor::new(oversize), 128);
    assert!(over.overflowed);
    assert_eq!(over.total_bytes, 129);
    assert!(over.bytes.is_empty());

    // Bounded pipe wait times out cleanly if a grandchild keeps an output pipe open after child exit.
    let (_tx, rx) = std::sync::mpsc::sync_channel::<PipeDrainResult>(1);
    let started = Instant::now();
    let timeout = Duration::from_millis(80);
    let err = recv_pipe_bounded(
        Some(rx),
        Instant::now() + timeout,
        "launchctl",
        "stdout",
        timeout,
    )
    .expect_err("open pipe past deadline must return TimedOut");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(err.to_string().contains("stdout pipe remained open"));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[cfg(unix)]
#[test]
fn system_command_runner_errors_instead_of_truncating_output_over_1mib() {
    use std::time::Duration;

    // Emit 17 * 64 KiB = 1,114,112 bytes (> 1 MiB) via POSIX `dd` without spawning a shell.
    let runner = SystemCommandRunner::with_timeout(Duration::from_secs(10));
    let err = runner
        .run(
            "dd",
            &[
                "if=/dev/zero".to_owned(),
                "bs=65536".to_owned(),
                "count=17".to_owned(),
            ],
        )
        .expect_err("output > 1 MiB must return D-56 error instead of silently truncating");
    assert_eq!(
        err.kind(),
        io::ErrorKind::InvalidData,
        "expected io::ErrorKind::InvalidData on oversized output, got {err:?}"
    );
    assert!(
        err.to_string().contains("exceeded") && err.to_string().contains("byte limit"),
        "error must explain the output byte limit: {err}"
    );
}

#[test]
fn systemd_status_propagates_timeout_instead_of_reporting_unavailable() {
    let tmp = make_temp_dir("systemd-timeout");
    let unit_dir = tmp.join("systemd-user");
    std::fs::create_dir_all(&unit_dir).unwrap();
    std::fs::write(
        unit_dir.join(systemd_unit_name(ServiceKind::Daemon)),
        b"[Unit]\nDescription=test\n",
    )
    .unwrap();

    let env = ServiceEnv {
        platform: ServicePlatform::Systemd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: Some(tmp.join("run")),
        state_dir: tmp.join("state"),
        service_dir_override: Some(unit_dir),
        uid: Some(1000),
    };
    let timeout_runner = MockRunner::with_outputs(vec![Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "command `/usr/bin/systemctl` timed out after 30s",
    ))]);

    let err = service_status(&env, &timeout_runner, ServiceKind::Daemon)
        .expect_err("systemctl timeout must return Err rather than silent Unavailable");
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout error, got: {err}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn g9_retire_legacy_user_hostd_and_unified_cutover_starts_daemon_and_prints_removed_paths() {
    let tmp = make_temp_dir("g9-cutover");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);

    // 1. macOS LaunchAgent mac-mini cutover: ONLY legacy hostd was running, daemon was not installed.
    let agents_dir = tmp.join("LaunchAgents");
    std::fs::create_dir_all(&agents_dir).unwrap();
    let legacy_plist = agents_dir.join(format!("{}.plist", launchd_label(ServiceKind::Hostd)));
    std::fs::write(&legacy_plist, b"<plist>legacy-hostd</plist>").unwrap();
    let unrelated_sys_unit = tmp.join("hogman-v2-ops-hostd.service");
    std::fs::write(&unrelated_sys_unit, b"[Unit]\nDescription=system-ops\n").unwrap();

    let launchd_env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: tmp.join("state"),
        service_dir_override: Some(agents_dir.clone()),
        uid: Some(501),
    };
    let launchd_runner = MockRunner::with_outputs(vec![
        // status(Daemon) -> not loaded
        MockRunner::err(113, "Could not find service"),
        // status(Hostd) -> running!
        MockRunner::ok("state = running\npid = 7777\n"),
        // uninstall(Hostd) -> bootout
        MockRunner::ok(""),
        // B1 post-uninstall status(Hostd) -> confirmed stopped
        MockRunner::err(113, "Could not find service"),
        // install(Daemon) -> bootout old + bootstrap new
        MockRunner::err(3, "Could not find service"),
        MockRunner::ok(""),
    ]);

    let outcome = install_unified_daemon_service(&launchd_env, &launchd_runner, hogman_bin.clone())
        .expect("unified macOS cutover must succeed");
    assert!(outcome.retirement.hostd_was_installed);
    assert!(outcome.retirement.hostd_was_running);
    assert!(!outcome.retirement.daemon_was_running);
    assert!(outcome.retirement.retired);
    assert_eq!(
        outcome.retirement.removed_paths,
        vec![legacy_plist.display().to_string()],
        "must report exact removed legacy per-user plist path"
    );
    assert!(!legacy_plist.exists(), "legacy hostd plist must be removed");
    assert!(
        agents_dir
            .join(format!("{}.plist", launchd_label(ServiceKind::Daemon)))
            .is_file(),
        "daemon plist must be installed"
    );
    assert!(
        unrelated_sys_unit.is_file(),
        "system unit files outside per-user dir must NEVER be touched"
    );
    assert!(matches!(
        outcome.install,
        ServiceInstallOutcome::Installed {
            kind: ServiceKind::Daemon,
            started: true,
            ..
        }
    ));

    // 2. Linux systemd --user cutover: removes unit + wants symlink, never touches system units.
    let systemd_dir = tmp.join("systemd-user");
    let wants_dir = systemd_dir.join("default.target.wants");
    std::fs::create_dir_all(&wants_dir).unwrap();
    let legacy_unit = systemd_dir.join(systemd_unit_name(ServiceKind::Hostd));
    std::fs::write(&legacy_unit, b"[Unit]\nDescription=legacy\n").unwrap();
    #[cfg(unix)]
    {
        let wants_link = wants_dir.join(systemd_unit_name(ServiceKind::Hostd));
        std::os::unix::fs::symlink(&legacy_unit, &wants_link).unwrap();
    }
    let systemd_env = ServiceEnv {
        platform: ServicePlatform::Systemd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: Some(tmp.join("run")),
        state_dir: tmp.join("state"),
        service_dir_override: Some(systemd_dir.clone()),
        uid: Some(1000),
    };
    let systemd_runner = MockRunner::with_outputs(vec![
        // status(Daemon): show-environment -> ok (not installed, returns early)
        MockRunner::ok(""),
        // status(Hostd): show-environment -> ok, show -> active
        MockRunner::ok(""),
        MockRunner::ok("active\nenabled\n8888\n"),
        // uninstall(Hostd): show-environment -> ok, disable --now -> ok, daemon-reload -> ok
        MockRunner::ok(""),
        MockRunner::ok(""),
        MockRunner::ok(""),
        // B1 post-uninstall verify_stopped(Hostd): show-environment -> ok, show -> inactive
        MockRunner::ok(""),
        MockRunner::ok("inactive\n\n0\n"),
    ]);
    let linux_ret =
        retire_legacy_user_hostd(&systemd_env, &systemd_runner).expect("linux retirement");
    assert!(linux_ret.hostd_was_running);
    assert!(!linux_ret.daemon_was_running);
    assert!(linux_ret.retired);
    assert!(!legacy_unit.exists());
    assert!(
        linux_ret
            .removed_paths
            .iter()
            .any(|p| p.ends_with(systemd_unit_name(ServiceKind::Hostd)))
    );
    assert!(unrelated_sys_unit.is_file());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn g9_migrate_and_finalize_legacy_hostd_state_is_rollback_safe() {
    use crate::state::{ClientStore, PenClientRecord};
    use hogman_dag::{Ed25519SecretKey, EntryHash};
    use url::Url;

    let tmp = make_temp_dir("g9-state-migrate");
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();

    let gid = GroupId::generate().unwrap();
    let pk = Ed25519SecretKey::generate().unwrap().public_key();
    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    store
        .upsert_pen(PenClientRecord::new_active(
            gid,
            EntryHash([0x33; 32]),
            "cutoverpen".to_owned(),
            "pens.example".to_owned(),
            pk,
            pk,
            pk,
            1,
            1,
            1,
            1,
            EntryHash([0x33; 32]),
            Url::parse("https://registry.example").unwrap(),
            Vec::new(),
            None,
        ))
        .unwrap();

    let hostd_json = state_dir.join("hostd.json");
    let hostd_key = state_dir.join("hostd.key");
    let legacy_acme = state_dir.join("acme");
    std::fs::create_dir_all(legacy_acme.join("certs")).unwrap();
    std::fs::write(legacy_acme.join("certs").join("cached.pem"), b"cert-data").unwrap();
    std::fs::write(
        &hostd_json,
        serde_json::json!({ "group_id": gid.to_hex() }).to_string(),
    )
    .unwrap();
    std::fs::write(
        &hostd_key,
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    )
    .unwrap();

    // Phase 1: moves <state_dir>/acme -> pens/<gid>/acme, leaves hostd.key & hostd.json intact!
    let mig = migrate_legacy_hostd_state(&state_dir).expect("migrate legacy state");
    assert_eq!(mig.legacy_group_id, Some(gid));
    assert_eq!(mig.moved_acme_from.as_deref(), Some(legacy_acme.as_path()));
    let target_acme = state_dir.join("pens").join(gid.to_hex()).join("acme");
    assert_eq!(mig.moved_acme_to.as_deref(), Some(target_acme.as_path()));
    assert!(!legacy_acme.exists());
    assert_eq!(
        std::fs::read(target_acme.join("certs").join("cached.pem")).unwrap(),
        b"cert-data"
    );
    assert!(hostd_key.is_file(), "Phase 1 must NOT delete hostd.key yet");
    assert!(
        hostd_json.is_file(),
        "Phase 1 must NOT delete hostd.json yet"
    );

    // Phase 2 rollback safety: while pen is in store but NOT in active_hosted_or_running_pens,
    // hostd.key and hostd.json MUST remain untouched!
    let empty_active = HashSet::new();
    let deferred =
        finalize_legacy_hostd_cleanup(&state_dir, &empty_active).expect("deferred cleanup");
    assert!(deferred.is_empty());
    assert!(hostd_key.is_file());
    assert!(hostd_json.is_file());

    // Once daemon confirms the pen endpoint is active, hostd.key (zeroized) and hostd.json are removed!
    let mut active = HashSet::new();
    active.insert(gid);
    let removed = finalize_legacy_hostd_cleanup(&state_dir, &active).expect("finalize cleanup");
    assert_eq!(removed.len(), 2);
    assert!(!hostd_key.exists());
    assert!(!hostd_json.exists());

    // Symlink safety: never follow symlinked hostd.key or hostd.json!
    #[cfg(unix)]
    {
        let precious = tmp.join("precious.txt");
        std::fs::write(&precious, b"do-not-wipe").unwrap();
        std::fs::write(
            &hostd_json,
            serde_json::json!({ "group_id": gid.to_hex() }).to_string(),
        )
        .unwrap();
        std::os::unix::fs::symlink(&precious, &hostd_key).unwrap();
        assert!(
            finalize_legacy_hostd_cleanup(&state_dir, &active).is_err(),
            "must fail closed on symlinked hostd.key"
        );
        assert_eq!(
            std::fs::read(&precious).unwrap(),
            b"do-not-wipe",
            "symlink target must never be wiped"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn b1_retire_legacy_user_hostd_fails_closed_when_still_running_after_uninstall() {
    let tmp = make_temp_dir("b1-retire-still-running");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);

    // 1. macOS launchd: bootout fails (and fallback bootout fails), post-uninstall `launchctl
    //    print` still reports `running (pid 7777)` -> retire_legacy_user_hostd AND
    //    install_unified_daemon_service MUST fail closed WITHOUT installing/starting daemon!
    let agents_dir = tmp.join("LaunchAgents");
    std::fs::create_dir_all(&agents_dir).unwrap();
    let legacy_plist = agents_dir.join(format!("{}.plist", launchd_label(ServiceKind::Hostd)));
    std::fs::write(&legacy_plist, b"<plist>legacy-hostd</plist>").unwrap();
    let launchd_env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: tmp.join("state"),
        service_dir_override: Some(agents_dir.clone()),
        uid: Some(501),
    };
    let launchd_runner = MockRunner::with_outputs(vec![
        // status(Daemon) -> not loaded
        MockRunner::err(113, "Could not find service"),
        // status(Hostd) -> running
        MockRunner::ok("state = running\npid = 7777\n"),
        // uninstall(Hostd) -> bootout fails, fallback bootout fails
        MockRunner::err(5, "Boot-out failed: 5: Input/output error"),
        MockRunner::err(5, "Boot-out failed: 5: Input/output error"),
        // B1 post-uninstall status(Hostd) -> STILL running!
        MockRunner::ok("state = running\npid = 7777\n"),
    ]);
    let err = install_unified_daemon_service(&launchd_env, &launchd_runner, hogman_bin)
        .expect_err("install_unified_daemon_service must fail closed when legacy hostd still runs");
    assert!(
        err.to_string().contains("still running") && err.to_string().contains("7777"),
        "unexpected error: {err:#}"
    );
    assert!(
        !agents_dir
            .join(format!("{}.plist", launchd_label(ServiceKind::Daemon)))
            .exists(),
        "unified daemon plist MUST NOT be installed while legacy hostd is still running"
    );

    // 2. Linux systemd --user: `disable --now` fails, unit file is deleted, and post-uninstall
    //    `systemctl --user show` STILL reports `active` (even though unit file is now absent) ->
    //    MUST fail closed!
    let systemd_dir = tmp.join("systemd-user");
    std::fs::create_dir_all(&systemd_dir).unwrap();
    std::fs::write(
        systemd_dir.join(systemd_unit_name(ServiceKind::Hostd)),
        b"[Unit]\nDescription=legacy\n",
    )
    .unwrap();
    let systemd_env = ServiceEnv {
        platform: ServicePlatform::Systemd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: Some(tmp.join("run")),
        state_dir: tmp.join("state"),
        service_dir_override: Some(systemd_dir),
        uid: Some(1000),
    };
    let systemd_runner = MockRunner::with_outputs(vec![
        // status(Daemon) -> show-environment ok (not installed)
        MockRunner::ok(""),
        // status(Hostd) -> show-environment ok, show -> active
        MockRunner::ok(""),
        MockRunner::ok("active\nenabled\n8888\n"),
        // uninstall(Hostd) -> show-environment ok, disable --now FAILS, daemon-reload ok
        MockRunner::ok(""),
        MockRunner::err(1, "failed stopping unit"),
        MockRunner::ok(""),
        // B1 post-uninstall verify_stopped(Hostd) -> show-environment ok, show -> STILL active!
        MockRunner::ok(""),
        MockRunner::ok("active\n\n8888\n"),
    ]);
    let linux_err = retire_legacy_user_hostd(&systemd_env, &systemd_runner).expect_err(
        "systemd retirement must fail closed when unit remains active after file delete",
    );
    assert!(
        linux_err.to_string().contains("still active") && linux_err.to_string().contains("8888"),
        "unexpected linux error: {linux_err:#}"
    );

    // 3. Windows Task Scheduler: post-delete query still reports Running -> MUST fail closed!
    let win_env = ServiceEnv {
        platform: ServicePlatform::Windows,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: tmp.join("state"),
        service_dir_override: None,
        uid: None,
    };
    let win_runner = MockRunner::with_outputs(vec![
        // status(Daemon) -> not installed
        MockRunner::err(1, "ERROR: The system cannot find the file specified."),
        // status(Hostd) -> Running
        MockRunner::ok("TaskName: \\HogmanHostd\nStatus: Running\n"),
        // uninstall(Hostd) -> /End + /Delete
        MockRunner::ok(""),
        MockRunner::ok(""),
        // B1 post-uninstall status(Hostd) -> STILL Running!
        MockRunner::ok("TaskName: \\HogmanHostd\nStatus: Running\n"),
    ]);
    let win_err = retire_legacy_user_hostd(&win_env, &win_runner)
        .expect_err("windows retirement must fail closed when task remains Running");
    assert!(
        win_err.to_string().contains("still running"),
        "unexpected windows error: {win_err:#}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn b1_ensure_no_live_legacy_hostd_blocks_live_pid_and_flock_and_allows_stale_pid() {
    let tmp = make_temp_dir("b1-live-pid-guard");
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let gid = GroupId::generate().unwrap();
    let pid_path = state_dir.join("hostd.pid");
    let hostd_json = state_dir.join("hostd.json");
    std::fs::write(
        &hostd_json,
        serde_json::json!({
            "group_id": gid.to_hex(),
            "pid_file": pid_path,
        })
        .to_string(),
    )
    .unwrap();

    // 1. Live child process in pid_file WITHOUT sibling `.lock` -> MUST fail closed!
    use std::os::unix::fs::PermissionsExt;
    let mut sleeper = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn /bin/sleep");
    let live_pid = sleeper.id();
    std::fs::write(&pid_path, format!("{live_pid}\n")).unwrap();
    std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err = ensure_no_live_legacy_hostd(&state_dir)
        .expect_err("live PID in hostd.json pid_file must block daemon activation");
    assert!(
        err.to_string().contains("live process") && err.to_string().contains(&live_pid.to_string()),
        "unexpected live PID error: {err:#}"
    );

    // 2. Kill & reap child so PID is definitely dead -> stale pid_file MUST allow startup!
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    ensure_no_live_legacy_hostd(&state_dir).expect("dead PID in stale pid_file must allow startup");

    // 3. Authoritative `hogman_hostd::config::write_pid_file` guard holding `<pid>.lock` ->
    //    MUST fail closed via active flock!
    let _ = std::fs::remove_file(&pid_path);
    let guard = hogman_hostd::config::write_pid_file(&pid_path).expect("write_pid_file");
    let lock_err = ensure_no_live_legacy_hostd(&state_dir)
        .expect_err("held hostd.pid.lock must block daemon activation");
    assert!(
        lock_err.to_string().contains("active lock"),
        "unexpected flock error: {lock_err:#}"
    );
    drop(guard);
    ensure_no_live_legacy_hostd(&state_dir)
        .expect("dropping PidFileGuard must unblock daemon activation");

    // 4. Fallback via `shares_file` parent (`<shares_file_dir>/hostd.pid`) when `pid_file` is
    //    omitted from `hostd.json` -> MUST also block when live!
    let shares_dir = state_dir.join("pens").join(gid.to_hex());
    std::fs::create_dir_all(&shares_dir).unwrap();
    let fallback_pid_path = shares_dir.join("hostd.pid");
    std::fs::write(
        &hostd_json,
        serde_json::json!({
            "group_id": gid.to_hex(),
            "shares_file": shares_dir.join("shares.json"),
        })
        .to_string(),
    )
    .unwrap();
    let fallback_guard =
        hogman_hostd::config::write_pid_file(&fallback_pid_path).expect("write fallback pid");
    assert!(
        ensure_no_live_legacy_hostd(&state_dir).is_err(),
        "fallback <shares_file_dir>/hostd.pid must also block daemon activation"
    );
    drop(fallback_guard);
    ensure_no_live_legacy_hostd(&state_dir).expect("fallback guard dropped must unblock");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn b1_ensure_no_live_legacy_hostd_skips_own_pid_without_lock_and_still_blocks_child_pid() {
    let tmp = make_temp_dir("b1-own-pid-reuse");
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let gid = GroupId::generate().unwrap();
    let pid_path = state_dir.join("hostd.pid");
    let hostd_json = state_dir.join("hostd.json");
    std::fs::write(
        &hostd_json,
        serde_json::json!({
            "group_id": gid.to_hex(),
            "pid_file": pid_path,
        })
        .to_string(),
    )
    .unwrap();

    // Own PID in stale `hostd.pid` WITHOUT sibling `.lock` must NOT self-block (#5450).
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(&pid_path, format!("{}\n", std::process::id())).unwrap();
    std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    ensure_no_live_legacy_hostd(&state_dir)
        .expect("own PID in stale pid_file without .lock must not self-block");

    // External live child PID WITHOUT sibling `.lock` MUST still block fail-closed!
    let mut sleeper = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn /bin/sleep");
    let child_pid = sleeper.id();
    std::fs::write(&pid_path, format!("{child_pid}\n")).unwrap();
    std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err = ensure_no_live_legacy_hostd(&state_dir)
        .expect_err("external live child PID without .lock must still block");
    assert!(
        err.to_string().contains("live process")
            && err.to_string().contains(&child_pid.to_string()),
        "unexpected child PID error: {err:#}"
    );

    let _ = sleeper.kill();
    let _ = sleeper.wait();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn remove_stale_sibling_hostd_binary_removes_regular_file_and_refuses_symlinks() {
    let tmp = make_temp_dir("remove-stale-hostd");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let hogman_bin = bin_dir.join("hogman");
    std::fs::write(&hogman_bin, b"#!/bin/sh\nexit 0\n").unwrap();

    // Absent sibling -> Ok(None).
    assert_eq!(
        remove_stale_sibling_hostd_binary(&hogman_bin).unwrap(),
        None
    );

    // Regular same-UID sibling -> removed in prod builds; preserved in dev-client builds so
    // side-by-side `hogman-dev` never deletes a user's prod sibling `hogman-hostd`.
    let stale = bin_dir.join(LEGACY_HOSTD_BINARY_NAME);
    std::fs::write(&stale, b"#!/bin/sh\necho old-hostd\n").unwrap();
    let removed = remove_stale_sibling_hostd_binary(&hogman_bin).unwrap();
    #[cfg(feature = "dev-client")]
    {
        assert_eq!(removed, None);
        assert!(
            stale.exists(),
            "dev-client must preserve side-by-side prod hogman-hostd"
        );
    }
    #[cfg(not(feature = "dev-client"))]
    {
        assert_eq!(removed.as_deref(), Some(stale.as_path()));
        assert!(!stale.exists(), "stale regular sibling must be unlinked");

        // Symlink sibling -> refused and target untouched!
        #[cfg(unix)]
        {
            let decoy = tmp.join("decoy-keep");
            std::fs::write(&decoy, b"keep-me").unwrap();
            std::os::unix::fs::symlink(&decoy, &stale).unwrap();
            let err = remove_stale_sibling_hostd_binary(&hogman_bin)
                .expect_err("symlink sibling hogman-hostd must be refused");
            assert!(
                err.to_string().contains("symlink"),
                "expected symlink refusal, got: {err:#}"
            );
            assert!(
                std::fs::symlink_metadata(&stale).is_ok(),
                "symlink itself must not be unlinked on refusal"
            );
            assert_eq!(std::fs::read(&decoy).unwrap(), b"keep-me");
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn launchd_retire_waits_for_async_bootout_drain_and_fails_closed_on_timeout() {
    let tmp = make_temp_dir("launchd-bootout-drain");

    // Case 1: `launchctl bootout` returns asynchronously while the job is still draining;
    // post-bootout polls #1 and #2 still report `running`, poll #3 reports `113 Could not find
    // service` -> `retire_legacy_user_hostd` waits cleanly and succeeds!
    let agents_dir_ok = tmp.join("LaunchAgents-ok");
    std::fs::create_dir_all(&agents_dir_ok).unwrap();
    let legacy_plist_ok =
        agents_dir_ok.join(format!("{}.plist", launchd_label(ServiceKind::Hostd)));
    std::fs::write(&legacy_plist_ok, b"<plist>legacy-hostd</plist>").unwrap();

    let env_ok = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: tmp.join("state-ok"),
        service_dir_override: Some(agents_dir_ok),
        uid: Some(501),
    };
    let drain_runner = MockRunner::with_outputs(vec![
        // status(Daemon) -> not loaded
        MockRunner::err(113, "Could not find service"),
        // status(Hostd) -> running
        MockRunner::ok("state = running\npid = 7777\n"),
        // uninstall(Hostd) -> bootout ok
        MockRunner::ok(""),
        // Post-bootout drain poll #1 -> still draining
        MockRunner::ok("state = running\npid = 7777\n"),
        // Post-bootout drain poll #2 -> still draining
        MockRunner::ok("state = running\npid = 7777\n"),
        // Post-bootout drain poll #3 -> gone!
        MockRunner::err(113, "Could not find service"),
    ])
    .with_bootout_poll(Duration::from_millis(500), Duration::from_millis(5));

    let ret = retire_legacy_user_hostd(&env_ok, &drain_runner)
        .expect("async launchctl bootout drain must succeed within bounded wait");
    assert!(ret.retired);
    assert!(ret.hostd_was_running);
    assert!(!legacy_plist_ok.exists());
    let print_calls = drain_runner
        .recorded_calls()
        .into_iter()
        .filter(|(_, args)| args.first().map(String::as_str) == Some("print"))
        .count();
    assert_eq!(
        print_calls, 5,
        "expected 2 initial status prints + 3 post-bootout drain polls"
    );

    // Case 2: Process genuinely stuck past the bounded bootout wait -> fails closed!
    let agents_dir_stuck = tmp.join("LaunchAgents-stuck");
    std::fs::create_dir_all(&agents_dir_stuck).unwrap();
    std::fs::write(
        agents_dir_stuck.join(format!("{}.plist", launchd_label(ServiceKind::Hostd))),
        b"<plist>legacy-hostd</plist>",
    )
    .unwrap();

    let env_stuck = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: tmp.join("state-stuck"),
        service_dir_override: Some(agents_dir_stuck),
        uid: Some(501),
    };
    let mut stuck_outputs = vec![
        // status(Daemon) -> not loaded
        MockRunner::err(113, "Could not find service"),
        // status(Hostd) -> running
        MockRunner::ok("state = running\npid = 7777\n"),
        // uninstall(Hostd) -> bootout ok
        MockRunner::ok(""),
    ];
    for _ in 0..32 {
        stuck_outputs.push(MockRunner::ok("state = running\npid = 7777\n"));
    }
    let stuck_runner = MockRunner::with_outputs(stuck_outputs)
        .with_bootout_poll(Duration::from_millis(35), Duration::from_millis(10));

    let err = retire_legacy_user_hostd(&env_stuck, &stuck_runner)
        .expect_err("stuck launchd legacy hostd past bootout wait must fail closed");
    assert!(
        err.to_string().contains("still running") && err.to_string().contains("7777"),
        "unexpected stuck-bootout error: {err:#}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cc16_systemd_proc_scan_detects_live_same_uid_hostd_and_ignores_zombies_other_uids_and_unrelated()
{
    let tmp = make_temp_dir("cc16-proc-scan");
    let fake_proc = tmp.join("proc");
    std::fs::create_dir_all(&fake_proc).unwrap();

    let write_proc_entry = |pid: u32, comm: &str, status: &str| {
        let dir = fake_proc.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        std::fs::write(dir.join("status"), status).unwrap();
    };

    // Direct parser helper assertions.
    let live_same_uid_status =
        "Name:\thogman-hostd\nState:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\n";
    let zombie_same_uid_status =
        "Name:\thogman-hostd\nState:\tZ (zombie)\nUid:\t1000\t1000\t1000\t1000\n";
    let dead_same_uid_status =
        "Name:\thogman-hostd\nState:\tX (dead)\nUid:\t1000\t1000\t1000\t1000\n";
    let other_uid_status =
        "Name:\thogman-hostd\nState:\tS (sleeping)\nUid:\t2000\t2000\t2000\t2000\n";
    let unrelated_status = "Name:\tsshd\nState:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\n";
    let malformed_uid_status = "Name:\thogman-hostd\nState:\tS (sleeping)\n";

    assert!(
        systemd::check_proc_entry_live_match(
            900_001,
            "hogman-hostd",
            live_same_uid_status,
            "hogman-hostd",
            1000,
        )
        .is_some(),
        "same-UID live hogman-hostd must be flagged"
    );
    assert!(
        systemd::check_proc_entry_live_match(
            900_002,
            "hogman-hostd",
            zombie_same_uid_status,
            "hogman-hostd",
            1000,
        )
        .is_none(),
        "zombie (Z) hogman-hostd must be ignored"
    );
    assert!(
        systemd::check_proc_entry_live_match(
            900_003,
            "hogman-hostd",
            dead_same_uid_status,
            "hogman-hostd",
            1000,
        )
        .is_none(),
        "dead (X) hogman-hostd must be ignored"
    );
    assert!(
        systemd::check_proc_entry_live_match(
            900_004,
            "hogman-hostd",
            other_uid_status,
            "hogman-hostd",
            1000,
        )
        .is_none(),
        "different-UID hogman-hostd must be ignored"
    );
    assert!(
        systemd::check_proc_entry_live_match(
            900_005,
            "sshd",
            unrelated_status,
            "hogman-hostd",
            1000,
        )
        .is_none(),
        "unrelated process must be ignored"
    );
    assert!(
        systemd::check_proc_entry_live_match(
            900_006,
            "hogman-hostd",
            malformed_uid_status,
            "hogman-hostd",
            1000,
        )
        .is_some(),
        "malformed status for matching comm must fail closed"
    );

    // Full directory scan: zombie + different UID + unrelated + non-PID entries -> Ok.
    std::fs::write(fake_proc.join("uptime"), b"123.45 67.89\n").unwrap();
    write_proc_entry(900_002, "hogman-hostd", zombie_same_uid_status);
    write_proc_entry(900_004, "hogman-hostd", other_uid_status);
    write_proc_entry(900_005, "sshd", unrelated_status);
    systemd::ensure_no_live_same_uid_proc(&fake_proc, "hogman-hostd", 1000)
        .expect("zombie, other-UID, and unrelated processes must pass");

    // Adding a live same-UID `hogman-hostd` MUST fail closed!
    write_proc_entry(900_001, "hogman-hostd", live_same_uid_status);
    let err = systemd::ensure_no_live_same_uid_proc(&fake_proc, "hogman-hostd", 1000)
        .expect_err("live same-UID hogman-hostd must fail closed");
    assert!(
        err.to_string().contains("hogman-hostd") && err.to_string().contains("900001"),
        "unexpected error: {err:#}"
    );

    // Unreadable / missing `/proc` root MUST fail closed!
    let missing_proc = tmp.join("missing-proc");
    assert!(
        systemd::ensure_no_live_same_uid_proc(&missing_proc, "hogman-hostd", 1000).is_err(),
        "unreadable /proc root must fail closed"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn cc08_legacy_pid_and_lock_files_enforce_owner_only_non_exec_mode_and_bounded_cmd_timeout() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = make_temp_dir("cc08-pid-mode");
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let gid = GroupId::generate().unwrap();
    let pid_path = state_dir.join("hostd.pid");
    let lock_path = crate::ops::pid_lock_path(&pid_path);
    let hostd_json = state_dir.join("hostd.json");
    std::fs::write(
        &hostd_json,
        serde_json::json!({
            "group_id": gid.to_hex(),
            "pid_file": pid_path,
        })
        .to_string(),
    )
    .unwrap();

    // 0644 and 0700 hostd.pid must fail closed.
    std::fs::write(&pid_path, format!("{}\n", std::process::id())).unwrap();
    for bad_mode in [0o644u32, 0o640, 0o700] {
        std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(bad_mode)).unwrap();
        let err = ensure_no_live_legacy_hostd(&state_dir)
            .expect_err("unsafe hostd.pid permissions must fail closed");
        assert!(
            err.to_string().contains("unsafe permissions"),
            "unexpected error for mode {:04o}: {err:#}",
            bad_mode
        );
    }

    // 0600 hostd.pid + 0644 hostd.pid.lock must fail closed on lock file mode.
    std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&lock_path, b"").unwrap();
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let lock_err =
        ensure_no_live_legacy_hostd(&state_dir).expect_err("0644 hostd.pid.lock must fail closed");
    assert!(
        lock_err.to_string().contains("unsafe permissions"),
        "unexpected lock mode error: {lock_err:#}"
    );

    // 0600 hostd.pid + unlocked 0600 hostd.pid.lock passes cleanly.
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    ensure_no_live_legacy_hostd(&state_dir).expect("0600 pid + unlocked 0600 lock should pass");

    // Verify run_std_command_bounded enforces wall-clock timeout and kills hung child.
    let mut hung = std::process::Command::new("/bin/sleep");
    hung.arg("10");
    let timeout_err = run_std_command_bounded(&mut hung, Duration::from_millis(80))
        .expect_err("hung command must time out");
    assert_eq!(timeout_err.kind(), io::ErrorKind::TimedOut);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn rx07_and_se08_windows_uninstall_locale_independent_and_retire_propagates_status_errors() {
    let tmp = make_temp_dir("rx07-se08-win");
    let win_env = ServiceEnv {
        platform: ServicePlatform::Windows,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: tmp.join("state"),
        service_dir_override: None,
        uid: None,
    };

    // 1. RX-07: Non-English `/Delete` error where subsequent `/Query` exits non-zero (absent) ->
    //    succeeds cleanly as `already absent` without matching English stderr prose.
    let absent_runner = MockRunner::with_outputs(vec![
        MockRunner::err(
            1,
            "FEHLER: Das System kann die angegebene Datei nicht finden.",
        ), // /End
        MockRunner::err(
            1,
            "FEHLER: Das System kann die angegebene Datei nicht finden.",
        ), // /Delete
        MockRunner::err(
            1,
            "FEHLER: Das System kann die angegebene Datei nicht finden.",
        ), // /Query
    ]);
    let out = uninstall_service(&win_env, &absent_runner, ServiceKind::Hostd)
        .expect("non-English missing task must succeed via /Query exit code");
    assert!(!out.removed);
    assert!(
        out.detail.contains("already absent"),
        "detail={}",
        out.detail
    );

    // 2. RX-07: Non-English `/Delete` error where `/Query` still succeeds (task exists) ->
    //    MUST fail closed!
    let stuck_runner = MockRunner::with_outputs(vec![
        MockRunner::ok(""),                                // /End
        MockRunner::err(1, "FEHLER: Zugriff verweigert."), // /Delete fails
        MockRunner::ok("TaskName: \\HogmanHostd\n"),       // /Query confirms task still exists
    ]);
    let err = uninstall_service(&win_env, &stuck_runner, ServiceKind::Hostd)
        .expect_err("failed /Delete with existing task must fail closed");
    assert!(
        err.to_string().contains("schtasks.exe /Delete failed"),
        "unexpected error: {err:#}"
    );

    // 3. SE-08: `retire_legacy_user_hostd` MUST propagate operational `service_status` errors
    //    instead of swallowing them into `None` and falsely reporting `retired: false`.
    let broken_runner = MockRunner::with_outputs(vec![Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "schtasks.exe blocked",
    ))]);
    let retire_err = retire_legacy_user_hostd(&win_env, &broken_runner)
        .expect_err("SE-08: operational service_status error must propagate");
    assert!(
        retire_err.to_string().contains("schtasks.exe"),
        "unexpected error: {retire_err:#}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
