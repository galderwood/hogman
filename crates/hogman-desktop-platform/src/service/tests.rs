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
}

impl MockRunner {
    fn with_outputs(outputs: Vec<io::Result<CmdOutput>>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            responses: Mutex::new(outputs.into()),
        }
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

    let env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: state_dir.clone(),
        service_dir_override: Some(agents_dir.clone()),
        uid: Some(501),
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: None,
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

    // Daemon plist can be uninstalled cleanly.
    std::fs::write(&plist_file, b"<plist/>").unwrap();
    let un_runner = MockRunner::with_outputs(vec![MockRunner::ok("")]);
    let un = uninstall_service(&env, &un_runner, ServiceKind::Daemon).unwrap();
    assert!(un.removed);
    assert!(!plist_file.exists());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn systemd_unit_rendering_lifecycle_and_quiet_skip_without_user_bus() {
    let tmp = make_temp_dir("systemd");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);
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
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: None,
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

    // 2. Full daemon install, status, and uninstall when user systemd bus is active.
    let env_active = ServiceEnv {
        xdg_runtime_dir: Some(tmp.join("run")),
        ..env_headless
    };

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

    // Daemon unit can be inspected and uninstalled cleanly (real systemd 255 D-Bus order:
    // MainPID first, without `--value`).
    let status_runner = MockRunner::with_outputs(vec![
        MockRunner::ok("PATH=/usr/bin"),
        MockRunner::ok("MainPID=7777\nActiveState=active\nUnitFileState=enabled\n"),
    ]);
    let st = service_status(&env_active, &status_runner, ServiceKind::Daemon).unwrap();
    assert!(st.installed && st.running && st.enabled);
    assert_eq!(st.pid, Some(7777));
    assert!(
        status_runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|(_, args)| !args.iter().any(|a| a == "--value")),
        "systemctl show must not pass --value (D-Bus order ignores --property order)"
    );

    let un_runner = MockRunner::with_outputs(vec![
        MockRunner::ok("PATH=/usr/bin"),
        MockRunner::ok(""),
        MockRunner::ok(""),
    ]);
    let un = uninstall_service(&env_active, &un_runner, ServiceKind::Daemon).unwrap();
    assert!(un.removed);
    assert!(!daemon_unit_path.exists());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn windows_schtasks_uses_direct_argv_without_cmd_or_elevation() {
    let tmp = make_temp_dir("windows");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);

    if crate::dev_guard::IS_DEV_CLIENT {
        assert_eq!(windows_task_name(ServiceKind::Daemon), r"\HogmanDevDaemon");
    } else {
        assert_eq!(windows_task_name(ServiceKind::Daemon), r"\HogmanDaemon");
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
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: None,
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
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: None,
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
    std::fs::write(&daemon_unit, b"[Unit]\nDescription=test\n").unwrap();
    std::os::unix::fs::symlink(&daemon_unit, &daemon_wants).unwrap();

    let env_bus_up = ServiceEnv {
        xdg_runtime_dir: Some(tmp.join("run")),
        ..env_bus_down
    };
    let fail_disable_runner = MockRunner::with_outputs(vec![
        MockRunner::ok("PATH=/usr/bin"),              // show-environment
        MockRunner::err(1, "Unit failed to disable"), // disable --now fails!
        MockRunner::ok(""),                           // daemon-reload
    ]);
    let out_fail = uninstall_service(&env_bus_up, &fail_disable_runner, ServiceKind::Daemon)
        .expect("uninstall succeeds while surfacing disable warning");
    assert!(out_fail.removed);
    assert!(!daemon_unit.exists());
    assert!(std::fs::symlink_metadata(&daemon_wants).is_err());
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

    // Direct `run_std_command_bounded` timeout check (kills hung child cleanly).
    let mut hung = std::process::Command::new("/bin/sleep");
    hung.arg("10");
    let direct_err = run_std_command_bounded(&mut hung, Duration::from_millis(80))
        .expect_err("hung command must time out");
    assert_eq!(direct_err.kind(), io::ErrorKind::TimedOut);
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
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: None,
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
fn rx07_windows_daemon_uninstall_is_locale_independent() {
    let tmp = make_temp_dir("rx07-win");
    let win_env = ServiceEnv {
        platform: ServicePlatform::Windows,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: tmp.join("state"),
        service_dir_override: None,
        uid: None,
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: None,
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
    let out = uninstall_service(&win_env, &absent_runner, ServiceKind::Daemon)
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
        MockRunner::ok("TaskName: \\HogmanDaemon\n"),      // /Query confirms task still exists
    ]);
    let err = uninstall_service(&win_env, &stuck_runner, ServiceKind::Daemon)
        .expect_err("failed /Delete with existing task must fail closed");
    assert!(
        err.to_string().contains("schtasks.exe /Delete failed"),
        "unexpected error: {err:#}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

// ===========================================================================
// D-129: Declarative OS-Native Addon Services (`[services.<name>]`) Tests
// ===========================================================================

fn decode_utf16le_with_bom(bytes: &[u8]) -> String {
    assert!(
        bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE,
        "expected UTF-16LE BOM 0xFF 0xFE, got prefix {:?}",
        &bytes[..bytes.len().min(4)]
    );
    assert!(
        (bytes.len() - 2).is_multiple_of(2),
        "UTF-16LE payload must have even byte count"
    );
    let units: Vec<u16> = bytes[2..]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16(&units).expect("valid UTF-16LE XML")
}

#[test]
fn d129_addon_slug_validation_and_reserved_names() {
    for valid in ["abc", "auth-bridge", "worker-2", "a0b", "a".repeat(32).as_str()] {
        validate_addon_service_slug(valid).unwrap_or_else(|e| panic!("expected {valid:?} valid: {e}"));
    }
    for invalid in [
        "",
        "a",
        "ab",
        &"a".repeat(33),
        "-abc",
        "abc-",
        "foo--bar",
        "Auth-Bridge",
        "auth_bridge",
        "../evil",
        "foo/bar",
        "daemon",
        "dev-daemon",
        "all",
        "svc\nname",
    ] {
        assert!(
            validate_addon_service_slug(invalid).is_err(),
            "expected {invalid:?} rejected"
        );
    }
}

#[test]
fn d129_addon_refuses_root_euid_zero_and_sudo_uid_but_allows_normal_user() {
    let tmp = make_temp_dir("d129-root");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let addon_bin = create_test_binary(&bin_dir, "addon", 0o755);
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);
    let spec = ManagedAddonServiceSpec {
        exec: vec![addon_bin.display().to_string()],
        cwd: None,
    };

    // 1. Refuse euid == 0 on Unix platforms (Launchd & Systemd).
    for platform in [ServicePlatform::Launchd, ServicePlatform::Systemd] {
        let root_env = ServiceEnv {
            platform,
            home_dir: Some(tmp.clone()),
            xdg_config_home: None,
            xdg_runtime_dir: Some(tmp.join("run")),
            state_dir: tmp.join("state"),
            service_dir_override: Some(tmp.join("units")),
            uid: Some(0),
            sudo_uid: None,
            windows_user_sid: None,
            hogman_bin: Some(hogman_bin.clone()),
        };
        let err = install_addon_service(&root_env, &MockRunner::default(), "auth-bridge", &spec)
            .expect_err("euid == 0 must be refused for install");
        assert!(err.to_string().contains("root") || err.to_string().contains("euid == 0"), "{err}");
        assert!(addon_service_status(&root_env, &MockRunner::default(), "auth-bridge").is_err());
        assert!(start_addon_service(&root_env, &MockRunner::default(), "auth-bridge").is_err());
        assert!(stop_addon_service(&root_env, &MockRunner::default(), "auth-bridge").is_err());
        assert!(restart_addon_service(&root_env, &MockRunner::default(), "auth-bridge").is_err());
        assert!(uninstall_addon_service(&root_env, &MockRunner::default(), "auth-bridge").is_err());

        // 2. Refuse non-empty SUDO_UID even when uid != 0.
        let sudo_env = ServiceEnv {
            uid: Some(501),
            sudo_uid: Some("501".to_owned()),
            ..root_env
        };
        let sudo_err =
            install_addon_service(&sudo_env, &MockRunner::default(), "auth-bridge", &spec)
                .expect_err("SUDO_UID must be refused");
        assert!(sudo_err.to_string().contains("SUDO_UID"), "{sudo_err}");
        assert!(uninstall_addon_service(&sudo_env, &MockRunner::default(), "auth-bridge").is_err());
    }

    // 3. Normal user invoking a root-owned system binary remains allowed (#4401).
    #[cfg(unix)]
    if Path::new("/bin/sh").exists() {
        let root_bin_spec = ManagedAddonServiceSpec {
            exec: vec!["/bin/sh".to_owned(), "-c".to_owned(), "true".to_owned()],
            cwd: None,
        };
        let verified = verify_addon_service_spec("sys-tool", &root_bin_spec)
            .expect("normal user invoking root-owned system binary must pass");
        assert!(Path::new(&verified.exec[0]).is_absolute());
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn d129_addon_exec_canonicalization_and_cwd_security_hardening() {
    let tmp = make_temp_dir("d129-hardening");
    let bin_dir = tmp.join("bin");
    let work_dir = tmp.join("work");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&work_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[cfg(windows)]
    {
        crate::windows_acl::apply_windows_owner_only_dacl(&tmp).unwrap();
        crate::windows_acl::apply_windows_owner_only_dacl(&bin_dir).unwrap();
        crate::windows_acl::apply_windows_owner_only_dacl(&work_dir).unwrap();
    }

    let real_bin = create_test_binary(&bin_dir, "real-addon", 0o755);
    let canon_real_bin = strip_windows_verbatim_prefix(&std::fs::canonicalize(&real_bin).unwrap());
    let canon_work_dir = strip_windows_verbatim_prefix(&std::fs::canonicalize(&work_dir).unwrap());

    // Valid real binary + real cwd succeeds and returns canonicalized paths.
    let ok = verify_addon_service_spec(
        "bridge",
        &ManagedAddonServiceSpec {
            exec: vec![real_bin.display().to_string(), "--serve".to_owned()],
            cwd: Some(work_dir.display().to_string()),
        },
    )
    .expect("valid addon spec must pass");
    assert_eq!(ok.exec[0], canon_real_bin.display().to_string());
    assert_eq!(ok.cwd.as_deref(), Some(canon_work_dir.to_str().unwrap()));

    // Empty exec and > 64 args rejected.
    assert!(
        verify_addon_service_spec(
            "bridge",
            &ManagedAddonServiceSpec {
                exec: vec![],
                cwd: None,
            }
        )
        .is_err()
    );
    let mut too_many = vec![real_bin.display().to_string()];
    too_many.extend((0..MAX_ADDON_EXEC_ARGS).map(|i| format!("arg-{i}")));
    assert!(
        verify_addon_service_spec(
            "bridge",
            &ManagedAddonServiceSpec {
                exec: too_many,
                cwd: None,
            }
        )
        .is_err()
    );

    // NUL and ASCII control chars rejected in exec[i] and cwd.
    for bad in ["arg\0nul", "arg\nline", "arg\rret", "arg\x1fctl", "arg\x7fdel"] {
        assert!(
            verify_addon_service_spec(
                "bridge",
                &ManagedAddonServiceSpec {
                    exec: vec![real_bin.display().to_string(), bad.to_owned()],
                    cwd: None,
                }
            )
            .is_err(),
            "control char in exec arg {bad:?} must be rejected"
        );
        assert!(
            verify_addon_service_spec(
                "bridge",
                &ManagedAddonServiceSpec {
                    exec: vec![real_bin.display().to_string()],
                    cwd: Some(format!("{}/{bad}", work_dir.display())),
                }
            )
            .is_err(),
            "control char in cwd {bad:?} must be rejected"
        );
    }

    // Missing cwd, relative cwd, and regular-file cwd rejected.
    assert!(verify_addon_cwd(&tmp.join("does-not-exist")).is_err());
    assert!(verify_addon_cwd(Path::new("relative/dir")).is_err());
    assert!(verify_addon_cwd(&real_bin).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // Symlinked exec[0] in a safe directory canonicalizes to real target!
        let bin_link = bin_dir.join("alias-addon");
        std::os::unix::fs::symlink(&real_bin, &bin_link).unwrap();
        let sym_ok = verify_addon_service_spec(
            "bridge",
            &ManagedAddonServiceSpec {
                exec: vec![bin_link.display().to_string()],
                cwd: None,
            },
        )
        .expect("safe symlink exec[0] must canonicalize");
        assert_eq!(sym_ok.exec[0], canon_real_bin.display().to_string());

        // Writable exec[0] (0775) rejected (#4401).
        let bad_bin = create_test_binary(&bin_dir, "writable-addon", 0o775);
        assert!(
            verify_addon_service_spec(
                "bridge",
                &ManagedAddonServiceSpec {
                    exec: vec![bad_bin.display().to_string()],
                    cwd: None,
                }
            )
            .is_err()
        );

        // Symlinked cwd rejected!
        let cwd_link = tmp.join("cwd-link");
        std::os::unix::fs::symlink(&work_dir, &cwd_link).unwrap();
        let sym_cwd_err = verify_addon_cwd(&cwd_link).expect_err("symlinked cwd must fail");
        assert!(sym_cwd_err.to_string().contains("symlink"), "{sym_cwd_err}");

        // Group-writable (0775) and world-writable (0777) cwd rejected!
        let gw_cwd = tmp.join("gw-cwd");
        std::fs::create_dir_all(&gw_cwd).unwrap();
        std::fs::set_permissions(&gw_cwd, std::fs::Permissions::from_mode(0o775)).unwrap();
        let gw_err = verify_addon_cwd(&gw_cwd).expect_err("0775 cwd must fail");
        assert!(gw_err.to_string().contains("writable"), "{gw_err}");
        let _ = std::fs::set_permissions(&gw_cwd, std::fs::Permissions::from_mode(0o700));

        // Sticky world-writable /tmp itself must be rejected as cwd!
        if Path::new("/tmp").exists() {
            assert!(
                verify_addon_cwd(Path::new("/tmp")).is_err(),
                "/tmp (1777) must not be accepted as addon cwd"
            );
        }

        // Mutation-checked cwd ancestor policy: 0700 passes -> mutate ancestor to 0775 / 0777 fails -> restore 0700 passes!
        let anc_dir = tmp.join("cwd-anc");
        let nested_cwd = anc_dir.join("safe-sub");
        std::fs::create_dir_all(&nested_cwd).unwrap();
        std::fs::set_permissions(&anc_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&nested_cwd, std::fs::Permissions::from_mode(0o700)).unwrap();
        verify_addon_cwd(&nested_cwd).expect("0700 cwd under 0700 ancestor must pass");
        std::fs::set_permissions(&anc_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let anc_775_err = verify_addon_cwd(&nested_cwd)
            .expect_err("0700 cwd under group-writable 0775 ancestor must fail");
        assert!(anc_775_err.to_string().contains("writable"), "{anc_775_err}");
        std::fs::set_permissions(&anc_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let anc_777_err = verify_addon_cwd(&nested_cwd)
            .expect_err("0700 cwd under world-writable 0777 non-sticky ancestor must fail");
        assert!(anc_777_err.to_string().contains("writable"), "{anc_777_err}");
        std::fs::set_permissions(&anc_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        verify_addon_cwd(&nested_cwd).expect("restored 0700 ancestor must pass again");

        // Foreign-UID cwd rejected via explicit UID check!
        let my_uid = crate::peer_uid::current_uid().unwrap();
        let foreign_uid = if my_uid == 99_999 { 99_998 } else { 99_999 };
        let uid_err = addon::verify_addon_cwd_for_uid(&work_dir, foreign_uid)
            .expect_err("foreign-UID cwd must fail");
        assert!(uid_err.to_string().contains("owned by UID"), "{uid_err}");
    }

    #[cfg(windows)]
    {
        // Grant Everyone:(W) on a test cwd -> verify_addon_cwd MUST fail closed!
        let bad_cwd = tmp.join("bad-acl-cwd");
        std::fs::create_dir_all(&bad_cwd).unwrap();
        let status = std::process::Command::new("icacls")
            .arg(&bad_cwd)
            .args(["/grant", "*S-1-1-0:(W)"])
            .status()
            .expect("run icacls");
        assert!(status.success());
        assert!(
            verify_addon_cwd(&bad_cwd).is_err(),
            "world-writable Windows cwd must fail closed"
        );
        // Restricting ACL makes it pass!
        crate::windows_acl::apply_windows_owner_only_dacl(&bad_cwd).unwrap();
        verify_addon_cwd(&bad_cwd).expect("restricted Windows cwd must pass");
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn d129_services_ledger_hardening_and_tamper_rejection() {
    let tmp = make_temp_dir("d129-ledger");
    let state_dir = tmp.join("state");

    // Absent ledger returns empty v1 ledger.
    let empty = load_services_ledger_optional(&state_dir).expect("absent ledger is empty");
    assert_eq!(empty.version, SERVICES_LEDGER_VERSION);
    assert!(empty.services.is_empty());

    // Round-trip save & load enforces 0600 (Unix) / owner-only DACL (Windows).
    let mut ledger = ManagedServicesLedger::empty();
    ledger.services.insert(
        "auth-bridge".to_owned(),
        ManagedAddonServiceSpec {
            exec: vec!["/usr/local/bin/auth-bridge".to_owned(), "--serve".to_owned()],
            cwd: Some("/srv/auth-bridge".to_owned()),
        },
    );
    save_services_ledger(&state_dir, &ledger).expect("save services.json");
    let ledger_path = services_ledger_path(&state_dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&ledger_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "services.json must be mode 0600");
    }
    let loaded = load_services_ledger_optional(&state_dir).expect("reload services.json");
    assert_eq!(loaded, ledger);

    // Tampered unknown field (`unit_path`) MUST fail closed (`deny_unknown_fields`)!
    let tampered_unit_path = br#"{
  "version": 1,
  "services": {
    "auth-bridge": {
      "exec": ["/usr/local/bin/auth-bridge"],
      "unit_path": "/etc/passwd"
    }
  }
}"#;
    crate::state::atomic_write_private(&ledger_path, tampered_unit_path).unwrap();
    let err = load_services_ledger_optional(&state_dir).expect_err("unit_path field must fail");
    assert!(
        err.to_string().contains("failed parsing") || err.to_string().contains("unknown field"),
        "{err:#}"
    );

    // Tampered path-traversal slug (`../evil`) or reserved slug (`daemon`) MUST fail closed!
    for bad_slug in ["../evil", "daemon", "all", "bad--slug"] {
        let tampered_slug = format!(
            r#"{{"version":1,"services":{{"{bad_slug}":{{"exec":["/bin/true"]}}}}}}"#
        );
        crate::state::atomic_write_private(&ledger_path, tampered_slug.as_bytes()).unwrap();
        assert!(
            load_services_ledger_optional(&state_dir).is_err(),
            "tampered slug {bad_slug:?} must fail closed"
        );
    }

    // Wrong version MUST fail closed!
    crate::state::atomic_write_private(&ledger_path, br#"{"version":2,"services":{}}"#).unwrap();
    assert!(load_services_ledger_optional(&state_dir).is_err());

    // > 16 services MUST fail closed!
    let mut big = ManagedServicesLedger::empty();
    for i in 0..=MAX_ADDON_SERVICES {
        big.services.insert(
            format!("svc-{i:02}"),
            ManagedAddonServiceSpec {
                exec: vec!["/bin/true".to_owned()],
                cwd: None,
            },
        );
    }
    assert!(save_services_ledger(&state_dir, &big).is_err());

    // > 64 KiB ledger MUST fail closed (`D-56`)!
    let oversize = vec![b' '; MAX_SERVICES_LEDGER_BYTES + 16];
    crate::state::atomic_write_private(&ledger_path, &oversize).unwrap();
    assert!(load_services_ledger_optional(&state_dir).is_err());

    // Symlinked or world-readable services.json MUST fail closed!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        crate::state::atomic_write_private(&ledger_path, br#"{"version":1,"services":{}}"#)
            .unwrap();
        std::fs::set_permissions(&ledger_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            load_services_ledger_optional(&state_dir).is_err(),
            "0644 services.json must fail closed"
        );

        let decoy = tmp.join("decoy.json");
        std::fs::write(&decoy, br#"{"version":1,"services":{}}"#).unwrap();
        std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_file(&ledger_path).unwrap();
        std::os::unix::fs::symlink(&decoy, &ledger_path).unwrap();
        assert!(
            load_services_ledger_optional(&state_dir).is_err(),
            "symlinked services.json must fail closed"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn d129_launchd_addon_plist_log_truncation_escaping_and_symlink_guards() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = make_temp_dir("d129-launchd-addon");
    let bin_dir = tmp.join("bin");
    let work_dir = tmp.join("work dir");
    let agents_dir = tmp.join("LaunchAgents");
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&work_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let real_addon = create_test_binary(&bin_dir, "auth-bridge", 0o755);
    let link_addon = bin_dir.join("auth-bridge-link");
    std::os::unix::fs::symlink(&real_addon, &link_addon).unwrap();
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);
    let canon_addon = std::fs::canonicalize(&real_addon).unwrap();
    let canon_hogman = std::fs::canonicalize(&hogman_bin).unwrap();
    let canon_work = std::fs::canonicalize(&work_dir).unwrap();

    let env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: state_dir.clone(),
        service_dir_override: Some(agents_dir.clone()),
        uid: Some(501),
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: Some(hogman_bin.clone()),
    };

    // Pre-create an oversized (> 10 MiB) log file to verify bounded startup truncation!
    let logs_dir = state_dir.join("logs");
    crate::state::ensure_private_dir(&state_dir).unwrap();
    crate::state::ensure_private_dir(&logs_dir).unwrap();
    let log_file = logs_dir.join("addon-auth-bridge.log");
    {
        let f = std::fs::File::create(&log_file).unwrap();
        std::fs::set_permissions(&log_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        f.set_len(ADDON_LOG_MAX_BYTES + 4096).unwrap();
    }

    let spec = ManagedAddonServiceSpec {
        exec: vec![
            link_addon.display().to_string(),
            "--fmt".to_owned(),
            "%h/$HOME/a&b<c>\"d'e\\f".to_owned(),
        ],
        cwd: Some(work_dir.display().to_string()),
    };

    let runner = MockRunner::with_outputs(vec![
        MockRunner::err(3, "Could not find service"),
        MockRunner::ok(""),
    ]);
    let outcome = install_addon_service(&env, &runner, "auth-bridge", &spec)
        .expect("install launchd addon");

    let expected_label = if crate::dev_guard::IS_DEV_CLIENT {
        "network.hogman.dev.addon.auth-bridge"
    } else {
        "network.hogman.addon.auth-bridge"
    };
    assert_eq!(launchd::launchd_addon_label("auth-bridge").unwrap(), expected_label);
    let plist_file = agents_dir.join(format!("{expected_label}.plist"));
    let expected_log = launchd::addon_log_path(&state_dir, "auth-bridge").unwrap();

    assert!(matches!(
        outcome,
        AddonServiceInstallOutcome::Installed {
            ref name,
            ref label,
            started: true,
            ..
        } if name == "auth-bridge" && label == expected_label
    ));

    // Verify oversized log file was truncated to 0 and kept at 0600!
    let log_meta = std::fs::symlink_metadata(&expected_log).unwrap();
    assert_eq!(log_meta.len(), 0, "oversized >10 MiB log must be truncated on startup");
    assert_eq!(log_meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::symlink_metadata(&logs_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // Inspect rendered plist contents & hardening!
    let plist_text = std::fs::read_to_string(&plist_file).unwrap();
    assert_eq!(
        std::fs::symlink_metadata(&plist_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(plist_text.contains(&format!("<string>{expected_label}</string>")));
    assert!(plist_text.contains("<key>ProgramArguments</key>"));
    assert!(!plist_text.contains("<key>Program</key>"));
    assert!(
        plist_text.contains(&format!("<string>{}</string>", canon_addon.display())),
        "must write canonicalized exec[0] into plist:\n{plist_text}"
    );
    assert!(
        plist_text.contains("<string>%h/$HOME/a&amp;b&lt;c&gt;&quot;d&apos;e\\f</string>"),
        "XML escaping mismatch:\n{plist_text}"
    );
    assert!(plist_text.contains(&format!(
        "<key>WorkingDirectory</key>\n    <string>{}</string>",
        canon_work.display()
    )));
    assert!(plist_text.contains("<key>RunAtLoad</key>\n    <true/>"));
    assert!(plist_text.contains(
        "<key>KeepAlive</key>\n    <dict>\n        <key>SuccessfulExit</key>\n        <false/>\n    </dict>"
    ));
    assert!(plist_text.contains("<key>ThrottleInterval</key>\n    <integer>5</integer>"));
    assert!(plist_text.contains("<key>ProcessType</key>\n    <string>Background</string>"));
    assert!(plist_text.contains("<key>Umask</key>\n    <integer>63</integer>"));
    assert!(plist_text.contains("<key>EnvironmentVariables</key>"));
    assert!(plist_text.contains(&format!(
        "<key>HOGMAN_BIN</key>\n        <string>{}</string>",
        canon_hogman.display()
    )));
    assert!(plist_text.contains(&format!(
        "<key>HOGMAN_STATE_DIR</key>\n        <string>{}</string>",
        resolve_clean_absolute_path(&state_dir).unwrap().display()
    )));
    assert!(
        !plist_text.contains("<key>PATH</key>"),
        "plist must NEVER edit PATH (#6784):\n{plist_text}"
    );
    assert!(plist_text.contains(&format!(
        "<key>StandardOutPath</key>\n    <string>{}</string>",
        expected_log.display()
    )));
    assert!(plist_text.contains(&format!(
        "<key>StandardErrorPath</key>\n    <string>{}</string>",
        expected_log.display()
    )));

    // Status parses running PID + includes macOS log_path.
    let status_runner = MockRunner::with_outputs(vec![MockRunner::ok(&format!(
        "gui/501/{expected_label} = {{\n  state = running\n  pid = 8123\n}}\n"
    ))]);
    let st = addon_service_status(&env, &status_runner, "auth-bridge").unwrap();
    assert!(st.installed && st.running && st.enabled);
    assert_eq!(st.pid, Some(8123));
    assert_eq!(st.log_path.as_deref(), Some(expected_log.to_str().unwrap()));

    // Refuse symlinked log file!
    let log_decoy = tmp.join("log-decoy.txt");
    std::fs::write(&log_decoy, b"keep").unwrap();
    std::fs::remove_file(&expected_log).unwrap();
    std::os::unix::fs::symlink(&log_decoy, &expected_log).unwrap();
    assert!(
        install_addon_service(&env, &MockRunner::default(), "auth-bridge", &spec).is_err(),
        "symlinked addon log file must be refused"
    );
    assert_eq!(std::fs::read(&log_decoy).unwrap(), b"keep");
    std::fs::remove_file(&expected_log).unwrap();

    // Refuse symlinked LaunchAgents directory on BOTH install AND uninstall!
    let target_dir = tmp.join("outside-dir");
    std::fs::create_dir_all(&target_dir).unwrap();
    let victim_plist = target_dir.join(format!("{expected_label}.plist"));
    std::fs::write(&victim_plist, b"do-not-delete").unwrap();
    let sym_agents = tmp.join("LaunchAgents-symlink");
    std::os::unix::fs::symlink(&target_dir, &sym_agents).unwrap();
    let sym_env = ServiceEnv {
        service_dir_override: Some(sym_agents),
        ..env.clone()
    };
    assert!(
        install_addon_service(&sym_env, &MockRunner::default(), "auth-bridge", &spec).is_err(),
        "symlinked LaunchAgents dir must be refused on install"
    );
    assert!(
        uninstall_addon_service(&sym_env, &MockRunner::default(), "auth-bridge").is_err(),
        "symlinked LaunchAgents dir must be refused on uninstall"
    );
    assert_eq!(
        std::fs::read(&victim_plist).unwrap(),
        b"do-not-delete",
        "uninstall must NEVER follow symlinked LaunchAgents dir"
    );

    // Mutation check: group-writable 0775 HOGMAN_BIN MUST fail #4401 check!
    let bad_hogman_bin = create_test_binary(&bin_dir, "hogman-775", 0o775);
    let bad_bin_env = ServiceEnv {
        hogman_bin: Some(bad_hogman_bin),
        ..env.clone()
    };
    assert!(
        install_addon_service(&bad_bin_env, &MockRunner::default(), "auth-bridge", &spec).is_err(),
        "group-writable HOGMAN_BIN must fail #4401 check"
    );

    // Normal uninstall removes regular plist cleanly.
    let un_runner = MockRunner::with_outputs(vec![MockRunner::ok("")]);
    let un = uninstall_addon_service(&env, &un_runner, "auth-bridge").unwrap();
    assert!(un.removed);
    assert!(!plist_file.exists());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn d129_systemd_addon_unit_escaping_no_private_tmp_symlink_guards_and_lifecycle() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = make_temp_dir("d129-systemd-addon");
    let bin_dir = tmp.join("bin");
    let work_dir = tmp.join("work %h $HOME dir");
    let unit_dir = tmp.join("systemd-user");
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&work_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let addon_bin = create_test_binary(&bin_dir, "webhook", 0o755);
    let addon_link = bin_dir.join("webhook-link");
    std::os::unix::fs::symlink(&addon_bin, &addon_link).unwrap();
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);
    let canon_addon = std::fs::canonicalize(&addon_bin).unwrap();

    let env = ServiceEnv {
        platform: ServicePlatform::Systemd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: Some(tmp.join("run")),
        state_dir: state_dir.clone(),
        service_dir_override: Some(unit_dir.clone()),
        uid: Some(1000),
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: Some(hogman_bin.clone()),
    };

    let spec = ManagedAddonServiceSpec {
        exec: vec![
            addon_link.display().to_string(),
            "--tpl".to_owned(),
            "%h/$HOME/say \"hi\" \\end".to_owned(),
        ],
        cwd: Some(work_dir.display().to_string()),
    };

    let runner = MockRunner::with_outputs(vec![
        MockRunner::ok("PATH=/usr/bin"), // show-environment
        MockRunner::ok(""),              // daemon-reload
        MockRunner::ok(""),              // enable
        MockRunner::ok(""),              // restart
    ]);
    let outcome = install_addon_service(&env, &runner, "webhook", &spec)
        .expect("install systemd addon");
    let expected_unit = if crate::dev_guard::IS_DEV_CLIENT {
        "hogman-dev-addon-webhook.service"
    } else {
        "hogman-addon-webhook.service"
    };
    assert_eq!(systemd::systemd_addon_unit_name("webhook").unwrap(), expected_unit);
    assert!(matches!(
        outcome,
        AddonServiceInstallOutcome::Installed {
            ref name,
            ref label,
            started: true,
            ..
        } if name == "webhook" && label == expected_unit
    ));

    let unit_file = unit_dir.join(expected_unit);
    assert_eq!(
        std::fs::symlink_metadata(&unit_file).unwrap().permissions().mode() & 0o777,
        0o644
    );
    let unit_text = std::fs::read_to_string(&unit_file).unwrap();
    let expected_daemon_unit = systemd_unit_name(ServiceKind::Daemon);
    assert!(unit_text.contains(&format!("After={expected_daemon_unit}")));
    assert!(unit_text.contains(&format!("Wants={expected_daemon_unit}")));
    assert!(unit_text.contains(&format!("ExecStart={}", canon_addon.display())));
    assert!(
        unit_text.contains("\"%%h/$$HOME/say \\\"hi\\\" \\\\end\""),
        "ExecStart escaping mismatch:\n{unit_text}"
    );
    let canon_work = std::fs::canonicalize(&work_dir).unwrap();
    let expected_cwd_line = format!(
        "WorkingDirectory={}\n",
        canon_work.display().to_string().replace('%', "%%")
    );
    assert!(
        unit_text.contains(&expected_cwd_line),
        "WorkingDirectory must be unquoted with only '%' escaped as '%%' (expected {expected_cwd_line:?}):\n{unit_text}"
    );
    assert!(
        !unit_text.contains("WorkingDirectory=\""),
        "systemd WorkingDirectory= MUST NOT be C-quoted (systemd.exec(5) does not strip quotes):\n{unit_text}"
    );
    // Direct unit check on escape_systemd_working_directory + render_systemd_addon_unit:
    assert_eq!(
        systemd::escape_systemd_working_directory("WorkingDirectory", "/opt/my app/%h").unwrap(),
        "/opt/my app/%%h"
    );
    assert!(systemd::escape_systemd_working_directory("WorkingDirectory", "/opt/bad\nline").is_err());
    let rendered_cwd_check = systemd::render_systemd_addon_unit(
        "webhook",
        &["/usr/local/bin/webhook".to_owned()],
        Some("/opt/my app/%h"),
        "/opt/hogman-state",
        "/usr/local/bin/hogman",
    )
    .unwrap();
    assert!(
        rendered_cwd_check.contains("WorkingDirectory=/opt/my app/%%h\n"),
        "expected unquoted WorkingDirectory=/opt/my app/%%h:\n{rendered_cwd_check}"
    );
    assert!(unit_text.contains("Environment=\"HOGMAN_BIN="));
    assert!(unit_text.contains("Environment=\"HOGMAN_STATE_DIR="));
    assert!(
        !unit_text.contains("Environment=\"PATH=") && !unit_text.contains("Environment=PATH="),
        "systemd unit must NEVER edit PATH:\n{unit_text}"
    );
    assert!(unit_text.contains("Restart=on-failure"));
    assert!(unit_text.contains("RestartSec=5"));
    assert!(unit_text.contains("UMask=0077"));
    assert!(unit_text.contains("NoNewPrivileges=yes"));
    assert!(
        !unit_text.contains("PrivateTmp="),
        "addon systemd unit MUST OMIT PrivateTmp=yes:\n{unit_text}"
    );

    let calls = runner.recorded_calls();
    assert_eq!(calls[1].1, vec!["--user", "daemon-reload"]);
    assert_eq!(calls[2].1, vec!["--user", "enable", expected_unit]);
    assert_eq!(calls[3].1, vec!["--user", "restart", expected_unit]);

    // Refuse symlinked systemd/user dir on install and uninstall!
    let decoy_dir = tmp.join("systemd-decoy");
    std::fs::create_dir_all(&decoy_dir).unwrap();
    let decoy_unit = decoy_dir.join(expected_unit);
    std::fs::write(&decoy_unit, b"keep-me").unwrap();
    let sym_dir = tmp.join("systemd-symlink");
    std::os::unix::fs::symlink(&decoy_dir, &sym_dir).unwrap();
    let sym_env = ServiceEnv {
        service_dir_override: Some(sym_dir),
        ..env.clone()
    };
    assert!(install_addon_service(&sym_env, &MockRunner::default(), "webhook", &spec).is_err());
    assert!(uninstall_addon_service(&sym_env, &MockRunner::default(), "webhook").is_err());
    assert_eq!(std::fs::read(&decoy_unit).unwrap(), b"keep-me");

    // Status + uninstall lifecycle (real systemd 255 D-Bus order: MainPID first, no `--value`).
    let status_runner = MockRunner::with_outputs(vec![
        MockRunner::ok("PATH=/usr/bin"),
        MockRunner::ok("MainPID=9090\nActiveState=active\nUnitFileState=enabled\n"),
    ]);
    let st = addon_service_status(&env, &status_runner, "webhook").unwrap();
    assert!(st.installed && st.running && st.enabled);
    assert_eq!(st.pid, Some(9090));
    assert!(st.log_path.is_none());
    assert!(
        status_runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|(_, args)| !args.iter().any(|a| a == "--value")),
        "systemctl show must not pass --value (D-Bus order ignores --property order)"
    );

    let un_runner = MockRunner::with_outputs(vec![
        MockRunner::ok("PATH=/usr/bin"),
        MockRunner::ok(""),
        MockRunner::ok(""),
    ]);
    let un = uninstall_addon_service(&env, &un_runner, "webhook").unwrap();
    assert!(un.removed);
    assert!(!unit_file.exists());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn systemd_show_parses_key_value_in_real_dbus_order_and_any_permutation() {
    // Real systemd 255 output order (MainPID first, ActiveState second, UnitFileState third).
    let (running, enabled, pid, detail) = systemd::parse_systemd_show_values(
        "MainPID=471409\nActiveState=active\nUnitFileState=enabled\n",
    );
    assert!(running);
    assert!(enabled);
    assert_eq!(pid, Some(471409));
    assert_eq!(detail, "active (pid 471409, enabled)");

    // Arbitrary permutation + MainPID=0 + inactive state.
    let (running, enabled, pid, detail) = systemd::parse_systemd_show_values(
        "UnitFileState=disabled\nMainPID=0\nActiveState=inactive\n",
    );
    assert!(!running);
    assert!(!enabled);
    assert_eq!(pid, None);
    assert_eq!(detail, "inactive (disabled)");

    // Partial output with unknown property ignored.
    let (running, enabled, pid, detail) =
        systemd::parse_systemd_show_values("SubState=failed\nActiveState=failed\n");
    assert!(!running);
    assert!(!enabled);
    assert_eq!(pid, None);
    assert_eq!(detail, "failed");

    // Bare positional lines without Key=Value are ignored rather than misparsing PID as ActiveState.
    let (running, enabled, pid, detail) =
        systemd::parse_systemd_show_values("471409\nactive\nenabled\n");
    assert!(!running);
    assert!(!enabled);
    assert_eq!(pid, None);
    assert_eq!(detail, "inactive");
}

#[test]
fn d129_windows_addon_task_xml_utf16le_bom_sid_escaping_and_temp_cleanup() {
    let tmp = make_temp_dir("d129-win-addon");
    let bin_dir = tmp.join("bin");
    let work_dir = tmp.join("work dir");
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&work_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[cfg(windows)]
    {
        crate::windows_acl::apply_windows_owner_only_dacl(&tmp).unwrap();
        crate::windows_acl::apply_windows_owner_only_dacl(&bin_dir).unwrap();
        crate::windows_acl::apply_windows_owner_only_dacl(&work_dir).unwrap();
    }

    let addon_bin = create_test_binary(&bin_dir, "bridge.exe", 0o755);
    let canon_addon = strip_windows_verbatim_prefix(&std::fs::canonicalize(&addon_bin).unwrap());
    let canon_work = strip_windows_verbatim_prefix(&std::fs::canonicalize(&work_dir).unwrap());
    let test_sid = "S-1-5-21-1000-2000-3000-1001";

    let env = ServiceEnv {
        platform: ServicePlatform::Windows,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: state_dir.clone(),
        service_dir_override: None,
        uid: None,
        sudo_uid: None,
        windows_user_sid: Some(test_sid.to_owned()),
        hogman_bin: None,
    };

    // Custom runner that captures the live temp XML file bytes & permissions BEFORE the drop guard removes it.
    struct XmlCaptureRunner {
        fail_create: bool,
        calls: Mutex<Vec<(String, Vec<String>)>>,
        captured_xml_bytes: Mutex<Option<Vec<u8>>>,
        captured_xml_path: Mutex<Option<PathBuf>>,
    }
    impl CommandRunner for XmlCaptureRunner {
        fn run(&self, program: &str, args: &[String]) -> io::Result<CmdOutput> {
            self.calls
                .lock()
                .unwrap()
                .push((program.to_owned(), args.to_vec()));
            if let Some(pos) = args.iter().position(|a| a == "/XML") {
                let p = PathBuf::from(&args[pos + 1]);
                let raw = std::fs::read(&p)?;
                *self.captured_xml_bytes.lock().unwrap() = Some(raw);
                *self.captured_xml_path.lock().unwrap() = Some(p);
                if self.fail_create {
                    return Ok(CmdOutput {
                        success: false,
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: "ERROR: mocked create failure".to_owned(),
                    });
                }
            }
            Ok(CmdOutput {
                success: true,
                exit_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    let spec = ManagedAddonServiceSpec {
        exec: vec![
            addon_bin.display().to_string(),
            "--arg".to_owned(),
            r#"$HOME say "hi" \end\"#.to_owned(),
            "a&b<c>".to_owned(),
        ],
        cwd: Some(work_dir.display().to_string()),
    };

    let capture = XmlCaptureRunner {
        fail_create: false,
        calls: Mutex::new(Vec::new()),
        captured_xml_bytes: Mutex::new(None),
        captured_xml_path: Mutex::new(None),
    };
    let outcome = install_addon_service(&env, &capture, "auth-bridge", &spec)
        .expect("install Windows addon task via XML 1.2");

    let expected_task = if crate::dev_guard::IS_DEV_CLIENT {
        r"\HogmanDevAddon-auth-bridge"
    } else {
        r"\HogmanAddon-auth-bridge"
    };
    assert_eq!(
        windows::windows_addon_task_name("auth-bridge").unwrap(),
        expected_task
    );
    assert!(matches!(
        outcome,
        AddonServiceInstallOutcome::Installed {
            ref name,
            ref label,
            started: true,
            ..
        } if name == "auth-bridge" && label == expected_task
    ));

    // Verify schtasks.exe invocation used `/Create /F /TN <task> /XML <temp>` + `/Run /TN <task>`.
    let calls = capture.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "schtasks.exe");
    assert_eq!(calls[0].1[0], "/Create");
    assert_eq!(calls[0].1[1], "/F");
    assert_eq!(calls[0].1[2], "/TN");
    assert_eq!(calls[0].1[3], expected_task);
    assert_eq!(calls[0].1[4], "/XML");
    assert_eq!(calls[1].0, "schtasks.exe");
    assert_eq!(calls[1].1, vec!["/Run", "/TN", expected_task]);

    // Verify temp XML file was inside `<state_dir>` AND was cleaned up by RAII drop guard!
    let xml_path = capture.captured_xml_path.lock().unwrap().clone().unwrap();
    assert!(
        xml_path.starts_with(resolve_clean_absolute_path(&state_dir).unwrap()),
        "temp XML must live inside state_dir: {}",
        xml_path.display()
    );
    assert!(
        !xml_path.exists(),
        "temp XML must be deleted by RAII drop guard on success"
    );

    // Decode UTF-16LE + BOM and verify every required Task Scheduler XML 1.2 directive!
    let raw_bytes = capture.captured_xml_bytes.lock().unwrap().clone().unwrap();
    let xml = decode_utf16le_with_bom(&raw_bytes);
    assert!(xml.contains("<?xml version=\"1.0\" encoding=\"UTF-16\"?>"));
    assert!(xml.contains("<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"));
    assert_eq!(
        xml.matches(&format!("<UserId>{test_sid}</UserId>")).count(),
        2,
        "SID must appear in BOTH LogonTrigger and Principal:\n{xml}"
    );
    assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
    assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
    assert!(!xml.contains("HighestAvailable") && !xml.contains("S4U") && !xml.contains("Password"));
    assert!(xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
    assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
    assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
    assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    assert!(xml.contains("<Interval>PT1M</Interval>") && xml.contains("<Count>999</Count>"));
    assert!(xml.contains("<Enabled>true</Enabled>"));
    assert!(
        !xml.contains("<Environment>"),
        "Task Scheduler XML 1.2 must not invent unsupported <Environment> tag:\n{xml}"
    );
    assert!(xml.contains(&format!("<Command>{}</Command>", canon_addon.display())));
    assert!(
        xml.contains(
            "<Arguments>--arg &quot;$HOME say \\&quot;hi\\&quot; \\end\\\\&quot; a&amp;b&lt;c&gt;</Arguments>"
        ),
        "CommandLineToArgvW + XML escaping mismatch:\n{xml}"
    );
    assert!(xml.contains(&format!(
        "<WorkingDirectory>{}</WorkingDirectory>",
        canon_work.display()
    )));

    // Verify temp XML is ALSO deleted when schtasks /Create fails!
    let fail_capture = XmlCaptureRunner {
        fail_create: true,
        calls: Mutex::new(Vec::new()),
        captured_xml_bytes: Mutex::new(None),
        captured_xml_path: Mutex::new(None),
    };
    assert!(install_addon_service(&env, &fail_capture, "auth-bridge", &spec).is_err());
    let failed_xml_path = fail_capture
        .captured_xml_path
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert!(
        !failed_xml_path.exists(),
        "temp XML must be deleted by RAII drop guard on error"
    );

    // Single-arg exec omits <Arguments>, and None cwd omits <WorkingDirectory>.
    let minimal_xml = windows::render_windows_addon_task_xml(
        "minimal",
        test_sid,
        &[r"C:\Program Files\App\app.exe".to_owned()],
        None,
    )
    .unwrap();
    assert!(minimal_xml.contains(r"<Command>C:\Program Files\App\app.exe</Command>"));
    assert!(!minimal_xml.contains("<Arguments>"));
    assert!(!minimal_xml.contains("<WorkingDirectory>"));

    // `%` in <Command>, <Arguments>, AND <WorkingDirectory> MUST ALL fail closed on Windows!
    assert!(
        windows::render_windows_addon_task_xml(
            "bad-cmd-pct",
            test_sid,
            &[r"C:\tools\%PUBLIC%\x.exe".to_owned()],
            None,
        )
        .is_err(),
        "Windows Task Scheduler XML must reject '%' in <Command>"
    );
    assert!(
        windows::render_windows_addon_task_xml(
            "bad-cwd-pct",
            test_sid,
            &[r"C:\App\app.exe".to_owned()],
            Some(r"C:\Users\%TEMP%\work"),
        )
        .is_err(),
        "Windows Task Scheduler XML must reject '%' in <WorkingDirectory>"
    );
    assert!(
        windows::render_windows_addon_task_xml(
            "bad-pct",
            test_sid,
            &[r"C:\App\app.exe".to_owned(), "--fmt".to_owned(), "%h".to_owned()],
            None,
        )
        .is_err(),
        "Windows Task Scheduler XML must reject '%' in <Arguments>"
    );
    #[cfg(windows)]
    {
        // Also enforce '%' refusal directly inside verify_addon_service_spec on Windows even for real existing paths!
        let pct_dir = tmp.join("dir%TEMP%");
        std::fs::create_dir_all(&pct_dir).unwrap();
        crate::windows_acl::apply_windows_owner_only_dacl(&pct_dir).unwrap();
        let pct_bin = create_test_binary(&pct_dir, "tool.exe", 0o755);
        assert!(
            verify_addon_service_spec(
                "bad-win-cmd",
                &ManagedAddonServiceSpec {
                    exec: vec![pct_bin.display().to_string()],
                    cwd: None,
                },
            )
            .is_err(),
            "verify_addon_service_spec must reject '%' in exec[0] on Windows"
        );
        assert!(
            verify_addon_service_spec(
                "bad-win-cwd",
                &ManagedAddonServiceSpec {
                    exec: vec![addon_bin.display().to_string()],
                    cwd: Some(pct_dir.display().to_string()),
                },
            )
            .is_err(),
            "verify_addon_service_spec must reject '%' in cwd on Windows"
        );
    }
    assert!(
        windows::render_windows_addon_task_xml(
            "bad-sid",
            "not-a-sid",
            &[r"C:\App\app.exe".to_owned()],
            None,
        )
        .is_err(),
        "invalid Windows SID must fail closed"
    );

    // Status and locale-independent uninstall lifecycle.
    let status_runner = MockRunner::with_outputs(vec![MockRunner::ok(&format!(
        "TaskName: {expected_task}\nStatus: Running\n"
    ))]);
    let st = addon_service_status(&env, &status_runner, "auth-bridge").unwrap();
    assert!(st.installed && st.running && st.enabled);

    let un_runner = MockRunner::with_outputs(vec![MockRunner::ok(""), MockRunner::ok("")]);
    let un = uninstall_addon_service(&env, &un_runner, "auth-bridge").unwrap();
    assert!(un.removed);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_4401_group_writable_0775_dir_emits_homebrew_hint_while_failing_closed() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = make_temp_dir("macos-4401-hint");

    // 1. Immediate parent dir with 0775 (Apple Silicon Homebrew default) fails closed with hint.
    let gw_parent = tmp.join("brew-bin");
    std::fs::create_dir_all(&gw_parent).unwrap();
    std::fs::set_permissions(&gw_parent, std::fs::Permissions::from_mode(0o775)).unwrap();
    let bin_in_parent = create_test_binary(&gw_parent, "penhq", 0o755);
    let parent_err = verify_executable_binary(&bin_in_parent)
        .expect_err("0775 parent directory MUST still fail closed on macOS");
    let parent_msg = parent_err.to_string();
    assert!(parent_msg.contains("group- or world-writable"), "{parent_msg}");
    assert!(
        parent_msg.contains(&format!(
            "(on macOS Homebrew, tighten with `chmod g-w '{}'` or point exec[0] at a binary/venv you own)",
            gw_parent.display()
        )),
        "expected actionable macOS Homebrew hint on 0775 parent, got: {parent_msg}"
    );

    // 2. Ancestor dir with 0775 (e.g. Homebrew Cellar) fails closed with the same hint.
    let gw_anc = tmp.join("brew-cellar");
    std::fs::create_dir_all(&gw_anc).unwrap();
    std::fs::set_permissions(&gw_anc, std::fs::Permissions::from_mode(0o775)).unwrap();
    let safe_child = gw_anc.join("bin");
    std::fs::create_dir_all(&safe_child).unwrap();
    std::fs::set_permissions(&safe_child, std::fs::Permissions::from_mode(0o700)).unwrap();
    let bin_in_anc = create_test_binary(&safe_child, "penhq", 0o755);
    let anc_err = verify_executable_binary(&bin_in_anc)
        .expect_err("0775 ancestor directory MUST still fail closed on macOS");
    let anc_msg = anc_err.to_string();
    let canon_anc = std::fs::canonicalize(&gw_anc).unwrap();
    assert!(
        anc_msg.contains(&format!(
            "(on macOS Homebrew, tighten with `chmod g-w '{}'` or point exec[0] at a binary/venv you own)",
            canon_anc.display()
        )),
        "expected actionable macOS Homebrew hint on 0775 ancestor, got: {anc_msg}"
    );

    // 3. Direct verify_ancestor_dir_policy check: 0775 emits hint; 0777 world-writable does NOT emit chmod g-w.
    let my_uid = crate::peer_uid::current_uid().unwrap();
    let direct_775 = verify_ancestor_dir_policy(
        Path::new("/opt/homebrew/bin/tool"),
        Path::new("/opt/homebrew/bin"),
        true,
        true,
        false,
        my_uid,
        0o775,
        my_uid,
    )
    .expect_err("0775 parent must fail closed");
    assert!(
        direct_775.to_string().contains(
            "(on macOS Homebrew, tighten with `chmod g-w '/opt/homebrew/bin'` or point exec[0] at a binary/venv you own)"
        ),
        "unexpected 0775 policy error: {direct_775}"
    );

    let direct_777 = verify_ancestor_dir_policy(
        Path::new("/opt/world/bin/tool"),
        Path::new("/opt/world/bin"),
        true,
        true,
        false,
        my_uid,
        0o777,
        my_uid,
    )
    .expect_err("0777 parent must fail closed");
    assert!(
        !direct_777.to_string().contains("chmod g-w"),
        "0777 world-writable error must not emit chmod g-w hint: {direct_777}"
    );

    let _ = std::fs::set_permissions(&gw_parent, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::set_permissions(&gw_anc, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_4401_homebrew_hint_single_quotes_spaces_and_apostrophes() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = make_temp_dir("macos-4401-quote");

    // 1. Parent directory containing spaces -> single-quoted cleanly in `chmod g-w '...'`.
    let spaced_parent = tmp.join("my brew bin");
    std::fs::create_dir_all(&spaced_parent).unwrap();
    std::fs::set_permissions(&spaced_parent, std::fs::Permissions::from_mode(0o775)).unwrap();
    let bin = create_test_binary(&spaced_parent, "tool", 0o755);
    let err = verify_executable_binary(&bin)
        .expect_err("0775 parent with spaces MUST still fail closed on macOS")
        .to_string();
    assert!(
        err.contains(&format!(
            "(on macOS Homebrew, tighten with `chmod g-w '{}'` or point exec[0] at a binary/venv you own)",
            spaced_parent.display()
        )),
        "expected single-quoted path with space in hint, got: {err}"
    );

    // 2. Directory containing both spaces and a single quote -> `'` escaped as `'\''`.
    let my_uid = crate::peer_uid::current_uid().unwrap();
    let apo_err = verify_ancestor_dir_policy_for(
        "cwd",
        Path::new("/opt/bob's brew dir"),
        Path::new("/opt/bob's brew dir"),
        true,
        true,
        false,
        my_uid,
        0o775,
        my_uid,
    )
    .expect_err("0775 cwd with space and apostrophe must fail closed")
    .to_string();
    assert!(
        apo_err.contains(
            "(on macOS Homebrew, tighten with `chmod g-w '/opt/bob'\\''s brew dir'` or point cwd at a directory you own)"
        ),
        "expected POSIX single-quote escaping in hint, got: {apo_err}"
    );

    let _ = std::fs::set_permissions(&spaced_parent, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn maybe_uninstall_daemon_service_after_wipe_guards_remaining_pens_default_dir_and_no_service() {
    let tmp = make_temp_dir("wipe-uninstall-guards");
    let home = tmp.join("home");
    let state_dir = tmp.join("state");
    let agents_dir = home.join("Library").join("LaunchAgents");
    std::fs::create_dir_all(&agents_dir).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    let env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(home.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: state_dir.clone(),
        service_dir_override: Some(agents_dir.clone()),
        uid: Some(501),
        sudo_uid: None,
        windows_user_sid: None,
        hogman_bin: None,
    };

    // Plant a synthetic daemon launchd plist so an actual uninstall removes it and returns true.
    let plist_path = agents_dir.join(format!("{}.plist", launchd_label(ServiceKind::Daemon)));
    std::fs::write(&plist_path, "<plist/>").unwrap();

    // 1. remaining_pens > 0 -> must NOT uninstall.
    let runner1 = MockRunner::with_outputs(vec![]);
    assert!(!maybe_uninstall_daemon_service_after_wipe_with(
        &env, &runner1, 1, true, false
    ));
    assert!(runner1.recorded_calls().is_empty());
    assert!(plist_path.exists());

    // 2. !using_default_state_dir -> must NOT uninstall.
    let runner2 = MockRunner::with_outputs(vec![]);
    assert!(!maybe_uninstall_daemon_service_after_wipe_with(
        &env, &runner2, 0, false, false
    ));
    assert!(runner2.recorded_calls().is_empty());
    assert!(plist_path.exists());

    // 3. HOGMAN_NO_SERVICE truthy -> must NOT uninstall.
    let runner3 = MockRunner::with_outputs(vec![]);
    assert!(!maybe_uninstall_daemon_service_after_wipe_with(
        &env, &runner3, 0, true, true
    ));
    assert!(runner3.recorded_calls().is_empty());
    assert!(plist_path.exists());

    // 4. All guards satisfied (remaining_pens == 0, default state dir, no_service == false) ->
    //    uninstalls the daemon service and removes the plist.
    let runner4 = MockRunner::with_outputs(vec![MockRunner::ok("")]);
    assert!(maybe_uninstall_daemon_service_after_wipe_with(
        &env, &runner4, 0, true, false
    ));
    assert!(!runner4.recorded_calls().is_empty());
    assert!(!plist_path.exists());

    let _ = std::fs::remove_dir_all(&tmp);
}
