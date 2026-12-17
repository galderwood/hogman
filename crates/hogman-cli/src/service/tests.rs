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
    let rel_err = verify_executable_binary(Path::new("./hogman")).expect_err("must refuse relative");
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
    assert!(render_launchd_plist("network.hogman.daemon", &["/a\nb".to_owned()]).is_err());

    let env = ServiceEnv {
        platform: ServicePlatform::Launchd,
        home_dir: Some(tmp.clone()),
        xdg_config_home: None,
        xdg_runtime_dir: None,
        state_dir: state_dir.clone(),
        explicit_state_dir: false,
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
            hostd_config: None,
        },
    )
    .expect("install launchd daemon");

    let plist_file = agents_dir.join("network.hogman.daemon.plist");
    assert!(matches!(
        out,
        ServiceInstallOutcome::Installed {
            kind: ServiceKind::Daemon,
            platform: ServicePlatform::Launchd,
            ref label,
            started: true,
            ..
        } if label == launchd_label(ServiceKind::Daemon)
    ));
    let plist_text = std::fs::read_to_string(&plist_file).unwrap();
    assert!(plist_text.contains("<string>network.hogman.daemon</string>"));
    assert!(plist_text.contains("<key>RunAtLoad</key>\n    <true/>"));
    assert!(plist_text.contains("<key>KeepAlive</key>\n    <true/>"));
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

    // Install hostd.
    let hostd_runner = MockRunner::with_outputs(vec![
        MockRunner::err(3, "Could not find service"),
        MockRunner::ok(""),
    ]);
    let hostd_out = install_service(
        &env,
        &hostd_runner,
        &ServiceInstallRequest {
            kind: ServiceKind::Hostd,
            binary_path: hostd_bin,
            hostd_config: None,
        },
    )
    .expect("install launchd hostd");
    assert!(matches!(
        hostd_out,
        ServiceInstallOutcome::Installed {
            kind: ServiceKind::Hostd,
            ..
        }
    ));
    let hostd_plist = std::fs::read_to_string(agents_dir.join("network.hogman.hostd.plist")).unwrap();
    assert!(hostd_plist.contains("<string>network.hogman.hostd</string>"));
    assert!(hostd_plist.contains("<string>serve</string>"));
    assert!(hostd_plist.contains("<string>--config</string>"));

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
                hostd_config: None,
            },
        )
        .expect_err("must refuse overwriting symlink plist");
        assert!(sym_err.to_string().contains("symlink"), "{sym_err}");
        assert_eq!(std::fs::read(&decoy).unwrap(), b"keep");
        std::fs::remove_file(&plist_file).unwrap();
    }

    // Uninstall removes hostd plist cleanly.
    let un_runner = MockRunner::with_outputs(vec![MockRunner::ok("")]);
    let un = uninstall_service(&env, &un_runner, ServiceKind::Hostd).unwrap();
    assert!(un.removed);
    assert!(!agents_dir.join("network.hogman.hostd.plist").exists());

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
        explicit_state_dir: false,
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
            hostd_config: None,
        },
    )
    .expect("quiet skip must return Ok(Skipped)");
    match skip_out {
        ServiceInstallOutcome::Skipped { hint, .. } => {
            assert_eq!(
                hint,
                "systemd --user is not available here; run 'hogman daemon' in the foreground when needed."
            );
        }
        other => panic!("expected Skipped, got {other:?}"),
    }
    assert!(
        !unit_dir.join(systemd_unit_name(ServiceKind::Daemon)).exists(),
        "skipped install must not leave unit files behind"
    );

    // 2. Full install + status + uninstall when user systemd bus is active.
    let env_active = ServiceEnv {
        xdg_runtime_dir: Some(tmp.join("run")),
        ..env_headless
    };
    let ok_runner = MockRunner::with_outputs(vec![
        MockRunner::ok("PATH=/usr/bin"), // show-environment
        MockRunner::ok(""),              // daemon-reload
        MockRunner::ok(""),              // enable --now
    ]);
    let inst = install_service(
        &env_active,
        &ok_runner,
        &ServiceInstallRequest {
            kind: ServiceKind::Hostd,
            binary_path: hostd_bin,
            hostd_config: None,
        },
    )
    .expect("install systemd hostd");
    assert!(matches!(inst, ServiceInstallOutcome::Installed { started: true, .. }));
    let hostd_unit_path = unit_dir.join("hogman-hostd.service");
    let hostd_unit_text = std::fs::read_to_string(&hostd_unit_path).unwrap();
    assert!(hostd_unit_text.contains("serve --config"));
    assert!(hostd_unit_text.contains("UMask=0077"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&hostd_unit_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "systemd unit must be 0644");
    }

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

    assert_eq!(windows_task_name(ServiceKind::Daemon), r"\HogmanDaemon");
    assert_eq!(windows_task_name(ServiceKind::Hostd), r"\HogmanHostd");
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
        explicit_state_dir: false,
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
            hostd_config: None,
        },
    )
    .expect("install windows scheduled task");
    assert!(matches!(inst, ServiceInstallOutcome::Installed { started: true, .. }));

    let calls = runner.recorded_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "schtasks.exe");
    assert!(!calls[0].1.iter().any(|a| a.eq_ignore_ascii_case("cmd") || a == "/c"));
    assert!(!calls[0].1.iter().any(|a| a.eq_ignore_ascii_case("HIGHEST")));
    assert!(calls[0].1.contains(&"ONLOGON".to_owned()));
    assert!(calls[0].1.contains(&r"\HogmanDaemon".to_owned()));
    assert_eq!(calls[1].0, "schtasks.exe");
    assert_eq!(calls[1].1, vec!["/Run", "/TN", r"\HogmanDaemon"]);

    let status_runner = MockRunner::with_outputs(vec![MockRunner::ok(
        "TaskName: \\HogmanDaemon\nStatus: Running\n",
    )]);
    let st = service_status(&env, &status_runner, ServiceKind::Daemon).unwrap();
    assert!(st.installed && st.running && st.enabled);

    let un_runner = MockRunner::with_outputs(vec![MockRunner::ok(""), MockRunner::ok("")]);
    let un = uninstall_service(&env, &un_runner, ServiceKind::Daemon).unwrap();
    assert!(un.removed);

    let _ = std::fs::remove_dir_all(&tmp);
}
