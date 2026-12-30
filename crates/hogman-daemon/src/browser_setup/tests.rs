use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::native_host::{
    AllowedOrigins, NATIVE_HOST_MANIFEST_FILENAME, OFFICIAL_CHROME_EXTENSION_IDS,
    OFFICIAL_FIREFOX_EXTENSION_IDS,
};
use crate::service::{CmdOutput, CommandRunner};

use super::*;

fn make_temp_dir(label: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("hm-bsetup-{label}-{}", hex::encode(rnd)));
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
struct MockRegRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
    responses: Mutex<VecDeque<io::Result<CmdOutput>>>,
}

impl MockRegRunner {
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

    fn err(stderr: &str) -> io::Result<CmdOutput> {
        Ok(CmdOutput {
            success: false,
            exit_code: Some(1),
            stdout: String::new(),
            stderr: stderr.to_owned(),
        })
    }

    fn recorded(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for MockRegRunner {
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

#[test]
fn macos_browser_setup_installs_overwrites_v1_cleanly_inspects_and_uninstalls() {
    let tmp = make_temp_dir("macos");
    let home = tmp.join("home");
    let state_dir = tmp.join("state");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);

    // Simulate installed Chrome + Firefox user profiles (and a stale V1 Chrome manifest).
    let app_support = home.join("Library").join("Application Support");
    let chrome_hosts = app_support
        .join("Google")
        .join("Chrome")
        .join("NativeMessagingHosts");
    std::fs::create_dir_all(&chrome_hosts).unwrap();
    std::fs::create_dir_all(app_support.join("Firefox")).unwrap();

    let chrome_manifest = chrome_hosts.join(NATIVE_HOST_MANIFEST_FILENAME);
    std::fs::write(
        &chrome_manifest,
        r#"{"name":"network.hogman.browser","path":"/old/v1/hogman","type":"stdio","allowed_origins":["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]}"#,
    )
    .unwrap();

    let env = BrowserSetupEnv {
        platform: BrowserPlatform::MacOs,
        home_dir: Some(home.clone()),
        xdg_config_home: None,
        local_app_data: None,
        app_data: None,
        state_dir: state_dir.clone(),
    };

    // Pure V2 overwrite succeeds directly with ZERO --force flag!
    let outcome = install_browser_setup(
        &env,
        &MockRegRunner::default(),
        &BrowserSetupInstallRequest {
            binary_path: hogman_bin.clone(),
            register_all: false,
            allowed_origins: AllowedOrigins::official(),
        },
    )
    .expect("macos browser-setup must succeed");

    assert_eq!(outcome.registered.len(), 2);
    assert!(
        outcome
            .registered
            .iter()
            .any(|e| e.browser == BrowserKind::Chrome)
    );
    assert!(
        outcome
            .registered
            .iter()
            .any(|e| e.browser == BrowserKind::Firefox)
    );

    // Verify Chrome manifest contents & 0644 permissions (zero V2 suffix, exact official ID).
    let chrome_val: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&chrome_manifest).unwrap()).unwrap();
    assert_eq!(chrome_val["name"], "network.hogman.browser");
    assert_eq!(chrome_val["path"], outcome.launcher_path);
    assert_eq!(
        chrome_val["allowed_origins"],
        serde_json::json!([format!(
            "chrome-extension://{}/",
            OFFICIAL_CHROME_EXTENSION_IDS[0]
        )])
    );

    let ff_manifest = app_support
        .join("Mozilla")
        .join("NativeMessagingHosts")
        .join(NATIVE_HOST_MANIFEST_FILENAME);
    let ff_val: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&ff_manifest).unwrap()).unwrap();
    assert_eq!(ff_val["name"], "network.hogman.browser");
    assert_eq!(ff_val["path"], outcome.launcher_path);
    assert_eq!(
        ff_val["allowed_extensions"],
        serde_json::json!([OFFICIAL_FIREFOX_EXTENSION_IDS[0]])
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&chrome_manifest)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(
            std::fs::symlink_metadata(state_dir.join("bin"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(
            std::fs::symlink_metadata(&outcome.launcher_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    // Status inspection verifies launcher and both manifests.
    let status = inspect_browser_setup(&env, &MockRegRunner::default()).unwrap();
    assert!(status.launcher_present && status.launcher_valid);
    let chrome_st = status
        .browsers
        .iter()
        .find(|b| b.browser == BrowserKind::Chrome)
        .unwrap();
    assert!(chrome_st.detected && chrome_st.registered && chrome_st.valid);
    let ff_st = status
        .browsers
        .iter()
        .find(|b| b.browser == BrowserKind::Firefox)
        .unwrap();
    assert!(ff_st.detected && ff_st.registered && ff_st.valid);

    // Refuse overwriting a symlink at network.hogman.browser.json!
    #[cfg(unix)]
    {
        let decoy = tmp.join("decoy.json");
        std::fs::write(&decoy, b"untouched").unwrap();
        std::fs::remove_file(&chrome_manifest).unwrap();
        std::os::unix::fs::symlink(&decoy, &chrome_manifest).unwrap();
        let sym_err = install_browser_setup(
            &env,
            &MockRegRunner::default(),
            &BrowserSetupInstallRequest {
                binary_path: hogman_bin.clone(),
                register_all: false,
                allowed_origins: AllowedOrigins::official(),
            },
        )
        .expect_err("must refuse overwriting symlink manifest");
        assert!(sym_err.to_string().contains("symlink"), "{sym_err}");
        assert_eq!(std::fs::read(&decoy).unwrap(), b"untouched");
        std::fs::remove_file(&chrome_manifest).unwrap();
        // Restore regular manifest so uninstall tests both removals.
        install_browser_setup(
            &env,
            &MockRegRunner::default(),
            &BrowserSetupInstallRequest {
                binary_path: hogman_bin.clone(),
                register_all: false,
                allowed_origins: AllowedOrigins::official(),
            },
        )
        .unwrap();
    }

    // Refuse writable binary before touching manifests!
    #[cfg(unix)]
    {
        let bad_bin = create_test_binary(&bin_dir, "hogman-writable", 0o775);
        assert!(
            install_browser_setup(
                &env,
                &MockRegRunner::default(),
                &BrowserSetupInstallRequest {
                    binary_path: bad_bin,
                    register_all: false,
                    allowed_origins: AllowedOrigins::official(),
                },
            )
            .is_err()
        );
    }

    // Uninstall removes manifests + launcher cleanly.
    let un = uninstall_browser_setup(&env, &MockRegRunner::default()).unwrap();
    assert!(un.launcher_removed);
    assert_eq!(un.removed_manifests.len(), 2);
    assert!(!chrome_manifest.exists());
    assert!(!ff_manifest.exists());
    assert!(!Path::new(&outcome.launcher_path).exists());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn linux_browser_setup_uses_xdg_config_and_register_all() {
    let tmp = make_temp_dir("linux");
    let home = tmp.join("home");
    let xdg = tmp.join("xdg-config");
    let state_dir = tmp.join("state");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);

    let env = BrowserSetupEnv {
        platform: BrowserPlatform::Linux,
        home_dir: Some(home.clone()),
        xdg_config_home: Some(xdg.clone()),
        local_app_data: None,
        app_data: None,
        state_dir,
    };

    // Without profile dirs and register_all=false, nothing is written.
    let empty = install_browser_setup(
        &env,
        &MockRegRunner::default(),
        &BrowserSetupInstallRequest {
            binary_path: hogman_bin.clone(),
            register_all: false,
            allowed_origins: AllowedOrigins::official(),
        },
    )
    .unwrap();
    assert!(empty.registered.is_empty());

    // With register_all=true, all Linux Chromium + Firefox/LibreWolf manifests are written.
    let all = install_browser_setup(
        &env,
        &MockRegRunner::default(),
        &BrowserSetupInstallRequest {
            binary_path: hogman_bin,
            register_all: true,
            allowed_origins: AllowedOrigins::official(),
        },
    )
    .unwrap();
    assert_eq!(all.registered.len(), 7);
    assert!(
        xdg.join("google-chrome")
            .join("NativeMessagingHosts")
            .join(NATIVE_HOST_MANIFEST_FILENAME)
            .is_file()
    );
    assert!(
        home.join(".mozilla")
            .join("native-messaging-hosts")
            .join(NATIVE_HOST_MANIFEST_FILENAME)
            .is_file()
    );
    assert!(
        home.join(".librewolf")
            .join("native-messaging-hosts")
            .join(NATIVE_HOST_MANIFEST_FILENAME)
            .is_file()
    );
    // Lower #12: Newly created missing browser profile roots MUST have mode 0700 on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for created_root in [
            xdg.join("google-chrome"),
            xdg.join("google-chrome").join("NativeMessagingHosts"),
            home.join(".mozilla"),
            home.join(".mozilla").join("native-messaging-hosts"),
        ] {
            let mode = std::fs::symlink_metadata(&created_root)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode,
                0o700,
                "created browser profile root '{}' must have mode 0700 (got {:04o})",
                created_root.display(),
                mode
            );
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn inspect_manifest_requires_exact_official_allowlist_and_strips_windows_verbatim_path() {
    let tmp = make_temp_dir("manifest-allowlist");
    let launcher = tmp.join("hogman-native-host");
    let manifest_path = tmp.join(NATIVE_HOST_MANIFEST_FILENAME);

    // 1. Exact official Chrome manifest passes.
    let ok_json = render_manifest_for_format(
        ManifestFormat::Chrome,
        &launcher,
        &AllowedOrigins::official(),
    )
    .unwrap();
    std::fs::write(&manifest_path, &ok_json).unwrap();
    let (reg, valid, _) = inspect_manifest_file(&manifest_path, ManifestFormat::Chrome, &launcher);
    assert!(reg && valid);

    // 2. Unofficial extension ID MUST fail inspection (`valid == false`).
    let unofficial = serde_json::json!({
        "name": "network.hogman.browser",
        "path": launcher.display().to_string(),
        "type": "stdio",
        "allowed_origins": ["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]
    });
    std::fs::write(&manifest_path, serde_json::to_vec(&unofficial).unwrap()).unwrap();
    let (reg, valid, detail) =
        inspect_manifest_file(&manifest_path, ManifestFormat::Chrome, &launcher);
    assert!(
        reg && !valid,
        "unofficial ID must fail inspection: {detail}"
    );

    // 3. Official + extra unofficial ID MUST fail inspection (`valid == false`).
    let extra = serde_json::json!({
        "name": "network.hogman.browser",
        "path": launcher.display().to_string(),
        "type": "stdio",
        "allowed_origins": [
            format!("chrome-extension://{}/", OFFICIAL_CHROME_EXTENSION_IDS[0]),
            "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/"
        ]
    });
    std::fs::write(&manifest_path, serde_json::to_vec(&extra).unwrap()).unwrap();
    let (reg, valid, detail) =
        inspect_manifest_file(&manifest_path, ManifestFormat::Chrome, &launcher);
    assert!(
        reg && !valid,
        "extra unofficial ID must fail inspection: {detail}"
    );

    // 4. Exact official Firefox manifest passes; extra Firefox ID fails.
    let ok_ff = render_manifest_for_format(
        ManifestFormat::Firefox,
        &launcher,
        &AllowedOrigins::official(),
    )
    .unwrap();
    std::fs::write(&manifest_path, &ok_ff).unwrap();
    let (reg, valid, _) = inspect_manifest_file(&manifest_path, ManifestFormat::Firefox, &launcher);
    assert!(reg && valid);

    let extra_ff = serde_json::json!({
        "name": "network.hogman.browser",
        "path": launcher.display().to_string(),
        "type": "stdio",
        "allowed_extensions": [
            OFFICIAL_FIREFOX_EXTENSION_IDS[0],
            "rogue@evil.example"
        ]
    });
    std::fs::write(&manifest_path, serde_json::to_vec(&extra_ff).unwrap()).unwrap();
    let (reg, valid, detail) =
        inspect_manifest_file(&manifest_path, ManifestFormat::Firefox, &launcher);
    assert!(
        reg && !valid,
        "extra Firefox ID must fail inspection: {detail}"
    );

    // 5. Windows verbatim `\\?\` prefix is stripped in rendered manifest `"path"`.
    let verbatim_win = Path::new(r"\\?\C:\ProgramData\hogman\bin\hogman-native-host.exe");
    let win_chrome = render_manifest_for_format(
        ManifestFormat::Chrome,
        verbatim_win,
        &AllowedOrigins::official(),
    )
    .expect("Windows verbatim path renders cleanly");
    let win_val: serde_json::Value = serde_json::from_str(&win_chrome).unwrap();
    assert_eq!(
        win_val["path"],
        r"C:\ProgramData\hogman\bin\hogman-native-host.exe"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn windows_browser_setup_uses_hkcu_reg_exe_argv_without_cmd() {
    let tmp = make_temp_dir("windows");
    let local_app_data = tmp.join("LocalAppData");
    let app_data = tmp.join("AppData");
    let state_dir = tmp.join("state");
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let hogman_bin = create_test_binary(&bin_dir, "hogman", 0o755);

    // Simulate detected Chrome + Firefox profile dirs.
    std::fs::create_dir_all(local_app_data.join(r"Google\Chrome\User Data")).unwrap();
    std::fs::create_dir_all(app_data.join(r"Mozilla\Firefox")).unwrap();

    let env = BrowserSetupEnv {
        platform: BrowserPlatform::Windows,
        home_dir: None,
        xdg_config_home: None,
        local_app_data: Some(local_app_data),
        app_data: Some(app_data),
        state_dir: state_dir.clone(),
    };

    // 7 targets: Chrome (profile hit -> add), Chromium (query miss), Brave (query miss),
    // Edge (query miss), Vivaldi (query miss), Firefox (profile hit -> add), LibreWolf (query miss).
    let runner = MockRegRunner::with_outputs(vec![
        MockRegRunner::ok(""),           // Chrome reg add
        MockRegRunner::err("not found"), // Chromium query
        MockRegRunner::err("not found"), // Brave query
        MockRegRunner::err("not found"), // Edge query
        MockRegRunner::err("not found"), // Vivaldi query
        MockRegRunner::ok(""),           // Firefox reg add
        MockRegRunner::err("not found"), // LibreWolf query
    ]);

    let out = install_browser_setup(
        &env,
        &runner,
        &BrowserSetupInstallRequest {
            binary_path: hogman_bin,
            register_all: false,
            allowed_origins: AllowedOrigins::official(),
        },
    )
    .expect("windows browser-setup must succeed");

    assert_eq!(out.registered.len(), 2);
    let calls = runner.recorded();
    for (prog, args) in &calls {
        assert_eq!(prog, "reg.exe");
        assert!(
            !args
                .iter()
                .any(|a| a.eq_ignore_ascii_case("cmd") || a == "/c")
        );
        assert!(!args.iter().any(|a| a.starts_with("HKLM")));
    }
    assert!(calls.iter().any(|(_, args)| {
        args.first().map(String::as_str) == Some("add")
            && args.get(1).map(String::as_str)
                == Some(r"HKCU\Software\Google\Chrome\NativeMessagingHosts\network.hogman.browser")
    }));
    assert!(calls.iter().any(|(_, args)| {
        args.first().map(String::as_str) == Some("add")
            && args.get(1).map(String::as_str)
                == Some(r"HKCU\Software\Mozilla\NativeMessagingHosts\network.hogman.browser")
    }));

    // Uninstall removes keys, manifests, and launcher.
    let un_runner = MockRegRunner::with_outputs(vec![
        MockRegRunner::ok(""),
        MockRegRunner::err("not found"),
        MockRegRunner::err("not found"),
        MockRegRunner::err("not found"),
        MockRegRunner::err("not found"),
        MockRegRunner::ok(""),
        MockRegRunner::err("not found"),
    ]);
    let un = uninstall_browser_setup(&env, &un_runner).unwrap();
    assert!(un.launcher_removed);
    assert_eq!(un.removed_manifests.len(), 2);
    assert_eq!(un.removed_registry_keys.len(), 2);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn rx04_windows_reg_query_parser_rejects_prefix_and_suffix_hijacks_and_matches_case_insensitively()
{
    use super::windows::{normalize_windows_reg_path, parse_reg_query_default_sz};

    let expected = normalize_windows_reg_path(r"C:\ProgramData\Hogman\native-host-chrome.json");

    // 1. Valid exact match with different casing + localized German `(Standard)` label.
    let valid_out = "\r\nHKEY_CURRENT_USER\\Software\\Google\\Chrome\\NativeMessagingHosts\\network.hogman.browser\r\n    (Standard)    REG_SZ    c:\\programdata\\HOGMAN\\native-host-chrome.json\r\n";
    let parsed = parse_reg_query_default_sz(valid_out).expect("must parse REG_SZ value");
    assert_eq!(normalize_windows_reg_path(&parsed), expected);

    // 2. Suffix hijack (`...json.evil`) MUST NOT match.
    let suffix_hijack = "\nHKEY_CURRENT_USER\\...\n    (Default)    REG_SZ    C:\\ProgramData\\Hogman\\native-host-chrome.json.evil\n";
    let parsed_suffix = parse_reg_query_default_sz(suffix_hijack).unwrap();
    assert_ne!(normalize_windows_reg_path(&parsed_suffix), expected);

    // 3. Prefix hijack (`D:\evil\...`) MUST NOT match.
    let prefix_hijack = "\nHKEY_CURRENT_USER\\...\n    (Default)    REG_SZ    D:\\evil\\C:\\ProgramData\\Hogman\\native-host-chrome.json\n";
    let parsed_prefix = parse_reg_query_default_sz(prefix_hijack).unwrap();
    assert_ne!(normalize_windows_reg_path(&parsed_prefix), expected);

    // 4. Non-REG_SZ type (e.g. REG_EXPAND_SZ) must not be accepted as REG_SZ.
    let wrong_type = "\nHKEY_CURRENT_USER\\...\n    (Default)    REG_EXPAND_SZ    C:\\ProgramData\\Hogman\\native-host-chrome.json\n";
    assert_eq!(parse_reg_query_default_sz(wrong_type), None);
}
