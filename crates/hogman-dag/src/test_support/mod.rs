//! Acyclic Layer-0 shared test fixtures (`DagFixture`, `TempStateDir`, `LockGraph`).
//!
//! Compiled strictly under `#[cfg(any(test, feature = "test-support"))]`; never included in
//! normal production `--bins --lib` builds.

pub mod dag;
pub mod lock_boundary;
pub mod source_audit;
pub mod temp_dir;

pub use dag::{AddedDevice, DagFixture};
pub use lock_boundary::LockGraph;
pub use temp_dir::TempStateDir;

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::{
        Ed25519SecretKey, HostShareEntry, HostShareKind, LogOp, SetDeviceHostOp, decrypt_directory,
        unwrap_gmk, verify_and_decrypt_host_shares,
    };

    use super::{DagFixture, LockGraph, TempStateDir};

    #[test]
    fn dag_fixture_full_lifecycle_genesis_add_grant_revoke_rotate_checkpoint_dir_shares() {
        let mut fx = DagFixture::new_pen_with_options("farmpen", true, true);
        assert_eq!(fx.pen_slug, "farmpen");
        assert_eq!(fx.state.head_seq(), 1);
        assert_eq!(fx.state.owner_epoch(), 1);
        assert_eq!(fx.state.gmk_epoch(), 1);
        assert!(fx.owner_kem.is_some());
        assert!(fx.state.owner_ek_hash().is_some());
        assert!(fx.state.is_host_active(&fx.initial_device_pk));
        assert_eq!(fx.entries.len(), 1);

        // Add two devices: one client-only, one host with custom key.
        let dev1 = fx.add_device(false);
        assert_eq!(dev1.entry.body.seq, 2);
        assert!(fx.state.active_devices().contains_key(&dev1.pk));
        assert!(!fx.state.is_host_active(&dev1.pk));

        let custom_host_sk = Ed25519SecretKey::generate().expect("generate host sk");
        let dev2 = fx.add_device_with_key(custom_host_sk.clone(), true);
        assert_eq!(dev2.entry.body.seq, 3);
        assert_eq!(dev2.pk, custom_host_sk.public_key());
        assert!(fx.state.is_host_active(&dev2.pk));

        // Issue a CertGrant to dev2.
        let (grant_id, grant_entry) = fx.issue_grant(dev2.pk, 3_600);
        assert_eq!(grant_entry.body.seq, 4);
        assert!(fx.state.active_grants().contains_key(&grant_id));

        // Sign a directory snapshot and verify decryption.
        let signed_dir = fx.signed_directory();
        assert_eq!(signed_dir.body.dir_seq, 1);
        let dec_dir = signed_dir
            .verify_and_decrypt(
                &fx.group_id,
                &fx.owner_pk,
                fx.state.owner_epoch(),
                fx.state.gmk_epoch(),
                &fx.gmk,
            )
            .expect("decrypt signed directory");
        assert_eq!(dec_dir.pen_slug, "farmpen");

        // Publish SignedHostShares from dev2 and verify decryption.
        let shares_entry = HostShareEntry {
            slug: "web".to_owned(),
            kind: HostShareKind::Web,
            display_name: Some("Web App".to_owned()),
            stream_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        let signed_shares = fx.host_shares(&dev2.sk, 1, vec![shares_entry.clone()]);
        let dec_shares = verify_and_decrypt_host_shares(
            &fx.gmk,
            &fx.group_id,
            &dev2.pk,
            &signed_shares,
        )
        .expect("decrypt host shares");
        assert_eq!(dec_shares.shares, vec![shares_entry]);

        // Revoke dev1 -> rotates GMK, wraps remaining active devices, verifies unwrap.
        let revoke_entry = fx.revoke_device(dev1.pk);
        assert_eq!(revoke_entry.body.seq, 5);
        assert!(!fx.state.active_devices().contains_key(&dev1.pk));
        assert!(fx.state.revoked_pubkeys().contains(&dev1.pk));
        assert_eq!(fx.state.gmk_epoch(), 2);
        assert!(!fx.last_wraps.contains_key(&dev1.pk));
        let dev2_wrap = fx.last_wraps.get(&dev2.pk).expect("wrap for dev2");
        let unwrapped = unwrap_gmk(
            dev2_wrap,
            &dev2.kem,
            &fx.group_id,
            fx.state.owner_epoch(),
            fx.state.gmk_epoch(),
            &dev2.pk,
            &fx.state.key_commit(),
        )
        .expect("dev2 unwraps rotated GMK");
        assert_eq!(unwrapped, fx.gmk);

        // Emit checkpoint -> compacts non-spine entries and verifies blob.
        let (cp_entry, cp_blob) = fx.emit_checkpoint();
        assert_eq!(cp_entry.body.seq, 6);
        assert_eq!(cp_blob.seq, 6);
        assert_eq!(fx.state.last_checkpoint_seq(), Some(6));

        // Escape hatch: craft custom owner op without mutating state, then apply manually.
        let custom_entry = fx.sign_owner_op(
            None,
            LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: dev2.pk,
                is_host: false,
            }),
        );
        assert_eq!(custom_entry.body.seq, 7);
        fx.state
            .apply_entry(custom_entry, None)
            .expect("apply custom SetDeviceHost");
        assert!(!fx.state.is_host_active(&dev2.pk));

        // RotateOwner via rec_bundle.sk_recovery -> updates owner_sk, rotates GMK, wraps remaining devices.
        let new_owner_sk = Ed25519SecretKey::generate().expect("new owner sk");
        let new_owner_pk = new_owner_sk.public_key();
        let rot_entry = fx.rotate_owner(new_owner_sk);
        assert_eq!(rot_entry.body.seq, 8);
        assert_eq!(fx.owner_pk, new_owner_pk);
        assert_eq!(fx.state.owner_epoch(), 2);
        assert_eq!(fx.state.gmk_epoch(), 3);
        assert_eq!(fx.state.pk_owner(), new_owner_pk);

        // Verify the directory embedded inside RotateOwner decrypts cleanly under new GMK.
        let LogOp::RotateOwner(ref rot_op) = rot_entry.body.op else {
            panic!("expected RotateOwner op");
        };
        let dec_rot_dir = decrypt_directory(
            &fx.gmk,
            &fx.group_id,
            rot_entry.body.owner_epoch,
            rot_op.gmk_epoch,
            rot_entry.body.seq,
            &rot_entry.body.author,
            &rot_op.directory,
        )
        .expect("decrypt RotateOwner directory");
        assert_eq!(dec_rot_dir.pen_slug, "farmpen");

        // Post-rotation signed directory uses new owner_sk + new epoch.
        let post_rot_dir = fx.signed_directory();
        assert_eq!(post_rot_dir.body.owner_epoch, 2);
        assert_eq!(post_rot_dir.body.gmk_epoch, 3);
        assert_eq!(post_rot_dir.body.dir_seq, 1);
        post_rot_dir
            .verify_and_decrypt(&fx.group_id, &new_owner_pk, 2, 3, &fx.gmk)
            .expect("verify post-rotation directory");
    }

    #[test]
    fn temp_state_dir_creates_private_directory_and_removes_on_drop() {
        let dir_path;
        {
            let tmp = TempStateDir::new("unit-test");
            dir_path = tmp.path().to_path_buf();
            assert!(dir_path.is_dir());
            assert_eq!(tmp.as_ref(), dir_path.as_path());
            assert_eq!(&*tmp, dir_path.as_path());
            let child = tmp.child("nested.txt");
            assert_eq!(child, dir_path.join("nested.txt"));
            std::fs::write(&child, b"ok").expect("write child");

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&dir_path)
                    .expect("stat temp dir")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o700, "TempStateDir must enforce 0700 on Unix");
            }
        }
        assert!(
            !dir_path.exists(),
            "TempStateDir must clean up recursively on Drop"
        );
    }

    #[test]
    fn lock_graph_parses_closure_and_strips_toml_comments() {
        let synthetic_lock = r#"
version = 4

[[package]]
name = "hogman-alpha"
version = "0.1.0"
dependencies = [
 "hogman-beta",
 "serde 1.0.0",
]

[[package]]
name = "hogman-beta"
version = "0.1.0"
dependencies = ["blake3"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "blake3"
version = "1.8.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let graph = LockGraph::parse(synthetic_lock);
        assert!(graph.contains_package("hogman-alpha"));
        assert!(graph.is_workspace_package("hogman-alpha"));
        assert!(!graph.is_workspace_package("serde"));

        let direct = graph.direct_deps("hogman-alpha");
        assert!(direct.contains("hogman-beta"));
        assert!(direct.contains("serde"));
        assert!(!direct.contains("blake3"));

        let closure = graph.transitive_closure("hogman-alpha");
        assert!(closure.contains("blake3"));
        let ws = graph.transitive_workspace_crates("hogman-alpha");
        assert_eq!(ws.len(), 2);
        assert!(ws.contains("hogman-alpha"));
        assert!(ws.contains("hogman-beta"));

        graph.assert_workspace_allowlist("hogman-alpha", &["hogman-alpha", "hogman-beta"]);
        graph.assert_forbidden_transitive("hogman-alpha", &["argon2", "hogman-owner-keys"]);

        // Comment-stripped Cargo.toml check ignores forbidden names inside `#` comments.
        let tmp = TempStateDir::new("lock-graph-toml");
        std::fs::write(
            tmp.child("Cargo.toml"),
            "# Strictly zero hogman-owner-keys and zero argon2 here.\n[dependencies]\nserde.workspace = true # not argon2\n",
        )
        .expect("write synthetic Cargo.toml");
        LockGraph::assert_forbidden_in_cargo_toml(tmp.path(), &["hogman-owner-keys", "argon2"]);

        // Also smoke-test reading the real workspace Cargo.lock when available.
        if let Some(real) = LockGraph::from_manifest_dir(Path::new(env!("CARGO_MANIFEST_DIR"))) {
            assert!(real.contains_package("hogman-dag"));
            real.assert_workspace_allowlist("hogman-dag", &["hogman-dag"]);
        }
    }

    #[test]
    fn source_audit_strips_cfg_test_and_comments_while_preserving_urls_and_prod_code() {
        let sample = r#"
#[cfg(test)]
mod tests;

pub const ALPN_REAL: &[u8] = b"hogman-real/1";
// const ALPN_COMMENTED: &[u8] = b"fake";
/* nested /* const ALPN_BLOCK: &[u8] = b"fake"; */ */
pub const URL_LIT: &str = "https://example.invalid/const ALPN_STR";
pub const ELLIPSIS_CHAR: char = '…';

#[cfg(any(test, debug_assertions))]
pub fn debug_and_test_fn() {
    let keep = "kept";
    let _ = keep;
}

#[cfg(all(test, unix))]
mod unix_only_tests {
    const ALPN_UNIX_TEST: &[u8] = b"fake";
}

#[cfg(test)]
mod inline_tests {
    const ALPN_INLINE_TEST: &[u8] = b"fake";
    fn decoy() {
        let brace = "}";
        let _ = brace;
    }
}

pub const ALPN_AFTER: &[u8] = b"hogman-after/1";
pub static ALPN_STATIC_PROBE: &[u8] = b"hogman-static/1";
static mut ALPN_STATIC_MUT_PROBE: &[u8] = b"hogman-static-mut/1";
"#;
        let prod = super::source_audit::strip_cfg_test_items(sample);
        let clean = super::source_audit::strip_rust_comments(&prod);
        assert!(clean.contains("https://example.invalid/const ALPN_STR"));
        assert!(clean.contains("debug_and_test_fn"));
        assert!(!clean.contains("ALPN_UNIX_TEST"));
        assert!(!clean.contains("ALPN_INLINE_TEST"));
        assert!(!clean.contains("ALPN_COMMENTED"));
        assert!(!clean.contains("ALPN_BLOCK"));
        super::source_audit::assert_no_ungated_test_module_decls("sample.rs", &clean);
        assert_eq!(
            super::source_audit::extract_alpn_symbol_names(&clean),
            vec![
                "ALPN_REAL".to_owned(),
                "ALPN_AFTER".to_owned(),
                "ALPN_STATIC_PROBE".to_owned(),
                "ALPN_STATIC_MUT_PROBE".to_owned(),
            ]
        );

        // Verify un-gated `mod sneaky_tests;` fails closed.
        let ungated = std::panic::catch_unwind(|| {
            super::source_audit::assert_no_ungated_test_module_decls(
                "sneaky.rs",
                "pub mod sneaky_tests;",
            );
        });
        assert!(ungated.is_err(), "un-gated `mod sneaky_tests;` must fail closed");

        // Verify relocated binary policy: non-CI returns None, CI/required fails closed.
        let missing = Path::new("/nonexistent-relocated-manifest-dir/crates/hogman-dag");
        assert!(
            super::source_audit::workspace_root_if_available_with_policy(missing, false).is_none()
        );
        let ci_missing = std::panic::catch_unwind(|| {
            let _ = super::source_audit::workspace_root_if_available_with_policy(missing, true);
        });
        assert!(
            ci_missing.is_err(),
            "missing workspace checkout under CI/required policy must fail closed"
        );
    }
}
