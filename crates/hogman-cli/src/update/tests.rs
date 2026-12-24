//! Comprehensive unit and mock-HTTP integration tests for dual-signed (`Ed25519` + `ML-DSA-87`)
//! `hogman update` verification, anti-rollback serial persistence, and safe atomic replacement.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use data_encoding::BASE64;
use tokio::net::TcpListener;
use url::Url;

#[cfg(unix)]
use super::download::create_unix_rollback_link;
use super::download::{
    DownloadRetryPolicy, HOSTD_BINARY_NAME, StagedBinary, UpdateProgressEvent, apply_update,
    apply_update_with_policy, apply_update_with_progress, check_for_update,
    check_for_update_with_progress, check_for_update_with_sibling, cleanup_stale_rollback_backups,
    cleanup_stale_windows_backups, commit_staged_binaries_with, has_sibling_hostd_next_to,
    platform_asset_name, platform_hostd_asset_name, refresh_windows_native_host_copy_if_present,
    validate_redirect_target, validate_releases_base_url, verify_open_staged_file_sha256,
};
use super::verifier::{
    MAX_MANIFEST_BYTES, ML_DSA_87_SIG_LEN, PINNED_ED25519_SPKI_B64, PINNED_MLDSA87_PUB_B64,
    PINNED_PROMOTION_ED25519_SPKI_B64, PINNED_PROMOTION_MLDSA87_PUB_B64, PROMOTE_SIG_CONTEXT,
    PromotionKeyring, RELEASE_SIG_CONTEXT, ReleaseKeyring, build_v2_ed25519_message,
    build_v2_promote_ed25519_message, parse_ed25519_spki_b64, parse_mldsa87_pub_b64, parse_semver,
    validate_release_version, verify_promotion_statement, verify_sha256_bytes,
};
use super::{read_update_serial, write_update_serial};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hogman-update-test-{prefix}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

struct EphemeralSigner {
    ed: Ed25519KeyPair,
    pq: PqdsaKeyPair,
    keyring: ReleaseKeyring,
    promotion_keyring: PromotionKeyring,
}

impl EphemeralSigner {
    fn generate() -> Self {
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
            .expect("generate Ed25519 keypair");
        let ed = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).expect("parse Ed25519 pkcs8");
        let pq = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("generate ML-DSA-87 keypair");

        let ed_pub: [u8; 32] = ed.public_key().as_ref().try_into().unwrap();
        let keyring =
            ReleaseKeyring::from_raw_keys(&[ed_pub], &[pq.public_key().as_ref()]).unwrap();
        let promotion_keyring =
            PromotionKeyring::from_raw_keys(&[ed_pub], &[pq.public_key().as_ref()]).unwrap();
        Self {
            ed,
            pq,
            keyring,
            promotion_keyring,
        }
    }

    fn sign_ed25519_v2(&self, manifest: &[u8]) -> Vec<u8> {
        let msg = build_v2_ed25519_message(manifest);
        self.ed.sign(&msg).as_ref().to_vec()
    }

    fn sign_ed25519_promote_v2(&self, promo: &[u8]) -> Vec<u8> {
        let msg = build_v2_promote_ed25519_message(promo);
        self.ed.sign(&msg).as_ref().to_vec()
    }

    fn sign_ed25519_v1_raw(&self, manifest: &[u8]) -> Vec<u8> {
        self.ed.sign(manifest).as_ref().to_vec()
    }

    fn sign_mldsa87_env(&self, manifest: &[u8], context: &str) -> Vec<u8> {
        let mut sig = vec![0u8; ML_DSA_87_SIG_LEN];
        let len = self
            .pq
            .sign_with_context(manifest, context.as_bytes(), &mut sig)
            .expect("ML-DSA-87 sign_with_context");
        sig.truncate(len);
        format!(
            "alg=ml-dsa-87\ncontext={context}\nsig={}\n",
            BASE64.encode(&sig)
        )
        .into_bytes()
    }
}

fn build_promotion(
    tag: &str,
    serial: u64,
    manifest_bytes: &[u8],
    decision_ref: &str,
    staging_signoff_ref: &str,
    cutover_decision_ref: &str,
) -> Vec<u8> {
    let manifest_sha = hex::encode(digest(&SHA256, manifest_bytes).as_ref());
    format!(
        "hogman-client-promote-v2\nversion={tag}\nserial={serial}\nsha256sums_sha256={manifest_sha}\ndecision_ref={decision_ref}\nstaging_signoff_ref={staging_signoff_ref}\ncutover_decision_ref={cutover_decision_ref}\n"
    )
    .into_bytes()
}

fn insert_signed_promotion(
    files: &mut BTreeMap<String, Vec<u8>>,
    signer: &EphemeralSigner,
    tag: &str,
    serial: u64,
    manifest_bytes: &[u8],
) {
    let promo = build_promotion(tag, serial, manifest_bytes, "D-90", "#4064", "D-99");
    let ed_sig = signer.sign_ed25519_promote_v2(&promo);
    let pq_env = signer.sign_mldsa87_env(&promo, PROMOTE_SIG_CONTEXT);
    files.insert(format!("download/{tag}/hogman-PROMOTION"), promo);
    files.insert(format!("download/{tag}/hogman-PROMOTION.sig"), ed_sig);
    files.insert(
        format!("download/{tag}/hogman-PROMOTION.ml-dsa-87.sig"),
        pq_env,
    );
}

fn build_manifest(version: &str, serial: u64, files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out =
        format!("# hogman-release-version: {version}\n# hogman-release-serial: {serial}\n");
    for (name, content) in files {
        let sha = digest(&SHA256, content);
        out.push_str(&format!("{}  {name}\n", hex::encode(sha.as_ref())));
    }
    out.into_bytes()
}

#[test]
fn valid_dual_signed_v2_manifest_passes_and_verifies_binary_sha256() {
    let signer = EphemeralSigner::generate();
    let bin_bytes = b"#!/bin/sh\necho hogman 2.0.1\n";
    let asset = platform_asset_name().unwrap();
    let manifest = build_manifest("2.0.1", 1_780_000_001, &[(asset, bin_bytes)]);
    let ed_sig = signer.sign_ed25519_v2(&manifest);
    let pq_env = signer.sign_mldsa87_env(&manifest, RELEASE_SIG_CONTEXT);

    let verified = signer
        .keyring
        .verify_manifest(&manifest, &ed_sig, &pq_env, Some("2.0.1"))
        .expect("valid dual-signed V2 manifest must verify");
    assert_eq!(verified.version, "2.0.1");
    assert_eq!(verified.serial, 1_780_000_001);
    let expected_sha = verified
        .checksums
        .get(asset)
        .expect("asset checksum present");
    verify_sha256_bytes(bin_bytes, expected_sha).expect("binary SHA-256 matches");
    assert!(
        verify_sha256_bytes(b"tampered binary", expected_sha).is_err(),
        "tampered binary SHA-256 MUST fail closed"
    );
}

#[test]
fn v1_raw_ed25519_and_wrong_mldsa_context_are_rejected_strict_and() {
    let signer = EphemeralSigner::generate();
    let manifest = build_manifest("2.0.1", 10, &[("hogman-linux-amd64", b"payload")]);
    let valid_ed = signer.sign_ed25519_v2(&manifest);
    let valid_pq = signer.sign_mldsa87_env(&manifest, RELEASE_SIG_CONTEXT);

    // 1. V1-style raw-manifest (non-domain-separated) Ed25519 signature MUST fail closed!
    let v1_raw_ed = signer.sign_ed25519_v1_raw(&manifest);
    let err = signer
        .keyring
        .verify_manifest(&manifest, &v1_raw_ed, &valid_pq, Some("2.0.1"))
        .expect_err("raw V1-style Ed25519 signature must be rejected");
    assert!(
        err.to_string().contains("Ed25519"),
        "unexpected error: {err}"
    );

    // 2. Wrong ML-DSA-87 context (`hogman-client-release-v1`) MUST fail closed!
    let v1_pq = signer.sign_mldsa87_env(&manifest, "hogman-client-release-v1");
    let err = signer
        .keyring
        .verify_manifest(&manifest, &valid_ed, &v1_pq, Some("2.0.1"))
        .expect_err("V1 ML-DSA-87 context must be rejected");
    assert!(
        err.to_string().contains("context"),
        "unexpected error: {err}"
    );

    // 3. Envelope claiming V2 context while signature was produced under V1 context MUST fail!
    let v1_sig_line = std::str::from_utf8(&v1_pq)
        .unwrap()
        .lines()
        .find(|l| l.starts_with("sig="))
        .unwrap();
    let spoofed_pq = format!("alg=ml-dsa-87\ncontext={RELEASE_SIG_CONTEXT}\n{v1_sig_line}\n");
    assert!(
        signer
            .keyring
            .verify_manifest(&manifest, &valid_ed, spoofed_pq.as_bytes(), Some("2.0.1"))
            .is_err(),
        "ML-DSA-87 signature signed under V1 context MUST fail cryptographic verify under V2 context"
    );

    // 4. Tampered Ed25519 with valid ML-DSA-87 MUST fail closed (strict AND).
    let mut bad_ed = valid_ed.clone();
    bad_ed[0] ^= 0xff;
    assert!(
        signer
            .keyring
            .verify_manifest(&manifest, &bad_ed, &valid_pq, Some("2.0.1"))
            .is_err()
    );

    // 5. Empty Ed25519 or empty ML-DSA-87 MUST fail closed (strict AND).
    assert!(
        signer
            .keyring
            .verify_manifest(&manifest, &[], &valid_pq, Some("2.0.1"))
            .is_err()
    );
    assert!(
        signer
            .keyring
            .verify_manifest(&manifest, &valid_ed, &[], Some("2.0.1"))
            .is_err()
    );

    // 6. Tampered ML-DSA-87 signature bytes with valid Ed25519 MUST fail closed (strict AND).
    let mut bad_sig = vec![0u8; ML_DSA_87_SIG_LEN];
    let len = signer
        .pq
        .sign_with_context(&manifest, RELEASE_SIG_CONTEXT.as_bytes(), &mut bad_sig)
        .unwrap();
    bad_sig.truncate(len);
    bad_sig[17] ^= 0x01;
    let bad_pq_env = format!(
        "alg=ml-dsa-87\ncontext={RELEASE_SIG_CONTEXT}\nsig={}\n",
        BASE64.encode(&bad_sig)
    );
    assert!(
        signer
            .keyring
            .verify_manifest(&manifest, &valid_ed, bad_pq_env.as_bytes(), Some("2.0.1"))
            .is_err()
    );
}

#[test]
fn manifest_header_version_mismatch_traversal_duplicates_and_oversize_rejected() {
    let signer = EphemeralSigner::generate();

    // Version mismatch
    let manifest = build_manifest("2.0.1", 10, &[("hogman-linux-amd64", b"bin")]);
    let ed = signer.sign_ed25519_v2(&manifest);
    let pq = signer.sign_mldsa87_env(&manifest, RELEASE_SIG_CONTEXT);
    assert!(
        signer
            .keyring
            .verify_manifest(&manifest, &ed, &pq, Some("2.0.2"))
            .is_err(),
        "version mismatch must be rejected"
    );

    // Path traversal filename
    let sha = hex::encode(digest(&SHA256, b"bin").as_ref());
    let bad_traversal =
        format!("# hogman-release-version: 2.0.1\n# hogman-release-serial: 10\n{sha}  ../evil\n")
            .into_bytes();
    assert!(
        signer
            .keyring
            .verify_manifest(
                &bad_traversal,
                &signer.sign_ed25519_v2(&bad_traversal),
                &signer.sign_mldsa87_env(&bad_traversal, RELEASE_SIG_CONTEXT),
                Some("2.0.1"),
            )
            .is_err(),
        "path traversal filename must be rejected"
    );

    // Duplicate filename
    let dup_file = format!(
        "# hogman-release-version: 2.0.1\n# hogman-release-serial: 10\n{sha}  hogman-linux-amd64\n{sha}  hogman-linux-amd64\n"
    )
    .into_bytes();
    assert!(
        signer
            .keyring
            .verify_manifest(
                &dup_file,
                &signer.sign_ed25519_v2(&dup_file),
                &signer.sign_mldsa87_env(&dup_file, RELEASE_SIG_CONTEXT),
                Some("2.0.1"),
            )
            .is_err(),
        "duplicate filename must be rejected"
    );

    // Duplicate serial header
    let dup_serial = format!(
        "# hogman-release-version: 2.0.1\n# hogman-release-serial: 10\n# hogman-release-serial: 11\n{sha}  hogman-linux-amd64\n"
    )
    .into_bytes();
    assert!(
        signer
            .keyring
            .verify_manifest(
                &dup_serial,
                &signer.sign_ed25519_v2(&dup_serial),
                &signer.sign_mldsa87_env(&dup_serial, RELEASE_SIG_CONTEXT),
                Some("2.0.1"),
            )
            .is_err(),
        "duplicate serial header must be rejected"
    );

    // Zero serial header
    let zero_serial = format!(
        "# hogman-release-version: 2.0.1\n# hogman-release-serial: 0\n{sha}  hogman-linux-amd64\n"
    )
    .into_bytes();
    assert!(
        signer
            .keyring
            .verify_manifest(
                &zero_serial,
                &signer.sign_ed25519_v2(&zero_serial),
                &signer.sign_mldsa87_env(&zero_serial, RELEASE_SIG_CONTEXT),
                Some("2.0.1"),
            )
            .is_err(),
        "serial=0 must be rejected"
    );

    // Oversized manifest (> 256 KiB)
    let oversized = vec![b'a'; MAX_MANIFEST_BYTES + 1];
    assert!(
        signer
            .keyring
            .verify_manifest(&oversized, &ed, &pq, None)
            .is_err(),
        "oversized manifest must be rejected"
    );
}

#[test]
fn update_serial_watermark_is_monotonic_private_and_rejects_symlinks() {
    let dir = temp_dir("serial-watermark");
    assert_eq!(read_update_serial(&dir).unwrap(), 0);
    assert!(write_update_serial(&dir, 0).is_err());

    write_update_serial(&dir, 100).unwrap();
    assert_eq!(read_update_serial(&dir).unwrap(), 100);
    assert!(
        write_update_serial(&dir, 100).is_err(),
        "equal serial must fail"
    );
    assert!(
        write_update_serial(&dir, 99).is_err(),
        "lower serial must fail"
    );

    write_update_serial(&dir, 101).unwrap();
    assert_eq!(read_update_serial(&dir).unwrap(), 101);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let path = dir.join("update_serial");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            read_update_serial(&dir).is_err(),
            "0644 serial file must fail closed"
        );

        std::fs::remove_file(&path).unwrap();
        let decoy = dir.join("decoy");
        std::fs::write(&decoy, "1\n").unwrap();
        symlink(&decoy, &path).unwrap();
        assert!(
            read_update_serial(&dir).is_err(),
            "symlink serial file must fail closed"
        );
        assert!(
            write_update_serial(&dir, 200).is_err(),
            "symlink serial overwrite must fail closed"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pinned_production_keys_parse_cleanly_and_match_release_workflow_verbatim() {
    let prod = ReleaseKeyring::production().expect("production keyring must parse cleanly");
    assert!(format!("{prod:?}").contains("ed25519_keys_count: 1"));
    assert!(format!("{prod:?}").contains("mldsa87_verifiers_count: 1"));

    let prod_promo =
        PromotionKeyring::production().expect("production promotion keyring must parse cleanly");
    assert!(format!("{prod_promo:?}").contains("ed25519_keys_count: 1"));
    assert!(format!("{prod_promo:?}").contains("mldsa87_verifiers_count: 1"));

    for spki in PINNED_ED25519_SPKI_B64 {
        parse_ed25519_spki_b64(spki).expect("pinned Ed25519 SPKI parses");
    }
    for pq in PINNED_MLDSA87_PUB_B64 {
        parse_mldsa87_pub_b64(pq).expect("pinned ML-DSA-87 public key parses");
    }
    for spki in PINNED_PROMOTION_ED25519_SPKI_B64 {
        parse_ed25519_spki_b64(spki).expect("pinned promotion Ed25519 SPKI parses");
    }
    for pq in PINNED_PROMOTION_MLDSA87_PUB_B64 {
        parse_mldsa87_pub_b64(pq).expect("pinned promotion ML-DSA-87 public key parses");
    }

    // Verify exact byte-for-byte parity with .github/workflows/release.yml and promote.yml!
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    let rel_wf = std::fs::read_to_string(repo_root.join(".github/workflows/release.yml"))
        .expect("failed reading .github/workflows/release.yml");
    assert_eq!(
        extract_all_pem_bodies(&rel_wf, "BEGIN PUBLIC KEY", "END PUBLIC KEY"),
        vec![PINNED_ED25519_SPKI_B64[0].to_owned()],
        "PINNED_ED25519_SPKI_B64 must match release.yml byte-for-byte"
    );
    assert_eq!(
        extract_all_pem_bodies(
            &rel_wf,
            "BEGIN ML-DSA-87 PUBLIC KEY",
            "END ML-DSA-87 PUBLIC KEY",
        ),
        vec![PINNED_MLDSA87_PUB_B64[0].to_owned()],
        "PINNED_MLDSA87_PUB_B64 must match release.yml byte-for-byte"
    );

    // promote.yml pins release keys in verify-candidate (for hogman-SHA256SUMS) and dedicated
    // R2-C1 promotion keys in both verify-candidate (pre-existing hogman-PROMOTION) and
    // sign-and-promote (self-verifying newly signed hogman-PROMOTION).
    let promo_wf = std::fs::read_to_string(repo_root.join(".github/workflows/promote.yml"))
        .expect("failed reading .github/workflows/promote.yml");
    assert_eq!(
        extract_all_pem_bodies(&promo_wf, "BEGIN PUBLIC KEY", "END PUBLIC KEY"),
        vec![
            PINNED_ED25519_SPKI_B64[0].to_owned(),
            PINNED_PROMOTION_ED25519_SPKI_B64[0].to_owned(),
            PINNED_PROMOTION_ED25519_SPKI_B64[0].to_owned(),
        ],
        "promote.yml Ed25519 PEMs must match [release, promote, promote] byte-for-byte"
    );
    assert_eq!(
        extract_all_pem_bodies(
            &promo_wf,
            "BEGIN ML-DSA-87 PUBLIC KEY",
            "END ML-DSA-87 PUBLIC KEY",
        ),
        vec![
            PINNED_MLDSA87_PUB_B64[0].to_owned(),
            PINNED_PROMOTION_MLDSA87_PUB_B64[0].to_owned(),
            PINNED_PROMOTION_MLDSA87_PUB_B64[0].to_owned(),
        ],
        "promote.yml ML-DSA-87 PEMs must match [release, promote, promote] byte-for-byte"
    );
}

#[test]
fn r2_c1_dedicated_promotion_keyring_is_disjoint_from_release_keyring() {
    assert_ne!(
        PINNED_PROMOTION_ED25519_SPKI_B64, PINNED_ED25519_SPKI_B64,
        "R2-C1: promotion Ed25519 keyring must be distinct from release Ed25519 keyring"
    );
    assert_ne!(
        PINNED_PROMOTION_MLDSA87_PUB_B64, PINNED_MLDSA87_PUB_B64,
        "R2-C1: promotion ML-DSA-87 keyring must be distinct from release ML-DSA-87 keyring"
    );

    let release_kr = ReleaseKeyring::production().expect("ReleaseKeyring::production parses");
    let promo_kr = PromotionKeyring::production().expect("PromotionKeyring::production parses");

    // Zero raw Ed25519 public key overlap between ReleaseKeyring and PromotionKeyring.
    for pk in promo_kr.ed25519_raw_keys() {
        assert!(
            !release_kr.ed25519_raw_keys().contains(pk),
            "R2-C1: PromotionKeyring::production() must share zero Ed25519 keys with ReleaseKeyring::production()"
        );
    }

    // Zero raw ML-DSA-87 public key overlap between pinned promotion and release keyrings.
    let rel_pq_raw: Vec<Vec<u8>> = PINNED_MLDSA87_PUB_B64
        .iter()
        .map(|b64| {
            BASE64
                .decode(b64.as_bytes())
                .expect("decode release ML-DSA-87")
        })
        .collect();
    for promo_b64 in PINNED_PROMOTION_MLDSA87_PUB_B64 {
        let raw = BASE64
            .decode(promo_b64.as_bytes())
            .expect("decode promotion ML-DSA-87");
        assert!(
            !rel_pq_raw.contains(&raw),
            "R2-C1: PromotionKeyring::production() must share zero ML-DSA-87 keys with ReleaseKeyring::production()"
        );
    }
}

fn extract_all_pem_bodies(text: &str, begin_marker: &str, end_marker: &str) -> Vec<String> {
    let start_tag = format!("-----{begin_marker}-----");
    let end_tag = format!("-----{end_marker}-----");
    let mut out = Vec::new();
    let mut cursor = 0;
    while let Some(rel_start) = text[cursor..].find(&start_tag) {
        let body_start = cursor + rel_start + start_tag.len();
        let rel_end = text[body_start..]
            .find(&end_tag)
            .unwrap_or_else(|| panic!("missing matching {end_tag}"));
        let body_end = body_start + rel_end;
        let compact: String = text[body_start..body_end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        out.push(compact);
        cursor = body_end + end_tag.len();
    }
    out
}

#[test]
fn releases_base_url_rejects_non_loopback_http_and_userinfo() {
    assert!(
        validate_releases_base_url(
            &Url::parse("https://github.com/galderwood/hogman/releases").unwrap()
        )
        .is_ok()
    );
    assert!(
        validate_releases_base_url(&Url::parse("http://127.0.0.1:8080/releases").unwrap()).is_ok()
    );
    assert!(
        validate_releases_base_url(&Url::parse("http://evil.example/releases").unwrap()).is_err()
    );
    assert!(
        validate_releases_base_url(&Url::parse("https://user:pass@github.com/releases").unwrap())
            .is_err()
    );
    assert!(
        validate_releases_base_url(&Url::parse("https://github.com/releases?foo=bar").unwrap())
            .is_err()
    );
}

#[derive(Clone)]
struct MockReleaseServerState {
    files: BTreeMap<String, Vec<u8>>,
    redirects: BTreeMap<String, String>,
}

async fn serve_mock_release(
    State(state): State<Arc<MockReleaseServerState>>,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> Response {
    if let Some(loc) = state.redirects.get(&path) {
        let mut resp = StatusCode::FOUND.into_response();
        resp.headers_mut()
            .insert(header::LOCATION, HeaderValue::from_str(loc).unwrap());
        return resp;
    }
    if let Some(body) = state.files.get(&path) {
        return (StatusCode::OK, body.clone()).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn spawn_mock_release_server(state: MockReleaseServerState) -> Url {
    let app = Router::new()
        .route("/releases/{*path}", get(serve_mock_release))
        .with_state(Arc::new(state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Url::parse(&format!("http://{addr}/releases")).unwrap()
}

#[tokio::test]
async fn end_to_end_check_apply_rollback_and_redirect_ssrf_protection() {
    let signer = EphemeralSigner::generate();
    let asset = platform_asset_name().unwrap();
    let dir = temp_dir("e2e-apply");
    let state_dir = dir.join("state");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let target_bin = bin_dir.join("hogman");
    std::fs::write(&target_bin, b"#!/bin/sh\necho old\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let new_bin_v2 = b"#!/bin/sh\necho new-v2.0.1\n".to_vec();
    let manifest_v2 = build_manifest("2.0.1", 500, &[(asset, &new_bin_v2)]);
    let ed_v2 = signer.sign_ed25519_v2(&manifest_v2);
    let pq_v2 = signer.sign_mldsa87_env(&manifest_v2, RELEASE_SIG_CONTEXT);

    let mut files = BTreeMap::new();
    files.insert("latest/download/latest".to_owned(), b"2.0.1\n".to_vec());
    files.insert(
        "download/v2.0.1/hogman-SHA256SUMS".to_owned(),
        manifest_v2.clone(),
    );
    files.insert("download/v2.0.1/hogman-SHA256SUMS.sig".to_owned(), ed_v2);
    files.insert(
        "download/v2.0.1/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        pq_v2,
    );
    insert_signed_promotion(&mut files, &signer, "v2.0.1", 500, &manifest_v2);
    files.insert(format!("download/v2.0.1/{asset}"), new_bin_v2.clone());

    // Also host an older serial=400 release v2.0.0 to test anti-rollback rejection!
    let old_bin = b"#!/bin/sh\necho old-v2.0.0\n".to_vec();
    let manifest_old = build_manifest("2.0.0", 400, &[(asset, &old_bin)]);
    files.insert(
        "download/v2.0.0/hogman-SHA256SUMS".to_owned(),
        manifest_old.clone(),
    );
    files.insert(
        "download/v2.0.0/hogman-SHA256SUMS.sig".to_owned(),
        signer.sign_ed25519_v2(&manifest_old),
    );
    files.insert(
        "download/v2.0.0/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        signer.sign_mldsa87_env(&manifest_old, RELEASE_SIG_CONTEXT),
    );
    insert_signed_promotion(&mut files, &signer, "v2.0.0", 400, &manifest_old);
    files.insert(format!("download/v2.0.0/{asset}"), old_bin);

    // Also host a checksum-tampered release v2.0.2 (serial=600) where served binary != manifest SHA!
    let manifest_tampered = build_manifest("2.0.2", 600, &[(asset, b"expected bytes")]);
    files.insert(
        "download/v2.0.2/hogman-SHA256SUMS".to_owned(),
        manifest_tampered.clone(),
    );
    files.insert(
        "download/v2.0.2/hogman-SHA256SUMS.sig".to_owned(),
        signer.sign_ed25519_v2(&manifest_tampered),
    );
    files.insert(
        "download/v2.0.2/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        signer.sign_mldsa87_env(&manifest_tampered, RELEASE_SIG_CONTEXT),
    );
    insert_signed_promotion(&mut files, &signer, "v2.0.2", 600, &manifest_tampered);
    files.insert(format!("download/v2.0.2/{asset}"), b"WRONG BYTES".to_vec());

    // Also host a redirect to an untrusted external host (SSRF attempt) under v2.0.3!
    let manifest_ssrf = build_manifest("2.0.3", 700, &[(asset, b"payload")]);
    files.insert(
        "download/v2.0.3/hogman-SHA256SUMS".to_owned(),
        manifest_ssrf.clone(),
    );
    files.insert(
        "download/v2.0.3/hogman-SHA256SUMS.sig".to_owned(),
        signer.sign_ed25519_v2(&manifest_ssrf),
    );
    files.insert(
        "download/v2.0.3/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        signer.sign_mldsa87_env(&manifest_ssrf, RELEASE_SIG_CONTEXT),
    );
    insert_signed_promotion(&mut files, &signer, "v2.0.3", 700, &manifest_ssrf);
    let mut redirects = BTreeMap::new();
    redirects.insert(
        format!("download/v2.0.3/{asset}"),
        "https://evil-redirect.example/malware".to_owned(),
    );

    let base_url = spawn_mock_release_server(MockReleaseServerState { files, redirects }).await;

    // 1. `--check-only` verifies dual sig + serial without modifying binary or serial file.
    let chk = check_for_update(
        &state_dir,
        Some(&base_url),
        None,
        "2.0.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("check_for_update must succeed");
    assert_eq!(chk.available_version, "2.0.1");
    assert_eq!(chk.release_serial, 500);
    assert!(!chk.up_to_date);
    assert!(!chk.updated);
    assert_eq!(read_update_serial(&state_dir).unwrap(), 0);
    assert_eq!(
        std::fs::read(&target_bin).unwrap(),
        b"#!/bin/sh\necho old\n"
    );

    // 2. Full `apply_update` verifies dual sig + binary SHA-256, replaces binary atomically, bumps serial!
    let applied = apply_update(
        &state_dir,
        &target_bin,
        Some(&base_url),
        None,
        "2.0.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("apply_update must succeed");
    assert!(applied.updated);
    assert_eq!(applied.available_version, "2.0.1");
    assert_eq!(applied.release_serial, 500);
    assert_eq!(std::fs::read(&target_bin).unwrap(), new_bin_v2);
    assert_eq!(read_update_serial(&state_dir).unwrap(), 500);

    // 3. Rollback to serial=400 MUST fail closed and leave binary & serial untouched!
    let rb_err = apply_update(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v2.0.0"),
        "2.0.1",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err("rollback to serial 400 <= 500 must fail closed");
    assert!(rb_err.to_string().contains("rollback"), "got: {rb_err}");
    assert_eq!(std::fs::read(&target_bin).unwrap(), new_bin_v2);
    assert_eq!(read_update_serial(&state_dir).unwrap(), 500);

    // 4. Re-applying serial=500 with mismatched version MUST fail closed!
    assert!(
        apply_update(
            &state_dir,
            &target_bin,
            Some(&base_url),
            Some("v2.0.1"),
            "2.0.0",
            &signer.keyring,
            &signer.promotion_keyring,
        )
        .await
        .is_err()
    );

    // 5. Binary SHA-256 mismatch (v2.0.2) MUST fail closed without modifying binary or serial!
    let sha_err = apply_update(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v2.0.2"),
        "2.0.1",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err("binary SHA-256 mismatch must fail closed");
    assert!(sha_err.to_string().contains("SHA-256"), "got: {sha_err}");
    assert_eq!(std::fs::read(&target_bin).unwrap(), new_bin_v2);
    assert_eq!(read_update_serial(&state_dir).unwrap(), 500);

    // 6. Redirect to untrusted third-party host (v2.0.3) MUST be blocked by host allowlist!
    let ssrf_err = apply_update(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v2.0.3"),
        "2.0.1",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err("redirect to untrusted host must be blocked");
    assert!(
        ssrf_err.to_string().contains("untrusted")
            || ssrf_err.to_string().contains("redirect")
            || ssrf_err.to_string().contains("downloading"),
        "got: {ssrf_err}"
    );
    assert_eq!(read_update_serial(&state_dir).unwrap(), 500);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cold_start_semver_anti_downgrade_same_version_up_to_date_and_locked_serial_race() {
    // 1. Strict SemVer 2.0 precedence & parser edge cases (parse_semver fails closed!).
    let ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "v2.0.0-rc.1",
        "v2.0.0",
        "2.0.1",
        "2.1.0",
    ];
    for pair in ordered.windows(2) {
        let a = parse_semver(pair[0]).unwrap_or_else(|e| panic!("parse {}: {e}", pair[0]));
        let b = parse_semver(pair[1]).unwrap_or_else(|e| panic!("parse {}: {e}", pair[1]));
        assert!(a < b, "expected {} < {}", pair[0], pair[1]);
    }
    assert_eq!(
        parse_semver("v2.0.0+build.1").unwrap(),
        parse_semver("2.0.0+other.99").unwrap(),
        "+build metadata must be ignored for SemVer 2.0 precedence"
    );
    assert!(parse_semver("02.0.0").is_err());
    assert!(parse_semver("2.0.0-01").is_err());
    assert!(parse_semver("2.0.0+").is_err());
    assert!(validate_release_version("02.0.0").is_err());
    assert!(validate_release_version("2.0.0-01").is_err());
    assert!(validate_release_version("2.0.0+build").is_err());
    assert!(validate_release_version("v2.0.0").is_err());
    validate_release_version("2.0.0-alpha.0").expect("valid release version passes");

    // 2. Cold-start (no update_serial file!) SemVer downgrade & same-version tests.
    let signer = EphemeralSigner::generate();
    let asset = platform_asset_name().unwrap();

    let dir = temp_dir("cold-start-semver");
    let state_dir = dir.join("state");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let target_bin = bin_dir.join("hogman");
    let installed_bytes = b"#!/bin/sh\necho installed-v2.1.0\n";
    std::fs::write(&target_bin, installed_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let bin_v200 = b"#!/bin/sh\necho signed-v2.0.0\n".to_vec();
    let manifest_v200 = build_manifest("2.0.0", 400, &[(asset, &bin_v200)]);
    let mut files = BTreeMap::new();
    files.insert("latest/download/latest".to_owned(), b"2.0.0\n".to_vec());
    files.insert(
        "download/v2.0.0/hogman-SHA256SUMS".to_owned(),
        manifest_v200.clone(),
    );
    files.insert(
        "download/v2.0.0/hogman-SHA256SUMS.sig".to_owned(),
        signer.sign_ed25519_v2(&manifest_v200),
    );
    files.insert(
        "download/v2.0.0/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        signer.sign_mldsa87_env(&manifest_v200, RELEASE_SIG_CONTEXT),
    );
    insert_signed_promotion(&mut files, &signer, "v2.0.0", 400, &manifest_v200);
    files.insert(format!("download/v2.0.0/{asset}"), bin_v200);

    let bin_v220 = b"#!/bin/sh\necho signed-v2.2.0\n".to_vec();
    let manifest_v220 = build_manifest("2.2.0", 600, &[(asset, &bin_v220)]);
    files.insert(
        "download/v2.2.0/hogman-SHA256SUMS".to_owned(),
        manifest_v220.clone(),
    );
    files.insert(
        "download/v2.2.0/hogman-SHA256SUMS.sig".to_owned(),
        signer.sign_ed25519_v2(&manifest_v220),
    );
    files.insert(
        "download/v2.2.0/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        signer.sign_mldsa87_env(&manifest_v220, RELEASE_SIG_CONTEXT),
    );
    insert_signed_promotion(&mut files, &signer, "v2.2.0", 600, &manifest_v220);
    files.insert(format!("download/v2.2.0/{asset}"), bin_v220.clone());

    let base_url = spawn_mock_release_server(MockReleaseServerState {
        files,
        redirects: BTreeMap::new(),
    })
    .await;

    // 2a. Cold-start (update_serial absent => 0): v2.1.0 MUST refuse signed v2.0.0!
    assert_eq!(read_update_serial(&state_dir).unwrap(), 0);
    let chk_dg = check_for_update(
        &state_dir,
        Some(&base_url),
        Some("v2.0.0"),
        "2.1.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err("cold-start check_for_update must reject v2.1.0 -> v2.0.0 downgrade");
    assert!(
        chk_dg.to_string().contains("downgrade") || chk_dg.to_string().contains("rollback"),
        "unexpected error: {chk_dg}"
    );
    let app_dg = apply_update(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v2.0.0"),
        "2.1.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err("cold-start apply_update must reject v2.1.0 -> v2.0.0 downgrade");
    assert!(
        app_dg.to_string().contains("downgrade") || app_dg.to_string().contains("rollback"),
        "unexpected error: {app_dg}"
    );
    assert_eq!(std::fs::read(&target_bin).unwrap(), installed_bytes);
    assert_eq!(read_update_serial(&state_dir).unwrap(), 0);

    // 2b. Cold-start (update_serial absent => 0): v2.0.0 with signed v2.0.0 reports up_to_date
    //     without overwriting binary, AND `apply_update` pins the serial watermark (400)!
    let chk_eq = check_for_update(
        &state_dir,
        Some(&base_url),
        Some("v2.0.0"),
        "2.0.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("cold-start same-version check_for_update must succeed");
    assert!(chk_eq.up_to_date);
    assert!(!chk_eq.updated);
    assert_eq!(
        read_update_serial(&state_dir).unwrap(),
        0,
        "--check-only must stay read-only"
    );

    // Malformed installed version MUST return an error (never silently skip downgrade check!).
    assert!(
        check_for_update(
            &state_dir,
            Some(&base_url),
            Some("v2.0.0"),
            "not-a-semver",
            &signer.keyring,
            &signer.promotion_keyring,
        )
        .await
        .is_err(),
        "malformed current_version must fail closed"
    );

    let app_eq = apply_update(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v2.0.0"),
        "v2.0.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("cold-start same-version apply_update must report up_to_date");
    assert!(app_eq.up_to_date);
    assert!(!app_eq.updated);
    assert_eq!(std::fs::read(&target_bin).unwrap(), installed_bytes);
    assert_eq!(
        read_update_serial(&state_dir).unwrap(),
        400,
        "fresh install up-to-date apply_update MUST pin update_serial watermark"
    );

    // 2c. Legitimate upgrade v2.1.0 -> v2.2.0 succeeds under single exclusive state lock!
    let up = apply_update(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v2.2.0"),
        "2.1.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("upgrade v2.1.0 -> v2.2.0 must succeed");
    assert!(up.updated);
    assert!(!up.up_to_date);
    assert_eq!(std::fs::read(&target_bin).unwrap(), bin_v220);
    assert_eq!(read_update_serial(&state_dir).unwrap(), 600);

    // 3. Deterministic concurrent race: lower serial (700, v2.3.0) begins downloading BEFORE
    //    higher serial (800, v2.4.0) commits, then tries to commit under the exclusive state lock.
    //    Single-lock re-check MUST reject serial 700 without overwriting the v2.4.0 binary!
    let bin_v230 = b"#!/bin/sh\necho signed-v2.3.0\n".to_vec();
    let manifest_v230 = build_manifest("2.3.0", 700, &[(asset, &bin_v230)]);
    let bin_v240 = b"#!/bin/sh\necho signed-v2.4.0\n".to_vec();
    let manifest_v240 = build_manifest("2.4.0", 800, &[(asset, &bin_v240)]);

    let mut race_files = BTreeMap::new();
    race_files.insert(
        "download/v2.3.0/hogman-SHA256SUMS".to_owned(),
        manifest_v230.clone(),
    );
    race_files.insert(
        "download/v2.3.0/hogman-SHA256SUMS.sig".to_owned(),
        signer.sign_ed25519_v2(&manifest_v230),
    );
    race_files.insert(
        "download/v2.3.0/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        signer.sign_mldsa87_env(&manifest_v230, RELEASE_SIG_CONTEXT),
    );
    insert_signed_promotion(&mut race_files, &signer, "v2.3.0", 700, &manifest_v230);
    race_files.insert(format!("download/v2.3.0/{asset}"), bin_v230);

    race_files.insert(
        "download/v2.4.0/hogman-SHA256SUMS".to_owned(),
        manifest_v240.clone(),
    );
    race_files.insert(
        "download/v2.4.0/hogman-SHA256SUMS.sig".to_owned(),
        signer.sign_ed25519_v2(&manifest_v240),
    );
    race_files.insert(
        "download/v2.4.0/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        signer.sign_mldsa87_env(&manifest_v240, RELEASE_SIG_CONTEXT),
    );
    insert_signed_promotion(&mut race_files, &signer, "v2.4.0", 800, &manifest_v240);
    race_files.insert(format!("download/v2.4.0/{asset}"), bin_v240.clone());

    let started_v230_dl = Arc::new(tokio::sync::Notify::new());
    let release_v230_dl = Arc::new(tokio::sync::Notify::new());
    let delayed_key = format!("download/v2.3.0/{asset}");

    #[derive(Clone)]
    struct RaceServerState {
        files: Arc<BTreeMap<String, Vec<u8>>>,
        delayed_key: String,
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    async fn race_handler(
        State(st): State<RaceServerState>,
        axum::extract::Path(path): axum::extract::Path<String>,
    ) -> Response {
        if path == st.delayed_key {
            st.started.notify_one();
            st.release.notified().await;
        }
        match st.files.get(&path) {
            Some(bytes) => (StatusCode::OK, bytes.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let race_addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/{*path}", get(race_handler))
        .with_state(RaceServerState {
            files: Arc::new(race_files),
            delayed_key,
            started: Arc::clone(&started_v230_dl),
            release: Arc::clone(&release_v230_dl),
        });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let race_url = Url::parse(&format!("http://{race_addr}")).unwrap();

    let ed_pub: [u8; 32] = signer.ed.public_key().as_ref().try_into().unwrap();
    let keyring_slow =
        ReleaseKeyring::from_raw_keys(&[ed_pub], &[signer.pq.public_key().as_ref()]).unwrap();
    let promo_keyring_slow =
        PromotionKeyring::from_raw_keys(&[ed_pub], &[signer.pq.public_key().as_ref()]).unwrap();
    let state_dir_slow = state_dir.clone();
    let target_bin_slow = target_bin.clone();
    let race_url_slow = race_url.clone();

    // Start slower lower-serial update (serial=700); wait until it passes pre-check and starts binary download.
    let slow_task = tokio::spawn(async move {
        apply_update(
            &state_dir_slow,
            &target_bin_slow,
            Some(&race_url_slow),
            Some("v2.3.0"),
            "2.2.0",
            &keyring_slow,
            &promo_keyring_slow,
        )
        .await
    });
    started_v230_dl.notified().await;

    // Meanwhile, higher-serial update (serial=800) completes and writes binary + serial 800.
    let fast_res = apply_update(
        &state_dir,
        &target_bin,
        Some(&race_url),
        Some("v2.4.0"),
        "2.2.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("higher-serial concurrent update must succeed");
    assert!(fast_res.updated);
    assert_eq!(read_update_serial(&state_dir).unwrap(), 800);
    assert_eq!(std::fs::read(&target_bin).unwrap(), bin_v240);

    // Unblock lower-serial download -> post-download locked serial re-check MUST fail closed!
    release_v230_dl.notify_one();
    let slow_err = slow_task
        .await
        .expect("slow task join")
        .expect_err("lower-serial concurrent update must fail closed under exclusive state lock");
    assert!(
        slow_err.to_string().contains("rollback"),
        "expected rollback error, got: {slow_err}"
    );
    assert_eq!(
        std::fs::read(&target_bin).unwrap(),
        bin_v240,
        "lower-serial update MUST NOT overwrite higher-serial binary"
    );
    assert_eq!(read_update_serial(&state_dir).unwrap(), 800);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn c1_signed_promotion_statement_verification_and_domain_separation() {
    let signer = EphemeralSigner::generate();
    let asset = platform_asset_name().unwrap();
    let bin = b"#!/bin/sh\necho promoted-v2.0.5\n".to_vec();
    let manifest = build_manifest("2.0.5", 900, &[(asset, &bin)]);

    // 1. Valid promotion statement passes.
    let valid_promo = build_promotion("v2.0.5", 900, &manifest, "D-90", "#4064", "D-99");
    let valid_ed = signer.sign_ed25519_promote_v2(&valid_promo);
    let valid_pq = signer.sign_mldsa87_env(&valid_promo, PROMOTE_SIG_CONTEXT);
    let verified = verify_promotion_statement(
        &valid_promo,
        &valid_ed,
        &valid_pq,
        &manifest,
        "v2.0.5",
        900,
        &signer.promotion_keyring,
    )
    .expect("valid signed promotion statement must verify");
    assert_eq!(verified.version, "v2.0.5");
    assert_eq!(verified.serial, 900);
    assert_eq!(verified.decision_ref, "D-90");
    assert_eq!(verified.staging_signoff_ref, "#4064");
    assert_eq!(verified.cutover_decision_ref, "D-99");

    // R2-C1: Distinct PromotionKeyring rejects promotion statements signed only by ReleaseKeyring!
    let separate_promo_signer = EphemeralSigner::generate();
    assert!(
        verify_promotion_statement(
            &valid_promo,
            &valid_ed,
            &valid_pq,
            &manifest,
            "v2.0.5",
            900,
            &separate_promo_signer.promotion_keyring,
        )
        .is_err(),
        "dedicated PromotionKeyring MUST reject release-key-only promotion signatures"
    );

    // 2. Release-context signature (`hogman-client-release-v2`) replayed as promotion MUST fail closed!
    let rel_ed = signer.sign_ed25519_v2(&valid_promo);
    let rel_pq = signer.sign_mldsa87_env(&valid_promo, RELEASE_SIG_CONTEXT);
    assert!(
        verify_promotion_statement(
            &valid_promo,
            &rel_ed,
            &valid_pq,
            &manifest,
            "v2.0.5",
            900,
            &signer.promotion_keyring,
        )
        .is_err(),
        "release-context Ed25519 sig replayed as promotion MUST fail closed"
    );
    assert!(
        verify_promotion_statement(
            &valid_promo,
            &valid_ed,
            &rel_pq,
            &manifest,
            "v2.0.5",
            900,
            &signer.promotion_keyring,
        )
        .is_err(),
        "release-context ML-DSA-87 sig replayed as promotion MUST fail closed"
    );

    // 3. Mismatched manifest hash, serial, version MUST fail closed!
    assert!(
        verify_promotion_statement(
            &valid_promo,
            &valid_ed,
            &valid_pq,
            b"other manifest bytes",
            "v2.0.5",
            900,
            &signer.promotion_keyring,
        )
        .is_err(),
        "mismatched manifest SHA-256 MUST fail closed"
    );
    assert!(
        verify_promotion_statement(
            &valid_promo,
            &valid_ed,
            &valid_pq,
            &manifest,
            "v2.0.5",
            901,
            &signer.promotion_keyring,
        )
        .is_err(),
        "mismatched serial MUST fail closed"
    );
    assert!(
        verify_promotion_statement(
            &valid_promo,
            &valid_ed,
            &valid_pq,
            &manifest,
            "v2.0.6",
            900,
            &signer.promotion_keyring,
        )
        .is_err(),
        "mismatched version MUST fail closed"
    );

    // 4. decision_ref == cutover_decision_ref MUST fail closed even if dual-signed!
    let eq_refs_promo = build_promotion("v2.0.5", 900, &manifest, "D-99", "#4064", "D-99");
    let eq_ed = signer.sign_ed25519_promote_v2(&eq_refs_promo);
    let eq_pq = signer.sign_mldsa87_env(&eq_refs_promo, PROMOTE_SIG_CONTEXT);
    let eq_err = verify_promotion_statement(
        &eq_refs_promo,
        &eq_ed,
        &eq_pq,
        &manifest,
        "v2.0.5",
        900,
        &signer.promotion_keyring,
    )
    .expect_err("decision_ref == cutover_decision_ref MUST fail closed");
    assert!(eq_err.to_string().contains("must differ"), "{eq_err}");

    // 5. CR/LF smuggling MUST fail closed!
    let crlf_promo = String::from_utf8(valid_promo.clone())
        .unwrap()
        .replace('\n', "\r\n")
        .into_bytes();
    assert!(
        verify_promotion_statement(
            &crlf_promo,
            &signer.sign_ed25519_promote_v2(&crlf_promo),
            &signer.sign_mldsa87_env(&crlf_promo, PROMOTE_SIG_CONTEXT),
            &manifest,
            "v2.0.5",
            900,
            &signer.promotion_keyring,
        )
        .is_err(),
        "CRLF promotion statement MUST fail closed"
    );

    // 6. Unpromoted prerelease (missing hogman-PROMOTION) MUST fail closed in both check_for_update and apply_update!
    let dir = temp_dir("c1-unpromoted");
    let state_dir = dir.join("state");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let target_bin = bin_dir.join("hogman");
    std::fs::write(&target_bin, b"#!/bin/sh\necho old\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let mut files = BTreeMap::new();
    files.insert("latest/download/latest".to_owned(), b"2.0.5\n".to_vec());
    files.insert(
        "download/v2.0.5/hogman-SHA256SUMS".to_owned(),
        manifest.clone(),
    );
    files.insert(
        "download/v2.0.5/hogman-SHA256SUMS.sig".to_owned(),
        signer.sign_ed25519_v2(&manifest),
    );
    files.insert(
        "download/v2.0.5/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        signer.sign_mldsa87_env(&manifest, RELEASE_SIG_CONTEXT),
    );
    files.insert(format!("download/v2.0.5/{asset}"), bin);
    let base_url = spawn_mock_release_server(MockReleaseServerState {
        files,
        redirects: BTreeMap::new(),
    })
    .await;

    let chk_err = check_for_update(
        &state_dir,
        Some(&base_url),
        None,
        "2.0.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err("unpromoted prerelease without hogman-PROMOTION MUST fail check_for_update");
    assert!(
        chk_err.to_string().contains("hogman-PROMOTION"),
        "{chk_err}"
    );

    let app_err = apply_update(
        &state_dir,
        &target_bin,
        Some(&base_url),
        None,
        "2.0.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err("unpromoted prerelease without hogman-PROMOTION MUST fail apply_update");
    assert!(
        app_err.to_string().contains("hogman-PROMOTION"),
        "{app_err}"
    );
    assert_eq!(
        std::fs::read(&target_bin).unwrap(),
        b"#!/bin/sh\necho old\n"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn redirect_policy_lookalike_downgrade_hop_cap_oversized_body_and_windows_helpers() {
    // 1. Direct redirect policy checks: lookalike host, https->http downgrade, >5 hops, valid CDN.
    assert!(
        validate_redirect_target(
            "github.com",
            false,
            0,
            &Url::parse("https://github.com.evil.example/malware").unwrap()
        )
        .is_err(),
        "lookalike host github.com.evil.example MUST be rejected"
    );
    assert!(
        validate_redirect_target(
            "github.com",
            false,
            0,
            &Url::parse("http://github.com/galderwood/hogman/releases/download/v2.0.1/bin")
                .unwrap()
        )
        .is_err(),
        "https -> http downgrade redirect MUST be rejected even for github.com"
    );
    assert!(
        validate_redirect_target(
            "github.com",
            false,
            5,
            &Url::parse("https://objects.githubusercontent.com/asset").unwrap()
        )
        .is_err(),
        "> 5 redirect hops MUST be rejected"
    );
    validate_redirect_target(
        "github.com",
        false,
        4,
        &Url::parse("https://objects.githubusercontent.com/asset").unwrap(),
    )
    .expect("allowed GitHub CDN host within 5 hops passes");

    // 2. Live mock server tests: lookalike redirect, >5 hop redirect chain, oversized manifest body!
    let signer = EphemeralSigner::generate();
    let asset = platform_asset_name().unwrap();
    let dir = temp_dir("redirect-and-body");
    let state_dir = dir.join("state");

    let mut files = BTreeMap::new();
    let mut redirects = BTreeMap::new();

    // 2a. Lookalike host redirect on manifest fetch.
    redirects.insert(
        "download/v2.1.0/hogman-SHA256SUMS".to_owned(),
        "https://github.com.evil.example/hogman-SHA256SUMS".to_owned(),
    );

    // 2b. Oversized manifest (> MAX_MANIFEST_BYTES = 256 KiB).
    files.insert(
        "download/v2.1.1/hogman-SHA256SUMS".to_owned(),
        vec![b'x'; MAX_MANIFEST_BYTES + 1024],
    );

    let base_url = spawn_mock_release_server(MockReleaseServerState { files, redirects }).await;

    let lookalike_err = check_for_update(
        &state_dir,
        Some(&base_url),
        Some("v2.1.0"),
        "2.0.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err("lookalike host redirect must fail closed");
    assert!(
        lookalike_err.to_string().contains("hogman-SHA256SUMS"),
        "{lookalike_err}"
    );

    let oversize_err = check_for_update(
        &state_dir,
        Some(&base_url),
        Some("v2.1.1"),
        "2.0.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err("oversized manifest response body must fail closed");
    assert!(
        oversize_err.to_string().contains("exceeds limit")
            || oversize_err.to_string().contains("exceeded maximum limit"),
        "{oversize_err}"
    );

    // 2c. Live 6-hop redirect loop on the same loopback host -> exceeds MAX_REDIRECT_HOPS (5)!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop_addr = listener.local_addr().unwrap();
    let hop_base = Url::parse(&format!("http://{hop_addr}/releases")).unwrap();
    let mut hop_redirects = BTreeMap::new();
    hop_redirects.insert(
        "download/v2.1.2/hogman-SHA256SUMS".to_owned(),
        format!("http://{hop_addr}/releases/hop/1"),
    );
    for i in 1..=6 {
        hop_redirects.insert(
            format!("hop/{i}"),
            format!("http://{hop_addr}/releases/hop/{}", i + 1),
        );
    }
    let hop_app = Router::new()
        .route("/releases/{*path}", get(serve_mock_release))
        .with_state(Arc::new(MockReleaseServerState {
            files: BTreeMap::new(),
            redirects: hop_redirects,
        }));
    tokio::spawn(async move {
        let _ = axum::serve(listener, hop_app).await;
    });
    let hop_err = check_for_update(
        &state_dir,
        Some(&hop_base),
        Some("v2.1.2"),
        "2.0.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err(">5 redirect hops must fail closed");
    assert!(
        hop_err.to_string().contains("hogman-SHA256SUMS"),
        "{hop_err}"
    );

    // 3. Stale Windows `.hogman-old-*.exe` backup cleanup must NEVER delete an in-flight
    //    `.hogman-swap-rollback-*.exe` rollback copy, while `cleanup_stale_rollback_backups`
    //    cleans both Unix `.hogman-rollback-*.tmp` and Windows `.hogman-swap-rollback-*.exe`.
    let win_parent = dir.join("win-bin");
    std::fs::create_dir_all(&win_parent).unwrap();
    let stale_old = win_parent.join(".hogman-old-deadbeef.exe");
    let swap_rb = win_parent.join(".hogman-swap-rollback-12345678.exe");
    let unix_rb = win_parent.join(".hogman-rollback-cafebabe.tmp");
    let unrelated = win_parent.join("keep-me.exe");
    std::fs::write(&stale_old, b"stale").unwrap();
    std::fs::write(&swap_rb, b"in-flight-rollback").unwrap();
    std::fs::write(&unix_rb, b"unix-rollback").unwrap();
    std::fs::write(&unrelated, b"keep").unwrap();
    cleanup_stale_windows_backups(&win_parent);
    assert!(
        !stale_old.exists(),
        "stale .hogman-old-*.exe must be removed"
    );
    assert!(
        swap_rb.exists(),
        "cleanup_stale_windows_backups must NEVER delete .hogman-swap-rollback-*.exe"
    );
    assert!(unrelated.exists(), "unrelated executable must stay intact");
    cleanup_stale_rollback_backups(&win_parent);
    assert!(
        !swap_rb.exists(),
        "cleanup_stale_rollback_backups must remove stale .hogman-swap-rollback-*.exe"
    );
    assert!(
        !unix_rb.exists(),
        "cleanup_stale_rollback_backups must remove stale .hogman-rollback-*.tmp"
    );
    assert!(unrelated.exists(), "unrelated executable must stay intact");

    let win_state = dir.join("win-state");
    let win_nh_dir = win_state.join("bin");
    std::fs::create_dir_all(&win_nh_dir).unwrap();
    let nh_copy = win_nh_dir.join("hogman-native-host.exe");
    std::fs::write(&nh_copy, b"old-native-host").unwrap();
    let updated_bin = win_parent.join("hogman.exe");
    let updated_bytes = b"new-updated-hogman-binary";
    std::fs::write(&updated_bin, updated_bytes).unwrap();
    let expected_sha: [u8; 32] = digest(&SHA256, updated_bytes).as_ref().try_into().unwrap();
    let refreshed =
        refresh_windows_native_host_copy_if_present(&win_state, &updated_bin, &expected_sha)
            .expect("refresh native-host copy succeeds");
    assert!(refreshed);
    assert_eq!(std::fs::read(&nh_copy).unwrap(), updated_bytes);
    let _ = asset;

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_staged_fd_rehash_rewinds_and_rejects_unix_inode_swap() {
    use std::io::Write as _;

    let dir = temp_dir("open-fd-rehash");
    let staged = dir.join(".hogman-update-fd.tmp");
    let payload = b"#!/bin/sh\necho verified-binary\n";
    let expected_sha: [u8; 32] = digest(&SHA256, payload).as_ref().try_into().unwrap();

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&staged)
        .unwrap();
    file.write_all(payload).unwrap();
    file.sync_all().unwrap();

    // Cursor is at EOF right after write; verify_open_staged_file_sha256 MUST rewind and pass.
    verify_open_staged_file_sha256(&mut file, &staged, &expected_sha)
        .expect("open staged fd matching dev/ino and sha256 must pass");

    // Wrong digest MUST fail closed.
    let bad_sha = [0xAA; 32];
    assert!(
        verify_open_staged_file_sha256(&mut file, &staged, &bad_sha).is_err(),
        "wrong digest must fail closed"
    );

    // On Unix, replacing the staged path with a different inode while our fd stays open
    // MUST be detected via (dev, ino) mismatch before rename!
    #[cfg(unix)]
    {
        std::fs::remove_file(&staged).unwrap();
        std::fs::write(&staged, payload).unwrap();
        let err = verify_open_staged_file_sha256(&mut file, &staged, &expected_sha)
            .expect_err("path-swapped staged file with new inode MUST fail closed");
        assert!(
            err.to_string().contains("dev/ino"),
            "expected dev/ino mismatch error, got: {err}"
        );
    }

    drop(file);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn apply_update_handles_hogman_only_and_sibling_hogman_hostd_atomically() {
    let signer = EphemeralSigner::generate();
    let cli_asset = platform_asset_name().unwrap();
    let hostd_asset = platform_hostd_asset_name().unwrap();

    let old_cli = b"#!/bin/sh\necho hogman-0.2.0\n".to_vec();
    let old_hostd = b"#!/bin/sh\necho hogman-hostd-0.2.0\n".to_vec();
    let new_cli_v21 = b"#!/bin/sh\necho hogman-0.2.1\n".to_vec();
    let new_hostd_v21 = b"#!/bin/sh\necho hogman-hostd-0.2.1\n".to_vec();

    // Release v0.2.1 (serial 510): includes both hogman and hogman-hostd.
    let manifest_v21 = build_manifest(
        "0.2.1",
        510,
        &[(cli_asset, &new_cli_v21), (hostd_asset, &new_hostd_v21)],
    );
    // Release v0.2.2 (serial 520): valid hogman, tampered hogman-hostd bytes!
    let new_cli_v22 = b"#!/bin/sh\necho hogman-0.2.2\n".to_vec();
    let expected_hostd_v22 = b"#!/bin/sh\necho hogman-hostd-0.2.2\n".to_vec();
    let manifest_v22 = build_manifest(
        "0.2.2",
        520,
        &[
            (cli_asset, &new_cli_v22),
            (hostd_asset, &expected_hostd_v22),
        ],
    );
    // Release v0.2.3 (serial 530): manifest omits hogman-hostd entry entirely.
    let new_cli_v23 = b"#!/bin/sh\necho hogman-0.2.3\n".to_vec();
    let manifest_v23 = build_manifest("0.2.3", 530, &[(cli_asset, &new_cli_v23)]);

    let mut files = BTreeMap::new();
    files.insert("latest/download/latest".to_owned(), b"0.2.1\n".to_vec());

    for (tag, serial, manifest) in [
        ("v0.2.1", 510u64, &manifest_v21),
        ("v0.2.2", 520u64, &manifest_v22),
        ("v0.2.3", 530u64, &manifest_v23),
    ] {
        files.insert(
            format!("download/{tag}/hogman-SHA256SUMS"),
            manifest.clone(),
        );
        files.insert(
            format!("download/{tag}/hogman-SHA256SUMS.sig"),
            signer.sign_ed25519_v2(manifest),
        );
        files.insert(
            format!("download/{tag}/hogman-SHA256SUMS.mldsa87.sig"),
            signer.sign_mldsa87_env(manifest, RELEASE_SIG_CONTEXT),
        );
        insert_signed_promotion(&mut files, &signer, tag, serial, manifest);
    }
    files.insert(format!("download/v0.2.1/{cli_asset}"), new_cli_v21.clone());
    files.insert(
        format!("download/v0.2.1/{hostd_asset}"),
        new_hostd_v21.clone(),
    );
    files.insert(format!("download/v0.2.2/{cli_asset}"), new_cli_v22);
    files.insert(
        format!("download/v0.2.2/{hostd_asset}"),
        b"TAMPERED HOSTD BYTES".to_vec(),
    );
    files.insert(format!("download/v0.2.3/{cli_asset}"), new_cli_v23);

    let base_url = spawn_mock_release_server(MockReleaseServerState {
        files,
        redirects: BTreeMap::new(),
    })
    .await;

    // 1. hogman-only install (no sibling hogman-hostd): only hogman is updated.
    let dir_only = temp_dir("cli-only");
    let state_only = dir_only.join("state");
    let bin_only = dir_only.join("bin");
    std::fs::create_dir_all(&bin_only).unwrap();
    let cli_only_path = bin_only.join("hogman");
    std::fs::write(&cli_only_path, &old_cli).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cli_only_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    assert!(
        !has_sibling_hostd_next_to(&cli_only_path),
        "hogman-only install must report no sibling hogman-hostd"
    );
    let chk_only = check_for_update_with_sibling(
        &state_only,
        Some(&base_url),
        None,
        "0.2.0",
        false,
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("check_for_update_with_sibling(false) must succeed");
    assert!(
        chk_only.hostd_asset_name.is_none(),
        "check_for_update must omit hostd_asset_name when no sibling hogman-hostd exists"
    );
    assert!(
        chk_only.hostd_sha256.is_none(),
        "check_for_update must omit hostd_sha256 when no sibling hogman-hostd exists"
    );
    assert!(!chk_only.hostd_updated);

    let chk_with_sibling = check_for_update_with_sibling(
        &state_only,
        Some(&base_url),
        None,
        "0.2.0",
        true,
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("check_for_update_with_sibling(true) must succeed");
    assert_eq!(
        chk_with_sibling.hostd_asset_name.as_deref(),
        Some(hostd_asset)
    );
    assert_eq!(
        chk_with_sibling.hostd_sha256.as_deref(),
        Some(hex::encode(digest(&SHA256, &new_hostd_v21).as_ref()).as_str())
    );
    assert!(!chk_with_sibling.hostd_updated);

    let res_only = apply_update(
        &state_only,
        &cli_only_path,
        Some(&base_url),
        None,
        "0.2.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("hogman-only apply_update must succeed");
    assert!(res_only.updated);
    assert!(!res_only.hostd_updated);
    assert!(res_only.hostd_target_path.is_none());
    assert!(res_only.hostd_asset_name.is_none());
    assert_eq!(std::fs::read(&cli_only_path).unwrap(), new_cli_v21);
    assert!(
        !bin_only.join(HOSTD_BINARY_NAME).exists(),
        "hogman-only update must not create hogman-hostd when absent"
    );
    assert_eq!(read_update_serial(&state_only).unwrap(), 510);

    // 2. hogman + sibling hogman-hostd: BOTH binaries verified against same SHA256SUMS and updated!
    let dir_both = temp_dir("cli-and-hostd");
    let state_both = dir_both.join("state");
    let bin_both = dir_both.join("bin");
    std::fs::create_dir_all(&bin_both).unwrap();
    let cli_both_path = bin_both.join("hogman");
    let hostd_both_path = bin_both.join(HOSTD_BINARY_NAME);
    std::fs::write(&cli_both_path, &old_cli).unwrap();
    std::fs::write(&hostd_both_path, &old_hostd).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cli_both_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&hostd_both_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    assert!(
        has_sibling_hostd_next_to(&cli_both_path),
        "install with sibling hogman-hostd must detect it"
    );
    // Plant a stray rollback temp file from a hypothetical interrupted prior swap to confirm
    // startup cleanup in `apply_update` removes it.
    let stray_rollback = bin_both.join(".hogman-rollback-deadbeefcafebabe.tmp");
    std::fs::write(&stray_rollback, b"stale-rollback").unwrap();

    let res_both = apply_update(
        &state_both,
        &cli_both_path,
        Some(&base_url),
        None,
        "0.2.0",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("hogman + sibling hogman-hostd apply_update must succeed");
    assert!(
        !stray_rollback.exists(),
        "apply_update must clean up stray .hogman-rollback-*.tmp files at startup"
    );
    assert!(res_both.updated);
    assert!(res_both.hostd_updated);
    assert_eq!(res_both.hostd_asset_name.as_deref(), Some(hostd_asset));
    assert_eq!(
        res_both.hostd_sha256.as_deref(),
        Some(hex::encode(digest(&SHA256, &new_hostd_v21).as_ref()).as_str())
    );
    assert_eq!(
        res_both.hostd_target_path.as_deref(),
        Some(std::fs::canonicalize(&hostd_both_path).unwrap().as_path())
    );
    assert_eq!(std::fs::read(&cli_both_path).unwrap(), new_cli_v21);
    assert_eq!(std::fs::read(&hostd_both_path).unwrap(), new_hostd_v21);
    assert_eq!(read_update_serial(&state_both).unwrap(), 510);

    // JSON output includes sibling hogman-hostd update details.
    let outcome_json = serde_json::to_value(&res_both).unwrap();
    assert_eq!(outcome_json["hostd_updated"], serde_json::json!(true));
    assert_eq!(
        outcome_json["hostd_asset_name"],
        serde_json::json!(hostd_asset)
    );

    // 3. Tampered sibling hogman-hostd (v0.2.2) MUST fail closed without replacing hogman or advancing serial!
    let sha_err = apply_update(
        &state_both,
        &cli_both_path,
        Some(&base_url),
        Some("v0.2.2"),
        "0.2.1",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err("tampered sibling hogman-hostd must fail closed");
    assert!(
        sha_err.to_string().contains("SHA-256"),
        "expected SHA-256 mismatch error, got: {sha_err}"
    );
    assert_eq!(
        std::fs::read(&cli_both_path).unwrap(),
        new_cli_v21,
        "hogman must stay untouched when sibling hogman-hostd fails verification"
    );
    assert_eq!(std::fs::read(&hostd_both_path).unwrap(), new_hostd_v21);
    assert_eq!(read_update_serial(&state_both).unwrap(), 510);
    // Ensure zero leftover temp files in bin_both!
    let leftover_tmps: Vec<_> = std::fs::read_dir(&bin_both)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "failed sibling update must not leave .tmp files behind: {leftover_tmps:?}"
    );

    // 4. Release manifest omitting hogman-hostd (v0.2.3) MUST fail closed when sibling hogman-hostd exists!
    let missing_err = apply_update(
        &state_both,
        &cli_both_path,
        Some(&base_url),
        Some("v0.2.3"),
        "0.2.1",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect_err("missing sibling hogman-hostd manifest entry must fail closed");
    assert!(
        missing_err.to_string().contains(hostd_asset),
        "expected missing sibling asset error, got: {missing_err}"
    );
    assert_eq!(std::fs::read(&cli_both_path).unwrap(), new_cli_v21);
    assert_eq!(std::fs::read(&hostd_both_path).unwrap(), new_hostd_v21);
    assert_eq!(read_update_serial(&state_both).unwrap(), 510);

    // 5. Symlink sibling hogman-hostd MUST fail closed before modifying anything!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let dir_sym = temp_dir("sibling-symlink");
        let state_sym = dir_sym.join("state");
        let bin_sym = dir_sym.join("bin");
        std::fs::create_dir_all(&bin_sym).unwrap();
        let cli_sym = bin_sym.join("hogman");
        let decoy = dir_sym.join("decoy-hostd");
        std::fs::write(&cli_sym, &old_cli).unwrap();
        std::fs::write(&decoy, b"keep-decoy").unwrap();
        std::fs::set_permissions(&cli_sym, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&decoy, bin_sym.join(HOSTD_BINARY_NAME)).unwrap();

        let sym_err = apply_update(
            &state_sym,
            &cli_sym,
            Some(&base_url),
            None,
            "0.2.0",
            &signer.keyring,
            &signer.promotion_keyring,
        )
        .await
        .expect_err("symlink sibling hogman-hostd must fail closed");
        assert!(
            sym_err.to_string().contains("symlink"),
            "expected symlink refusal error, got: {sym_err}"
        );
        assert_eq!(std::fs::read(&cli_sym).unwrap(), old_cli);
        assert_eq!(std::fs::read(&decoy).unwrap(), b"keep-decoy");
        let _ = std::fs::remove_dir_all(&dir_sym);
    }

    // 6. Stale sibling `hogman-hostd` MUST be repaired even when `hogman` is already up to date
    //    (same version & same serial), without bumping `update_serial`!
    std::fs::write(&hostd_both_path, &old_hostd).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hostd_both_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let repaired = apply_update(
        &state_both,
        &cli_both_path,
        Some(&base_url),
        None,
        "0.2.1",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("stale sibling hogman-hostd repair must succeed while hogman is up to date");
    assert!(
        !repaired.up_to_date,
        "repairing stale sibling hogman-hostd should report up_to_date=false"
    );
    assert!(
        !repaired.updated,
        "hogman itself was already up to date and must report updated=false"
    );
    assert!(
        repaired.hostd_updated,
        "repaired sibling hogman-hostd must report hostd_updated=true"
    );
    assert_eq!(
        repaired.hostd_target_path.as_deref(),
        Some(std::fs::canonicalize(&hostd_both_path).unwrap().as_path())
    );
    assert_eq!(std::fs::read(&cli_both_path).unwrap(), new_cli_v21);
    assert_eq!(std::fs::read(&hostd_both_path).unwrap(), new_hostd_v21);
    assert_eq!(
        read_update_serial(&state_both).unwrap(),
        510,
        "repairing sibling hogman-hostd must not bump update_serial"
    );

    // Re-running right after repair sees matching SHA-256 and reports up_to_date=true.
    let after_repair = apply_update(
        &state_both,
        &cli_both_path,
        Some(&base_url),
        None,
        "0.2.1",
        &signer.keyring,
        &signer.promotion_keyring,
    )
    .await
    .expect("subsequent up-to-date check must succeed");
    assert!(after_repair.up_to_date);
    assert!(!after_repair.updated);
    assert!(!after_repair.hostd_updated);
    assert_eq!(read_update_serial(&state_both).unwrap(), 510);

    let _ = std::fs::remove_dir_all(&dir_only);
    let _ = std::fs::remove_dir_all(&dir_both);
}

#[test]
fn two_binary_commit_rolls_back_hogman_and_preserves_serial_when_hostd_swap_fails() {
    use std::io::Write as _;

    let dir = temp_dir("rollback-hostd-fail");
    let state_dir = dir.join("state");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();

    write_update_serial(&state_dir, 500).unwrap();

    let cli_target = bin_dir.join("hogman");
    let hostd_target = bin_dir.join(HOSTD_BINARY_NAME);
    let old_cli = b"#!/bin/sh\necho hogman-0.2.0\n";
    let old_hostd = b"#!/bin/sh\necho hogman-hostd-0.2.0\n";
    let new_cli = b"#!/bin/sh\necho hogman-0.2.1\n";
    let new_hostd = b"#!/bin/sh\necho hogman-hostd-0.2.1\n";

    std::fs::write(&cli_target, old_cli).unwrap();
    std::fs::write(&hostd_target, old_hostd).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cli_target, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&hostd_target, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let stage_file = |name: &str, bytes: &[u8], target: PathBuf| -> StagedBinary {
        let tmp_path = bin_dir.join(name);
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
        let expected_sha256: [u8; 32] = digest(&SHA256, bytes).as_ref().try_into().unwrap();
        StagedBinary {
            tmp_path,
            file,
            target_path: target,
            expected_sha256,
        }
    };

    let staged_cli = stage_file(".hogman-update-rb1.tmp", new_cli, cli_target.clone());
    let staged_hostd = stage_file(
        ".hogman-hostd-update-rb1.tmp",
        new_hostd,
        hostd_target.clone(),
    );

    let mut hostd_swap_attempted = false;
    let err = commit_staged_binaries_with(
        staged_cli,
        Some(staged_hostd),
        &bin_dir,
        &state_dir,
        510,
        |_h_tmp, _h_target, _parent| {
            hostd_swap_attempted = true;
            // Prove `hogman` WAS already swapped to `new_cli` before `hogman-hostd` swap failed!
            assert_eq!(
                std::fs::read(&cli_target).unwrap(),
                new_cli,
                "hogman must be swapped before hostd swap runs"
            );
            anyhow::bail!("injected hogman-hostd swap failure")
        },
    )
    .expect_err("injected hostd swap failure must return Err");

    assert!(hostd_swap_attempted);
    assert!(
        err.to_string().contains("rolled back"),
        "expected rollback confirmation in error, got: {err}"
    );
    assert_eq!(
        std::fs::read(&cli_target).unwrap(),
        old_cli,
        "hogman must be rolled back to its exact original bytes"
    );
    assert_eq!(
        std::fs::read(&hostd_target).unwrap(),
        old_hostd,
        "hogman-hostd must remain untouched"
    );
    assert_eq!(
        read_update_serial(&state_dir).unwrap(),
        500,
        "update_serial must remain unchanged after rollback"
    );
    let leftover_tmps: Vec<_> = std::fs::read_dir(&bin_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "rollback must leave zero .tmp/rollback files behind: {leftover_tmps:?}"
    );

    // Also verify `create_unix_rollback_link` fails closed on Unix when backup cannot be created.
    #[cfg(unix)]
    {
        let missing_dir = dir.join("no-such-parent");
        assert!(
            create_unix_rollback_link(&cli_target, &missing_dir).is_err(),
            "create_unix_rollback_link must return Err when rollback backup cannot be created"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn update_progress_callbacks_emit_ordered_events_for_check_upgrade_and_hostd_repair() {
    let signer = EphemeralSigner::generate();
    let asset = platform_asset_name().unwrap();
    let hostd_asset = platform_hostd_asset_name().unwrap();

    let dir = temp_dir("progress-events");
    let state_dir = dir.join("state");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();

    let cli_path = bin_dir.join("hogman");
    let hostd_path = bin_dir.join(HOSTD_BINARY_NAME);
    std::fs::write(&cli_path, b"#!/bin/sh\necho old-cli\n").unwrap();
    std::fs::write(&hostd_path, b"#!/bin/sh\necho old-hostd\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cli_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&hostd_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let new_cli = b"#!/bin/sh\necho new-cli-v0.2.7\n".to_vec();
    let new_hostd = b"#!/bin/sh\necho new-hostd-v0.2.7\n".to_vec();
    let manifest = build_manifest(
        "0.2.7",
        700,
        &[(asset, &new_cli), (hostd_asset, &new_hostd)],
    );
    let ed = signer.sign_ed25519_v2(&manifest);
    let pq = signer.sign_mldsa87_env(&manifest, RELEASE_SIG_CONTEXT);

    let mut files = BTreeMap::new();
    files.insert("latest/download/latest".to_owned(), b"0.2.7\n".to_vec());
    files.insert(
        "download/v0.2.7/hogman-SHA256SUMS".to_owned(),
        manifest.clone(),
    );
    files.insert("download/v0.2.7/hogman-SHA256SUMS.sig".to_owned(), ed);
    files.insert(
        "download/v0.2.7/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        pq,
    );
    insert_signed_promotion(&mut files, &signer, "v0.2.7", 700, &manifest);
    files.insert(format!("download/v0.2.7/{asset}"), new_cli.clone());
    files.insert(format!("download/v0.2.7/{hostd_asset}"), new_hostd.clone());

    let base_url = spawn_mock_release_server(MockReleaseServerState {
        files,
        redirects: BTreeMap::new(),
    })
    .await;

    let record_event = |events: &mut Vec<String>, ev: UpdateProgressEvent<'_>| {
        let entry = match ev {
            UpdateProgressEvent::CheckingForUpdates => "check".to_owned(),
            UpdateProgressEvent::VerifyingSignatures { version } => format!("verify:{version}"),
            UpdateProgressEvent::Downloading {
                label,
                version,
                downloaded_bytes,
                total_bytes,
            } => format!("dl:{label}:{version}:{downloaded_bytes}:{total_bytes:?}"),
            UpdateProgressEvent::RetryingDownload {
                label,
                attempt,
                max_attempts,
                ..
            } => format!("retry:{label}:{attempt}/{max_attempts}"),
            UpdateProgressEvent::DownloadFinished {
                label,
                version,
                total_bytes,
            } => format!("done:{label}:{version}:{total_bytes}"),
            UpdateProgressEvent::Installing { label, version } => {
                format!("install:{label}:{version}")
            }
        };
        events.push(entry);
    };

    // 1. `--check-only` emits CheckingForUpdates -> VerifyingSignatures and nothing else.
    let mut check_events = Vec::new();
    let mut check_cb = |ev: UpdateProgressEvent<'_>| record_event(&mut check_events, ev);
    let check_out = check_for_update_with_progress(
        &state_dir,
        Some(&base_url),
        None,
        "0.2.6",
        None,
        &signer.keyring,
        &signer.promotion_keyring,
        Some(&mut check_cb),
    )
    .await
    .expect("check_for_update_with_progress");
    assert!(!check_out.up_to_date);
    assert_eq!(check_events, vec!["check", "verify:0.2.7"]);

    // 2. Full two-binary upgrade emits check -> verify -> hogman dl/done -> hostd dl/done -> install.
    let mut apply_events = Vec::new();
    let mut apply_cb = |ev: UpdateProgressEvent<'_>| record_event(&mut apply_events, ev);
    let apply_out = apply_update_with_progress(
        &state_dir,
        &cli_path,
        Some(&base_url),
        None,
        "0.2.6",
        None,
        &signer.keyring,
        &signer.promotion_keyring,
        Some(&mut apply_cb),
    )
    .await
    .expect("apply_update_with_progress");
    assert!(apply_out.updated && apply_out.hostd_updated);
    assert_eq!(
        apply_events,
        vec![
            "check".to_owned(),
            "verify:0.2.7".to_owned(),
            "dl:hogman:0.2.7:0:None".to_owned(),
            format!("dl:hogman:0.2.7:{}:Some({})", new_cli.len(), new_cli.len()),
            format!("done:hogman:0.2.7:{}", new_cli.len()),
            "dl:hogman-hostd:0.2.7:0:None".to_owned(),
            format!(
                "dl:hogman-hostd:0.2.7:{}:Some({})",
                new_hostd.len(),
                new_hostd.len()
            ),
            format!("done:hogman-hostd:0.2.7:{}", new_hostd.len()),
            "install:hogman and hogman-hostd:0.2.7".to_owned(),
        ]
    );

    // 3. Sibling-only hogman-hostd repair emits hostd-only download & install labels.
    std::fs::write(&hostd_path, b"#!/bin/sh\necho stale-hostd\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hostd_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut repair_events = Vec::new();
    let mut repair_cb = |ev: UpdateProgressEvent<'_>| record_event(&mut repair_events, ev);
    let repair_out = apply_update_with_progress(
        &state_dir,
        &cli_path,
        Some(&base_url),
        None,
        "0.2.7",
        None,
        &signer.keyring,
        &signer.promotion_keyring,
        Some(&mut repair_cb),
    )
    .await
    .expect("sibling hostd repair progress");
    assert!(!repair_out.updated && repair_out.hostd_updated);
    assert_eq!(
        repair_events,
        vec![
            "check".to_owned(),
            "verify:0.2.7".to_owned(),
            "dl:hogman-hostd:0.2.7:0:None".to_owned(),
            format!(
                "dl:hogman-hostd:0.2.7:{}:Some({})",
                new_hostd.len(),
                new_hostd.len()
            ),
            format!("done:hogman-hostd:0.2.7:{}", new_hostd.len()),
            "install:hogman-hostd:0.2.7".to_owned(),
        ]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Clone)]
enum FaultBehavior {
    /// Return HTTP 503 for the first `fail_count` requests, then 200 with `body`.
    Fail503ThenOk { fail_count: usize, body: Vec<u8> },
    /// Stream half the body and drop the connection for the first `fail_count` requests, then 200.
    DropMidBodyThenOk { fail_count: usize, body: Vec<u8> },
    /// Always return the given status code.
    AlwaysStatus(StatusCode),
    /// Always redirect (`302 Found`) to the given Location header.
    AlwaysRedirect(String),
    /// Trickle 1 byte every `interval` up to `total_bytes`, beating idle read timeouts.
    Trickle {
        total_bytes: usize,
        interval: std::time::Duration,
    },
}

struct FaultyReleaseServerState {
    files: BTreeMap<String, Vec<u8>>,
    faults: BTreeMap<String, FaultBehavior>,
    counts: std::sync::Mutex<BTreeMap<String, usize>>,
}

impl FaultyReleaseServerState {
    fn count_for(&self, path: &str) -> usize {
        *self.counts.lock().unwrap().get(path).unwrap_or(&0)
    }
}

async fn serve_faulty_release(
    State(state): State<Arc<FaultyReleaseServerState>>,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> Response {
    let attempt_num = {
        let mut counts = state.counts.lock().unwrap();
        let entry = counts.entry(path.clone()).or_insert(0);
        *entry += 1;
        *entry
    };

    if let Some(fault) = state.faults.get(&path) {
        match fault {
            FaultBehavior::Fail503ThenOk { fail_count, body } => {
                if attempt_num <= *fail_count {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                return (StatusCode::OK, body.clone()).into_response();
            }
            FaultBehavior::DropMidBodyThenOk { fail_count, body } => {
                if attempt_num <= *fail_count {
                    let partial_len = (body.len() / 2).max(1);
                    let partial = body[..partial_len].to_vec();
                    let stream = futures_util::stream::iter(vec![
                        Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(partial)),
                        Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "simulated mid-stream connection drop",
                        )),
                    ]);
                    let mut resp = Response::new(axum::body::Body::from_stream(stream));
                    resp.headers_mut().insert(
                        header::CONTENT_LENGTH,
                        HeaderValue::from_str(&body.len().to_string()).unwrap(),
                    );
                    return resp;
                }
                return (StatusCode::OK, body.clone()).into_response();
            }
            FaultBehavior::AlwaysStatus(code) => {
                return (*code).into_response();
            }
            FaultBehavior::AlwaysRedirect(loc) => {
                let mut resp = StatusCode::FOUND.into_response();
                resp.headers_mut()
                    .insert(header::LOCATION, HeaderValue::from_str(loc).unwrap());
                return resp;
            }
            FaultBehavior::Trickle {
                total_bytes,
                interval,
            } => {
                let total = *total_bytes;
                let step = *interval;
                let stream = futures_util::stream::unfold(0usize, move |sent| async move {
                    if sent >= total {
                        return None;
                    }
                    tokio::time::sleep(step).await;
                    Some((
                        Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from_static(b"x")),
                        sent + 1,
                    ))
                });
                let mut resp = Response::new(axum::body::Body::from_stream(stream));
                resp.headers_mut().insert(
                    header::CONTENT_LENGTH,
                    HeaderValue::from_str(&total.to_string()).unwrap(),
                );
                return resp;
            }
        }
    }

    if let Some(body) = state.files.get(&path) {
        return (StatusCode::OK, body.clone()).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn spawn_faulty_release_server(
    files: BTreeMap<String, Vec<u8>>,
    faults: BTreeMap<String, FaultBehavior>,
) -> (Url, Arc<FaultyReleaseServerState>) {
    let state = Arc::new(FaultyReleaseServerState {
        files,
        faults,
        counts: std::sync::Mutex::new(BTreeMap::new()),
    });
    let app = Router::new()
        .route("/releases/{*path}", get(serve_faulty_release))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (
        Url::parse(&format!("http://{addr}/releases")).unwrap(),
        state,
    )
}

fn fast_test_retry_policy(asset_budget: std::time::Duration) -> DownloadRetryPolicy {
    DownloadRetryPolicy {
        max_attempts: 3,
        initial_backoff: std::time::Duration::from_millis(10),
        metadata_budget: std::time::Duration::from_secs(5),
        asset_budget,
    }
}

#[tokio::test]
async fn transient_http_503_and_midstream_drop_retry_and_verify_end_to_end() {
    use std::time::Duration;

    let signer = EphemeralSigner::generate();
    let asset = platform_asset_name().unwrap();

    // Release 1 (v0.3.0): manifest returns 503 once, binary returns 503 twice then succeeds on 3rd.
    let bin_v30 = b"#!/bin/sh\necho hogman-v0.3.0-retried-503\n".to_vec();
    let manifest_v30 = build_manifest("0.3.0", 800, &[(asset, &bin_v30)]);
    let mut files = BTreeMap::new();
    files.insert(
        "download/v0.3.0/hogman-SHA256SUMS.sig".to_owned(),
        signer.sign_ed25519_v2(&manifest_v30),
    );
    files.insert(
        "download/v0.3.0/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        signer.sign_mldsa87_env(&manifest_v30, RELEASE_SIG_CONTEXT),
    );
    insert_signed_promotion(&mut files, &signer, "v0.3.0", 800, &manifest_v30);

    // Release 2 (v0.3.1): binary drops TCP stream mid-body twice, then succeeds on 3rd attempt.
    let bin_v31 = b"#!/bin/sh\necho hogman-v0.3.1-retried-midstream-drop-payload\n".to_vec();
    let manifest_v31 = build_manifest("0.3.1", 801, &[(asset, &bin_v31)]);
    files.insert(
        "download/v0.3.1/hogman-SHA256SUMS".to_owned(),
        manifest_v31.clone(),
    );
    files.insert(
        "download/v0.3.1/hogman-SHA256SUMS.sig".to_owned(),
        signer.sign_ed25519_v2(&manifest_v31),
    );
    files.insert(
        "download/v0.3.1/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        signer.sign_mldsa87_env(&manifest_v31, RELEASE_SIG_CONTEXT),
    );
    insert_signed_promotion(&mut files, &signer, "v0.3.1", 801, &manifest_v31);

    let manifest_v30_path = "download/v0.3.0/hogman-SHA256SUMS".to_owned();
    let asset_v30_path = format!("download/v0.3.0/{asset}");
    let asset_v31_path = format!("download/v0.3.1/{asset}");

    let mut faults = BTreeMap::new();
    faults.insert(
        manifest_v30_path.clone(),
        FaultBehavior::Fail503ThenOk {
            fail_count: 1,
            body: manifest_v30,
        },
    );
    faults.insert(
        asset_v30_path.clone(),
        FaultBehavior::Fail503ThenOk {
            fail_count: 2,
            body: bin_v30.clone(),
        },
    );
    faults.insert(
        asset_v31_path.clone(),
        FaultBehavior::DropMidBodyThenOk {
            fail_count: 2,
            body: bin_v31.clone(),
        },
    );

    let (base_url, server_state) = spawn_faulty_release_server(files, faults).await;

    let dir = temp_dir("retry-transient");
    let state_dir = dir.join("state");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let target_bin = bin_dir.join("hogman");
    std::fs::write(&target_bin, b"#!/bin/sh\necho old\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // 1. 503 retries succeed on attempt 3 for binary and attempt 2 for manifest.
    let mut retry_events = Vec::new();
    let mut cb = |ev: UpdateProgressEvent<'_>| {
        if let UpdateProgressEvent::RetryingDownload {
            label,
            attempt,
            max_attempts,
            ..
        } = ev
        {
            retry_events.push(format!("{label}:{attempt}/{max_attempts}"));
        }
    };
    let out_v30 = apply_update_with_policy(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v0.3.0"),
        "0.2.9",
        None,
        &signer.keyring,
        &signer.promotion_keyring,
        fast_test_retry_policy(Duration::from_secs(5)),
        Some(&mut cb),
    )
    .await
    .expect("transient HTTP 503 failures must recover within 3 attempts");
    assert!(out_v30.updated);
    assert_eq!(std::fs::read(&target_bin).unwrap(), bin_v30);
    assert_eq!(read_update_serial(&state_dir).unwrap(), 800);
    assert_eq!(server_state.count_for(&manifest_v30_path), 2);
    assert_eq!(server_state.count_for(&asset_v30_path), 3);
    assert_eq!(
        retry_events,
        vec![
            "hogman-SHA256SUMS:2/3".to_owned(),
            "hogman:2/3".to_owned(),
            "hogman:3/3".to_owned(),
        ]
    );

    // 2. Mid-stream connection drop retries cleanly from byte 0 into fresh temp files and verifies.
    let out_v31 = apply_update_with_policy(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v0.3.1"),
        "0.3.0",
        None,
        &signer.keyring,
        &signer.promotion_keyring,
        fast_test_retry_policy(Duration::from_secs(5)),
        None,
    )
    .await
    .expect("mid-stream connection drops must retry from byte 0 and succeed on attempt 3");
    assert!(out_v31.updated);
    assert_eq!(std::fs::read(&target_bin).unwrap(), bin_v31);
    assert_eq!(read_update_serial(&state_dir).unwrap(), 801);
    assert_eq!(server_state.count_for(&asset_v31_path), 3);

    // Zero leftover temporary files after retried downloads.
    let leftover_tmps: Vec<_> = std::fs::read_dir(&bin_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "retried downloads must leave zero .tmp files behind: {leftover_tmps:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn non_retryable_404_ssrf_redirect_tampered_sha_and_exhausted_retries() {
    use std::time::Duration;

    let signer = EphemeralSigner::generate();
    let asset = platform_asset_name().unwrap();

    let mut files = BTreeMap::new();
    let mut faults = BTreeMap::new();

    // Helper to register a signed release manifest + promotion for a given tag/serial.
    let mut add_release = |ver: &str, serial: u64, expected_bytes: &[u8]| {
        let tag = format!("v{ver}");
        let manifest = build_manifest(ver, serial, &[(asset, expected_bytes)]);
        files.insert(
            format!("download/{tag}/hogman-SHA256SUMS"),
            manifest.clone(),
        );
        files.insert(
            format!("download/{tag}/hogman-SHA256SUMS.sig"),
            signer.sign_ed25519_v2(&manifest),
        );
        files.insert(
            format!("download/{tag}/hogman-SHA256SUMS.mldsa87.sig"),
            signer.sign_mldsa87_env(&manifest, RELEASE_SIG_CONTEXT),
        );
        insert_signed_promotion(&mut files, &signer, &tag, serial, &manifest);
    };

    // v0.4.0: HTTP 404 (must fail immediately on attempt 1, zero retries)
    add_release("0.4.0", 900, b"payload");
    let path_404 = format!("download/v0.4.0/{asset}");
    faults.insert(
        path_404.clone(),
        FaultBehavior::AlwaysStatus(StatusCode::NOT_FOUND),
    );

    // v0.4.1: SSRF redirect to untrusted host (must fail immediately on attempt 1, zero retries)
    add_release("0.4.1", 901, b"payload");
    let path_ssrf = format!("download/v0.4.1/{asset}");
    faults.insert(
        path_ssrf.clone(),
        FaultBehavior::AlwaysRedirect("https://evil-redirect.example/malware".to_owned()),
    );

    // v0.4.2: Persistent HTTP 503 (must retry exactly 3 times then fail with clear error)
    add_release("0.4.2", 902, b"payload");
    let path_503 = format!("download/v0.4.2/{asset}");
    faults.insert(
        path_503.clone(),
        FaultBehavior::AlwaysStatus(StatusCode::SERVICE_UNAVAILABLE),
    );

    // v0.4.3: HTTP 200 with tampered SHA-256 (must fail immediately on attempt 1, zero retries)
    add_release("0.4.3", 903, b"expected-good-binary");
    let path_tamper = format!("download/v0.4.3/{asset}");
    files.insert(path_tamper.clone(), b"tampered-bad-binary".to_vec());

    let (base_url, server_state) = spawn_faulty_release_server(files, faults).await;

    let dir = temp_dir("retry-non-retryable");
    let state_dir = dir.join("state");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let target_bin = bin_dir.join("hogman");
    let orig = b"#!/bin/sh\necho orig\n";
    std::fs::write(&target_bin, orig).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let policy = fast_test_retry_policy(Duration::from_secs(5));

    // 1. 404 -> 1 request only.
    let err_404 = apply_update_with_policy(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v0.4.0"),
        "0.3.9",
        None,
        &signer.keyring,
        &signer.promotion_keyring,
        policy,
        None,
    )
    .await
    .expect_err("404 must fail immediately");
    assert!(err_404.to_string().contains("404"), "got: {err_404}");
    assert_eq!(
        server_state.count_for(&path_404),
        1,
        "HTTP 404 must NEVER be retried"
    );

    // 2. SSRF redirect -> 1 request only.
    let err_ssrf = apply_update_with_policy(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v0.4.1"),
        "0.3.9",
        None,
        &signer.keyring,
        &signer.promotion_keyring,
        policy,
        None,
    )
    .await
    .expect_err("SSRF redirect must fail immediately");
    assert!(
        err_ssrf.to_string().contains("untrusted")
            || err_ssrf.to_string().contains("redirect")
            || err_ssrf.to_string().contains("downloading"),
        "got: {err_ssrf}"
    );
    assert_eq!(
        server_state.count_for(&path_ssrf),
        1,
        "SSRF redirect rejection must NEVER be retried"
    );

    // 3. Persistent 503 -> exactly 3 attempts then clear failure.
    let err_503 = apply_update_with_policy(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v0.4.2"),
        "0.3.9",
        None,
        &signer.keyring,
        &signer.promotion_keyring,
        policy,
        None,
    )
    .await
    .expect_err("persistent 503 must fail after exhausting retries");
    assert!(
        err_503.to_string().contains("3 attempts") && err_503.to_string().contains("503"),
        "expected retry exhaustion error mentioning 3 attempts and 503, got: {err_503}"
    );
    assert_eq!(
        server_state.count_for(&path_503),
        3,
        "persistent HTTP 503 must attempt exactly max_attempts=3 times"
    );

    // 4. Tampered SHA-256 -> 1 request only.
    let err_tamper = apply_update_with_policy(
        &state_dir,
        &target_bin,
        Some(&base_url),
        Some("v0.4.3"),
        "0.3.9",
        None,
        &signer.keyring,
        &signer.promotion_keyring,
        policy,
        None,
    )
    .await
    .expect_err("SHA-256 mismatch must fail immediately");
    assert!(
        err_tamper.to_string().contains("SHA-256"),
        "got: {err_tamper}"
    );
    assert_eq!(
        server_state.count_for(&path_tamper),
        1,
        "SHA-256 mismatch must NEVER be retried"
    );

    assert_eq!(std::fs::read(&target_bin).unwrap(), orig);
    assert_eq!(read_update_serial(&state_dir).unwrap(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn trickling_download_aborts_when_overall_asset_budget_expires() {
    use std::time::{Duration, Instant};

    let signer = EphemeralSigner::generate();
    let asset = platform_asset_name().unwrap();

    // Server sends 1 byte every 30ms for 2000 bytes (60s total), never triggering the 30s idle
    // read timeout. The overall per-asset budget (200ms) must abort it promptly.
    let expected_body = vec![b'x'; 2000];
    let manifest = build_manifest("0.5.0", 950, &[(asset, &expected_body)]);
    let mut files = BTreeMap::new();
    files.insert("latest/download/latest".to_owned(), b"0.5.0\n".to_vec());
    files.insert(
        "download/v0.5.0/hogman-SHA256SUMS".to_owned(),
        manifest.clone(),
    );
    files.insert(
        "download/v0.5.0/hogman-SHA256SUMS.sig".to_owned(),
        signer.sign_ed25519_v2(&manifest),
    );
    files.insert(
        "download/v0.5.0/hogman-SHA256SUMS.mldsa87.sig".to_owned(),
        signer.sign_mldsa87_env(&manifest, RELEASE_SIG_CONTEXT),
    );
    insert_signed_promotion(&mut files, &signer, "v0.5.0", 950, &manifest);

    let mut faults = BTreeMap::new();
    faults.insert(
        format!("download/v0.5.0/{asset}"),
        FaultBehavior::Trickle {
            total_bytes: expected_body.len(),
            interval: Duration::from_millis(30),
        },
    );

    let (base_url, _server_state) = spawn_faulty_release_server(files, faults).await;

    let dir = temp_dir("trickle-budget");
    let state_dir = dir.join("state");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let target_bin = bin_dir.join("hogman");
    let orig = b"#!/bin/sh\necho orig\n";
    std::fs::write(&target_bin, orig).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let started = Instant::now();
    let err = apply_update_with_policy(
        &state_dir,
        &target_bin,
        Some(&base_url),
        None,
        "0.4.9",
        None,
        &signer.keyring,
        &signer.promotion_keyring,
        fast_test_retry_policy(Duration::from_millis(200)),
        None,
    )
    .await
    .expect_err("trickling server must abort when overall per-asset budget expires");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "trickling download must abort promptly at the 200ms overall budget (took {elapsed:?})"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("hogman") && msg.contains("overall download time budget"),
        "expected error mentioning asset and overall download time budget, got: {msg}"
    );
    assert_eq!(std::fs::read(&target_bin).unwrap(), orig);
    assert_eq!(read_update_serial(&state_dir).unwrap(), 0);

    // RAII temp file guard must clean up the staged .tmp file even under async timeout cancellation!
    let leftover_tmps: Vec<_> = std::fs::read_dir(&bin_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "timed-out download must leave zero .tmp files behind: {leftover_tmps:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
