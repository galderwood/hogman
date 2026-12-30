//! Cross-layer CLI + ops unit tests relocated from `ops/phase_b1_tests.rs` and `ops/tests.rs`
//! during `#244` Phase 3A (`hogman-client-ops` extraction).

#![allow(dead_code, unused_imports)]

use std::path::Path;
use std::path::PathBuf;

use url::Url;

use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GameProtocol, GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, HostShareKind,
    HybridKemKeyPair, IssueCertGrantOp, LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg,
    UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory, sign_acme_root_grant,
    sign_device_pop, wrap_gmk,
};

use crate::mock_registry::MockRegistry;

use crate::ops::{
    AUTO_SERVER_CERT_GRANT_TTL_DAYS, InitHostdConfigRequest, LocalShareKind, LocalShareSpec,
    LocalSharesFile, PenTarget, PublishHostShareRequest, PublishShareTarget, ResolveDeviceOpts,
    ResolvedDeviceMatch, TargetValidationPolicy, add_share, load_or_init_master_seed,
    load_verified_pen_gmk, parse_pen_target, publish_host_share, resolve_target_devices,
    store_device_hybrid_kem, store_owner_kem_keypair, store_pen_gmk, sync_pen_once, unix_now_secs,
    validate_folder_target, validate_game_target, validate_web_target,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore,
    open_device_keychains, PenClientRecord,
};

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ApproveCommitOptions {
    pub(crate) no_auto_renew: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ApproveInviteOutcome {
    pub(crate) auto_cert_grant_id: Option<GrantId>,
    pub(crate) auto_renew_enabled: bool,
}

fn unique_tmp_dir(prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub(crate) struct LivePenFixture {
    _root: PathBuf,
    pub(crate) reg_url: Url,
    pub(crate) registry: MockRegistry,
    pub(crate) group_id: hogman_dag::GroupId,
    pub(crate) owner_dir: PathBuf,
    pub(crate) owner_sk: Ed25519SecretKey,
    pub(crate) owner_dev_pk: hogman_dag::Ed25519PublicKey,
    pub(crate) gmk: Gmk,
    pub(crate) recovery_phrase: hogman_dag::RecoveryPhrase,
}

impl LivePenFixture {
    pub(crate) async fn setup(initial_device_is_host: bool) -> Self {
        let root = unique_tmp_dir("hm-ops-b1");
        let owner_dir = root.join("owner");
        std::fs::create_dir_all(&owner_dir).unwrap();
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let mut store = ClientStore::open(owner_dir.clone()).unwrap();
        let keychain = open_device_keychains(&owner_dir).unwrap();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        keychain
            .store_secret(
                &KeychainSlot::owner_key(group_id),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                owner_sk.as_bytes(),
            )
            .unwrap();

        let seed = load_or_init_master_seed(&keychain).unwrap();
        let owner_dev_sk = hogman_dag::derive_pen_transport_key(&seed, &group_id);
        let owner_dev_pk = owner_dev_sk.public_key();
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&keychain, group_id, &owner_kem).unwrap();
        let owner_ek = owner_kem.public_key().unwrap();
        let owner_pop = sign_device_pop(&owner_dev_sk, &group_id, &owner_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        store_pen_gmk(&keychain, group_id, &gmk).unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let dev_wrap = wrap_gmk(&gmk, &owner_ek, &group_id, 1, 1, &owner_dev_pk).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();

        let owner_kem_for_pen = HybridKemKeyPair::generate().unwrap();
        store_owner_kem_keypair(&keychain, group_id, &owner_kem_for_pen).unwrap();
        let owner_pen_ek = owner_kem_for_pen.public_key().unwrap();
        let owner_ek_hash = hogman_dag::compute_owner_ek_hash(&owner_pen_ek).unwrap();

        let mut dir = DirectorySnapshot {
            pen_name: "My Farm".to_owned(),
            pen_slug: "myfarm".to_owned(),
            owner_ek: Some(owner_pen_ek),
            ..Default::default()
        };
        dir.members.insert(
            owner_dev_pk,
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "owner-box".to_owned(),
                member_id: None,
            },
        );
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_sk.public_key(), &dir).unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery,
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: owner_dev_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_ek,
                initial_device_pop: owner_pop,
                initial_device_is_host,
                initial_device_wrap: dev_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 60,
                )
                .unwrap(),
                owner_ek_hash: Some(owner_ek_hash),
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        client
            .create_pen(&owner_sk, &genesis, &[], None)
            .await
            .unwrap();
        let state = AuthorityState::from_genesis(genesis).unwrap();
        let rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "myfarm".to_owned(),
            "pens.example".to_owned(),
            owner_dev_pk,
            owner_sk.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            1,
            state.head_hash(),
            reg_url.clone(),
            vec![Url::parse("https://relay.example.net").unwrap()],
            Some(dir),
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        Self {
            _root: root,
            reg_url,
            registry,
            group_id,
            owner_dir,
            owner_sk,
            owner_dev_pk,
            gmk,
            recovery_phrase: rec_bundle.phrase,
        }
    }

    pub(crate) async fn enroll_device(
        &self,
        name: &str,
        handle: &str,
        device_name: &str,
        is_server: bool,
        _for_handle: Option<&str>,
        opts: ApproveCommitOptions,
    ) -> (PathBuf, hogman_dag::Ed25519PublicKey, ApproveInviteOutcome) {
        let dev_dir = self._root.join(name);
        std::fs::create_dir_all(&dev_dir).unwrap();
        let mut owner_store = ClientStore::open(self.owner_dir.clone()).unwrap();
        let owner_kc = open_device_keychains(&self.owner_dir).unwrap();
        let owner_rec = owner_store.get_pen(&self.group_id).unwrap().clone();
        let mut state = owner_store
            .load_pen_authority_log(&self.group_id)
            .unwrap()
            .unwrap();
        let gmk = load_verified_pen_gmk(&owner_kc, &state).unwrap();

        let dev_kc = open_device_keychains(&dev_dir).unwrap();
        let dev_seed = load_or_init_master_seed(&dev_kc).unwrap();
        let dev_sk = hogman_dag::derive_pen_transport_key(&dev_seed, &self.group_id);
        let dev_pk = dev_sk.public_key();
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&dev_kc, self.group_id, &dev_kem).unwrap();
        let dev_ek = dev_kem.public_key().unwrap();
        let pop = sign_device_pop(&dev_sk, &self.group_id, &dev_ek).unwrap();
        let wrap = wrap_gmk(
            &gmk,
            &dev_ek,
            &self.group_id,
            state.owner_epoch(),
            state.gmk_epoch(),
            &dev_pk,
        )
        .unwrap();
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        let add = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: dev_ek,
                device_pop: pop,
                is_host: is_server,
                device_wrap: wrap,
            })),
        }
        .sign(&self.owner_sk)
        .unwrap();
        state.apply_entry(add.clone(), None).unwrap();
        client
            .append_entry(&self.owner_sk, &self.group_id, &add, None, &[])
            .await
            .unwrap();

        let mut auto_cert_grant_id = None;
        let mut auto_renew_enabled = false;
        let mut new_auto_grant = None;
        if is_server {
            let now_unix = unix_now_secs();
            let grant_id = GrantId::generate().unwrap();
            let expires_at_unix =
                now_unix.saturating_add(AUTO_SERVER_CERT_GRANT_TTL_DAYS.saturating_mul(86_400));
            let ns1_grant_sig = sign_acme_root_grant(
                &self.owner_sk,
                &self.group_id,
                state.owner_epoch(),
                &grant_id,
                &dev_pk,
                expires_at_unix,
            );
            let grant = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: self.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: self.owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::IssueCertGrant(IssueCertGrantOp {
                    grant_id,
                    host_pubkey: dev_pk,
                    expires_at_unix,
                    ns1_grant_sig,
                }),
            }
            .sign(&self.owner_sk)
            .unwrap();
            state.apply_entry(grant.clone(), None).unwrap();
            client
                .append_entry(&self.owner_sk, &self.group_id, &grant, None, &[])
                .await
                .unwrap();
            auto_cert_grant_id = Some(grant_id);
            if !opts.no_auto_renew {
                auto_renew_enabled = true;
                new_auto_grant = Some(AutoRenewGrantRecord {
                    grant_id,
                    host_pubkey: dev_pk,
                    scope: AutoRenewScope::RootPen,
                    ttl_days: AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
                    last_renewed_at_unix: now_unix,
                    expires_at_unix,
                });
            }
        }

        let mut dir = owner_rec.directory.clone().unwrap();
        dir.members.insert(
            dev_pk,
            MemberProfile {
                handle: handle.to_owned(),
                device_name: device_name.to_owned(),
                member_id: None,
            },
        );
        let dir_seq = owner_rec.directory_seq + 1;
        let signed_dir = hogman_dag::SignedDirectorySnapshot::sign(
            &self.owner_sk,
            self.group_id,
            state.owner_epoch(),
            state.gmk_epoch(),
            dir_seq,
            &gmk,
            &dir,
        )
        .unwrap();
        client
            .put_directory(
                &self.group_id,
                &self.owner_sk,
                &signed_dir.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();
        owner_store.save_pen_authority_log(&state).unwrap();
        owner_store
            .mutate_pen_atomic(&self.group_id, |r| {
                r.record_verified_authority_head(&state);
                r.directory = Some(dir);
                r.directory_seq = dir_seq;
                if let Some(g) = new_auto_grant.clone() {
                    r.auto_renew_grants.push(g);
                }
                Ok(())
            })
            .unwrap();

        let mut dev_store = ClientStore::open(dev_dir.clone()).unwrap();
        let mut dev_rec = PenClientRecord::new_joined_pin(
            self.group_id,
            owner_rec.genesis_hash,
            self.owner_sk.public_key(),
            dev_pk,
        );
        dev_rec.registry_url = self.reg_url.clone();
        dev_rec.pen_slug = "myfarm".to_owned();
        dev_rec.pen_apex = "pens.example".to_owned();
        dev_store.upsert_pen(dev_rec).unwrap();

        sync_pen_once(&mut dev_store, &dev_kc, "myfarm", None, false, true)
            .await
            .unwrap();

        (
            dev_dir,
            dev_pk,
            ApproveInviteOutcome {
                auto_cert_grant_id,
                auto_renew_enabled,
            },
        )
    }

    pub(crate) async fn shutdown(self) {
        self.registry.shutdown().await;
        let _ = std::fs::remove_dir_all(&self._root);
    }
}

impl LivePenFixture {
    async fn enroll_additional_device(
        &self,
        requester_dir: &std::path::Path,
        name: &str,
        device_name: &str,
    ) -> (PathBuf, hogman_dag::Ed25519PublicKey, ApproveInviteOutcome) {
        let req_store = ClientStore::open(requester_dir.to_path_buf()).unwrap();
        let req_rec = req_store.get_pen(&self.group_id).unwrap();
        let handle = req_rec
            .directory
            .as_ref()
            .and_then(|d| d.members.get(&req_rec.device_pubkey))
            .map(|p| p.handle.clone())
            .expect("requester handle in directory");
        self.enroll_device(
            name,
            &handle,
            device_name,
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await
    }
}


/// Spawns a local TCP reverse proxy that intercepts requests matching `intercept_substr` (in the
/// HTTP request line) and returns `status_line`, forwarding all other requests to `upstream_addr`.
async fn spawn_selective_fault_proxy(
    upstream_addr: std::net::SocketAddr,
    intercept_substr: &'static str,
    status_line: &'static str,
    fault_enabled: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> (Url, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut client_sock, _)) = listener.accept().await {
            let fault = fault_enabled.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = client_sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let content_len: usize = headers_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let Ok(n) = client_sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let first_line = headers_str.lines().next().unwrap_or("");
                if fault.load(std::sync::atomic::Ordering::SeqCst)
                    && first_line.contains(intercept_substr)
                {
                    let resp = format!(
                        "{status_line}\r\nContent-Length: 17\r\nConnection: close\r\n\r\ninjected failure\n"
                    );
                    let _ = client_sock.write_all(resp.as_bytes()).await;
                    let _ = client_sock.shutdown().await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(upstream_addr).await else {
                    return;
                };
                let rewritten = headers_str.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                let _ = upstream.write_all(rewritten.as_bytes()).await;
                let _ = upstream.write_all(&buf[header_end..]).await;
                let _ = tokio::io::copy(&mut upstream, &mut client_sock).await;
                let _ = client_sock.shutdown().await;
            });
        }
    });
    (Url::parse(&format!("http://{proxy_addr}")).unwrap(), handle)
}



struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        hogman_net::ensure_crypto_provider();
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("random suffix");
        let dir = std::env::temp_dir().join(format!("hm-ops-{tag}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Simple scripted IO helper for testing CLI `sync` and `kick` formatting/prompts inside ops tests.
struct OpsScriptedIo {
    answers: std::collections::VecDeque<String>,
    output: String,
}

impl OpsScriptedIo {
    fn new<I: IntoIterator<Item = &'static str>>(answers: I) -> Self {
        Self {
            answers: answers.into_iter().map(str::to_owned).collect(),
            output: String::new(),
        }
    }
}

impl crate::cli::ApprovePromptIo for OpsScriptedIo {
    fn write_prompt(&mut self, text: &str) -> std::io::Result<()> {
        self.output.push_str(text);
        Ok(())
    }

    fn read_line(&mut self) -> std::io::Result<Option<String>> {
        Ok(self.answers.pop_front())
    }

    fn write_output(&mut self, text: &str) -> std::io::Result<()> {
        self.output.push_str(text);
        Ok(())
    }
}

/// B2 (`#4665` §2 `[MUST]`):
/// Simulates the background daemon calling `sync_pen_once` / `apply_pen_sync_result` FIRST
/// (updating `rec.directory` on disk), then verifies:
/// 1. `hogman status` surfaces the persisted `NewMemberDevice` notice (safe display fields only —
///    ZERO 64-hex pubkeys!) WITHOUT clearing `rec.pending_notices`.
/// 2. `hogman sync` surfaces the notice (even though `rec.directory` was already updated!) and
///    atomically clears `rec.pending_notices` after printing.
/// 3. A second `hogman sync` no longer prints the notice.
#[tokio::test]
async fn b2_daemon_sync_queues_pending_notices_status_displays_readonly_and_cli_sync_clears_once() {
    let fx = LivePenFixture::setup(false).await;
    let (alice1_dir, _alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    // Initial sync for alice1 so its local directory records `alice-laptop` baseline.
    {
        let mut s1 = ClientStore::open(alice1_dir.clone()).unwrap();
        let kc1 = open_device_keychains(&alice1_dir).unwrap();
        let _ = sync_pen_once(&mut s1, &kc1, "myfarm", None, false, true)
            .await
            .unwrap();
        assert!(
            s1.get_pen(&fx.group_id).unwrap().pending_notices.is_empty(),
            "baseline sync must not enqueue self-device notice"
        );
    }

    // Enroll a second ("stolen/unexpected") device under alice's handle via own-device enrollment!
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "rogue-phone")
        .await;
    let alice2_fp = crate::ops::format_short_device_fingerprint(&alice2_pk);

    // 1. Simulate the daemon running `sync_pen_once` FIRST -> updates `rec.directory` AND persists
    //    `PendingNotice::NewMemberDevice` on disk without clearing it!
    {
        let mut s1 = ClientStore::open(alice1_dir.clone()).unwrap();
        let kc1 = open_device_keychains(&alice1_dir).unwrap();
        let daemon_out = sync_pen_once(&mut s1, &kc1, "myfarm", None, false, true)
            .await
            .unwrap();
        assert_eq!(daemon_out.pending_notices.len(), 1);
        let rec_after_daemon = s1.get_pen(&fx.group_id).unwrap();
        assert_eq!(
            rec_after_daemon.pending_notices.len(),
            1,
            "daemon sync must persist PendingNotice::NewMemberDevice durably on disk"
        );
        assert!(
            rec_after_daemon
                .directory
                .as_ref()
                .unwrap()
                .members
                .contains_key(&alice2_pk),
            "daemon sync already updated rec.directory on disk"
        );
    }

    // 2. `hogman status` MUST display the pending notice in BOTH human and JSON output, with ZERO
    //    64-hex pubkeys, AND MUST NOT clear `rec.pending_notices` (strictly read-only)!
    let sock_path = alice1_dir.join("daemon.sock");
    let status_report = crate::cli::build_status_report(
        &alice1_dir,
        &crate::config::HogmanConfig::default(),
        &sock_path,
        Some("myfarm"),
    )
    .unwrap();
    assert_eq!(status_report.pens.len(), 1);
    assert_eq!(status_report.pens[0].pending_notices.len(), 1);
    let status_plain = crate::cli::render_status_plain(&status_report);
    let status_json = serde_json::to_string(&status_report).unwrap();
    assert!(
        status_plain.contains("rogue-phone") && status_plain.contains(&alice2_fp),
        "status plain output must surface stolen-device notice, got:\n{status_plain}"
    );
    assert!(
        status_json.contains("\"new_member_device\"")
            && status_json.contains("rogue-phone")
            && status_json.contains(&alice2_fp),
        "status JSON must surface safe pending_notices, got:\n{status_json}"
    );
    let pending_notices_json =
        serde_json::to_string(&status_report.pens[0].pending_notices).unwrap();
    assert!(
        !status_plain.contains(&alice2_pk.to_hex())
            && !pending_notices_json.contains(&alice2_pk.to_hex()),
        "status plain output and pending_notices JSON MUST NOT leak raw 64-hex pubkeys"
    );
    assert_eq!(
        ClientStore::open_readonly(alice1_dir.clone())
            .unwrap()
            .get_pen(&fx.group_id)
            .unwrap()
            .pending_notices
            .len(),
        1,
        "hogman status MUST stay read-only and MUST NOT clear pending_notices"
    );

    // 3. `hogman sync` MUST surface the queued notice even though rec.directory is already up to
    //    date, and atomically clear it AFTER printing!
    let mut sync_io_1 = OpsScriptedIo::new([]);
    crate::cli::execute_sync_with_io(
        &alice1_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut sync_io_1,
    )
    .await
    .unwrap();
    assert!(
        sync_io_1.output.contains("rogue-phone") && sync_io_1.output.contains(&alice2_fp),
        "first hogman sync must print daemon-queued NewMemberDevice notice, got:\n{}",
        sync_io_1.output
    );
    assert!(
        ClientStore::open_readonly(alice1_dir.clone())
            .unwrap()
            .get_pen(&fx.group_id)
            .unwrap()
            .pending_notices
            .is_empty(),
        "hogman sync must clear pending_notices atomically after printing"
    );

    // 4. Second `hogman sync` MUST NOT print the notice again!
    let mut sync_io_2 = OpsScriptedIo::new([]);
    crate::cli::execute_sync_with_io(
        &alice1_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut sync_io_2,
    )
    .await
    .unwrap();
    assert!(
        !sync_io_2.output.contains("rogue-phone"),
        "second hogman sync must not re-print cleared notice, got:\n{}",
        sync_io_2.output
    );

    fx.shutdown().await;
}

/// S1 (`#4680` §4):
/// - `kick_devices` refuses the active owner device (`rec.device_pubkey`) EVEN when explicitly
///   passed by 64-hex pubkey.
/// - `hogman kick <owner-handle> --all` is refused in BOTH `--yes` and interactive modes,
///   instructing explicit `hogman kick <owner-handle> --device <name>`.
/// - `hogman kick <owner-handle> --device <secondary> --yes` succeeds and revokes only the secondary!
#[tokio::test]
async fn s1_kick_devices_refuses_owner_self_device_even_by_64_hex_and_cli_refuses_owner_all() {
    let fx = LivePenFixture::setup(false).await;
    // Enroll a secondary device under the owner's own handle ("owner") via own-device enrollment!
    let (_owner2_dir, owner2_pk, _) = fx
        .enroll_additional_device(&fx.owner_dir, "owner2", "owner-backup")
        .await;

    // 1. Direct `kick_devices` with owner's 64-hex `rec.device_pubkey` MUST fail closed!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        let err = crate::ops::kick_devices(&mut store, &kc, "myfarm", &[fx.owner_dev_pk], true)
            .await
            .expect_err("kick_devices must refuse active owner device even by 64-hex");
        assert!(
            err.to_string().contains(
                "cannot kick the active owner device; use 'hogman recover' to rotate owner keys"
            ),
            "unexpected self-kick error: {err}"
        );
    }

    // 2. Whole-member `hogman kick owner --yes` MUST be refused!
    let mut io_yes = OpsScriptedIo::new([]);
    let err_all_yes = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        None,
        true,  // --yes
        false, // non-interactive
        &mut io_yes,
    )
    .await
    .expect_err("whole-member kick <owner-handle> --yes must be refused");
    assert!(
        err_all_yes.to_string().contains("@owner/<device>")
            && err_all_yes.to_string().contains("hogman kick owner --device"),
        "expected explicit secondary-device guidance, got: {err_all_yes}"
    );

    // 3. Interactive whole-member `hogman kick owner` MUST also be refused!
    let mut io_tty = OpsScriptedIo::new(["KICK"]);
    let err_all_tty = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        None,
        false, // no --yes
        true,  // interactive
        &mut io_tty,
    )
    .await
    .expect_err("interactive whole-member kick <owner-handle> must be refused");
    assert!(
        err_all_tty.to_string().contains("@owner/<device>")
            && err_all_tty.to_string().contains("hogman kick owner --device"),
        "expected explicit secondary-device guidance, got: {err_all_tty}"
    );

    // Both owner devices MUST still be active!
    let st_mid = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_mid.active_devices().contains_key(&fx.owner_dev_pk));
    assert!(st_mid.active_devices().contains_key(&owner2_pk));

    // 4. Explicit `hogman kick owner --device owner-backup --yes` MUST succeed!
    let mut io_single = OpsScriptedIo::new([]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        Some(Some("owner-backup".to_owned())),
        true,
        false,
        &mut io_single,
    )
    .await
    .expect("explicit --device kick of secondary owner device must succeed");
    let st_end = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_end.active_devices().contains_key(&fx.owner_dev_pk));
    assert!(!st_end.active_devices().contains_key(&owner2_pk));

    fx.shutdown().await;
}

/// N3 regression: `hogman sync` MUST NEVER clear `PenClientRecord.pending_notices` when the
/// registry returns HTTP 403 (`registry_access_denied`), keeping notices queued until a clean
/// verified sync actually renders them.
#[tokio::test]
async fn n3_sync_http_403_preserves_unprinted_pending_notices_until_clean_display() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let fx = LivePenFixture::setup(false).await;
    let (alice_dir, _alice_pk, _) = fx
        .enroll_device(
            "alice-n3",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    // Initial healthy sync so alice is active (`head_seq > 0`).
    {
        let mut s = ClientStore::open(alice_dir.clone()).unwrap();
        let kc = open_device_keychains(&alice_dir).unwrap();
        let _ = sync_pen_once(&mut s, &kc, "myfarm", None, false, true)
            .await
            .unwrap();
    }

    // Queue a `PendingNotice::NewMemberDevice` and route alice's registry through a 403 proxy!
    let rogue_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let queued_notice = crate::state::PendingNotice::NewMemberDevice {
        handle: "alice".to_owned(),
        device_name: "rogue-tablet".to_owned(),
        device_pubkey_hex: rogue_pk.to_hex(),
        fingerprint: crate::ops::format_device_fingerprint(&rogue_pk),
    };
    let upstream_addr: std::net::SocketAddr = format!(
        "{}:{}",
        fx.reg_url.host_str().unwrap(),
        fx.reg_url.port_or_known_default().unwrap()
    )
    .parse()
    .unwrap();
    let fault_on = Arc::new(AtomicBool::new(true));
    let (proxy_url, proxy_task) = spawn_selective_fault_proxy(
        upstream_addr,
        "GET /v2/pens/",
        "HTTP/1.1 403 Forbidden",
        Arc::clone(&fault_on),
    )
    .await;
    {
        let mut s = ClientStore::open(alice_dir.clone()).unwrap();
        s.mutate_pen_atomic(&fx.group_id, |r| {
            r.registry_url = proxy_url;
            r.enqueue_pending_notice(queued_notice.clone());
            Ok(())
        })
        .unwrap();
    }

    // 1. Plain `hogman sync` under HTTP 403 -> does NOT print notice, MUST leave notice queued!
    let mut plain_403_io = OpsScriptedIo::new([]);
    crate::cli::execute_sync_with_io(
        &alice_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut plain_403_io,
    )
    .await
    .expect("unsigned HTTP 403 sync succeeds non-fatally");
    assert!(
        plain_403_io.output.contains("HTTP 403"),
        "expected HTTP 403 message, got:\n{}",
        plain_403_io.output
    );
    assert!(
        !plain_403_io.output.contains("rogue-tablet"),
        "403 arm does not render pending notices"
    );
    let after_plain_403 = ClientStore::open_readonly(alice_dir.clone())
        .unwrap()
        .get_pen(&fx.group_id)
        .unwrap()
        .pending_notices
        .clone();
    assert_eq!(
        after_plain_403,
        vec![queued_notice.clone()],
        "N3: unprinted NewMemberDevice notice MUST remain queued after plain HTTP 403 sync"
    );

    // 2. JSON `hogman sync --json` under HTTP 403 -> MUST also keep notice queued!
    let mut json_403_io = OpsScriptedIo::new([]);
    crate::cli::execute_sync_with_io(
        &alice_dir,
        true,
        true,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut json_403_io,
    )
    .await
    .unwrap();
    let after_json_403 = ClientStore::open_readonly(alice_dir.clone())
        .unwrap()
        .get_pen(&fx.group_id)
        .unwrap()
        .pending_notices
        .clone();
    assert_eq!(
        after_json_403,
        vec![queued_notice.clone()],
        "N3: NewMemberDevice notice MUST remain queued after JSON HTTP 403 sync"
    );

    // 3. Heal registry -> clean plain `hogman sync` prints the notice AND now clears it!
    fault_on.store(false, Ordering::SeqCst);
    let mut clean_io = OpsScriptedIo::new([]);
    crate::cli::execute_sync_with_io(
        &alice_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut clean_io,
    )
    .await
    .unwrap();
    assert!(
        clean_io.output.contains("rogue-tablet"),
        "clean sync must print preserved notice, got:\n{}",
        clean_io.output
    );
    assert!(
        ClientStore::open_readonly(alice_dir.clone())
            .unwrap()
            .get_pen(&fx.group_id)
            .unwrap()
            .pending_notices
            .is_empty(),
        "clean sync must clear pending_notices once actually printed"
    );

    proxy_task.abort();
    fx.shutdown().await;
}

/// Low CLI regressions:
/// 1. v0.2.1 joiner device_name rejection returns actionable v0.2.2 naming error message.
/// 2. `hogman kick --all` fails closed when the owner's own handle cannot be resolved from the
///    verified directory (`owner_handle == None`).
#[tokio::test]
async fn low_v021_joiner_device_name_error_and_kick_all_fails_closed_on_missing_owner_handle() {
    use hogman_dag::{CanonicalCbor, SignedDirectorySnapshot};

    // 1. `kick --all` MUST fail closed when owner's own handle is missing from the directory!
    let fx = LivePenFixture::setup(false).await;
    let (a1_dir, _a1_pk, _) = fx
        .enroll_device(
            "a1",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_a2_dir, _a2_pk, _) = fx
        .enroll_additional_device(&a1_dir, "a2", "alice-phone")
        .await;

    // Publish an owner-signed directory that removes the owner's own device entry so `owner_handle == None`.
    let owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let mut stripped_dir = rec.directory.clone().unwrap();
    stripped_dir.members.remove(&fx.owner_dev_pk);
    let signed = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        rec.owner_epoch,
        rec.gmk_epoch,
        rec.directory_seq + 1,
        &fx.gmk,
        &stripped_dir,
    )
    .unwrap();
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    let mut io = OpsScriptedIo::new([]);
    let kick_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("whole-member kick MUST fail closed when owner_handle cannot be resolved from directory");
    assert!(
        kick_err
            .to_string()
            .contains("unable to verify the owner's own handle"),
        "expected missing owner_handle fail-closed error, got: {kick_err}"
    );

    fx.shutdown().await;
}

/// D-106 recovery E2E test:
/// 1. Thief holding `sk_owner` adds `dev_evil` (host), issues CertGrants, and publishes a poisoned
///    directory with `dev_evil` in `members`, a share pointing at `dev_evil`, and malicious
///    `allowed_relay_urls` overrides -> default `recover_rotate_owner` (`RevokeAllOthers`) wipes
///    `dev_evil` (and unkept peers), ALL active `CertGrant`s, poisoned directory members/shares,
///    AND thief relay overrides, while printing a clear audit summary.
/// 2. `--keep-device` keeps specified active devices and fails closed on already-revoked keys;
///    `--keep-all-others --revoke` revokes surgically.
#[tokio::test]
async fn d106_recover_default_wipes_thief_device_grants_poisoned_directory_and_supports_keep_policies()
 {
    use hogman_dag::{ShareDefinition, SignedDirectorySnapshot};
    use std::collections::BTreeSet;

    // --- Part 1: Default safe recovery wipes thief device, ALL grants, shares, & relay overrides ---
    let fx = LivePenFixture::setup(true).await;
    let (_alice_dir, alice_pk, _) = fx
        .enroll_device(
            "alice-d106",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();

    // Thief (holding sk_owner) enrolls dev_evil as a host, issues CertGrants for dev_evil & owner,
    // and poisons the directory with dev_evil, a share pointing at dev_evil, and a thief relay URL.
    let mut st = fx.registry.authority_state(fx.group_id).unwrap();
    let evil_sk = Ed25519SecretKey::generate().unwrap();
    let evil_pk = evil_sk.public_key();
    let evil_kem = HybridKemKeyPair::generate().unwrap();
    let evil_ek = evil_kem.public_key().unwrap();
    let add_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: evil_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: evil_ek.clone(),
            device_pop: sign_device_pop(&evil_sk, &fx.group_id, &evil_ek).unwrap(),
            is_host: true,
            device_wrap: wrap_gmk(
                &fx.gmk,
                &evil_ek,
                &fx.group_id,
                st.owner_epoch(),
                st.gmk_epoch(),
                &evil_pk,
            )
            .unwrap(),
        })),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(add_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &add_evil, None, &[])
        .await
        .unwrap();

    let grant_expiry = unix_now_secs() + 86_400;
    let g_evil = GrantId::generate().unwrap();
    let issue_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_evil,
            host_pubkey: evil_pk,
            expires_at_unix: grant_expiry,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &g_evil,
                &evil_pk,
                grant_expiry,
            ),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(issue_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &issue_evil, None, &[])
        .await
        .unwrap();

    let g_owner = GrantId::generate().unwrap();
    let issue_owner = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_owner,
            host_pubkey: fx.owner_dev_pk,
            expires_at_unix: grant_expiry,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &g_owner,
                &fx.owner_dev_pk,
                grant_expiry,
            ),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(issue_owner.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &issue_owner, None, &[])
        .await
        .unwrap();

    // Thief publishes poisoned directory containing dev_evil, a share, and a rogue relay override.
    let rec_before = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let mut poisoned_dir = rec_before.directory.clone().unwrap();
    poisoned_dir.members.insert(
        evil_pk,
        MemberProfile {
            handle: "evil".to_owned(),
            device_name: "evil-box".to_owned(),
            member_id: None,
        },
    );
    poisoned_dir.shares.insert(
        "phish".to_owned(),
        ShareDefinition {
            share_slug: "phish".to_owned(),
            display_name: "Phish Portal".to_owned(),
            host_pubkey: evil_pk,
            grant_id: Some(g_evil),
        },
    );
    poisoned_dir.allowed_relay_urls = vec!["https://evil-relay.example".to_owned()];
    let signed_poison = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st.owner_epoch(),
        st.gmk_epoch(),
        rec_before.directory_seq + 1,
        &fx.gmk,
        &poisoned_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_poison.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    // Owner syncs so local state observes the thief's device, grants, directory, and relay override.
    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    assert_eq!(
        owner_store
            .get_pen(&fx.group_id)
            .unwrap()
            .owner_signed_relay_urls,
        vec![Url::parse("https://evil-relay.example").unwrap()]
    );

    // Run default `hogman recover` (`RevokeAllOthers`, no keep overrides).
    let out = crate::ops::recover_rotate_owner(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &fx.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::default(),
        None,
        false,
        true,
    )
    .await
    .expect("default forward-only recover_rotate_owner must succeed");

    assert_eq!(out.new_owner_epoch, 2);
    assert!(out.registry_synced);
    assert_eq!(
        out.kept_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx.owner_dev_pk])
    );
    assert_eq!(
        out.revoked_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([alice_pk, evil_pk])
    );
    assert_eq!(out.revoked_grants_count, 2);
    assert_eq!(out.stripped_directory_members, 2);
    assert_eq!(out.stripped_directory_shares, 1);
    assert!(out.stripped_relay_overrides);

    // Layer-0 on registry MUST revoke dev_evil + alice and wipe ALL CertGrants!
    let reg_st = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_st.owner_epoch(), 2);
    assert!(reg_st.active_devices().contains_key(&fx.owner_dev_pk));
    assert!(!reg_st.active_devices().contains_key(&evil_pk));
    assert!(!reg_st.active_devices().contains_key(&alice_pk));
    assert!(reg_st.revoked_pubkeys().contains(&evil_pk));
    assert!(reg_st.revoked_pubkeys().contains(&alice_pk));
    assert!(reg_st.active_grants().is_empty());
    assert!(reg_st.revoked_grants().contains(&g_evil));
    assert!(reg_st.revoked_grants().contains(&g_owner));

    // Rebuilt directory (locally AND on registry!) MUST contain ONLY owner, zero shares, zero rogue relays!
    let rec_after = owner_store.get_pen(&fx.group_id).unwrap();
    assert!(
        rec_after.owner_signed_relay_urls.is_empty(),
        "thief owner_signed_relay_urls must be wiped on recovery"
    );
    let local_dir = rec_after.directory.as_ref().expect("rebuilt local dir");
    assert_eq!(
        local_dir.members.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx.owner_dev_pk])
    );
    assert!(local_dir.shares.is_empty());
    assert!(local_dir.allowed_relay_urls.is_empty());

    let new_gmk = load_verified_pen_gmk(&owner_kc, &reg_st).unwrap();
    let new_owner_sk = crate::ops::load_owner_secret_key(&owner_kc, fx.group_id).unwrap();
    let fetched_dir_bytes = reg_client
        .get_directory(&fx.group_id, &new_owner_sk)
        .await
        .unwrap()
        .expect("published directory on registry");
    let fetched_signed = SignedDirectorySnapshot::from_canonical_cbor(&fetched_dir_bytes).unwrap();
    let fetched_dir = fetched_signed
        .verify_and_decrypt(
            &fx.group_id,
            &reg_st.pk_owner(),
            reg_st.owner_epoch(),
            reg_st.gmk_epoch(),
            &new_gmk,
        )
        .unwrap();
    assert_eq!(
        fetched_dir.members.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx.owner_dev_pk])
    );
    assert!(fetched_dir.shares.is_empty());
    assert!(fetched_dir.allowed_relay_urls.is_empty());

    // Audit summary includes revoked devices, kept devices ([this device]), grants, and re-enroll note!
    let summary = crate::cli::format_recovery_audit_summary(&out);
    assert!(summary.contains(&evil_pk.to_hex()));
    assert!(summary.contains(&alice_pk.to_hex()));
    assert!(summary.contains("[this device]"));
    assert!(summary.contains("Active ACME CertGrants revoked: 2"));
    assert!(summary.contains("Directory rebuilt cleanly"));
    assert!(summary.contains("hogman open"));
    assert!(summary.contains("hogman knock"));
    assert!(summary.contains("hogman approve"));

    fx.shutdown().await;

    // --- Part 2: `--keep-device` (including fail-closed on already-revoked) and `--keep-all-others` ---
    let fx2 = LivePenFixture::setup(true).await;
    let (_a2_dir, a2_pk, _) = fx2
        .enroll_device(
            "a2",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_b2_dir, b2_pk, _) = fx2
        .enroll_device(
            "b2",
            "bob",
            "bob-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_e2_dir, e2_pk, _) = fx2
        .enroll_device(
            "e2",
            "evil",
            "evil-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut store2 = ClientStore::open(fx2.owner_dir.clone()).unwrap();
    let kc2 = open_device_keychains(&fx2.owner_dir).unwrap();
    // Kick bob first so bob is already revoked before recovery.
    crate::ops::kick_device(&mut store2, &kc2, "myfarm", &b2_pk.to_hex(), true)
        .await
        .unwrap();

    // Attempting `--keep-device <already-revoked bob>` MUST fail closed!
    let keep_revoked_err = crate::ops::recover_rotate_owner(
        &mut store2,
        &kc2,
        "myfarm",
        &fx2.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: BTreeSet::from([b2_pk]),
            extra_revokes: BTreeSet::new(),
        },
        None,
        false,
        true,
    )
    .await
    .expect_err("keeping an already-revoked device must fail closed");
    assert!(
        keep_revoked_err.to_string().contains("permanently revoked"),
        "unexpected error: {keep_revoked_err}"
    );

    // `--keep-device alice`: keeps owner + alice, revokes e2, records bob in already_revoked_devices!
    let out2 = crate::ops::recover_rotate_owner(
        &mut store2,
        &kc2,
        "myfarm",
        &fx2.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: BTreeSet::from([a2_pk]),
            extra_revokes: BTreeSet::new(),
        },
        None,
        false,
        true,
    )
    .await
    .expect("--keep-device alice must succeed");
    assert_eq!(
        out2.kept_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx2.owner_dev_pk, a2_pk])
    );
    assert_eq!(
        out2.revoked_devices
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([e2_pk])
    );
    assert!(out2.already_revoked_devices.contains(&b2_pk));

    // `--keep-all-others --revoke <alice>`: surgical mode keeps owner and revokes ONLY alice!
    let out3 = crate::ops::recover_rotate_owner(
        &mut store2,
        &kc2,
        "myfarm",
        &fx2.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::KeepAllOthers {
            revoked_devices: BTreeSet::from([a2_pk]),
        },
        None,
        false,
        true,
    )
    .await
    .expect("--keep-all-others --revoke must succeed");
    assert_eq!(out3.new_owner_epoch, 3);
    assert_eq!(
        out3.kept_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx2.owner_dev_pk])
    );
    assert_eq!(
        out3.revoked_devices
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([a2_pk])
    );

    fx2.shutdown().await;
}

fn make_test_recover_cli_ctx(state_dir: PathBuf, json: bool) -> crate::cli::CliContext {
    crate::cli::CliContext {
        state_dir,
        using_default_state_dir: false,
        json,
        verbose: false,
        allow_insecure_http: true,
        password_file: None,
        config: crate::config::HogmanConfig::default(),
    }
}

fn make_test_recover_opts(pen: &str, dry_run: bool, yes: bool) -> crate::cli::RecoverCliOptions {
    crate::cli::RecoverCliOptions {
        pen: pen.to_owned(),
        keep_devices: Vec::new(),
        revoke: Vec::new(),
        keep_all_others: false,
        dry_run,
        yes,
        authority_log: None,
        offline: false,
        lock: false,
        no_lock: false,
        clear_retired_handles: false,
    }
}

/// D-106 R2 Test 1: `hogman recover --dry-run` previews full impact (revoked/kept devices,
/// all-time already-revoked devices, active CertGrants, stripped shares + re-share warning,
/// relay overrides) in both plain text and `--json` modes without signing, submitting, or
/// mutating local store/keychain/pending ops or registry state.
#[tokio::test]
async fn d106_r2_recover_dry_run_previews_full_impact_with_zero_mutations() {
    use hogman_dag::{ShareDefinition, SignedDirectorySnapshot};

    let fx = LivePenFixture::setup(true).await;
    let (_alice_dir, alice_pk, _) = fx
        .enroll_device(
            "alice-r2-dry",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_bob_dir, bob_pk, _) = fx
        .enroll_device(
            "bob-r2-dry",
            "bob",
            "bob-phone",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();

    // Kick bob beforehand so bob appears in all-time already-revoked devices.
    crate::ops::kick_device(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &bob_pk.to_hex(),
        true,
    )
    .await
    .unwrap();

    // Thief holding `sk_owner` adds `dev_evil` (host), issues two CertGrants, and publishes a
    // poisoned directory with `dev_evil`, share `"phish"`, and rogue relay override.
    let mut st = fx.registry.authority_state(fx.group_id).unwrap();
    let cur_gmk = load_verified_pen_gmk(&owner_kc, &st).unwrap();
    let evil_sk = Ed25519SecretKey::generate().unwrap();
    let evil_pk = evil_sk.public_key();
    let evil_kem = HybridKemKeyPair::generate().unwrap();
    let evil_ek = evil_kem.public_key().unwrap();
    let add_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: evil_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: evil_ek.clone(),
            device_pop: sign_device_pop(&evil_sk, &fx.group_id, &evil_ek).unwrap(),
            is_host: true,
            device_wrap: wrap_gmk(
                &cur_gmk,
                &evil_ek,
                &fx.group_id,
                st.owner_epoch(),
                st.gmk_epoch(),
                &evil_pk,
            )
            .unwrap(),
        })),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(add_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &add_evil, None, &[])
        .await
        .unwrap();

    let grant_expiry = unix_now_secs() + 86_400;
    let g_evil = GrantId::generate().unwrap();
    let issue_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_evil,
            host_pubkey: evil_pk,
            expires_at_unix: grant_expiry,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &g_evil,
                &evil_pk,
                grant_expiry,
            ),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(issue_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &issue_evil, None, &[])
        .await
        .unwrap();

    let g_owner = GrantId::generate().unwrap();
    let issue_owner = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_owner,
            host_pubkey: fx.owner_dev_pk,
            expires_at_unix: grant_expiry,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &g_owner,
                &fx.owner_dev_pk,
                grant_expiry,
            ),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(issue_owner.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &issue_owner, None, &[])
        .await
        .unwrap();

    let rec_sync_pre = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let mut poisoned_dir = rec_sync_pre.directory.clone().unwrap();
    poisoned_dir.members.insert(
        evil_pk,
        MemberProfile {
            handle: "evil".to_owned(),
            device_name: "evil-box".to_owned(),
            member_id: None,
        },
    );
    poisoned_dir.shares.insert(
        "phish".to_owned(),
        ShareDefinition {
            share_slug: "phish".to_owned(),
            display_name: "Phish Portal".to_owned(),
            host_pubkey: evil_pk,
            grant_id: Some(g_evil),
        },
    );
    poisoned_dir.allowed_relay_urls = vec!["https://evil-relay.example".to_owned()];
    let signed_poison = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st.owner_epoch(),
        st.gmk_epoch(),
        rec_sync_pre.directory_seq + 1,
        &cur_gmk,
        &poisoned_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_poison.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();

    // Snapshot EVERY registry, store, and keychain invariant before `--dry-run`.
    let reg_before = fx.registry.authority_state(fx.group_id).unwrap();
    let rec_before = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let owner_pk_before = crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
        .unwrap()
        .public_key();
    let owner_ek_before = crate::ops::load_owner_kem_keypair(&owner_kc, fx.group_id)
        .unwrap()
        .public_key()
        .unwrap();
    let gmk_before = load_verified_pen_gmk(&owner_kc, &reg_before).unwrap();

    // 1. Plain-text `--dry-run` (non-interactive, without `--yes`) succeeds and previews full impact.
    let ctx_text = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let mut io_text = OpsScriptedIo::new([]);
    crate::cli::run_recover_with_io(
        &ctx_text,
        make_test_recover_opts("myfarm", true, false),
        &fx.recovery_phrase,
        false,
        &mut io_text,
    )
    .await
    .expect("--dry-run must succeed non-interactively without --yes");

    assert!(io_text.output.contains("Recovery preview for pen 'myfarm'"));
    assert!(io_text.output.contains("owner_epoch=1 -> 2"));
    assert!(io_text.output.contains("Active devices to revoke (2):"));
    assert!(io_text.output.contains(&evil_pk.to_hex()));
    assert!(io_text.output.contains("(evil / evil-box)"));
    assert!(io_text.output.contains(&alice_pk.to_hex()));
    assert!(io_text.output.contains("(alice / alice-laptop)"));
    assert!(io_text.output.contains("Active devices to keep (1):"));
    assert!(io_text.output.contains(&fx.owner_dev_pk.to_hex()));
    assert!(io_text.output.contains("[this device]"));
    assert!(
        io_text
            .output
            .contains("All-time already-revoked devices (1, remain permanently revoked):")
    );
    assert!(io_text.output.contains(&bob_pk.to_hex()));
    assert!(
        io_text
            .output
            .contains("Active ACME CertGrants to revoke: 2")
    );
    assert!(io_text.output.contains(
        "Directory shares to strip (1): phish (all shares must be re-shared after recovery)."
    ));
    assert!(
        io_text
            .output
            .contains("Relay overrides to strip: https://evil-relay.example")
    );
    assert!(
        io_text
            .output
            .contains("Dry run: no RotateOwner entry was signed, submitted, or persisted.")
    );

    // 2. JSON `--dry-run` emits structured plan with `"dry_run": true`.
    let ctx_json = make_test_recover_cli_ctx(fx.owner_dir.clone(), true);
    let mut io_json = OpsScriptedIo::new([]);
    crate::cli::run_recover_with_io(
        &ctx_json,
        make_test_recover_opts("myfarm", true, false),
        &fx.recovery_phrase,
        false,
        &mut io_json,
    )
    .await
    .expect("--json --dry-run must succeed non-interactively without --yes");
    let parsed: serde_json::Value =
        serde_json::from_str(&io_json.output).expect("valid JSON dry-run output");
    assert_eq!(parsed["dry_run"], true);
    assert_eq!(parsed["owner_epoch"], 1);
    assert_eq!(parsed["next_owner_epoch"], 2);
    assert_eq!(parsed["revoked_grants_count"], 2);
    assert_eq!(parsed["stripped_directory_shares"], 1);
    assert_eq!(parsed["stripped_share_names"], serde_json::json!(["phish"]));
    assert_eq!(parsed["stripped_relay_overrides"], true);
    assert_eq!(
        parsed["stripped_relay_urls"],
        serde_json::json!(["https://evil-relay.example"])
    );
    assert_eq!(parsed["local_device_already_revoked"], false);
    assert_eq!(parsed["local_device_survives"], true);

    // 3. Assert ZERO mutations to registry, local ClientStore, keychain, or pending ops!
    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.head_seq(), reg_before.head_seq());
    assert_eq!(reg_after.head_hash(), reg_before.head_hash());
    assert_eq!(reg_after.owner_epoch(), reg_before.owner_epoch());
    assert_eq!(reg_after.active_grants().len(), 2);

    let reloaded_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec_after = reloaded_store.get_pen(&fx.group_id).unwrap();
    assert_eq!(rec_after.head_seq, rec_before.head_seq);
    assert_eq!(rec_after.head_hash, rec_before.head_hash);
    assert_eq!(rec_after.owner_epoch, rec_before.owner_epoch);
    assert_eq!(rec_after.status, rec_before.status);
    assert_eq!(
        rec_after.owner_signed_relay_urls,
        rec_before.owner_signed_relay_urls
    );
    assert!(
        reloaded_store
            .load_pending_op(&fx.group_id, reg_before.head_seq() + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
            .unwrap()
            .public_key(),
        owner_pk_before
    );
    assert_eq!(
        crate::ops::load_owner_kem_keypair(&owner_kc, fx.group_id)
            .unwrap()
            .public_key()
            .unwrap(),
        owner_ek_before
    );
    assert_eq!(
        load_verified_pen_gmk(&owner_kc, &reg_after)
            .unwrap()
            .as_bytes(),
        gmk_before.as_bytes()
    );
    assert!(
        crate::ops::load_pending_owner_secret_key_opt(&owner_kc, fx.group_id)
            .unwrap()
            .is_none()
    );
    assert!(
        crate::ops::load_pending_owner_kem_keypair_opt(&owner_kc, fx.group_id)
            .unwrap()
            .is_none()
    );

    fx.shutdown().await;
}

/// D-106 R2 Test 2: Interactive TTY `hogman recover` without `--yes` prints the full preview and
/// prompts for exact pen slug confirmation; mismatched input (`"wrong-slug"`) OR EOF aborts cleanly
/// with zero mutations to registry, local store, keychain, or pending ops.
#[tokio::test]
async fn d106_r2_recover_interactive_declined_or_eof_makes_zero_mutations() {
    let fx = LivePenFixture::setup(true).await;
    let (_alice_dir, _alice_pk, _) = fx
        .enroll_device(
            "alice-r2-cancel",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();
    let reg_before = fx.registry.authority_state(fx.group_id).unwrap();
    let owner_pk_before = crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
        .unwrap()
        .public_key();
    let owner_ek_before = crate::ops::load_owner_kem_keypair(&owner_kc, fx.group_id)
        .unwrap()
        .public_key()
        .unwrap();
    let ctx = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);

    // Case A: mismatched slug input (`"wrong-slug"`).
    let mut io_mismatch = OpsScriptedIo::new(["wrong-slug\n"]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        true,
        &mut io_mismatch,
    )
    .await
    .expect("mismatched confirmation must exit cleanly without signing");
    assert!(
        io_mismatch
            .output
            .contains("Recovery preview for pen 'myfarm'")
    );
    assert!(io_mismatch.output.contains(
        "Type 'myfarm' to confirm irreversible forward-only owner recovery for pen 'myfarm': "
    ));
    assert!(
        io_mismatch
            .output
            .contains("Cancelled; no RotateOwner entry was signed or submitted.")
    );

    // Case B: EOF on prompt.
    let mut io_eof = OpsScriptedIo::new([]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        true,
        &mut io_eof,
    )
    .await
    .expect("EOF on confirmation prompt must exit cleanly without signing");
    assert!(io_eof.output.contains("Recovery preview for pen 'myfarm'"));
    assert!(
        io_eof
            .output
            .contains("Cancelled; no RotateOwner entry was signed or submitted.")
    );

    // Verify ZERO mutations after both declined attempts.
    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.head_seq(), reg_before.head_seq());
    assert_eq!(reg_after.owner_epoch(), 1);
    let store_after = ClientStore::open(fx.owner_dir.clone()).unwrap();
    assert_eq!(store_after.get_pen(&fx.group_id).unwrap().owner_epoch, 1);
    assert!(
        store_after
            .load_pending_op(&fx.group_id, reg_before.head_seq() + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
            .unwrap()
            .public_key(),
        owner_pk_before
    );
    assert_eq!(
        crate::ops::load_owner_kem_keypair(&owner_kc, fx.group_id)
            .unwrap()
            .public_key()
            .unwrap(),
        owner_ek_before
    );
    assert!(
        crate::ops::load_pending_owner_secret_key_opt(&owner_kc, fx.group_id)
            .unwrap()
            .is_none()
    );

    fx.shutdown().await;
}

/// D-106 R2 Test 3: Non-interactive `hogman recover` without `--yes` and without `--dry-run`
/// fails closed immediately with an error pointing to `--yes` and `--dry-run`, with zero mutations.
#[tokio::test]
async fn d106_r2_recover_non_tty_without_yes_fails_closed_with_zero_mutations() {
    let fx = LivePenFixture::setup(true).await;
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();
    let reg_before = fx.registry.authority_state(fx.group_id).unwrap();
    let owner_pk_before = crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
        .unwrap()
        .public_key();

    let ctx = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let mut io = OpsScriptedIo::new([]);
    let err = crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        false,
        &mut io,
    )
    .await
    .expect_err("non-interactive recover without --yes or --dry-run must fail closed");
    let msg = err.to_string();
    assert!(msg.contains("--yes"), "error must mention --yes: {msg}");
    assert!(
        msg.contains("--dry-run"),
        "error must mention --dry-run: {msg}"
    );
    assert!(
        io.output.is_empty(),
        "fail-closed must not print partial output"
    );

    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.head_seq(), reg_before.head_seq());
    assert_eq!(reg_after.owner_epoch(), 1);
    let store_after = ClientStore::open(fx.owner_dir.clone()).unwrap();
    assert_eq!(store_after.get_pen(&fx.group_id).unwrap().owner_epoch, 1);
    assert!(
        store_after
            .load_pending_op(&fx.group_id, reg_before.head_seq() + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::ops::load_owner_secret_key(&owner_kc, fx.group_id)
            .unwrap()
            .public_key(),
        owner_pk_before
    );

    fx.shutdown().await;
}

/// D-106 R2 Test 4: Thief holds `sk_owner`, enrolls `dev_evil` (host), issues a CertGrant,
/// publishes a poisoned directory, and permanently revokes the legitimate owner's local device
/// in Layer-0 before recovery. Recovery from that local machine:
/// 1. Warns clearly in BOTH `--dry-run` preview AND post-recovery audit summary that the local
///    device is already permanently revoked and stays `Quarantined`, with exact `open`/`knock`/
///    `approve` instructions.
/// 2. Appends forward-only `RotateOwner`, wipes `dev_evil`, all grants, and poisoned directory
///    shares/relays, and marks local `PenClientRecord.status` as `Quarantined` (never `Active`)
///    with `is_host = false`.
/// 3. Immediately allows that same Quarantined recovering state directory (holding the rotated
///    `sk_owner_new`) to run `open_pobox_door` -> fresh device `submit_pobox_knock` ->
///    `fetch_and_verify_door_drops` -> `approve_pobox_join_drop`, activating the fresh device
///    under `owner_epoch = 2`!
#[tokio::test]
async fn d106_r2_recover_after_thief_revoked_local_device_stays_quarantined_and_enrolls_fresh_device()
 {
    use hogman_dag::{RevokeDeviceOp, ShareDefinition, SignedDirectorySnapshot};
    use std::collections::BTreeSet;

    let fx = LivePenFixture::setup(true).await;
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();

    // 1. Thief adds `dev_evil` (host), issues a CertGrant, and publishes poisoned directory under GMK1.
    let mut st = fx.registry.authority_state(fx.group_id).unwrap();
    let evil_sk = Ed25519SecretKey::generate().unwrap();
    let evil_pk = evil_sk.public_key();
    let evil_kem = HybridKemKeyPair::generate().unwrap();
    let evil_ek = evil_kem.public_key().unwrap();
    let add_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: evil_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: evil_ek.clone(),
            device_pop: sign_device_pop(&evil_sk, &fx.group_id, &evil_ek).unwrap(),
            is_host: true,
            device_wrap: wrap_gmk(
                &fx.gmk,
                &evil_ek,
                &fx.group_id,
                st.owner_epoch(),
                st.gmk_epoch(),
                &evil_pk,
            )
            .unwrap(),
        })),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(add_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &add_evil, None, &[])
        .await
        .unwrap();

    let grant_expiry = unix_now_secs() + 86_400;
    let g_evil = GrantId::generate().unwrap();
    let issue_evil = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_evil,
            host_pubkey: evil_pk,
            expires_at_unix: grant_expiry,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &g_evil,
                &evil_pk,
                grant_expiry,
            ),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    st.apply_entry(issue_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &issue_evil, None, &[])
        .await
        .unwrap();

    let rec_pre = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let mut poisoned_dir = rec_pre.directory.clone().unwrap();
    poisoned_dir.members.insert(
        evil_pk,
        MemberProfile {
            handle: "evil".to_owned(),
            device_name: "evil-box".to_owned(),
            member_id: None,
        },
    );
    poisoned_dir.shares.insert(
        "phish".to_owned(),
        ShareDefinition {
            share_slug: "phish".to_owned(),
            display_name: "Phish Portal".to_owned(),
            host_pubkey: evil_pk,
            grant_id: Some(g_evil),
        },
    );
    poisoned_dir.allowed_relay_urls = vec!["https://evil-relay.example".to_owned()];
    let signed_poison_g1 = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st.owner_epoch(),
        st.gmk_epoch(),
        rec_pre.directory_seq + 1,
        &fx.gmk,
        &poisoned_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_poison_g1.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    // Owner syncs briefly before the thief kicks them, caching the poisoned directory locally.
    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();

    // 2. Thief permanently revokes the legitimate owner's local device (`fx.owner_dev_pk`) in
    //    Layer-0 (rotating GMK to epoch 2) and republishes the poisoned directory under GMK2.
    let gmk2 = Gmk::generate().unwrap();
    let next_gmk_epoch = st.gmk_epoch() + 1;
    let revoke_seq = st.head_seq() + 1;
    let mut poisoned_dir_g2 = poisoned_dir.clone();
    poisoned_dir_g2.members.remove(&fx.owner_dev_pk);
    let enc_dir_rev = encrypt_directory(
        &gmk2,
        &fx.group_id,
        st.owner_epoch(),
        next_gmk_epoch,
        revoke_seq,
        &fx.owner_sk.public_key(),
        &poisoned_dir_g2,
    )
    .unwrap();
    let revoke_owner_dev = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: revoke_seq,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: fx.owner_dev_pk,
            gmk_epoch: next_gmk_epoch,
            key_commit: compute_key_commit(&fx.group_id, st.owner_epoch(), next_gmk_epoch, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                st.ek_recovery(),
                &fx.group_id,
                st.owner_epoch(),
                next_gmk_epoch,
                &st.pk_recovery(),
            )
            .unwrap(),
            directory: enc_dir_rev,
            additional_device_pubkeys: BTreeSet::new(),
        })),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    let wrap_evil_g2 = crate::registry_client::WrapUpload::from_wrapped_gmk(
        st.owner_epoch(),
        next_gmk_epoch,
        &evil_pk,
        &wrap_gmk(
            &gmk2,
            &evil_ek,
            &fx.group_id,
            st.owner_epoch(),
            next_gmk_epoch,
            &evil_pk,
        )
        .unwrap(),
    )
    .unwrap();
    st.apply_entry(revoke_owner_dev.clone(), None).unwrap();
    reg_client
        .append_entry(
            &fx.owner_sk,
            &fx.group_id,
            &revoke_owner_dev,
            None,
            &[wrap_evil_g2],
        )
        .await
        .unwrap();
    let signed_poison_g2 = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st.owner_epoch(),
        next_gmk_epoch,
        rec_pre.directory_seq + 2,
        &gmk2,
        &poisoned_dir_g2,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_poison_g2.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    // 3. Dry-run preview on the thief-revoked local device MUST surface the Quarantined warning
    //    and exact `open` / `knock` / `approve` steps without mutating anything.
    let ctx = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let mut io_dry = OpsScriptedIo::new([]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", true, false),
        &fx.recovery_phrase,
        false,
        &mut io_dry,
    )
    .await
    .expect("dry-run on already-revoked local device must succeed");
    assert!(io_dry.output.contains(
        "WARNING: This local device's transport key is ALREADY permanently revoked in Layer-0."
    ));
    assert!(
        io_dry
            .output
            .contains("Local pen status will remain Quarantined on this machine")
    );
    assert!(io_dry.output.contains("hogman open --pen myfarm"));
    assert!(io_dry.output.contains("hogman knock <door-key>"));
    assert!(io_dry.output.contains("hogman approve --pen myfarm"));
    assert!(io_dry.output.contains("Active devices to revoke (1):"));
    assert!(io_dry.output.contains(&evil_pk.to_hex()));
    assert!(io_dry.output.contains("Active devices to keep (0):"));
    assert!(
        io_dry
            .output
            .contains("All-time already-revoked devices (1, remain permanently revoked):")
    );
    assert!(io_dry.output.contains(&fx.owner_dev_pk.to_hex()));
    assert_eq!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .owner_epoch(),
        1
    );

    // 4. Confirmed interactive recovery executes forward-only RotateOwner, keeps local status
    //    `Quarantined` (NOT `Active`), wipes evil device/grants/shares/relays, and prints warning.
    let mut io_exec = OpsScriptedIo::new(["myfarm\n"]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        true,
        &mut io_exec,
    )
    .await
    .expect("confirmed recovery on already-revoked local device must succeed");
    assert!(
        io_exec
            .output
            .contains("Rotated ownership for pen 'myfarm' (owner_epoch=1 -> 2")
    );
    assert!(io_exec.output.contains(
        "WARNING: This local device's transport key is ALREADY permanently revoked in Layer-0."
    ));
    assert!(io_exec.output.contains("hogman open --pen myfarm"));
    assert!(io_exec.output.contains("hogman knock <door-key>"));
    assert!(io_exec.output.contains("hogman approve --pen myfarm"));

    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.owner_epoch(), 2);
    assert!(reg_after.active_devices().is_empty());
    assert!(reg_after.revoked_pubkeys().contains(&fx.owner_dev_pk));
    assert!(reg_after.revoked_pubkeys().contains(&evil_pk));
    assert!(reg_after.active_grants().is_empty());
    assert!(reg_after.revoked_grants().contains(&g_evil));

    let mut owner_store_after = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec_after = owner_store_after.get_pen(&fx.group_id).unwrap();
    assert!(
        matches!(
            rec_after.status,
            crate::state::PenLifecycleStatus::Quarantined {
                revoked_at_seq: Some(_),
                webview_cache_purged: true,
                ..
            }
        ),
        "local status MUST remain Quarantined when local device does not survive RotateOwner, got {:?}",
        rec_after.status
    );
    assert!(
        !rec_after.is_host,
        "quarantined local device must have is_host=false"
    );
    assert_eq!(rec_after.owner_epoch, 2);
    assert!(rec_after.owner_signed_relay_urls.is_empty());

    let new_gmk = load_verified_pen_gmk(&owner_kc, &reg_after).unwrap();
    let new_owner_sk = crate::ops::load_owner_secret_key(&owner_kc, fx.group_id).unwrap();
    let reg_dir_bytes = reg_client
        .get_directory(&fx.group_id, &new_owner_sk)
        .await
        .unwrap()
        .expect("clean directory published after recovery");
    let reg_dir = SignedDirectorySnapshot::from_canonical_cbor(&reg_dir_bytes)
        .unwrap()
        .verify_and_decrypt(
            &fx.group_id,
            &reg_after.pk_owner(),
            reg_after.owner_epoch(),
            reg_after.gmk_epoch(),
            &new_gmk,
        )
        .unwrap();
    assert!(reg_dir.members.is_empty());
    assert!(reg_dir.shares.is_empty());
    assert!(reg_dir.allowed_relay_urls.is_empty());

    // 5. Prove the documented re-enrollment path works end-to-end immediately from the Quarantined
    //    recovering state directory holding `sk_owner_new`: `open` -> `knock` -> `approve`!
    let opened = crate::ops::pobox_door::open_pobox_door(
        &mut owner_store_after,
        &owner_kc,
        "myfarm",
        600,
        Some(10),
        false,
        true,
    )
    .await
    .expect("quarantined recovering owner holding rotated sk_owner_new must open pobox door");

    let fresh_dir = fx._root.join("fresh-owner-device");
    std::fs::create_dir_all(&fresh_dir).unwrap();
    let mut fresh_store = ClientStore::open(fresh_dir.clone()).unwrap();
    let fresh_kc = open_device_keychains(&fresh_dir).unwrap();
    let submitted = crate::ops::pobox_door::submit_pobox_knock(
        &mut fresh_store,
        &fresh_kc,
        &reg_client,
        &opened.door_key,
        "owner2",
        "fresh-mac",
        false,
        true,
    )
    .await
    .expect("fresh device knock must succeed");

    let batch = crate::ops::pobox_door::fetch_and_verify_door_drops(
        &owner_kc,
        &reg_client,
        &new_owner_sk,
        &opened.door_id,
    )
    .await
    .expect("quarantined recovering owner must fetch knock drop");
    assert_eq!(batch.drops.len(), 1);
    let drop = &batch.drops[0];

    let approved = crate::ops::pobox_door::approve_pobox_join_drop(
        &mut owner_store_after,
        &owner_kc,
        &reg_client,
        &new_owner_sk,
        drop,
        true,
        false,
        None,
        false,
        None,
        true,
        false,
    )
    .await
    .expect("quarantined recovering owner holding rotated sk_owner_new must approve fresh device");
    assert_eq!(approved.approved_device_pubkey, submitted.device_pubkey);

    let reg_enrolled = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_enrolled.owner_epoch(), 2);
    assert!(
        reg_enrolled
            .active_devices()
            .contains_key(&submitted.device_pubkey),
        "fresh device must be active in Layer-0 under owner_epoch=2"
    );
    assert!(
        !reg_enrolled.active_devices().contains_key(&fx.owner_dev_pk),
        "old revoked owner device must remain revoked"
    );
    assert!(
        matches!(
            owner_store_after.get_pen(&fx.group_id).unwrap().status,
            crate::state::PenLifecycleStatus::Quarantined { .. }
        ),
        "recovering machine's local pen status must stay Quarantined even after approving fresh device"
    );

    // Fresh device syncs and becomes Active under owner_epoch=2!
    let fresh_sync = sync_pen_once(&mut fresh_store, &fresh_kc, "myfarm", None, false, true)
        .await
        .expect("newly enrolled fresh device must sync cleanly");
    assert_eq!(fresh_sync.owner_epoch, 2);
    assert_eq!(
        fresh_store.get_pen(&fx.group_id).unwrap().status,
        crate::state::PenLifecycleStatus::Active
    );

    fx.shutdown().await;
}

/// Phase 1 (`I-137`) live integration test:
/// - Sealing an owned pen wipes legacy plaintext owner keys and marks `owner_vault_sealed = true`.
/// - `hogman recover` with a forgotten old owner password succeeds cleanly using ONLY the
///   24-word recovery phrase + a NEW owner password (never decrypting the old vault).
/// - `hogman sync` preserves a matching sealed `pending-owner-vault` and cleans a stale
///   past-epoch sealed `pending-owner-vault`.
/// - `hogman recover --no-lock` explicitly wipes stale `owner-vault-<gid>.key` and sets
///   `owner_vault_sealed = false` so the old vault never shadows the rotated plaintext key.
#[tokio::test]
async fn hgo1_recover_sealed_forgotten_password_and_no_lock_wipes_stale_vault_and_sync_reconciles()
{
    use crate::ops::{
        RecoveryRevocationPolicy, execute_recover_rotate_owner_with_vault_password,
        plan_recover_rotate_owner, sync_pen_once,
    };
    use crate::state::{
        OwnerCustodyKind, OwnerKeyAccess, OwnerKeyVaultStore, open_device_keychains,
        open_owner_vault, seal_pending_hgo1_bundle,
    };

    let fx = LivePenFixture::setup(true).await;
    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let vault = open_owner_vault(&fx.owner_dir).unwrap();
    let keychain = open_device_keychains(&fx.owner_dir).unwrap();

    // 1. Seal pen with an old password (simulating a forgotten password later).
    let forgotten_pw = "forgotten-owner-password-1";
    let lock_out = crate::cli::key::lock_pens_with_password(
        &mut store,
        &vault,
        &[fx.group_id],
        Some(forgotten_pw),
    )
    .expect("seal live pen");
    assert_eq!(lock_out.sealed_pens, vec!["myfarm"]);
    assert!(store.get_pen(&fx.group_id).unwrap().owner_vault_sealed);
    assert!(matches!(
        vault.try_load_unattended(fx.group_id).unwrap(),
        OwnerKeyAccess::Locked(_)
    ));

    // 2. Recover with 24-word recovery phrase + NEW owner password (never touches forgotten_pw!).
    let new_pw = "brand-new-owner-password-2";
    let plan1 = plan_recover_rotate_owner(
        &store,
        "myfarm",
        &fx.recovery_phrase,
        RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: std::collections::BTreeSet::new(),
            extra_revokes: std::collections::BTreeSet::new(),
        },
        None,
        false,
        true,
    )
    .await
    .expect("plan recovery 1");
    let rec1 = execute_recover_rotate_owner_with_vault_password(
        &mut store,
        &keychain,
        &fx.recovery_phrase,
        plan1,
        Some(new_pw),
    )
    .await
    .expect("sealed recovery must succeed without old forgotten password");
    assert_eq!(rec1.new_owner_epoch, 2);
    assert_eq!(
        rec1.owner_key_custody,
        OwnerCustodyKind::PasswordSealed.as_str()
    );
    assert!(store.get_pen(&fx.group_id).unwrap().owner_vault_sealed);
    let info1 = vault.inspect_owner_state(fx.group_id).unwrap();
    assert_eq!(info1.custody, OwnerCustodyKind::PasswordSealed);
    assert_eq!(info1.active_pk_owner, Some(rec1.pk_owner_new));
    assert!(!info1.leftover_plaintext_with_sealed_vault);
    assert!(!vault.has_sealed_pending_owner_vault(fx.group_id).unwrap());
    let unlocked1 = vault
        .unlock_active_vault(fx.group_id, new_pw)
        .unwrap()
        .unwrap();
    assert_eq!(unlocked1.sk_owner.public_key(), rec1.pk_owner_new);

    // 3. Plant a stale past-epoch (epoch=1) sealed `pending-owner-vault` -> `sync_pen_once`
    //    MUST delete it cleanly without touching active `owner-vault`.
    let stale_sk = Ed25519SecretKey::generate().unwrap();
    let stale_pending =
        seal_pending_hgo1_bundle(fx.group_id, 1, Some(&stale_sk), None, new_pw).unwrap();
    vault
        .write_sealed_pending_vault(fx.group_id, &stale_pending)
        .unwrap();
    assert!(vault.has_sealed_pending_owner_vault(fx.group_id).unwrap());
    let _ = sync_pen_once(&mut store, &keychain, "myfarm", None, false, true)
        .await
        .expect("sync cleans stale pending vault");
    assert!(
        !vault.has_sealed_pending_owner_vault(fx.group_id).unwrap(),
        "stale past-epoch sealed pending-owner-vault must be deleted on sync"
    );

    // 4. Plant a matching active-epoch (epoch=2) sealed `pending-owner-vault` -> `sync_pen_once`
    //    MUST preserve it for interactive promotion!
    let matching_pending = seal_pending_hgo1_bundle(
        fx.group_id,
        2,
        Some(&unlocked1.sk_owner),
        unlocked1.owner_kem.as_ref(),
        new_pw,
    )
    .unwrap();
    vault
        .write_sealed_pending_vault(fx.group_id, &matching_pending)
        .unwrap();
    let _ = sync_pen_once(&mut store, &keychain, "myfarm", None, false, true)
        .await
        .expect("sync preserves matching pending vault");
    assert!(
        vault.has_sealed_pending_owner_vault(fx.group_id).unwrap(),
        "matching sealed pending-owner-vault must NOT be deleted on sync"
    );

    // 5. Recover again with `--no-lock` (`None`): MUST explicitly wipe stale `owner-vault` &
    //    `pending-owner-vault`, clear `owner_vault_sealed = false`, and write fresh plaintext!
    let plan2 = plan_recover_rotate_owner(
        &store,
        "myfarm",
        &fx.recovery_phrase,
        RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: std::collections::BTreeSet::new(),
            extra_revokes: std::collections::BTreeSet::new(),
        },
        None,
        false,
        true,
    )
    .await
    .expect("plan recovery 2");
    let rec2 = execute_recover_rotate_owner_with_vault_password(
        &mut store,
        &keychain,
        &fx.recovery_phrase,
        plan2,
        None,
    )
    .await
    .expect("unsealed --no-lock recovery must succeed and wipe stale vault");
    assert_eq!(rec2.new_owner_epoch, 3);
    assert_eq!(
        rec2.owner_key_custody,
        OwnerCustodyKind::PlaintextFile.as_str()
    );
    assert!(!store.get_pen(&fx.group_id).unwrap().owner_vault_sealed);
    assert!(!vault.has_sealed_pending_owner_vault(fx.group_id).unwrap());
    let info2 = vault.inspect_owner_state(fx.group_id).unwrap();
    assert_eq!(info2.custody, OwnerCustodyKind::PlaintextFile);
    assert_eq!(info2.active_pk_owner, Some(rec2.pk_owner_new));
    match vault.try_load_unattended(fx.group_id).unwrap() {
        OwnerKeyAccess::Unlocked(keys) => assert_eq!(keys.sk_owner.public_key(), rec2.pk_owner_new),
        other => panic!("expected Unlocked plaintext key after --no-lock recover, got {other:?}"),
    }

    fx.shutdown().await;
}

/// `v0.2.15` (`#6371`, `#6418`): Whole-member default flip, strict handle-only bare targeting
/// (no bare device-name fallback), leading `@` stripping, `@handle/device` / `--device <name|hex>`
/// / `<64-hex>` single-device resolution, and fail-closed conflict errors.
#[tokio::test]
async fn v0215_kick_whole_member_default_handle_only_and_single_device_selectors() {
    let fx = LivePenFixture::setup(false).await;
    let (alice1_dir, alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "alice-phone")
        .await;
    let (_carol_dir, carol_pk, _) = fx
        .enroll_device(
            "carol1",
            "carol",
            "workstation",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_dave_dir, dave_pk, _) = fx
        .enroll_device(
            "dave1",
            "dave",
            "workstation",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (eve1_dir, eve1_pk, _) = fx
        .enroll_device(
            "eve1",
            "eve",
            "eve-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_eve2_dir, eve2_pk, _) = fx
        .enroll_additional_device(&eve1_dir, "eve2", "eve-ipad")
        .await;

    // 1. Bare device name (`alice-laptop`) MUST fail closed with actionable `@alice/alice-laptop` hint!
    let mut io = OpsScriptedIo::new([]);
    let dev_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice-laptop".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("bare device name MUST fail closed instead of silently kicking");
    let dev_msg = dev_err.to_string();
    assert!(
        dev_msg.contains("no member handle 'alice-laptop'")
            && dev_msg.contains("@alice/alice-laptop")
            && dev_msg.contains("hogman kick alice --device alice-laptop"),
        "expected helpful @alice/alice-laptop hint, got: {dev_msg}"
    );
    assert!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .active_devices()
            .contains_key(&alice1_pk)
    );

    // 2. Bare shared device name (`workstation`) MUST fail closed listing both matching devices!
    let ambig_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("workstation".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("bare shared device name must fail closed");
    let ambig_msg = ambig_err.to_string();
    assert!(
        ambig_msg.contains("@carol/workstation") && ambig_msg.contains("@dave/workstation"),
        "expected both matching @handle/device hints, got: {ambig_msg}"
    );

    // 3. Bare active owner device name (`owner-box`) fails closed pointing to `hogman recover`!
    let owner_dev_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner-box".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("bare owner device name must fail closed");
    assert!(
        owner_dev_err.to_string().contains("hogman recover"),
        "unexpected owner-box bare error: {owner_dev_err}"
    );

    // 4. Conflict errors: `@handle/device` + `--device`, `<64-hex>` + `--device`, double `@`, bad slashes!
    for (target, device) in [
        (Some("@alice/alice-laptop".to_owned()), Some(None)),
        (
            Some("@alice/alice-laptop".to_owned()),
            Some(Some("alice-phone".to_owned())),
        ),
        (Some(alice1_pk.to_hex()), Some(None)),
        (
            Some(alice1_pk.to_hex()),
            Some(Some("alice-laptop".to_owned())),
        ),
        (Some("@@alice".to_owned()), None),
        (Some("@alice/laptop/extra".to_owned()), None),
        (Some("alice/".to_owned()), None),
        (Some("/alice-laptop".to_owned()), None),
    ] {
        assert!(
            crate::cli::execute_kick_with_io(
                &fx.owner_dir,
                true,
                false,
                "myfarm".to_owned(),
                target.clone(),
                device.clone(),
                true,
                false,
                &mut io,
            )
            .await
            .is_err(),
            "conflicting/invalid target={target:?} device={device:?} must fail closed"
        );
    }

    // 5. Single-device `@alice/alice-laptop` (interactive `[y/N]`) revokes ONLY `alice-laptop`!
    let mut io_single = OpsScriptedIo::new(["y"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("@alice/alice-laptop".to_owned()),
        None,
        false,
        true,
        &mut io_single,
    )
    .await
    .expect("@alice/alice-laptop must succeed");
    assert!(io_single.output.contains("@alice"));
    assert!(io_single.output.contains("alice-laptop"));
    assert!(io_single.output.contains("[y/N]"));
    let st1 = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st1.active_devices().contains_key(&alice1_pk));
    assert!(st1.active_devices().contains_key(&alice2_pk));

    // 6. Single-device `alice --device <16-hex-prefix> --yes` revokes ONLY `alice-phone`!
    let alice2_prefix = alice2_pk.to_hex()[..16].to_owned();
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        Some(Some(alice2_prefix)),
        true,
        false,
        &mut io,
    )
    .await
    .expect("alice --device <16-hex-prefix> must succeed");
    assert!(
        !fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .active_devices()
            .contains_key(&alice2_pk)
    );

    // 7. Bare whole-member kick with leading `@` (`@EVE`) revokes ALL 2 devices atomically in 1 op!
    let seq_before_eve = fx.registry.authority_state(fx.group_id).unwrap().head_seq();
    let gmk_before_eve = fx.registry.authority_state(fx.group_id).unwrap().gmk_epoch();
    let mut io_eve = OpsScriptedIo::new(["y"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("@EVE".to_owned()),
        None,
        false,
        true,
        &mut io_eve,
    )
    .await
    .expect("interactive whole-member kick @EVE must revoke all devices");
    assert!(io_eve.output.contains("@eve"));
    assert!(io_eve.output.contains("2 active devices"));
    assert!(io_eve.output.contains("eve-mac"));
    assert!(io_eve.output.contains("eve-ipad"));
    let st_eve = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(st_eve.head_seq(), seq_before_eve + 1);
    assert_eq!(st_eve.gmk_epoch(), gmk_before_eve + 1);
    assert!(!st_eve.active_devices().contains_key(&eve1_pk));
    assert!(!st_eve.active_devices().contains_key(&eve2_pk));

    // 8. Exact `<64-hex>` revokes ONLY `carol` (leaving `dave` active)!
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some(carol_pk.to_hex()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect("exact 64-hex kick must succeed");
    let st_final = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st_final.active_devices().contains_key(&carol_pk));
    assert!(st_final.active_devices().contains_key(&dave_pk));

    fx.shutdown().await;
}

/// `v0.2.15` (`#6371`, `#6418`): Interactive `--device` picker (`hogman kick <handle> --device`),
/// non-TTY fail-closed device listing, invalid-choice rejection, and owner secondary-device
/// picker excluding active owner device + requiring typed `KICK`.
#[tokio::test]
async fn v0215_kick_interactive_device_picker_tty_non_tty_and_owner_secondary() {
    let fx = LivePenFixture::setup(false).await;
    let (alice1_dir, alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "alice-nas")
        .await;
    // Promote `alice-nas` to `[HOST]` so picker displays `[HOST]` and escalates confirmation!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        crate::ops::server_enable(&mut store, &kc, "myfarm", alice2_pk, false, true)
            .await
            .expect("promote alice-nas to host");
    }
    let (_owner2_dir, owner2_pk, _) = fx
        .enroll_additional_device(&fx.owner_dir, "owner2", "owner-backup")
        .await;

    // 1. Non-TTY bare `--device` MUST fail closed listing `@alice/alice-laptop` and `@alice/alice-nas`!
    let mut io_nontty = OpsScriptedIo::new([]);
    let nontty_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        Some(None), // bare `--device`
        true,       // even with --yes!
        false,      // non-TTY
        &mut io_nontty,
    )
    .await
    .expect_err("non-TTY bare --device must fail closed");
    let nontty_msg = nontty_err.to_string();
    assert!(
        nontty_msg.contains("@alice/alice-laptop")
            && nontty_msg.contains("@alice/alice-nas")
            && nontty_msg.contains("[HOST]")
            && nontty_msg.contains("--device <name>"),
        "expected non-TTY listing with @alice/<dev> and --device hint, got: {nontty_msg}"
    );

    // 2. TTY bare `--device` rejects invalid / out-of-range / empty / EOF selections fail-closed!
    for bad_input in [vec!["0"], vec!["3"], vec!["abc"], vec![""], vec![]] {
        let mut bad_io = OpsScriptedIo::new(bad_input.clone());
        assert!(
            crate::cli::execute_kick_with_io(
                &fx.owner_dir,
                true,
                false,
                "myfarm".to_owned(),
                Some("alice".to_owned()),
                Some(None),
                false,
                true,
                &mut bad_io,
            )
            .await
            .is_err(),
            "picker input {bad_input:?} must fail closed"
        );
    }
    let st_still = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_still.active_devices().contains_key(&alice1_pk));
    assert!(st_still.active_devices().contains_key(&alice2_pk));

    // 3. TTY picker selects #2 (`alice-nas`, `[HOST]`): typing `y` cancels; exact `KICK` revokes ONLY `alice-nas`!
    let mut io_pick_cancel = OpsScriptedIo::new(["2", "y"]);
    assert!(
        crate::cli::execute_kick_with_io(
            &fx.owner_dir,
            true,
            false,
            "myfarm".to_owned(),
            Some("alice".to_owned()),
            Some(None),
            false,
            true,
            &mut io_pick_cancel,
        )
        .await
        .is_err(),
        "picking [HOST] device and answering 'y' must cancel"
    );
    assert!(io_pick_cancel.output.contains("1. alice-laptop"));
    assert!(io_pick_cancel.output.contains("2. alice-nas"));
    assert!(io_pick_cancel.output.contains("[HOST]"));
    assert!(io_pick_cancel.output.contains("Type KICK"));
    assert!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .active_devices()
            .contains_key(&alice2_pk)
    );

    let mut io_pick_ok = OpsScriptedIo::new(["2", "KICK"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        Some(None),
        false,
        true,
        &mut io_pick_ok,
    )
    .await
    .expect("picking [HOST] device #2 and typing exact KICK must succeed");
    let st_after_pick = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st_after_pick.active_devices().contains_key(&alice2_pk));
    assert!(st_after_pick.active_devices().contains_key(&alice1_pk));

    // 4. TTY `hogman kick owner --device`: MUST filter out active `owner-box`, show ONLY
    //    `1. owner-backup [OWNER-HANDLE]`, reject `y`, and revoke `owner-backup` on exact `KICK`!
    let mut io_own_cancel = OpsScriptedIo::new(["1", "y"]);
    assert!(
        crate::cli::execute_kick_with_io(
            &fx.owner_dir,
            true,
            false,
            "myfarm".to_owned(),
            Some("owner".to_owned()),
            Some(None),
            false,
            true,
            &mut io_own_cancel,
        )
        .await
        .is_err(),
        "owner-handle secondary device must require exact KICK, not y"
    );
    assert!(
        !io_own_cancel.output.contains("owner-box"),
        "picker for owner handle MUST exclude active owner device: {}",
        io_own_cancel.output
    );
    assert!(io_own_cancel.output.contains("1. owner-backup"));
    assert!(io_own_cancel.output.contains("[OWNER-HANDLE]"));
    assert!(io_own_cancel.output.contains("Type KICK"));

    let mut io_own_ok = OpsScriptedIo::new(["1", "KICK"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        Some(None),
        false,
        true,
        &mut io_own_ok,
    )
    .await
    .expect("picking owner secondary device + exact KICK must succeed");
    let st_own_end = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st_own_end.active_devices().contains_key(&owner2_pk));
    assert!(st_own_end.active_devices().contains_key(&fx.owner_dev_pk));

    // 5. With zero remaining secondary owner devices, `hogman kick owner --device` fails cleanly,
    //    and `@owner/owner-box` hits the active owner device hard-block!
    let mut io_none = OpsScriptedIo::new([]);
    let no_sec_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        Some(None),
        false,
        true,
        &mut io_none,
    )
    .await
    .expect_err("owner --device with 0 secondaries must fail closed");
    assert!(
        no_sec_err.to_string().contains("no secondary devices")
            && no_sec_err.to_string().contains("hogman recover"),
        "unexpected no-secondaries error: {no_sec_err}"
    );

    let self_slash_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("@owner/owner-box".to_owned()),
        None,
        true,
        false,
        &mut io_none,
    )
    .await
    .expect_err("@owner/owner-box must hit active owner device hard-block");
    assert!(
        self_slash_err
            .to_string()
            .contains("cannot kick the active owner device; use 'hogman recover'"),
        "unexpected @owner/owner-box error: {self_slash_err}"
    );

    fx.shutdown().await;
}

/// `v0.2.15` (`#6372`, `#6374`, `RT-4`): Typed `KICK` escalation on whole-member kick containing
/// any `[HOST]` device, plus commit-time TOCTOU drift abort both directly (`kick_devices_checked`)
/// and mid-prompt inside `execute_kick_with_io` when a new device joins before commit!
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v0215_kick_typed_kick_escalation_and_commit_time_toctou_drift_abort() {
    let fx = LivePenFixture::setup(false).await;

    // 1. Whole-member kick of `@bob` (1 non-host + 1 `[HOST]`) requires exact `KICK`!
    let (bob1_dir, bob1_pk, _) = fx
        .enroll_device(
            "bob1",
            "bob",
            "bob-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_bob2_dir, bob2_pk, _) = fx
        .enroll_additional_device(&bob1_dir, "bob2", "bob-nas")
        .await;
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        crate::ops::server_enable(&mut store, &kc, "myfarm", bob2_pk, false, true)
            .await
            .expect("promote bob-nas to host");
    }

    for rejected_reply in ["y", "yes", "kick", ""] {
        let mut io_rej = OpsScriptedIo::new([rejected_reply]);
        assert!(
            crate::cli::execute_kick_with_io(
                &fx.owner_dir,
                true,
                false,
                "myfarm".to_owned(),
                Some("bob".to_owned()),
                None,
                false,
                true,
                &mut io_rej,
            )
            .await
            .is_err(),
            "whole-member kick with [HOST] device must reject reply {rejected_reply:?}"
        );
        assert!(io_rej.output.contains("@bob"));
        assert!(io_rej.output.contains("2 active devices"));
        assert!(io_rej.output.contains("bob-laptop"));
        assert!(io_rej.output.contains("bob-nas"));
        assert!(io_rej.output.contains("[HOST]"));
        assert!(io_rej.output.contains("Type KICK"));
    }
    let st_bob_pre = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_bob_pre.active_devices().contains_key(&bob1_pk));
    assert!(st_bob_pre.active_devices().contains_key(&bob2_pk));

    let mut io_bob_ok = OpsScriptedIo::new(["KICK"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("bob".to_owned()),
        None,
        false,
        true,
        &mut io_bob_ok,
    )
    .await
    .expect("exact KICK must atomically revoke both of bob's devices");
    let st_bob_post = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(st_bob_post.head_seq(), st_bob_pre.head_seq() + 1);
    assert!(!st_bob_post.active_devices().contains_key(&bob1_pk));
    assert!(!st_bob_post.active_devices().contains_key(&bob2_pk));

    // 2. Direct commit-time TOCTOU check (`kick_devices_checked`): concurrent device JOIN aborts!
    let (alice1_dir, alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    // Simulate: prompt showed only `[alice1_pk]`, then `alice2_pk` joins before commit!
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "alice-phone")
        .await;
    let seq_before_toctou = fx.registry.authority_state(fx.group_id).unwrap().head_seq();
    let gmk_before_toctou = fx
        .registry
        .authority_state(fx.group_id)
        .unwrap()
        .gmk_epoch();
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        let drift_err = crate::ops::kick_devices_checked(
            &mut store,
            &kc,
            "myfarm",
            &[alice1_pk],
            Some("alice"),
            true,
        )
        .await
        .expect_err("kick_devices_checked MUST abort when a new device joined mid-confirmation");
        assert!(
            drift_err
                .to_string()
                .contains("active devices for '@alice' changed while awaiting confirmation (expected 1, now 2)"),
            "unexpected TOCTOU join drift error: {drift_err}"
        );
    }
    let st_after_join_drift = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(st_after_join_drift.head_seq(), seq_before_toctou);
    assert_eq!(st_after_join_drift.gmk_epoch(), gmk_before_toctou);
    assert!(st_after_join_drift.active_devices().contains_key(&alice1_pk));
    assert!(st_after_join_drift.active_devices().contains_key(&alice2_pk));

    // 3. Direct commit-time TOCTOU check: concurrent device SHRINK (revocation) also aborts!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        crate::ops::kick_devices(&mut store, &kc, "myfarm", &[alice2_pk], true)
            .await
            .expect("revoke alice2 concurrently");
        let seq_mid = fx.registry.authority_state(fx.group_id).unwrap().head_seq();
        let shrink_err = crate::ops::kick_devices_checked(
            &mut store,
            &kc,
            "myfarm",
            &[alice1_pk, alice2_pk],
            Some("alice"),
            true,
        )
        .await
        .expect_err("kick_devices_checked MUST abort when device set shrunk mid-confirmation");
        assert!(
            shrink_err
                .to_string()
                .contains("active devices for '@alice' changed while awaiting confirmation (expected 2, now 1)"),
            "unexpected TOCTOU shrink drift error: {shrink_err}"
        );
        assert_eq!(
            fx.registry.authority_state(fx.group_id).unwrap().head_seq(),
            seq_mid
        );
        assert!(
            fx.registry
                .authority_state(fx.group_id)
                .unwrap()
                .active_devices()
                .contains_key(&alice1_pk)
        );
    }

    // 4. End-to-end mid-prompt TOCTOU through `execute_kick_with_io`: enroll `frank-phone`
    //    DURING `io.read_line()` right before the operator answers `"y"`!
    let (frank1_dir, frank1_pk, _) = fx
        .enroll_device(
            "frank1",
            "frank",
            "frank-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    struct MidPromptJoinIo<'a> {
        fx: &'a LivePenFixture,
        frank1_dir: PathBuf,
        joined_pk: Option<hogman_dag::Ed25519PublicKey>,
        prompts: String,
        output: String,
    }

    impl crate::cli::ApprovePromptIo for MidPromptJoinIo<'_> {
        fn write_prompt(&mut self, text: &str) -> std::io::Result<()> {
            self.prompts.push_str(text);
            Ok(())
        }
        fn read_line(&mut self) -> std::io::Result<Option<String>> {
            let fx = self.fx;
            let frank1_dir = self.frank1_dir.clone();
            let (_dir2, pk2, _) = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(fx.enroll_additional_device(
                    &frank1_dir,
                    "frank2",
                    "frank-phone",
                ))
            });
            self.joined_pk = Some(pk2);
            Ok(Some("y\n".to_owned()))
        }
        fn write_output(&mut self, text: &str) -> std::io::Result<()> {
            self.output.push_str(text);
            Ok(())
        }
    }

    let mut race_io = MidPromptJoinIo {
        fx: &fx,
        frank1_dir,
        joined_pk: None,
        prompts: String::new(),
        output: String::new(),
    };
    let race_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("frank".to_owned()),
        None,
        false,
        true,
        &mut race_io,
    )
    .await
    .expect_err("mid-prompt concurrent device join MUST abort execute_kick_with_io fail-closed");
    let frank2_pk = race_io.joined_pk.expect("frank2 enrolled during prompt");
    assert!(
        race_err
            .to_string()
            .contains("active devices for '@frank' changed while awaiting confirmation (expected 1, now 2)"),
        "unexpected end-to-end TOCTOU race error: {race_err}"
    );
    let st_race = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_race.active_devices().contains_key(&frank1_pk));
    assert!(st_race.active_devices().contains_key(&frank2_pk));

    fx.shutdown().await;
}

#[tokio::test]
async fn r3_ops2_and_m1_init_signs_pen_slug_binding_freshness_and_writes_and_refreshes_hostd_config()
 {
    use clap::Parser;
    use hogman_dag::{RotateOwnerOp, sign_acme_owner_rotate};

    use crate::cli::{Cli, run_cli};
    use crate::state::open_device_keychains;

    use crate::ops::{
        refresh_hostd_config_pen_slug_binding, sign_rotate_owner_cutover_artifacts,
        sign_rotate_recovery_freshness, unix_now_secs,
    };

    let work = TempDirGuard::new("r3-ops2-m1");
    let state_dir = work.path().join("state");
    let hostd_cfg_path = work.path().join("hostd.json");
    let hostd_key_path = work.path().join("hostd.key");

    // 1. `hogman init` signs PenSlugBinding (R3-ops-2), embeds allowed_relay_urls (L4),
    //    and mints a 90-day recovery-signed FreshnessAttestation (M1)!
    let cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "init",
        "--pen",
        "myfarm",
        "--handle",
        "alice",
        "--device-name",
        "alice-srv",
        "--relay",
        "https://relay-owner.hogman.example",
        "--server",
        "--offline",
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(cli).await.expect("hogman init --offline succeeds");

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();
    let rec = store.find_by_slug("myfarm").unwrap().clone();
    let state = store
        .load_pen_authority_log(&rec.group_id)
        .unwrap()
        .expect("authority log saved on init");

    // Verify R3-ops-2 PenSlugBinding on record AND inside DirectorySnapshot (both cached and Genesis inline).
    let binding = rec
        .pen_slug_binding
        .as_ref()
        .expect("hogman init must sign and store PenSlugBinding");
    assert_eq!(binding.group_id, rec.group_id);
    assert_eq!(binding.owner_epoch, 1);
    assert_eq!(binding.pen_slug, "myfarm");
    state
        .verify_pen_slug_binding(binding)
        .expect("init PenSlugBinding must verify against Layer-0 AuthorityState");

    let dir = rec.directory.as_ref().expect("directory present");
    assert_eq!(dir.pen_slug_binding.as_ref(), Some(binding));
    assert_eq!(
        dir.allowed_relay_urls,
        vec!["https://relay-owner.hogman.example".to_owned()]
    );
    assert_eq!(
        rec.owner_signed_relay_urls,
        vec![Url::parse("https://relay-owner.hogman.example").unwrap()]
    );
    assert!(rec.prefix_chain_hash.is_some());

    // Verify M1 FreshnessAttestation minted on init.
    let att = rec
        .freshness_attestation
        .as_ref()
        .expect("hogman init must mint and store FreshnessAttestation");
    assert_eq!(att.group_id, rec.group_id);
    assert_eq!(att.owner_epoch, 1);
    assert_eq!(att.recovery_epoch, 1);
    assert_eq!(att.head_seq, 1);
    state
        .verify_freshness_attestation(att, unix_now_secs())
        .expect("init FreshnessAttestation must verify against Layer-0 AuthorityState");

    // 2. `init_hostd_config` embeds verified `pen_slug_binding` into `hostd.json` and parses cleanly
    //    under `hogman_hostd::HostdConfig`!
    crate::ops::init_hostd_config(
        &mut store,
        &keychain,
        InitHostdConfigRequest {
            pen: "myfarm".to_owned(),
            out_path: hostd_cfg_path.clone(),
            key_out_path: hostd_key_path.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: false,
            force: false,
        },
    )
    .expect("init_hostd_config succeeds");

    let cfg_bytes = std::fs::read(&hostd_cfg_path).unwrap();
    let parsed_hostd: hogman_hostd::config::HostdConfig = serde_json::from_slice(&cfg_bytes)
        .expect("hostd.json with pen_slug_binding must parse cleanly as hogman_hostd::HostdConfig");
    assert_eq!(parsed_hostd.pen_slug_binding.as_ref(), Some(binding));

    // 3. Simulate RotateOwner (owner_epoch 1 -> 2) with sign_rotate_owner_cutover_artifacts +
    //    refresh_hostd_config_pen_slug_binding and verify hostd.json updates cleanly to epoch 2!
    let owner1 = Ed25519SecretKey::generate().unwrap();
    let owner2 = Ed25519SecretKey::generate().unwrap();
    let (gid_r, rb) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner1.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let dev = Ed25519SecretKey::generate().unwrap();
    let kem = HybridKemKeyPair::generate().unwrap();
    let ek = kem.public_key().unwrap();
    let gmk1 = Gmk::generate().unwrap();
    let genesis_r = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid_r,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner1.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner1.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rb.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rb.ek_recovery.clone(),
            enc_dk_recovery: rb.enc_dk_recovery.clone(),
            initial_device_pubkey: dev.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: ek.clone(),
            initial_device_pop: sign_device_pop(&dev, &gid_r, &ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk1, &ek, &gid_r, 1, 1, &dev.public_key()).unwrap(),
            recovery_wrap: wrap_gmk(&gmk1, &rb.ek_recovery, &gid_r, 1, 1, &rb.pk_recovery).unwrap(),
            key_commit: compute_key_commit(&gid_r, 1, 1, &gmk1),
            directory: encrypt_directory(
                &gmk1,
                &gid_r,
                1,
                1,
                1,
                &owner1.public_key(),
                &DirectorySnapshot {
                    pen_name: "Rot Pen".to_owned(),
                    pen_slug: "rotpen".to_owned(),
                    ..Default::default()
                },
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rb.sk_recovery,
                gid_r,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&owner1)
    .unwrap();
    let mut rot_state = AuthorityState::from_genesis(genesis_r).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let rot_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid_r,
        seq: 2,
        prev_hash: rot_state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rb.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: std::collections::BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&gid_r, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rb.ek_recovery, &gid_r, 2, 2, &rb.pk_recovery).unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &gid_r,
                2,
                2,
                2,
                &owner2.public_key(),
                &DirectorySnapshot {
                    pen_name: "Rot Pen".to_owned(),
                    pen_slug: "rotpen".to_owned(),
                    ..Default::default()
                },
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rb.sk_recovery,
                &gid_r,
                2,
                &owner2.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rb.sk_recovery,
                gid_r,
                2,
                1,
                1,
                *rot_state.head_hash().as_bytes(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rb.sk_recovery)
    .unwrap();
    rot_state.apply_entry(rot_entry, None).unwrap();

    let now = unix_now_secs();
    let (att2, binding2) =
        sign_rotate_owner_cutover_artifacts(&rb.sk_recovery, &owner2, &rot_state, "rotpen", now)
            .expect("rotate-owner cutover artifacts must sign and self-verify");
    assert_eq!(att2.owner_epoch, 2);
    assert_eq!(binding2.owner_epoch, 2);
    let att_rec = sign_rotate_recovery_freshness(&rb.sk_recovery, &rot_state, now)
        .expect("rotate-recovery freshness helper must verify");
    assert_eq!(att_rec.owner_epoch, 2);

    // Verify refresh_hostd_config_pen_slug_binding updates hostd.json cleanly for matching group_id
    // and never downgrades owner_epoch.
    let rot_cfg_path = work.path().join("rot-hostd.json");
    let binding1 = hogman_dag::sign_pen_slug_binding(&owner1, gid_r, 1, "rotpen").unwrap();
    std::fs::write(
        &rot_cfg_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "group_id": gid_r.to_hex(),
            "pen_slug_binding": binding1,
        }))
        .unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // CC-10: hostd.json with unsafe mode (0644) MUST fail closed before setting 0600!
        std::fs::set_permissions(&rot_cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            refresh_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, &binding2).is_err(),
            "0644 hostd.json must be rejected fail-closed"
        );
        std::fs::set_permissions(&rot_cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(
        refresh_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, &binding2).unwrap(),
        "newer epoch pen_slug_binding must update hostd.json"
    );
    let updated_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&rot_cfg_path).unwrap()).unwrap();
    assert_eq!(updated_json["pen_slug_binding"]["owner_epoch"], 2);
    assert!(
        !refresh_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, &binding1).unwrap(),
        "older epoch pen_slug_binding must NOT downgrade hostd.json"
    );

    // C5: strip_stale_hostd_config_pen_slug_binding strips stale epoch-1 binding when
    // owner_epoch advances without a current-epoch binding, while leaving current-epoch
    // or other-pen configs untouched.
    use crate::ops::strip_stale_hostd_config_pen_slug_binding;
    assert!(
        !strip_stale_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, 2).unwrap(),
        "current epoch-2 pen_slug_binding must NOT be stripped"
    );
    assert!(
        strip_stale_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, 3).unwrap(),
        "stale epoch-2 pen_slug_binding MUST be stripped when active_owner_epoch=3"
    );
    let stripped_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&rot_cfg_path).unwrap()).unwrap();
    assert!(
        stripped_json.get("pen_slug_binding").is_none(),
        "pen_slug_binding key must be removed cleanly from hostd.json"
    );
    assert!(
        !strip_stale_hostd_config_pen_slug_binding(&rot_cfg_path, &gid_r, 3).unwrap(),
        "second strip call when already absent returns Ok(false)"
    );
}

#[tokio::test]
async fn b3_b4_no_relay_laundering_strict_validation_and_set_relays_lifecycle() {
    use crate::ops::{collect_directory_relay_urls, set_pen_relays, sync_pen_once};
    use crate::cli::{Cli, run_cli};
    use crate::state::open_device_keychains;
    use clap::Parser;

    // 1. B4 (D-56): collect_directory_relay_urls strictly rejects >8, invalid URLs, and duplicates.
    let nine_relays: Vec<Url> = (1..=9)
        .map(|i| Url::parse(&format!("https://relay-{i}.hogman.example")).unwrap())
        .collect();
    let too_many_err = collect_directory_relay_urls(&nine_relays)
        .expect_err("more than 8 relay URLs must fail closed (zero silent truncation)");
    assert!(
        too_many_err.to_string().contains("maximum"),
        "{too_many_err}"
    );

    let invalid_http = vec![Url::parse("http://127.0.0.1:3340").unwrap()];
    assert!(
        collect_directory_relay_urls(&invalid_http).is_err(),
        "plaintext/IP relay URL must fail closed (zero silent drop)"
    );
    let invalid_ip_https = vec![Url::parse("https://127.0.0.1:3340").unwrap()];
    assert!(
        collect_directory_relay_urls(&invalid_ip_https).is_err(),
        "raw IP https relay URL must fail closed"
    );
    let invalid_query = vec![Url::parse("https://relay.hogman.example/?foo=bar").unwrap()];
    assert!(
        collect_directory_relay_urls(&invalid_query).is_err(),
        "relay URL with query string must fail closed"
    );
    let dup_case_slash = vec![
        Url::parse("https://relay-a.hogman.example/").unwrap(),
        Url::parse("https://RELAY-A.hogman.example").unwrap(),
    ];
    let dup_err = collect_directory_relay_urls(&dup_case_slash)
        .expect_err("case/trailing-slash duplicate relay URLs must fail closed");
    assert!(dup_err.to_string().contains("duplicate"), "{dup_err}");

    let eight_relays: Vec<Url> = (1..=8)
        .map(|i| Url::parse(&format!("https://relay-{i}.hogman.example/")).unwrap())
        .collect();
    let collected = collect_directory_relay_urls(&eight_relays).expect("8 valid relays pass");
    assert_eq!(collected.len(), 8);
    assert_eq!(collected[0], "https://relay-1.hogman.example");

    // 2. B3: Default `hogman init` (no --relay) against a registry advertising an unsigned relay
    //    followed by directory publishes (`add_share`, `publish_directory`, `kick_device`) MUST
    //    keep `DirectorySnapshot.allowed_relay_urls == []` and NEVER launder unsigned registry relays!
    let work = TempDirGuard::new("b3-b4-relays");
    let state_dir = work.path().join("state");
    let mock_reg =
        MockRegistry::start_with_relays(vec!["https://unsigned-registry-relay.example".to_owned()])
            .await;
    let reg_url = mock_reg.public_url().clone();

    let init_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "init",
        "--pen",
        "cleanfarm",
        "--handle",
        "alice",
        "--device-name",
        "alice-srv",
        "--registry",
        reg_url.as_str(),
        "--server",
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(init_cli)
        .await
        .expect("default init without --relay succeeds");

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let keychain = open_device_keychains(&state_dir).unwrap();
    let rec = store.find_by_slug("cleanfarm").unwrap().clone();
    assert!(
        rec.owner_signed_relay_urls.is_empty(),
        "default init without --relay must NOT populate owner_signed_relay_urls"
    );
    assert_eq!(
        rec.allowed_relay_urls,
        vec![Url::parse("https://unsigned-registry-relay.example").unwrap()],
        "unsigned registry relay stays active/advisory only"
    );
    assert!(
        rec.directory
            .as_ref()
            .unwrap()
            .allowed_relay_urls
            .is_empty(),
        "Genesis directory must NOT embed unsigned registry relays"
    );

    // Subsequent directory publish (`add_share`) MUST publish `allowed_relay_urls == []` (zero laundering!).
    add_share(
        &mut store,
        &keychain,
        "cleanfarm",
        "docs",
        &rec.device_pubkey.to_hex(),
        Some("Docs".to_owned()),
        None,
        false,
        true,
    )
    .await
    .expect("add_share succeeds");
    let rec_after_share = store.find_by_slug("cleanfarm").unwrap().clone();
    assert!(
        rec_after_share.owner_signed_relay_urls.is_empty(),
        "add_share must NOT launder unsigned registry relay into owner_signed_relay_urls"
    );
    assert!(
        rec_after_share
            .directory
            .as_ref()
            .unwrap()
            .allowed_relay_urls
            .is_empty(),
        "DirectorySnapshot published by add_share must have allowed_relay_urls == []"
    );

    // 3. `hogman pen set-relays` validates, signs, and publishes explicit HTTPS relays, and rejects >8 or invalid URLs!
    assert!(
        set_pen_relays(
            &mut store,
            &keychain,
            "cleanfarm",
            &nine_relays,
            false,
            true
        )
        .await
        .is_err(),
        "set_pen_relays with >8 relays must return explicit error"
    );
    assert!(
        set_pen_relays(
            &mut store,
            &keychain,
            "cleanfarm",
            &invalid_http,
            false,
            true
        )
        .await
        .is_err(),
        "set_pen_relays with invalid http relay must return explicit error"
    );

    let set_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "pen",
        "set-relays",
        "cleanfarm",
        "--relay",
        "https://relay-one.hogman.example/",
        "--relay",
        "https://relay-two.hogman.example",
    ])
    .unwrap();
    run_cli(set_cli)
        .await
        .expect("hogman pen set-relays succeeds");

    store.reload().unwrap();
    let rec_signed = store.find_by_slug("cleanfarm").unwrap().clone();
    assert_eq!(
        rec_signed.owner_signed_relay_urls,
        vec![
            Url::parse("https://relay-one.hogman.example").unwrap(),
            Url::parse("https://relay-two.hogman.example").unwrap(),
        ]
    );
    assert_eq!(
        rec_signed.directory.as_ref().unwrap().allowed_relay_urls,
        vec![
            "https://relay-one.hogman.example".to_owned(),
            "https://relay-two.hogman.example".to_owned(),
        ]
    );

    // `hogman pen relays` succeeds cleanly (human and JSON).
    let show_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "pen",
        "relays",
        "cleanfarm",
        "--json",
    ])
    .unwrap();
    run_cli(show_cli)
        .await
        .expect("hogman pen relays --json succeeds");

    // Syncing ignores the unsigned registry relay while owner-signed relays are set.
    let sync_signed = sync_pen_once(&mut store, &keychain, "cleanfarm", None, false, true)
        .await
        .expect("sync with owner-signed relays succeeds");
    assert_eq!(
        sync_signed.allowed_relay_urls,
        vec![
            "https://relay-one.hogman.example".to_owned(),
            "https://relay-two.hogman.example".to_owned(),
        ]
    );

    // `hogman pen set-relays --clear` clears owner_signed_relay_urls and publishes [].
    let clear_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "pen",
        "set-relays",
        "cleanfarm",
        "--clear",
    ])
    .unwrap();
    run_cli(clear_cli)
        .await
        .expect("hogman pen set-relays --clear succeeds");
    store.reload().unwrap();
    let rec_cleared = store.find_by_slug("cleanfarm").unwrap().clone();
    assert!(rec_cleared.owner_signed_relay_urls.is_empty());
    assert!(
        rec_cleared
            .directory
            .as_ref()
            .unwrap()
            .allowed_relay_urls
            .is_empty()
    );
}

#[tokio::test]
async fn server_approval_sync_auto_initializes_hostd_config_once_for_hosts_only() {
    use crate::cli::{Cli, run_cli};
    use crate::mock_registry::MockRegistry;
    use crate::ops::{
        load_or_init_master_seed, load_owner_secret_key, load_verified_pen_gmk,
        store_device_hybrid_kem, sync_pen_once,
    };
    use crate::registry_client::RegistryClient;
    use crate::state::open_device_keychains;
    use clap::Parser;
    use hogman_dag::{
        AddDeviceOp, CanonicalCbor, GrantId, HybridKemKeyPair, IssueCertGrantOp, LogOp,
        MemberProfile, PROTOCOL_VERSION, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry,
        derive_pen_transport_key, sign_acme_root_grant, sign_device_pop, wrap_gmk,
    };

    let registry = MockRegistry::start().await;
    let reg_url = registry.public_url().clone();

    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let work = std::env::temp_dir().join(format!("hm-auto-init-hostd-{}", hex::encode(rnd)));
    let owner_dir = work.join("owner");
    let server_dir = work.join("server");
    let client_dir = work.join("client");

    // 1. Owner initializes a pen.
    run_cli(
        Cli::try_parse_from([
            "hogman",
            "--state-dir",
            owner_dir.to_str().unwrap(),
            "--allow-insecure-http",
            "init",
            "--pen",
            "autohost",
            "--handle",
            "alice",
            "--device-name",
            "alice-dev",
            "--registry",
            reg_url.as_str(),
            "--no-service",
            "--no-browser-setup",
        ])
        .unwrap(),
    )
    .await
    .expect("owner init succeeds");

    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&owner_dir).unwrap();

    // 2. Enroll a SERVER (`is_host=true`) and a PERSONAL client device directly via Layer-0 `AddDevice`.
    let mut enroll_direct =
        async |dir: &std::path::Path, handle: &str, device_name: &str, is_host: bool| {
            std::fs::create_dir_all(dir).unwrap();
            let owner_rec = owner_store.find_by_slug("autohost").unwrap().clone();
            let sk_owner = load_owner_secret_key(&owner_kc, owner_rec.group_id).unwrap();
            let mut state = owner_store
                .load_pen_authority_log(&owner_rec.group_id)
                .unwrap()
                .unwrap();
            let gmk = load_verified_pen_gmk(&owner_kc, &state).unwrap();
            let kc = open_device_keychains(dir).unwrap();
            let seed = load_or_init_master_seed(&kc).unwrap();
            let sk_dev = derive_pen_transport_key(&seed, &owner_rec.group_id);
            let kem = HybridKemKeyPair::generate().unwrap();
            store_device_hybrid_kem(&kc, owner_rec.group_id, &kem).unwrap();
            let ek = kem.public_key().unwrap();
            let pop = sign_device_pop(&sk_dev, &owner_rec.group_id, &ek).unwrap();
            let wrap = wrap_gmk(
                &gmk,
                &ek,
                &owner_rec.group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &sk_dev.public_key(),
            )
            .unwrap();
            let reg_client = RegistryClient::new(reg_url.clone(), true).unwrap();
            let add = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: owner_rec.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(hogman_dag::WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk_dev.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek,
                    device_pop: pop,
                    is_host,
                    device_wrap: wrap,
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(add.clone(), None).unwrap();
            reg_client
                .append_entry(&sk_owner, &owner_rec.group_id, &add, None, &[])
                .await
                .unwrap();
            if is_host {
                let grant_id = GrantId::generate().unwrap();
                let expires_at_unix = crate::ops::unix_now_secs() + 90 * 86_400;
                let ns1_grant_sig = sign_acme_root_grant(
                    &sk_owner,
                    &owner_rec.group_id,
                    state.owner_epoch(),
                    &grant_id,
                    &sk_dev.public_key(),
                    expires_at_unix,
                );
                let grant = UnsignedLogEntry {
                    protocol_version: PROTOCOL_VERSION,
                    group_id: owner_rec.group_id,
                    seq: state.head_seq() + 1,
                    prev_hash: state.head_hash(),
                    owner_epoch: state.owner_epoch(),
                    recovery_epoch: state.recovery_epoch(),
                    author: sk_owner.public_key(),
                    co_signer: None,
                    sig_alg: SigAlg::Ed25519,
                    wrap_alg: None,
                    op: LogOp::IssueCertGrant(IssueCertGrantOp {
                        grant_id,
                        host_pubkey: sk_dev.public_key(),
                        expires_at_unix,
                        ns1_grant_sig,
                    }),
                }
                .sign(&sk_owner)
                .unwrap();
                state.apply_entry(grant.clone(), None).unwrap();
                reg_client
                    .append_entry(&sk_owner, &owner_rec.group_id, &grant, None, &[])
                    .await
                    .unwrap();
            }
            let mut dir_snap = owner_rec.directory.clone().unwrap();
            let member_id = if dir_snap.uses_phase_b_identity() {
                let norm = hogman_dag::normalize_member_handle(handle).ok();
                dir_snap
                    .members
                    .values()
                    .find_map(|p| {
                        (norm.is_some()
                            && hogman_dag::normalize_member_handle(&p.handle).ok() == norm)
                            .then_some(p.member_id)
                            .flatten()
                    })
                    .or_else(|| Some(crate::ops::generate_unique_member_id(&dir_snap).unwrap()))
            } else {
                None
            };
            dir_snap.members.insert(
                sk_dev.public_key(),
                MemberProfile {
                    handle: handle.to_owned(),
                    device_name: device_name.to_owned(),
                    member_id,
                },
            );
            let dir_seq = owner_rec.directory_seq + 1;
            let signed_dir = SignedDirectorySnapshot::sign(
                &sk_owner,
                owner_rec.group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                dir_seq,
                &gmk,
                &dir_snap,
            )
            .unwrap();
            reg_client
                .put_directory(
                    &owner_rec.group_id,
                    &sk_owner,
                    &signed_dir.to_canonical_cbor().unwrap(),
                )
                .await
                .unwrap();
            let mut st = ClientStore::open(dir.to_path_buf()).unwrap();
            let mut pin = crate::state::PenClientRecord::new_joined_pin(
                owner_rec.group_id,
                owner_rec.genesis_hash,
                sk_owner.public_key(),
                sk_dev.public_key(),
            );
            pin.registry_url = reg_url.clone();
            pin.pen_slug = "autohost".to_owned();
            pin.pen_apex = owner_rec.pen_apex.clone();
            pin.is_host = is_host;
            st.upsert_pen(pin).unwrap();
            // Update owner_store cache for subsequent enrollments.
            owner_store.save_pen_authority_log(&state).unwrap();
            owner_store
                .mutate_pen_atomic(&owner_rec.group_id, |r| {
                    r.record_verified_authority_head(&state);
                    r.directory = Some(dir_snap);
                    r.directory_seq = dir_seq;
                    Ok(())
                })
                .unwrap();
        };
    enroll_direct(&server_dir, "nas", "nas-srv", true).await;
    enroll_direct(&client_dir, "bob", "bob-dev", false).await;

    // 3. Personal client sync MUST NOT auto-create hostd.json or hostd.key.
    let mut cli_store = ClientStore::open(client_dir.clone()).unwrap();
    let cli_kc = open_device_keychains(&client_dir).unwrap();
    let cli_out = sync_pen_once(&mut cli_store, &cli_kc, "autohost", None, false, true)
        .await
        .expect("client sync succeeds");
    assert!(cli_out.gmk_unwrap_ok);
    assert!(!client_dir.join("hostd.json").exists());
    assert!(!client_dir.join("hostd.key").exists());

    // 4. Server sync after approval MUST NOT auto-create plaintext workstation hostd.json or
    //    hostd.key (unified daemon embeds hosting per-pen from memory without writing hostd.key).
    let mut srv_store = ClientStore::open(server_dir.clone()).unwrap();
    let srv_kc = open_device_keychains(&server_dir).unwrap();
    let srv_out = sync_pen_once(&mut srv_store, &srv_kc, "autohost", None, false, true)
        .await
        .expect("server sync succeeds");
    assert!(srv_out.gmk_unwrap_ok);
    assert!(!server_dir.join("hostd.json").exists());
    assert!(!server_dir.join("hostd.key").exists());
    assert!(
        srv_store.find_by_slug("autohost").unwrap().is_host,
        "server record must still reflect verified is_host=true"
    );
    assert!(
        srv_store
            .find_by_slug("autohost")
            .unwrap()
            .hostd_config_path
            .is_none()
    );

    // 5. Subsequent server sync also keeps workstation free of hostd.json/hostd.key.
    let _srv_out2 = sync_pen_once(&mut srv_store, &srv_kc, "autohost", None, false, true)
        .await
        .expect("second server sync succeeds");
    assert!(!server_dir.join("hostd.json").exists());
    assert!(!server_dir.join("hostd.key").exists());

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&work);
}

