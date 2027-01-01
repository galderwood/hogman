//! ACME `CertGrant` (`grant renew` and hidden `issue-grant`) CLI handlers.

use std::sync::Arc;

use anyhow::bail;
use hogman_dag::GroupId;

use crate::ops::{
    AUTO_SERVER_CERT_GRANT_TTL_DAYS, EXPIRING_GRANT_WARN_THRESHOLD_SECS,
    RENEW_GRANT_THRESHOLD_SECS, collect_expiring_cert_grants_within, issue_cert_grant,
    parse_pen_target, prepare_issue_grant_target, renew_due_cert_grants, resolve_pen,
    unix_now_secs,
};
use crate::state::{
    ClientStore, OwnerCustodyKind, OwnerKeyVault, OwnerKeyVaultStore, OwnerUnlockCache,
    PenLifecycleStatus, open_hot_keychain, open_owner_vault_with_cache,
};

use super::CliContext;
use super::args::GrantCommand;
use super::owner_unlock::{PasswordSource, reconcile_and_unlock_pen_record};
use super::style;
use super::terminal::sanitize_cli_display;

/// Executes `hogman grant <subcommand>`.
pub(super) async fn run_grant(ctx: &CliContext, action: GrantCommand) -> anyhow::Result<()> {
    match action {
        GrantCommand::Renew {
            pen,
            ttl_days,
            offline,
        } => run_grant_renew(ctx, pen, ttl_days, offline).await,
    }
}

/// Executes `hogman grant renew [--pen <pen>] [--ttl-days <1..=90>]`.
async fn run_grant_renew(
    ctx: &CliContext,
    pen: Option<String>,
    ttl_days: u64,
    offline: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let owner = open_owner_vault_with_cache(&ctx.state_dir, Arc::new(OwnerUnlockCache::new()))?;
    let now_unix = unix_now_secs();
    let pw_source = PasswordSource::from_cli(ctx.password_file.as_deref(), ctx.json);

    let target_selectors: Vec<String> = if let Some(explicit) = pen {
        let rec = resolve_pen(&store, &explicit)?;
        vec![rec.group_id.to_hex()]
    } else {
        let mut owned: Vec<(String, String)> = Vec::new();
        for rec in store.list_pens() {
            if !matches!(rec.status, PenLifecycleStatus::Active) {
                continue;
            }
            let effective_pk_owner = store
                .load_pen_authority_log_readonly(&rec.group_id)
                .ok()
                .flatten()
                .map_or(rec.pk_owner, |st| st.pk_owner());
            let is_owner = owner
                .inspect_owner_state(rec.group_id)
                .ok()
                .and_then(|info| info.matches_active_owner(&effective_pk_owner).ok())
                .unwrap_or(false);
            if is_owner {
                owned.push((rec.pen_slug.clone(), rec.group_id.to_hex()));
            }
        }
        owned.sort();
        if owned.is_empty() {
            bail!("no active pens owned by this device found; pass --pen <slug> to target a specific pen");
        }
        owned.into_iter().map(|(_, gid)| gid).collect()
    };

    let mut outcomes = Vec::with_capacity(target_selectors.len());
    for selector in target_selectors {
        if let Ok(rec) = resolve_pen(&store, &selector) {
            let gid = rec.group_id;
            reconcile_and_unlock_pen_record(&mut store, &owner, gid, true, &pw_source)?;
        }
        let out = renew_due_cert_grants(
            &mut store,
            &owner,
            &selector,
            ttl_days,
            offline,
            ctx.allow_insecure_http,
            now_unix,
        )
        .await?;
        outcomes.push(out);
    }

    if ctx.json {
        if outcomes.len() == 1 {
            println!("{}", serde_json::to_string_pretty(&outcomes[0])?);
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({ "pens": outcomes }))?
            );
        }
        return Ok(());
    }

    for out in &outcomes {
        let safe_slug = sanitize_cli_display(&out.pen_slug);
        if out.renewed.is_empty() {
            if let Some(rem) = out.earliest_remaining_secs {
                let days = (rem.max(0)) / 86_400;
                println!(
                    "All host CertGrants in pen '{safe_slug}' are up to date (earliest expiry in {days}d)."
                );
            } else {
                println!("No expiring host CertGrants found in pen '{safe_slug}'.");
            }
        } else {
            println!(
                "Renewed {} host CertGrant(s) in pen '{safe_slug}':",
                out.renewed.len()
            );
            for item in &out.renewed {
                let grant_short = style::short_hex_fingerprint(&item.new_grant_id.to_hex());
                let host_fp = style::short_hex_fingerprint(&item.host_pubkey.to_hex());
                let expires_str = style::format_unix_brief(item.expires_at_unix);
                println!(
                    "  - [{grant_short}] host [{host_fp}] ttl={}d expires {expires_str} (seq {})",
                    item.ttl_days, item.entry_seq
                );
            }
        }
    }
    Ok(())
}

/// Executes `hogman issue-grant --pen <pen> --server <handle|machine|64hex>`.
pub(super) async fn run_issue_grant(
    ctx: &CliContext,
    pen: String,
    server: String,
    ttl_days: u64,
    offline: bool,
) -> anyhow::Result<()> {
    let pen_target = parse_pen_target(&pen)?;
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let hot = open_hot_keychain(&ctx.state_dir)?;
    let owner = open_owner_vault_with_cache(&ctx.state_dir, Arc::new(OwnerUnlockCache::new()))?;
    let pw_source = PasswordSource::from_cli(ctx.password_file.as_deref(), ctx.json);
    if let Ok(rec) = resolve_pen(&store, &pen_target.pen_slug) {
        let gid = rec.group_id;
        reconcile_and_unlock_pen_record(&mut store, &owner, gid, true, &pw_source)?;
    }

    if !ctx.json {
        let preview = prepare_issue_grant_target(
            &mut store,
            &hot,
            &owner,
            &pen_target,
            &server,
            offline,
            ctx.allow_insecure_http,
        )
        .await?;
        let handle = preview.handle.as_deref().unwrap_or("<unknown>");
        let device_name = preview.device_name.as_deref().unwrap_or("<unknown>");
        println!(
            "Issuing ACME CertGrant for SERVER '{}' ({}, [{}])...",
            sanitize_cli_display(handle),
            sanitize_cli_display(device_name),
            preview.fingerprint,
        );
        println!(
            "  Scope: {}  (ttl {}d)",
            sanitize_cli_display(&preview.cert_scope_pattern),
            ttl_days,
        );
    }

    let out = issue_cert_grant(
        &mut store,
        &hot,
        &owner,
        &pen_target,
        &server,
        ttl_days,
        offline,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "grant_id": out.grant_id.to_hex(),
                "host_pubkey": out.host_pubkey.to_hex(),
                "signer_pubkey": out.signer_pubkey.to_hex(),
                "owner_epoch": out.owner_epoch,
                "expires_at_unix": out.expires_at_unix,
                "entry_seq": out.entry_seq,
                "registry_synced": out.registry_synced,
            }))?
        );
    } else if ctx.verbose {
        println!(
            "Issued ACME CertGrant {} for host {} in pen '{}' (seq={}, expires_at={}).",
            out.grant_id.to_hex(),
            out.host_pubkey.to_hex(),
            sanitize_cli_display(&out.pen_slug),
            out.entry_seq,
            out.expires_at_unix,
        );
    } else {
        let grant_short = style::short_hex_fingerprint(&out.grant_id.to_hex());
        let host_fp = style::short_hex_fingerprint(&out.host_pubkey.to_hex());
        let expires_str = style::format_unix_brief(out.expires_at_unix);
        println!(
            "Issued ACME CertGrant [{grant_short}] for host [{host_fp}] in pen '{}'.",
            sanitize_cli_display(&out.pen_slug),
        );
        println!("  Expires: {expires_str} (seq {})", out.entry_seq);
    }
    Ok(())
}

/// Best-effort opportunistic renewal of active HTTPS host `CertGrant`s expiring within
/// `<= 30 days` ([`RENEW_GRANT_THRESHOLD_SECS`]) during interactive Owner CLI commands (`T-55`).
///
/// Strictly enforces:
/// - Fast exit with ZERO network calls and ZERO vault reads when `offline`, pen is inactive,
///   local device is not the active owner, or no local active HTTPS host grant expires within 30d.
/// - Renews ONLY if the owner vault is [`OwnerCustodyKind::PlaintextFile`] OR
///   ([`OwnerCustodyKind::PasswordSealed`] AND already unlocked in `owner.cache()`).
/// - NEVER prompts for an owner password when sealed & locked (prints a 1-line stderr tip only
///   if any active HTTPS host grant expires within `<= 14d`).
/// - Writes all notices strictly to `stderr` so `--json` stdout stays pure.
/// - Non-fatal: logs warnings on registry/network errors and NEVER fails the parent command.
pub(crate) async fn maybe_renew_expiring_cert_grants_opportunistically(
    allow_insecure_http: bool,
    json: bool,
    store: &mut ClientStore,
    owner: &OwnerKeyVault,
    group_id: GroupId,
    offline: bool,
) -> usize {
    maybe_renew_expiring_cert_grants_opportunistically_at(
        allow_insecure_http,
        json,
        store,
        owner,
        group_id,
        offline,
        unix_now_secs(),
    )
    .await
}

pub(crate) async fn maybe_renew_expiring_cert_grants_opportunistically_at(
    allow_insecure_http: bool,
    json: bool,
    store: &mut ClientStore,
    owner: &OwnerKeyVault,
    group_id: GroupId,
    offline: bool,
    now_unix: i64,
) -> usize {
    if offline {
        return 0;
    }
    let Some(rec) = store.get_pen(&group_id).cloned() else {
        return 0;
    };
    if !matches!(rec.status, PenLifecycleStatus::Active)
        || rec.is_quarantined()
        || rec.is_pending_delete()
    {
        return 0;
    }
    let Ok(Some(auth_state)) = store.load_pen_authority_log_readonly(&group_id) else {
        return 0;
    };
    let Ok(info) = owner.inspect_owner_state(group_id) else {
        return 0;
    };
    if info.active_pk_owner != Some(auth_state.pk_owner()) {
        return 0;
    }

    let due = collect_expiring_cert_grants_within(
        &auth_state,
        &rec,
        Some(store.root_dir()),
        now_unix,
        RENEW_GRANT_THRESHOLD_SECS,
    );
    if due.is_empty() {
        return 0;
    }

    let can_sign = match info.custody {
        OwnerCustodyKind::PlaintextFile => true,
        OwnerCustodyKind::PasswordSealed => owner
            .cache()
            .is_some_and(|cache| cache.is_unlocked(group_id)),
        OwnerCustodyKind::Absent => false,
    };
    if !can_sign {
        if !json
            && info.custody == OwnerCustodyKind::PasswordSealed
            && due
                .iter()
                .any(|g| g.remaining_secs <= EXPIRING_GRANT_WARN_THRESHOLD_SECS)
        {
            let safe_slug = sanitize_cli_display(&rec.pen_slug);
            eprintln!(
                "Note: {} host CertGrant(s) in pen '{safe_slug}' expire within 14d; run 'hogman grant renew --pen {safe_slug}' to renew.",
                due.len()
            );
        }
        return 0;
    }

    match renew_due_cert_grants(
        store,
        owner,
        &group_id.to_hex(),
        AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
        false,
        allow_insecure_http,
        now_unix,
    )
    .await
    {
        Ok(out) => {
            if !out.renewed.is_empty() {
                let safe_slug = sanitize_cli_display(&out.pen_slug);
                eprintln!(
                    "Renewed {} expiring host CertGrant(s) in pen '{safe_slug}' ({}d).",
                    out.renewed.len(),
                    AUTO_SERVER_CERT_GRANT_TTL_DAYS,
                );
            }
            out.renewed.len()
        }
        Err(err) => {
            tracing::warn!(
                pen = %rec.pen_slug,
                %err,
                "opportunistic host CertGrant renewal failed; continuing parent command"
            );
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use hogman_dag::test_support::{DagFixture, TempStateDir};
    use hogman_dag::{
        CanonicalCbor, GrantId, HostShareEntry, HostShareKind, IssueCertGrantOp, LogOp,
        PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, derive_pen_transport_key, sign_acme_root_grant,
    };
    use hogman_test_support::pobox_door_mock::{MockState, spawn_mock_registry};
    use url::Url;

    use super::*;
    use crate::ops::{
        load_or_init_master_seed, store_device_hybrid_kem, store_owner_kem_keypair,
        store_owner_secret_key, store_pen_gmk,
    };
    use crate::state::{
        PenClientRecord, UnlockedOwnerKeys, open_hot_keychain, open_owner_vault,
        seal_active_hgo1_bundle,
    };

    struct GrantFixture {
        dir: TempStateDir,
        group_id: GroupId,
        host_pk: hogman_dag::Ed25519PublicKey,
        sk_owner: hogman_dag::Ed25519SecretKey,
        owner_kem: hogman_dag::HybridKemKeyPair,
        mock: Arc<Mutex<MockState>>,
        _server: tokio::task::JoinHandle<()>,
    }

    async fn setup_grant_fixture(expires_in_days: i64, now_unix: i64) -> GrantFixture {
        let dir = TempStateDir::new("opp-grant-renew");
        let mut store = ClientStore::open(dir.path().to_path_buf()).unwrap();
        let hot = open_hot_keychain(dir.path()).unwrap();
        let owner = open_owner_vault(dir.path()).unwrap();
        let master_seed = load_or_init_master_seed(&hot).unwrap();

        let mut dag = DagFixture::new_pen_with_builder(
            "farm",
            true,
            true,
            |gid| derive_pen_transport_key(&master_seed, gid),
            |_, _, _, _| {},
        );
        let host_pk = dag.initial_device_pk;
        let grant_id = GrantId::generate().unwrap();
        let expires_at_unix = now_unix + expires_in_days * 86_400;
        let ns1_grant_sig = sign_acme_root_grant(
            &dag.owner_sk,
            &dag.group_id,
            dag.state.owner_epoch(),
            &grant_id,
            &host_pk,
            expires_at_unix,
        );
        let grant_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: dag.group_id,
            seq: dag.state.head_seq() + 1,
            prev_hash: dag.state.head_hash(),
            owner_epoch: dag.state.owner_epoch(),
            recovery_epoch: dag.state.recovery_epoch(),
            author: dag.owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_pk,
                expires_at_unix,
                ns1_grant_sig,
            }),
        }
        .sign(&dag.owner_sk)
        .unwrap();
        dag.state.apply_entry(grant_entry.clone(), None).unwrap();

        let signed_dir = dag.signed_directory();
        let mock = Arc::new(Mutex::new(MockState {
            entries: vec![
                (1, dag.genesis_entry().clone()),
                (grant_entry.body.seq, grant_entry),
            ],
            directory_cbor: Some(signed_dir.to_canonical_cbor().unwrap()),
            ..Default::default()
        }));
        let (registry_url, server) = spawn_mock_registry(Arc::clone(&mock)).await;

        let mut rec = PenClientRecord::new_active(
            dag.group_id,
            dag.genesis_hash(),
            "farm".to_owned(),
            "p.hogpen.example".to_owned(),
            host_pk,
            dag.owner_pk,
            dag.rec_bundle.pk_recovery,
            1,
            1,
            1,
            dag.state.head_seq(),
            dag.state.head_hash(),
            registry_url,
            vec![Url::parse("https://relay.example").unwrap()],
            Some(dag.directory.clone()),
        );
        rec.record_verified_authority_head(&dag.state);
        rec.cached_host_shares.insert(
            host_pk,
            vec![HostShareEntry {
                slug: "docs".to_owned(),
                kind: HostShareKind::Web,
                display_name: Some("Docs".to_owned()),
                stream_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            }],
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&dag.state).unwrap();
        let owner_kem = dag.owner_kem.expect("owner kem");
        store_owner_secret_key(&owner, dag.group_id, &dag.owner_sk).unwrap();
        store_owner_kem_keypair(&owner, dag.group_id, &owner_kem).unwrap();
        store_pen_gmk(&hot, dag.group_id, &dag.gmk).unwrap();
        store_device_hybrid_kem(&hot, dag.group_id, &dag.initial_device_kem).unwrap();

        GrantFixture {
            dir,
            group_id: dag.group_id,
            host_pk,
            sk_owner: dag.owner_sk,
            owner_kem,
            mock,
            _server: server,
        }
    }

    #[tokio::test]
    async fn opportunistic_renewal_renews_unsealed_and_already_unlocked_hgo1_and_skips_when_not_due_or_locked()
    {
        let now_unix: i64 = 1_770_000_000;

        // 1. Unsealed owner with grant expiring in 20 days (<= 30d): renews opportunistically!
        {
            let fx = setup_grant_fixture(20, now_unix).await;
            let mut store = ClientStore::open(fx.dir.path().to_path_buf()).unwrap();
            let owner = open_owner_vault_with_cache(fx.dir.path(), Arc::new(OwnerUnlockCache::new()))
                .unwrap();
            let renewed = maybe_renew_expiring_cert_grants_opportunistically_at(
                true,
                false,
                &mut store,
                &owner,
                fx.group_id,
                false,
                now_unix,
            )
            .await;
            assert_eq!(renewed, 1, "unsealed owner must renew <= 30d grant");
            let state = store
                .load_pen_authority_log_readonly(&fx.group_id)
                .unwrap()
                .unwrap();
            let best_exp = state
                .effective_active_grants()
                .filter(|(_, g)| g.host_pubkey == fx.host_pk)
                .map(|(_, g)| g.expires_at_unix)
                .max()
                .unwrap();
            assert_eq!(
                best_exp,
                now_unix + AUTO_SERVER_CERT_GRANT_TTL_DAYS * 86_400
            );
            assert!(fx.mock.lock().unwrap().event_log.contains(&"append_entry"));
        }

        // 2. Grant with > 30d remaining (45 days): ZERO network calls!
        {
            let fx = setup_grant_fixture(45, now_unix).await;
            let mut store = ClientStore::open(fx.dir.path().to_path_buf()).unwrap();
            let owner = open_owner_vault_with_cache(fx.dir.path(), Arc::new(OwnerUnlockCache::new()))
                .unwrap();
            let renewed = maybe_renew_expiring_cert_grants_opportunistically_at(
                true,
                false,
                &mut store,
                &owner,
                fx.group_id,
                false,
                now_unix,
            )
            .await;
            assert_eq!(renewed, 0);
            let mock = fx.mock.lock().unwrap();
            assert_eq!(
                mock.probe_calls, 0,
                "grants with > 30d remaining must make zero network calls"
            );
            assert!(mock.event_log.is_empty());
        }

        // 3. Password-sealed HGO1 vault:
        //    (a) Locked -> NEVER prompts, ZERO network calls, NEVER fails!
        //    (b) Already unlocked in session cache -> renews opportunistically!
        {
            let fx = setup_grant_fixture(10, now_unix).await;
            let mut store = ClientStore::open(fx.dir.path().to_path_buf()).unwrap();
            let cache = Arc::new(OwnerUnlockCache::new());
            let owner = open_owner_vault_with_cache(fx.dir.path(), Arc::clone(&cache)).unwrap();
            let pw = zeroize::Zeroizing::new("test-owner-vault-pw".to_owned());
            let sealed = seal_active_hgo1_bundle(
                fx.group_id,
                &fx.sk_owner,
                Some(&fx.owner_kem),
                &pw,
            )
            .unwrap();
            owner
                .write_sealed_active_owner_vault(fx.group_id, &sealed)
                .unwrap();
            owner
                .wipe_legacy_plaintext_active_owner_files(fx.group_id)
                .unwrap();
            store
                .mutate_pen_atomic(&fx.group_id, |rec| {
                    rec.owner_vault_sealed = true;
                    Ok(())
                })
                .unwrap();

            // (a) Locked vault: skips silently with zero network calls and no error.
            let renewed_locked = maybe_renew_expiring_cert_grants_opportunistically_at(
                true,
                false,
                &mut store,
                &owner,
                fx.group_id,
                false,
                now_unix,
            )
            .await;
            assert_eq!(renewed_locked, 0);
            assert_eq!(
                fx.mock.lock().unwrap().probe_calls,
                0,
                "locked HGO1 vault must make zero network calls and never prompt"
            );

            // (b) Already unlocked in cache: renews opportunistically!
            cache.insert_unlocked(
                fx.group_id,
                UnlockedOwnerKeys {
                    sk_owner: fx.sk_owner.clone(),
                    owner_kem: Some(fx.owner_kem.clone()),
                },
            );
            let renewed_unlocked = maybe_renew_expiring_cert_grants_opportunistically_at(
                true,
                false,
                &mut store,
                &owner,
                fx.group_id,
                false,
                now_unix,
            )
            .await;
            assert_eq!(
                renewed_unlocked, 1,
                "already-unlocked HGO1 vault must renew <= 30d grant"
            );
            assert!(fx.mock.lock().unwrap().event_log.contains(&"append_entry"));
        }
    }
}
