//! Unified fail-closed share routing (`resolve_effective_pen_shares`), anti-hijack host pinning
//! (`#4395`), unified TCP/UDP listener discovery (`resolve_effective_connect_services`), and
//! TOFU stream/listener host pinning (`#6354`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::bail;
use tracing::{info, warn};

use hogman_dag::{
    AuthorityState, Ed25519PublicKey, Gmk, GroupId, HostShareKind, SignedHostShares, StreamProto,
    verify_and_decrypt_host_shares,
};
use hogman_net::stream::validate_stream_service_slug;

pub use hogman_client_core::share_query::{
    ResolvedConnectService, ResolvedShareRoute, ResolvedStreamService, ShareSlugConflict,
    active_cert_grant_expiry_for_scope, detect_share_slug_conflicts, host_add_seq,
    resolve_effective_connect_services, resolve_effective_pen_shares,
    resolve_effective_stream_services,
};
use hogman_client_core::share_query::format_host_label_for_tofu;

use crate::state::{ClientStore, PenClientRecord, canonical_share_scope_key};

use super::{resolve_pen, unix_now_secs};

/// Result of TOFU-enforced [`resolve_connect_target_with_tofu`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConnectTarget {
    pub service: ResolvedConnectService,
    /// Plain-English notice printed to stderr on first-connect TOFU pinning.
    pub newly_pinned_notice: Option<String>,
    /// Warning printed to stderr when `--peer` explicitly overrides a different existing pin.
    pub override_warning: Option<String>,
}

/// Returns `true` iff `host_pk` currently advertises or hosts `>= 1` HTTPS (`Web` or `Folder`)
/// share that requires a Layer-0 ACME `CertGrant` (`v0.2.15` §3.3 / `RT-6`).
///
/// Used to gate background `CertGrant` auto-renewal, `hogman grant renew`, and `status`/`doctor`
/// expiry alerts so idle desktop member hosts produce zero renewal churn and zero false warnings.
pub fn host_has_active_https_shares(
    rec: &PenClientRecord,
    state_dir: Option<&Path>,
    host_pk: &Ed25519PublicKey,
) -> bool {
    // 1. Verified decrypted SignedHostShares for `host_pk` contains >= 1 Web or Folder entry.
    if rec.cached_host_shares.get(host_pk).is_some_and(|entries| {
        entries
            .iter()
            .any(|e| e.kind.requires_cert_grant() && e.validate().is_ok())
    }) {
        return true;
    }
    // 2. Owner DirectorySnapshot.shares binds a share to `host_pk` (unless host metadata
    //    explicitly classifies it as non-HTTPS).
    if let Some(ref dir) = rec.directory {
        for def in dir.shares.values() {
            if def.host_pubkey != *host_pk {
                continue;
            }
            let explicitly_non_https = rec
                .cached_host_shares
                .get(host_pk)
                .and_then(|entries| entries.iter().find(|e| e.slug == def.share_slug))
                .is_some_and(|e| !e.kind.requires_cert_grant());
            if !explicitly_non_https {
                return true;
            }
        }
    }
    // 3. For this local device itself, also inspect local `shares.json` so a freshly added
    //    local HTTPS share triggers renewal even before registry round-trip completes.
    if *host_pk == rec.device_pubkey
        && let Some(sd) = state_dir
    {
        let shares_path = super::default_shares_file_path(sd, &rec.group_id);
        if let Ok(Some(file)) = super::load_local_shares_file_optional(&shares_path)
            && file.shares.iter().any(|s| {
                matches!(
                    s.kind,
                    super::LocalShareKind::Web | super::LocalShareKind::Folder
                )
            })
        {
            return true;
        }
    }
    false
}

/// Verifies, decrypts, rollback-pins, and merges fetched [`SignedHostShares`] into
/// `updated_rec`, prunes revoked/inactive entries & `auto_renew_grants`, and updates
/// `pinned_share_hosts` without ever transferring an existing pin on host drop (`#4395`).
pub fn apply_fetched_host_shares_and_pins(
    state: &AuthorityState,
    prev_owner_epoch: u64,
    prev_gmk_epoch: u64,
    updated_rec: &mut PenClientRecord,
    gmk: &Gmk,
    fetched_host_shares: Vec<SignedHostShares>,
    now_unix: i64,
) -> anyhow::Result<()> {
    let cur_owner_epoch = state.owner_epoch();
    let cur_gmk_epoch = state.gmk_epoch();

    if cur_owner_epoch > prev_owner_epoch {
        updated_rec.auto_renew_grants.clear();
        updated_rec.reset_host_shares_for_new_epoch();
    } else if cur_gmk_epoch > prev_gmk_epoch {
        updated_rec.reset_host_shares_for_new_epoch();
    }

    // Prune pins & cached shares for hosts no longer active in verified Layer-0.
    updated_rec
        .host_shares_pins
        .retain(|pk, _| state.is_host_active(pk));
    updated_rec
        .cached_host_shares
        .retain(|pk, _| state.is_host_active(pk));

    let group_id = state.group_id();
    for signed in fetched_host_shares {
        if signed.group_id != group_id {
            continue;
        }
        if !state.is_host_active(&signed.host_pubkey) {
            continue;
        }
        if signed.gmk_epoch != cur_gmk_epoch {
            continue;
        }
        if let Some(&(pinned_ep, pinned_seq)) =
            updated_rec.host_shares_pins.get(&signed.host_pubkey)
            && pinned_ep == cur_gmk_epoch
            && signed.shares_seq < pinned_seq
        {
            bail!(
                "host_shares rollback detected for host {}: registry returned shares_seq {} < pinned {} in gmk_epoch {}",
                signed.host_pubkey.to_hex(),
                signed.shares_seq,
                pinned_seq,
                cur_gmk_epoch
            );
        }
        let payload =
            match verify_and_decrypt_host_shares(gmk, &group_id, &signed.host_pubkey, &signed) {
                Ok(p) => p,
                Err(err) => {
                    warn!(
                        group_id = %group_id.to_hex(),
                        host_pubkey = %signed.host_pubkey.to_hex(),
                        %err,
                        "ignoring SignedHostShares blob that failed GMK decryption or validation"
                    );
                    continue;
                }
            };
        if payload.gmk_epoch != cur_gmk_epoch || payload.shares_seq != signed.shares_seq {
            continue;
        }
        updated_rec
            .host_shares_pins
            .insert(signed.host_pubkey, (cur_gmk_epoch, payload.shares_seq));
        updated_rec
            .cached_host_shares
            .insert(signed.host_pubkey, payload.shares);
    }

    // Prune local auto-renew records if grant was revoked, host demoted, or pen frozen.
    updated_rec.prune_auto_renew_against_state(state);

    // Update anti-hijack share & stream/listener pins (#4395, I-155, #6354):
    // Step A: Move pins pointing to revoked/inactive hosts into `orphaned_*_slugs` (keeping
    //         pins for still-active hosts, including across GMK rotations).
    // Step B: Owner-signed DirectorySnapshot.shares entries take precedence: active-host bindings
    //         update `pinned_share_hosts` and clear `orphaned_share_slugs`.
    updated_rec.reconcile_share_pins_with_state(state);
    updated_rec.reconcile_stream_pins_with_state(state);

    // Step C: For truly unpinned and non-orphaned HTTPS shares discovered from SignedHostShares:
    // - If exactly ONE authorized active host advertises the slug, TOFU-pin it and display the
    //   hosting `@handle/device [XXXX-XXXX]`.
    // - If TWO OR MORE active eligible hosts advertise the same unpinned slug, FAIL CLOSED
    //   (`#6389` #2) — do NOT auto-pin lowest `host_add_seq`; require `hogman share assign`!
    // - NEVER transfer an existing pin on host drop/grant expiry, NEVER TOFU-pin an orphaned
    //   slug, and NEVER pin `HostShareKind::Stream` entries here!
    let mut unpinned_advertisers: BTreeMap<String, BTreeSet<Ed25519PublicKey>> = BTreeMap::new();
    for (&host_pk, entries) in &updated_rec.cached_host_shares {
        if !state.is_host_active(&host_pk) {
            continue;
        }
        for entry in entries {
            if !matches!(entry.kind, HostShareKind::Web | HostShareKind::Folder)
                || entry.validate().is_err()
            {
                continue;
            }
            let scope_key = canonical_share_scope_key(&entry.slug);
            if updated_rec.pinned_share_hosts.contains_key(&scope_key)
                || updated_rec.orphaned_share_slugs.contains(&scope_key)
            {
                continue;
            }
            if active_cert_grant_expiry_for_scope(state, &host_pk, now_unix).is_none() {
                continue;
            }
            unpinned_advertisers
                .entry(scope_key)
                .or_default()
                .insert(host_pk);
        }
    }
    for (scope_key, hosts) in unpinned_advertisers {
        if hosts.len() == 1
            && let Some(&winner) = hosts.iter().next()
        {
            let host_label = format_host_label_for_tofu(updated_rec, &winner);
            info!(
                pen = %updated_rec.pen_slug,
                share_slug = %scope_key,
                host = %host_label,
                "Pinned share '{}' -> {} (first TOFU discovery)",
                scope_key,
                host_label
            );
            updated_rec.pinned_share_hosts.insert(scope_key, winner);
        } else if hosts.len() >= 2 {
            let candidates: Vec<String> = hosts
                .iter()
                .map(|pk| format_host_label_for_tofu(updated_rec, pk))
                .collect();
            warn!(
                pen = %updated_rec.pen_slug,
                share_slug = %scope_key,
                competing_hosts = %candidates.join(", "),
                "refusing automatic TOFU pin for share '{}' advertised by multiple hosts ({}); pen owner must resolve with `hogman share assign {} --device <host> --pen {}`",
                scope_key,
                candidates.join(", "),
                scope_key,
                updated_rec.pen_slug
            );
        }
    }

    Ok(())
}

/// Explicitly confirms/transfers an anti-hijack share host pin (`#4395`).
pub fn update_share_host_pin(
    store: &mut ClientStore,
    group_id: &GroupId,
    scope_key: &str,
    new_host_pubkey: Ed25519PublicKey,
) -> anyhow::Result<()> {
    new_host_pubkey.validate()?;
    store.mutate_pen_atomic(group_id, |rec| {
        rec.pinned_share_hosts
            .insert(scope_key.to_owned(), new_host_pubkey);
        rec.orphaned_share_slugs.remove(scope_key);
        Ok(())
    })?;
    Ok(())
}

/// Explicitly confirms/transfers an anti-hijack listener host pin (`#6354`) after verifying
/// `state.is_host_active(&new_host_pubkey)`. Returns the previous pinned host pubkey, if any.
pub fn update_stream_host_pin(
    store: &mut ClientStore,
    state: &AuthorityState,
    group_id: &GroupId,
    service_name: &str,
    new_host_pubkey: Ed25519PublicKey,
) -> anyhow::Result<Option<Ed25519PublicKey>> {
    let norm = validate_stream_service_slug(service_name)
        .map_err(|e| anyhow::anyhow!("invalid listener name '{service_name}': {e}"))?;
    new_host_pubkey.validate()?;
    if state.is_frozen() || state.is_pending_delete() {
        bail!("cannot trust listener host while pen is frozen or pending deletion");
    }
    if !state.is_host_active(&new_host_pubkey) {
        bail!(
            "peer {} is not an active host (`is_host=true`) in verified Layer-0 state",
            new_host_pubkey.to_hex()
        );
    }
    let mut previous = None;
    store.mutate_pen_atomic(group_id, |rec| {
        previous = rec.pinned_stream_hosts.insert(norm.clone(), new_host_pubkey);
        rec.orphaned_stream_slugs.remove(&norm);
        Ok(())
    })?;
    Ok(previous)
}

/// Resolves a `hogman connect` target with TOFU host pinning (`#6354`):
///
/// - When `explicit_peer` is `Some(pk)`: connects strictly to `pk` (verifying `is_host_active`)
///   WITHOUT mutating `pinned_stream_hosts`; returns `override_warning` if `pk` differs from an
///   existing pin. If `pk` is not currently advertising `service_name` (e.g. unadvertised `--temp`
///   listener), synthesizes a direct-only TCP `ALPN_STREAM` descriptor for `pk`.
/// - When `explicit_peer` is `None`:
///   - Filters advertised services for `service_name` strictly to non-self active hosts.
///   - Refuses orphaned slugs (`orphaned_stream_slugs`) fail-closed directing to `hogman connect trust`.
///   - If already pinned in `pinned_stream_hosts`:
///     - Connects directly if the pinned host advertises `service_name` (logging a warning if any
///       other host shadows the name).
///     - Refuses fail-closed with an explicit `HOST CHANGED` hijack warning if a different host
///       advertises `service_name`, or fails closed if the pinned host is offline/not advertising.
///   - If unpinned and non-orphaned:
///     - `0` candidates -> fails closed (hinting `--peer` for unadvertised `--temp` listeners).
///     - `>= 2` candidates -> fails closed listing every candidate and `hogman connect trust`.
///     - `1` candidate -> atomically pins `pinned_stream_hosts[service_name] = host_pk` when
///       `store` is provided and returns `newly_pinned_notice`.
pub fn resolve_connect_target_with_tofu(
    store: Option<&mut ClientStore>,
    state: &AuthorityState,
    rec: &PenClientRecord,
    service_name: &str,
    explicit_peer: Option<Ed25519PublicKey>,
) -> anyhow::Result<ResolvedConnectTarget> {
    let norm = validate_stream_service_slug(service_name)
        .map_err(|e| anyhow::anyhow!("invalid listener name '{service_name}': {e}"))?;
    let all_services = resolve_effective_connect_services(state, rec);

    if let Some(peer_pk) = explicit_peer {
        if !state.is_host_active(&peer_pk) {
            bail!(
                "peer {} is not an active host in pen '{}'",
                peer_pk.to_hex(),
                rec.pen_slug
            );
        }
        let override_warning = rec
            .pinned_stream_hosts
            .get(&norm)
            .filter(|&&pinned| pinned != peer_pk)
            .map(|pinned| {
                format!(
                    "Warning: overriding pinned host {} for '{}' with explicit --peer {} (saved pin unchanged)",
                    format_host_label_for_tofu(rec, pinned),
                    norm,
                    format_host_label_for_tofu(rec, &peer_pk)
                )
            });
        let service = if let Some(found) = all_services
            .into_iter()
            .find(|s| s.slug == norm && s.host_peer_id == peer_pk)
        {
            found
        } else {
            let profile = rec.directory.as_ref().and_then(|d| d.members.get(&peer_pk));
            ResolvedConnectService {
                slug: norm.clone(),
                host_peer_id: peer_pk,
                host_handle: profile.map(|p| p.handle.clone()),
                host_device_name: profile.map(|p| p.device_name.clone()),
                proto: StreamProto::Tcp,
                default_port: None,
                http_identity: false,
                direct_only: true,
                local_owned: peer_pk == rec.device_pubkey,
            }
        };
        return Ok(ResolvedConnectTarget {
            service,
            newly_pinned_notice: None,
            override_warning,
        });
    }

    let candidates: Vec<ResolvedConnectService> = all_services
        .into_iter()
        .filter(|s| s.slug == norm && !s.local_owned)
        .collect();

    if rec.orphaned_stream_slugs.contains(&norm) {
        let mut msg = format!(
            "previous pinned host for listener '{norm}' in pen '{}' is no longer active (orphaned).\n\
             Refusing to connect automatically to prevent hijacking.",
            rec.pen_slug
        );
        if !candidates.is_empty() {
            msg.push_str("\nAdvertising now:");
            for c in &candidates {
                msg.push_str(&format!(
                    "\n  - {} (peer_id={})",
                    format_host_label_for_tofu(rec, &c.host_peer_id),
                    c.host_peer_id.to_hex()
                ));
            }
            msg.push_str(&format!(
                "\nIf this host change is intentional, verify the host and run:\n  hogman connect trust {norm} --peer {} --pen {}",
                candidates[0].host_peer_id.to_hex(),
                rec.pen_slug
            ));
        } else {
            msg.push_str(&format!(
                "\nOnce a new host advertises '{norm}', verify it and run:\n  hogman connect trust {norm} --peer <64-hex-peer> --pen {}",
                rec.pen_slug
            ));
        }
        bail!("{msg}");
    }

    if let Some(&pinned_pk) = rec.pinned_stream_hosts.get(&norm) {
        if !state.is_host_active(&pinned_pk) {
            bail!(
                "pinned host {} for listener '{norm}' in pen '{}' is no longer active; verify a replacement host and run:\n  hogman connect trust {norm} --peer <64-hex-peer> --pen {}",
                format_host_label_for_tofu(rec, &pinned_pk),
                rec.pen_slug,
                rec.pen_slug
            );
        }
        if let Some(pinned_svc) = candidates
            .iter()
            .find(|c| c.host_peer_id == pinned_pk)
            .cloned()
        {
            for other in candidates.iter().filter(|c| c.host_peer_id != pinned_pk) {
                warn!(
                    pen = %rec.pen_slug,
                    service = %norm,
                    pinned_host = %format_host_label_for_tofu(rec, &pinned_pk),
                    shadowing_host = %format_host_label_for_tofu(rec, &other.host_peer_id),
                    "ignoring non-pinned host shadowing pinned listener"
                );
            }
            return Ok(ResolvedConnectTarget {
                service: pinned_svc,
                newly_pinned_notice: None,
                override_warning: None,
            });
        }

        if let Some(first_other) = candidates.first() {
            let mut advertising = String::new();
            for c in &candidates {
                if !advertising.is_empty() {
                    advertising.push_str(", ");
                }
                advertising.push_str(&format!(
                    "{} (peer_id={})",
                    format_host_label_for_tofu(rec, &c.host_peer_id),
                    c.host_peer_id.to_hex()
                ));
            }
            bail!(
                "HOST CHANGED for listener '{norm}' in pen '{}'!\n  Pinned host:     {} (peer_id={})\n  Advertising now: {advertising}\nRefusing to connect automatically to prevent hijacking.\nIf this host change is intentional, verify the host and run:\n  hogman connect trust {norm} --peer {} --pen {}",
                rec.pen_slug,
                format_host_label_for_tofu(rec, &pinned_pk),
                pinned_pk.to_hex(),
                first_other.host_peer_id.to_hex(),
                rec.pen_slug
            );
        }
        bail!(
            "pinned host {} is not currently advertising listener '{norm}' in pen '{}' (pass --peer to connect to an unadvertised --temp listener)",
            format_host_label_for_tofu(rec, &pinned_pk),
            rec.pen_slug
        );
    }

    match candidates.len() {
        0 => bail!(
            "no remote host is currently advertising listener '{norm}' in pen '{}' (pass --peer <@handle/device|64-hex> for unadvertised --temp listeners)",
            rec.pen_slug
        ),
        1 => {
            let svc = candidates.into_iter().next().expect("checked len == 1");
            if let Some(store) = store {
                store.mutate_pen_atomic(&rec.group_id, |pen_rec| {
                    pen_rec.pinned_stream_hosts.insert(norm.clone(), svc.host_peer_id);
                    pen_rec.orphaned_stream_slugs.remove(&norm);
                    Ok(())
                })?;
            }
            let host_label = format_host_label_for_tofu(rec, &svc.host_peer_id);
            Ok(ResolvedConnectTarget {
                service: svc,
                newly_pinned_notice: Some(format!("Pinned '{norm}' -> {host_label} (first connect)")),
                override_warning: None,
            })
        }
        _ => {
            let mut msg = format!(
                "multiple hosts advertise listener '{norm}' in pen '{}':",
                rec.pen_slug
            );
            for c in &candidates {
                msg.push_str(&format!(
                    "\n  - {} peer_id={}",
                    format_host_label_for_tofu(rec, &c.host_peer_id),
                    c.host_peer_id.to_hex()
                ));
            }
            msg.push_str(&format!(
                "\nPin the intended host with:\n  hogman connect trust {norm} --peer <64-hex> --pen {}",
                rec.pen_slug
            ));
            bail!("{msg}");
        }
    }
}

/// Lists all effective routable HTTPS shares in `pen_or_target`, applying
/// [`resolve_effective_pen_shares`] against verified Layer-0 state.
pub fn list_effective_shares(
    store: &mut ClientStore,
    pen_or_target: &str,
) -> anyhow::Result<Vec<ResolvedShareRoute>> {
    let rec = resolve_pen(store, pen_or_target)?.clone();
    let Some(state) = store.load_pen_authority_log(&rec.group_id)? else {
        return Ok(Vec::new());
    };
    let now_unix = unix_now_secs();
    Ok(resolve_effective_pen_shares(&state, &rec, now_unix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::names::ShareLabel;
    use hogman_dag::{
        AddDeviceOp, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, GrantId, HostShareEntry, HostSharesPayload, HybridKemKeyPair, IssueCertGrantOp,
        LogOp, RevokeDeviceOp, ShareDefinition, SigAlg, UnsignedLogEntry, WrapAlg,
        compute_key_commit, encrypt_and_sign_host_shares, encrypt_directory, sign_acme_root_grant,
        sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
    };
    use url::Url;

    struct ShareResolveFixture {
        group_id: GroupId,
        sk_owner: Ed25519SecretKey,
        pk_recovery: Ed25519PublicKey,
        ek_recovery: hogman_dag::HybridKemPublicKey,
        host_a_sk: Ed25519SecretKey,
        host_b_sk: Ed25519SecretKey,
        host_c_sk: Ed25519SecretKey,
        gmk: Gmk,
        state: AuthorityState,
        rec: PenClientRecord,
        now: i64,
    }

    impl ShareResolveFixture {
        fn setup() -> Self {
            let now = unix_now_secs();
            let sk_owner = Ed25519SecretKey::generate().unwrap();
            let (group_id, rb) = GeneratedRecoveryBundle::generate_for_genesis(
                &sk_owner.public_key(),
                WrapAlg::X25519MlKem768,
            )
            .unwrap();
            let host_a_sk = Ed25519SecretKey::generate().unwrap();
            let host_a_kem = HybridKemKeyPair::generate().unwrap();
            let host_a_ek = host_a_kem.public_key().unwrap();
            let gmk = Gmk::generate().unwrap();
            let dir = DirectorySnapshot {
                pen_name: "Test Pen".to_owned(),
                pen_slug: "testpen".to_owned(),
                ..Default::default()
            };
            let genesis = UnsignedLogEntry {
                protocol_version: hogman_dag::PROTOCOL_VERSION,
                group_id,
                seq: 1,
                prev_hash: EntryHash::ZERO,
                owner_epoch: 1,
                recovery_epoch: 1,
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::Genesis(Box::new(GenesisOp {
                    pk_owner: sk_owner.public_key(),
                    owner_key_alg: SigAlg::Ed25519,
                    pk_recovery: rb.pk_recovery,
                    recovery_key_alg: SigAlg::Ed25519,
                    ek_recovery: rb.ek_recovery.clone(),
                    enc_dk_recovery: rb.enc_dk_recovery,
                    initial_device_pubkey: host_a_sk.public_key(),
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: host_a_ek.clone(),
                    initial_device_pop: sign_device_pop(&host_a_sk, &group_id, &host_a_ek).unwrap(),
                    initial_device_is_host: true,
                    initial_device_wrap: wrap_gmk(
                        &gmk,
                        &host_a_ek,
                        &group_id,
                        1,
                        1,
                        &host_a_sk.public_key(),
                    )
                    .unwrap(),
                    recovery_wrap: wrap_gmk(
                        &gmk,
                        &rb.ek_recovery,
                        &group_id,
                        1,
                        1,
                        &rb.pk_recovery,
                    )
                    .unwrap(),
                    key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                    directory: encrypt_directory(
                        &gmk,
                        &group_id,
                        1,
                        1,
                        1,
                        &sk_owner.public_key(),
                        &dir,
                    )
                    .unwrap(),
                    min_sig_alg: SigAlg::Ed25519,
                    min_wrap_alg: WrapAlg::X25519MlKem768,
                    freshness_attestation: sign_genesis_freshness_attestation(
                        &rb.sk_recovery,
                        group_id,
                        now - 60,
                    )
                    .unwrap(),
                    owner_ek_hash: None,
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            let mut state = AuthorityState::from_genesis(genesis).unwrap();

            let host_b_sk = Ed25519SecretKey::generate().unwrap();
            let host_c_sk = Ed25519SecretKey::generate().unwrap();
            for host_sk in [&host_b_sk, &host_c_sk] {
                let kem = HybridKemKeyPair::generate().unwrap();
                let ek = kem.public_key().unwrap();
                let add = UnsignedLogEntry {
                    protocol_version: hogman_dag::PROTOCOL_VERSION,
                    group_id,
                    seq: state.head_seq() + 1,
                    prev_hash: state.head_hash(),
                    owner_epoch: 1,
                    recovery_epoch: 1,
                    author: sk_owner.public_key(),
                    co_signer: None,
                    sig_alg: SigAlg::Ed25519,
                    wrap_alg: Some(WrapAlg::X25519MlKem768),
                    op: LogOp::AddDevice(Box::new(AddDeviceOp {
                        device_pubkey: host_sk.public_key(),
                        device_key_alg: SigAlg::Ed25519,
                        device_ek: ek.clone(),
                        device_pop: sign_device_pop(host_sk, &group_id, &ek).unwrap(),
                        is_host: true,
                        device_wrap: wrap_gmk(&gmk, &ek, &group_id, 1, 1, &host_sk.public_key())
                            .unwrap(),
                    })),
                }
                .sign(&sk_owner)
                .unwrap();
                state.apply_entry(add, None).unwrap();
            }

            // Issue active 90-day CertGrants to Host A, Host B, and Host C.
            for host_sk in [&host_a_sk, &host_b_sk, &host_c_sk] {
                let grant_id = GrantId::generate().unwrap();
                let exp = now + 90 * 86_400;
                let grant = UnsignedLogEntry {
                    protocol_version: hogman_dag::PROTOCOL_VERSION,
                    group_id,
                    seq: state.head_seq() + 1,
                    prev_hash: state.head_hash(),
                    owner_epoch: 1,
                    recovery_epoch: 1,
                    author: sk_owner.public_key(),
                    co_signer: None,
                    sig_alg: SigAlg::Ed25519,
                    wrap_alg: None,
                    op: LogOp::IssueCertGrant(IssueCertGrantOp {
                        grant_id,
                        host_pubkey: host_sk.public_key(),
                        expires_at_unix: exp,
                        ns1_grant_sig: sign_acme_root_grant(
                            &sk_owner,
                            &group_id,
                            1,
                            &grant_id,
                            &host_sk.public_key(),
                            exp,
                        ),
                    }),
                }
                .sign(&sk_owner)
                .unwrap();
                state.apply_entry(grant, None).unwrap();
            }

            let rec = PenClientRecord::new_active(
                group_id,
                state.genesis_hash(),
                "testpen".to_owned(),
                "pens.example".to_owned(),
                host_c_sk.public_key(),
                sk_owner.public_key(),
                rb.pk_recovery,
                1,
                1,
                1,
                state.head_seq(),
                state.head_hash(),
                Url::parse("https://registry.example").unwrap(),
                Vec::new(),
                Some(dir),
            );

            Self {
                group_id,
                sk_owner,
                pk_recovery: rb.pk_recovery,
                ek_recovery: rb.ek_recovery,
                host_a_sk,
                host_b_sk,
                host_c_sk,
                gmk,
                state,
                rec,
                now,
            }
        }

        fn revoke_device(&mut self, target: Ed25519PublicKey) {
            let next_gmk = Gmk::generate().unwrap();
            let next_gmk_epoch = self.state.gmk_epoch() + 1;
            let next_seq = self.state.head_seq() + 1;
            let dir = self.rec.directory.clone().unwrap_or_default();
            let revoke = UnsignedLogEntry {
                protocol_version: hogman_dag::PROTOCOL_VERSION,
                group_id: self.group_id,
                seq: next_seq,
                prev_hash: self.state.head_hash(),
                owner_epoch: self.state.owner_epoch(),
                recovery_epoch: self.state.recovery_epoch(),
                author: self.sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                    device_pubkey: target,
                    additional_device_pubkeys: BTreeSet::new(),
                    gmk_epoch: next_gmk_epoch,
                    key_commit: compute_key_commit(
                        &self.group_id,
                        self.state.owner_epoch(),
                        next_gmk_epoch,
                        &next_gmk,
                    ),
                    recovery_wrap: wrap_gmk(
                        &next_gmk,
                        &self.ek_recovery,
                        &self.group_id,
                        self.state.owner_epoch(),
                        next_gmk_epoch,
                        &self.pk_recovery,
                    )
                    .unwrap(),
                    directory: encrypt_directory(
                        &next_gmk,
                        &self.group_id,
                        self.state.owner_epoch(),
                        next_gmk_epoch,
                        next_seq,
                        &self.sk_owner.public_key(),
                        &dir,
                    )
                    .unwrap(),
                })),
            }
            .sign(&self.sk_owner)
            .unwrap();
            self.state.apply_entry(revoke, None).unwrap();
            self.gmk = next_gmk;
        }

        fn signed_host_share(
            &self,
            host_sk: &Ed25519SecretKey,
            slug: &str,
            seq: u64,
        ) -> SignedHostShares {
            encrypt_and_sign_host_shares(
                &self.gmk,
                host_sk,
                &HostSharesPayload {
                    group_id: self.group_id,
                    host_pubkey: host_sk.public_key(),
                    gmk_epoch: self.state.gmk_epoch(),
                    shares_seq: seq,
                    shares: vec![HostShareEntry {
                        slug: slug.to_owned(),
                        kind: HostShareKind::Web,
                        display_name: Some(slug.to_owned()),
                        stream_proto: None,
                        default_port: None,
                        stream_http_identity: false,
                        stream_allow_relay: false,
                    }],
                },
            )
            .unwrap()
        }
    }

    #[test]
    fn revoked_host_pin_orphans_and_blocks_tofu_until_owner_directory_assigns() {
        let mut fx = ShareResolveFixture::setup();
        let host_a_pk = fx.host_a_sk.public_key();
        let host_b_pk = fx.host_b_sk.public_key();
        let host_c_pk = fx.host_c_sk.public_key();

        // Host A advertises `plex`, Host B advertises `wiki`.
        let sa = fx.signed_host_share(&fx.host_a_sk, "plex", 1);
        let sb = fx.signed_host_share(&fx.host_b_sk, "wiki", 1);
        apply_fetched_host_shares_and_pins(
            &fx.state,
            1,
            1,
            &mut fx.rec,
            &fx.gmk,
            vec![sa, sb],
            fx.now,
        )
        .unwrap();
        assert_eq!(fx.rec.pinned_share_hosts.get("plex"), Some(&host_a_pk));
        assert_eq!(fx.rec.pinned_share_hosts.get("wiki"), Some(&host_b_pk));
        assert!(fx.rec.orphaned_share_slugs.is_empty());

        // Revoke Host A (GMK rotates 1 -> 2); Host B now advertises BOTH `plex` and `wiki`.
        fx.revoke_device(host_a_pk);
        let sb_plex = fx.signed_host_share(&fx.host_b_sk, "plex", 1);
        let sc_wiki = fx.signed_host_share(&fx.host_c_sk, "wiki", 1);
        apply_fetched_host_shares_and_pins(
            &fx.state,
            1,
            1,
            &mut fx.rec,
            &fx.gmk,
            vec![sb_plex, sc_wiki],
            fx.now,
        )
        .unwrap();

        // `plex` MUST be orphaned and unpinned (NOT hijacked by Host B);
        // `wiki` pin to still-active Host B MUST survive GMK rotation (NOT hijacked by Host C)!
        assert!(fx.rec.orphaned_share_slugs.contains("plex"));
        assert!(!fx.rec.pinned_share_hosts.contains_key("plex"));
        assert_eq!(fx.rec.pinned_share_hosts.get("wiki"), Some(&host_b_pk));
        assert!(!fx.rec.orphaned_share_slugs.contains("wiki"));

        let routes = resolve_effective_pen_shares(&fx.state, &fx.rec, fx.now);
        assert!(
            routes.iter().all(|r| r.share_slug != "plex"),
            "orphaned slug must remain unresolved even while Host B advertises it"
        );
        assert!(
            routes.iter().all(|r| r.share_slug != "wiki"),
            "Host C must not hijack Host B's still-pinned wiki after GMK rotation"
        );

        // Owner DirectorySnapshot assigns `plex` -> Host B; Host C also advertises `plex`.
        let label = ShareLabel::new("plex", "testpen").unwrap();
        fx.rec.directory.as_mut().unwrap().shares.insert(
            label.as_label(),
            ShareDefinition {
                share_slug: "plex".to_owned(),
                display_name: "Plex".to_owned(),
                host_pubkey: host_b_pk,
                grant_id: None,
            },
        );
        let sb_plex2 = fx.signed_host_share(&fx.host_b_sk, "plex", 2);
        let sc_plex = fx.signed_host_share(&fx.host_c_sk, "plex", 2);
        apply_fetched_host_shares_and_pins(
            &fx.state,
            1,
            2,
            &mut fx.rec,
            &fx.gmk,
            vec![sb_plex2, sc_plex],
            fx.now,
        )
        .unwrap();

        assert!(!fx.rec.orphaned_share_slugs.contains("plex"));
        assert_eq!(fx.rec.pinned_share_hosts.get("plex"), Some(&host_b_pk));
        let routes_after = resolve_effective_pen_shares(&fx.state, &fx.rec, fx.now);
        let plex_route = routes_after
            .iter()
            .find(|r| r.share_slug == "plex")
            .expect("Owner-assigned plex must resolve to Host B");
        assert_eq!(plex_route.host_pubkey, host_b_pk);
        assert!(plex_route.from_owner_directory);
        assert_ne!(plex_route.host_pubkey, host_c_pk);
    }

    #[test]
    fn pr3_stream_services_require_only_is_host_zero_cert_grant_and_isolate_from_pen_shares_rt4() {
        use hogman_dag::{MemberProfile, SetDeviceHostOp};

        let mut fx = ShareResolveFixture::setup();
        let host_a_pk = fx.host_a_sk.public_key();
        let host_b_pk = fx.host_b_sk.public_key();

        // Add Host D with `is_host = true` and ZERO `CertGrant`!
        let host_d_sk = Ed25519SecretKey::generate().unwrap();
        let host_d_pk = host_d_sk.public_key();
        let host_d_kem = HybridKemKeyPair::generate().unwrap();
        let host_d_ek = host_d_kem.public_key().unwrap();
        let add_d = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: host_d_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: host_d_ek.clone(),
                device_pop: sign_device_pop(&host_d_sk, &fx.group_id, &host_d_ek).unwrap(),
                is_host: true,
                device_wrap: wrap_gmk(
                    &fx.gmk,
                    &host_d_ek,
                    &fx.group_id,
                    1,
                    1,
                    &host_d_pk,
                )
                .unwrap(),
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(add_d, None).unwrap();
        assert!(fx.state.is_host_active(&host_d_pk));
        assert!(
            active_cert_grant_expiry_for_scope(&fx.state, &host_d_pk, fx.now).is_none(),
            "Host D intentionally has ZERO CertGrant"
        );

        let dir = fx.rec.directory.as_mut().unwrap();
        dir.members.insert(
            host_a_pk,
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "box-a".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            host_d_pk,
            MemberProfile {
                handle: "dave".to_owned(),
                device_name: "stream-only".to_owned(),
                member_id: None,
            },
        );

        // Host A (has CertGrant) advertises Web `app` + Stream `tickets`;
        // Host D (ZERO CertGrant) ALSO advertises Stream `tickets` (same slug!) + Stream `metrics`.
        let signed_a = encrypt_and_sign_host_shares(
            &fx.gmk,
            &fx.host_a_sk,
            &HostSharesPayload {
                group_id: fx.group_id,
                host_pubkey: host_a_pk,
                gmk_epoch: fx.state.gmk_epoch(),
                shares_seq: 1,
                shares: vec![
                    HostShareEntry {
                        slug: "app".to_owned(),
                        kind: HostShareKind::Web,
                        display_name: Some("App".to_owned()),
                        stream_proto: None,
                        default_port: None,
                        stream_http_identity: false,
                        stream_allow_relay: false,
                    },
                    HostShareEntry {
                        slug: "tickets".to_owned(),
                        kind: HostShareKind::Stream,
                        display_name: None,
                        stream_proto: None,
                        default_port: None,
                        stream_http_identity: true,
                        stream_allow_relay: false,
                    },
                ],
            },
        )
        .unwrap();
        let signed_d = encrypt_and_sign_host_shares(
            &fx.gmk,
            &host_d_sk,
            &HostSharesPayload {
                group_id: fx.group_id,
                host_pubkey: host_d_pk,
                gmk_epoch: fx.state.gmk_epoch(),
                shares_seq: 1,
                shares: vec![
                    HostShareEntry {
                        slug: "metrics".to_owned(),
                        kind: HostShareKind::Stream,
                        display_name: None,
                        stream_proto: None,
                        default_port: None,
                        stream_http_identity: false,
                        stream_allow_relay: true,
                    },
                    HostShareEntry {
                        slug: "tickets".to_owned(),
                        kind: HostShareKind::Stream,
                        display_name: None,
                        stream_proto: None,
                        default_port: None,
                        stream_http_identity: false,
                        stream_allow_relay: false,
                    },
                ],
            },
        )
        .unwrap();

        apply_fetched_host_shares_and_pins(
            &fx.state,
            1,
            1,
            &mut fx.rec,
            &fx.gmk,
            vec![signed_a, signed_d],
            fx.now,
        )
        .unwrap();

        // RT-4: `pinned_share_hosts` and `resolve_effective_pen_shares` MUST contain ONLY Web `app`,
        // NEVER Stream `tickets` or `metrics`!
        assert_eq!(fx.rec.pinned_share_hosts.get("app"), Some(&host_a_pk));
        assert!(
            !fx.rec.pinned_share_hosts.contains_key("tickets"),
            "Stream slug must NEVER enter pinned_share_hosts"
        );
        assert!(
            !fx.rec.pinned_share_hosts.contains_key("metrics"),
            "Stream slug must NEVER enter pinned_share_hosts"
        );
        let pen_routes = resolve_effective_pen_shares(&fx.state, &fx.rec, fx.now);
        assert_eq!(pen_routes.len(), 1);
        assert_eq!(pen_routes[0].share_slug, "app");
        assert_eq!(pen_routes[0].kind, HostShareKind::Web);

        // `resolve_effective_stream_services` returns BOTH Host A & Host D (zero CertGrant!)
        // deterministically sorted by `(slug, host_peer_id)`.
        let streams = resolve_effective_stream_services(&fx.state, &fx.rec);
        assert_eq!(streams.len(), 3);
        assert_eq!(streams[0].slug, "metrics");
        assert_eq!(streams[0].host_peer_id, host_d_pk);
        assert_eq!(streams[0].host_handle.as_deref(), Some("dave"));
        assert_eq!(streams[0].host_device_name.as_deref(), Some("stream-only"));
        assert!(!streams[0].http_identity);
        assert!(streams[0].allow_relay);
        assert!(!streams[0].local_owned);

        let ticket_hosts: Vec<Ed25519PublicKey> = streams
            .iter()
            .filter(|s| s.slug == "tickets")
            .map(|s| s.host_peer_id)
            .collect();
        let mut expected_ticket_hosts = vec![host_a_pk, host_d_pk];
        expected_ticket_hosts.sort();
        assert_eq!(ticket_hosts, expected_ticket_hosts);

        // Demoting Host D (`SetDeviceHost(false)`) immediately excludes Host D's streams
        // without needing GMK rotation or touching Host A!
        let disable_d = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: host_d_pk,
                is_host: false,
            }),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(disable_d, None).unwrap();
        let after_demote = resolve_effective_stream_services(&fx.state, &fx.rec);
        assert_eq!(after_demote.len(), 1);
        assert_eq!(after_demote[0].slug, "tickets");
        assert_eq!(after_demote[0].host_peer_id, host_a_pk);

        // Revoking Host A rotates GMK epoch (1 -> 2) -> stale epoch-1 cached_host_shares fail closed!
        let _ = host_b_pk;
        fx.revoke_device(host_a_pk);
        assert!(
            resolve_effective_stream_services(&fx.state, &fx.rec).is_empty(),
            "revoked host and stale gmk_epoch must return empty stream services"
        );
    }

    #[test]
    fn v0215_game_share_resolves_without_cert_grant_while_web_requires_grant() {
        let mut fx = ShareResolveFixture::setup();
        let host_a_pk = fx.host_a_sk.public_key();
        let host_b_pk = fx.host_b_sk.public_key();
        // Evaluate past the 90-day CertGrant expiry so neither host has ANY active CertGrant!
        let now_no_grant = fx.now + 100 * 86_400;

        fx.rec.host_shares_pins.insert(host_a_pk, (1, 1));
        fx.rec.host_shares_pins.insert(host_b_pk, (1, 1));
        fx.rec.cached_host_shares.insert(
            host_a_pk,
            vec![
                HostShareEntry {
                    slug: "minecraft".to_owned(),
                    display_name: None,
                    kind: HostShareKind::Stream,
                    stream_proto: Some(StreamProto::TcpUdp),
                    default_port: Some(25565),
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "blog".to_owned(),
                    display_name: Some("Blog".to_owned()),
                    kind: HostShareKind::Web,
                    stream_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
            ],
        );
        fx.rec.cached_host_shares.insert(
            host_b_pk,
            vec![HostShareEntry {
                slug: "valheim".to_owned(),
                display_name: None,
                kind: HostShareKind::Stream,
                stream_proto: Some(StreamProto::Udp),
                default_port: Some(2456),
                stream_http_identity: false,
                stream_allow_relay: false,
            }],
        );
        let valheim_label = ShareLabel::new("valheim", "testpen").unwrap();
        fx.rec.directory.as_mut().unwrap().shares.insert(
            valheim_label.as_label(),
            ShareDefinition {
                share_slug: "valheim".to_owned(),
                display_name: "Valheim".to_owned(),
                host_pubkey: host_b_pk,
                grant_id: None,
            },
        );

        // Browser HTTPS share plane (`resolve_effective_pen_shares`) strictly excludes Stream listeners
        // and filters out Web shares without an active CertGrant!
        let routes = resolve_effective_pen_shares(&fx.state, &fx.rec, now_no_grant);
        assert!(
            routes.is_empty(),
            "HTTPS share plane must exclude Stream listeners and ungranted Web shares; got {routes:?}"
        );

        // Unified `hogman connect` plane resolves BOTH UDP/TCP+UDP Stream listeners with ZERO active CertGrant!
        let connects = resolve_effective_connect_services(&fx.state, &fx.rec);
        assert_eq!(connects.len(), 2);
        assert_eq!(connects[0].slug, "minecraft");
        assert_eq!(connects[0].proto, StreamProto::TcpUdp);
        assert_eq!(connects[0].default_port, Some(25565));
        assert!(connects[0].direct_only);
        assert_eq!(connects[1].slug, "valheim");
        assert_eq!(connects[1].proto, StreamProto::Udp);
        assert_eq!(connects[1].default_port, Some(2456));

        // RT-15 split custody: `resolve_effective_stream_services` filters strictly to TCP streams!
        assert!(
            resolve_effective_stream_services(&fx.state, &fx.rec).is_empty(),
            "RT-15: resolve_effective_stream_services MUST exclude UDP and TCP+UDP streams"
        );
    }

    #[test]
    fn v0215_connect_tofu_pinning_blocks_hijack_orphan_and_multi_host_collision() {
        let mut fx = ShareResolveFixture::setup();
        let host_a_pk = fx.host_a_sk.public_key();
        let host_b_pk = fx.host_b_sk.public_key();

        fx.rec.host_shares_pins.insert(host_a_pk, (1, 1));
        fx.rec.host_shares_pins.insert(host_b_pk, (1, 1));
        fx.rec.cached_host_shares.insert(
            host_a_pk,
            vec![HostShareEntry {
                slug: "valheim".to_owned(),
                display_name: None,
                kind: HostShareKind::Stream,
                stream_proto: Some(StreamProto::Udp),
                default_port: Some(2456),
                stream_http_identity: false,
                stream_allow_relay: false,
            }],
        );

        // 1. First connect against unique advertiser produces TOFU pin notice (zero SignedHostShares jargon).
        let first = resolve_connect_target_with_tofu(None, &fx.state, &fx.rec, "valheim", None)
            .expect("unique advertiser resolves cleanly");
        assert_eq!(first.service.host_peer_id, host_a_pk);
        assert_eq!(first.service.proto, StreamProto::Udp);
        let notice = first.newly_pinned_notice.expect("first connect notice");
        assert!(notice.contains("Pinned 'valheim'"));
        assert!(!notice.contains("SignedHostShares"));
        fx.rec
            .pinned_stream_hosts
            .insert("valheim".to_owned(), host_a_pk);

        // 2. Host A drops `valheim` and Host B advertises it -> REFUSE FAIL-CLOSED with HOST CHANGED!
        fx.rec.cached_host_shares.remove(&host_a_pk);
        fx.rec.cached_host_shares.insert(
            host_b_pk,
            vec![HostShareEntry {
                slug: "valheim".to_owned(),
                display_name: None,
                kind: HostShareKind::Stream,
                stream_proto: Some(StreamProto::Udp),
                default_port: Some(2456),
                stream_http_identity: false,
                stream_allow_relay: false,
            }],
        );
        let hijack_err =
            resolve_connect_target_with_tofu(None, &fx.state, &fx.rec, "valheim", None)
                .expect_err("host change MUST fail closed");
        assert!(hijack_err.to_string().contains("HOST CHANGED"));
        assert!(hijack_err.to_string().contains("hogman connect trust valheim"));

        // 3. Explicit --peer overrides WITHOUT mutating saved pin and emits override warning.
        let explicit = resolve_connect_target_with_tofu(
            None,
            &fx.state,
            &fx.rec,
            "valheim",
            Some(host_b_pk),
        )
        .expect("explicit --peer succeeds");
        assert_eq!(explicit.service.host_peer_id, host_b_pk);
        assert!(explicit.override_warning.is_some());
        assert_eq!(fx.rec.pinned_stream_hosts.get("valheim"), Some(&host_a_pk));

        // 4. Revoking Host A moves `valheim` into orphaned_stream_slugs and blocks auto-TOFU!
        fx.revoke_device(host_a_pk);
        fx.rec.gmk_epoch = fx.state.gmk_epoch();
        fx.rec.reconcile_stream_pins_with_state(&fx.state);
        assert!(fx.rec.orphaned_stream_slugs.contains("valheim"));
        assert!(!fx.rec.pinned_stream_hosts.contains_key("valheim"));
        fx.rec.host_shares_pins.insert(host_b_pk, (fx.rec.gmk_epoch, 1));
        let orphan_err =
            resolve_connect_target_with_tofu(None, &fx.state, &fx.rec, "valheim", None)
                .expect_err("orphaned slug MUST fail closed");
        assert!(orphan_err.to_string().contains("orphaned"));
        assert!(orphan_err.to_string().contains("hogman connect trust valheim"));

        // 5. Multi-advertiser unpinned collision fails closed listing candidates.
        let mut fx2 = ShareResolveFixture::setup();
        let host_a2 = fx2.host_a_sk.public_key();
        let host_b2 = fx2.host_b_sk.public_key();
        fx2.rec.host_shares_pins.insert(host_a2, (1, 1));
        fx2.rec.host_shares_pins.insert(host_b2, (1, 1));
        let stream_entry = HostShareEntry {
            slug: "shared-db".to_owned(),
            display_name: None,
            kind: HostShareKind::Stream,
            stream_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        fx2.rec
            .cached_host_shares
            .insert(host_a2, vec![stream_entry.clone()]);
        fx2.rec
            .cached_host_shares
            .insert(host_b2, vec![stream_entry]);
        let multi_err =
            resolve_connect_target_with_tofu(None, &fx2.state, &fx2.rec, "shared-db", None)
                .expect_err("multi-advertiser unpinned collision MUST fail closed");
        assert!(
            multi_err.to_string().contains("multiple hosts advertise"),
            "unexpected multi_err: {multi_err}"
        );
    }

    #[test]
    fn v0215_multi_host_unpinned_share_slug_fails_closed_until_owner_assign() {
        let mut fx = ShareResolveFixture::setup();
        let host_a_pk = fx.host_a_sk.public_key();
        let host_b_pk = fx.host_b_sk.public_key();

        let plex_entry = HostShareEntry {
            slug: "plex".to_owned(),
            display_name: Some("Plex".to_owned()),
            kind: HostShareKind::Web,
            stream_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        let docs_entry = HostShareEntry {
            slug: "docs".to_owned(),
            display_name: Some("Docs".to_owned()),
            kind: HostShareKind::Folder,
            stream_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        };

        // 1. Both Host A (lower seq) and Host B (higher seq) advertise unpinned "plex".
        //    Host A alone advertises "docs".
        fx.rec
            .cached_host_shares
            .insert(host_a_pk, vec![plex_entry.clone(), docs_entry.clone()]);
        fx.rec
            .cached_host_shares
            .insert(host_b_pk, vec![plex_entry.clone()]);

        // "plex" MUST fail closed (neither routed nor pinned), while single-advertiser "docs" routes!
        let routes = resolve_effective_pen_shares(&fx.state, &fx.rec, fx.now);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].share_slug, "docs");
        assert_eq!(routes[0].host_pubkey, host_a_pk);

        let conflicts = detect_share_slug_conflicts(&fx.state, &fx.rec, fx.now);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].share_slug, "plex");
        assert_eq!(conflicts[0].pinned_host, None);
        assert!(!conflicts[0].orphaned);
        assert_eq!(conflicts[0].competing_hosts, vec![host_a_pk, host_b_pk]);

        // apply_fetched_host_shares_and_pins pins "docs" -> Host A, NEVER pins conflicted "plex"!
        let signed_a = encrypt_and_sign_host_shares(
            &fx.gmk,
            &fx.host_a_sk,
            &HostSharesPayload {
                group_id: fx.group_id,
                host_pubkey: host_a_pk,
                gmk_epoch: 1,
                shares_seq: 1,
                shares: vec![docs_entry.clone(), plex_entry.clone()],
            },
        )
        .unwrap();
        let signed_b = encrypt_and_sign_host_shares(
            &fx.gmk,
            &fx.host_b_sk,
            &HostSharesPayload {
                group_id: fx.group_id,
                host_pubkey: host_b_pk,
                gmk_epoch: 1,
                shares_seq: 1,
                shares: vec![plex_entry.clone()],
            },
        )
        .unwrap();
        apply_fetched_host_shares_and_pins(
            &fx.state,
            1,
            1,
            &mut fx.rec,
            &fx.gmk,
            vec![signed_a, signed_b],
            fx.now,
        )
        .unwrap();
        assert_eq!(
            fx.rec
                .pinned_share_hosts
                .get(&canonical_share_scope_key("docs")),
            Some(&host_a_pk)
        );
        assert!(
            !fx.rec
                .pinned_share_hosts
                .contains_key(&canonical_share_scope_key("plex")),
            "#6389 #2: multi-host unpinned collision MUST NOT TOFU-pin either host"
        );

        // 2. Host B now also starts shadowing already-pinned "docs" -> stays routed to Host A,
        //    and detect_share_slug_conflicts surfaces shadowing warning!
        fx.rec
            .cached_host_shares
            .get_mut(&host_b_pk)
            .unwrap()
            .push(docs_entry);
        let shadow_conflicts = detect_share_slug_conflicts(&fx.state, &fx.rec, fx.now);
        let docs_shadow = shadow_conflicts
            .iter()
            .find(|c| c.share_slug == "docs")
            .expect("docs shadowing conflict detected");
        assert_eq!(docs_shadow.pinned_host, Some(host_a_pk));
        assert_eq!(docs_shadow.competing_hosts, vec![host_b_pk]);

        // 3. Owner resolves "plex" via `dir.shares` assignment to Host B -> conflict clears and routes to Host B!
        let plex_label = ShareLabel::new("plex", "testpen").unwrap();
        fx.rec.directory.as_mut().unwrap().shares.insert(
            plex_label.as_label(),
            ShareDefinition {
                share_slug: "plex".to_owned(),
                display_name: "Plex".to_owned(),
                host_pubkey: host_b_pk,
                grant_id: None,
            },
        );
        let resolved_after = resolve_effective_pen_shares(&fx.state, &fx.rec, fx.now);
        let plex_route = resolved_after
            .iter()
            .find(|r| r.share_slug == "plex")
            .expect("owner-assigned plex resolves");
        assert_eq!(plex_route.host_pubkey, host_b_pk);
        assert!(
            !detect_share_slug_conflicts(&fx.state, &fx.rec, fx.now)
                .iter()
                .any(|c| c.share_slug == "plex")
        );
    }

    #[test]
    fn v0215_host_has_active_https_shares_distinguishes_web_folder_vs_idle_game_stream() {
        let mut fx = ShareResolveFixture::setup();
        let host_a_pk = fx.host_a_sk.public_key();
        assert!(!host_has_active_https_shares(&fx.rec, None, &host_a_pk));

        // Only Stream (UDP + TCP) -> false!
        fx.rec.cached_host_shares.insert(
            host_a_pk,
            vec![
                HostShareEntry {
                    slug: "mcraft".to_owned(),
                    display_name: None,
                    kind: HostShareKind::Stream,
                    stream_proto: Some(StreamProto::TcpUdp),
                    default_port: Some(25565),
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "rpc".to_owned(),
                    display_name: None,
                    kind: HostShareKind::Stream,
                    stream_proto: None,
                    default_port: Some(8080),
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
            ],
        );
        assert!(
            !host_has_active_https_shares(&fx.rec, None, &host_a_pk),
            "Stream listeners (TCP, UDP, TCP+UDP) alone must not trigger HTTPS CertGrant renewal"
        );

        // Adding a Folder share -> true!
        fx.rec
            .cached_host_shares
            .get_mut(&host_a_pk)
            .unwrap()
            .push(HostShareEntry {
                slug: "docs".to_owned(),
                display_name: None,
                kind: HostShareKind::Folder,
                stream_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            });
        assert!(host_has_active_https_shares(&fx.rec, None, &host_a_pk));
    }
}
