//! Foreground Timed Door command (`hogman open [--for <dur> | --no-timeout]`) (`D-98`, `#4782`, `#4795`).
//!
//! Security properties:
//! - Fresh ephemeral 8-char CSPRNG join code assigned by the registry (routing only, never auth)
//! - Foreground lease kept alive by monotonic signed heartbeats (`<= 60s` lease, refreshed every `20s`)
//! - Explicit signed close on Ctrl-C, timeout, or terminal exit
//! - Commit-then-reveal 6-digit SAS (`n_opener` released strictly after receiving joiner commitment `C`)
//! - Unified 3-case approval (always `is_host=false`, no auto-Sub-Pen, strict `[y/N]`):
//!   - Owner + new handle: creates a new member
//!   - Owner + Owner's own handle: warns "a device claiming to be YOURS", enrolls normal device
//!     (never copies `sk_owner`/`owner_dk`), fires new-device notice on owner's other devices
//!   - Owner + another member's handle: auto-rejects with clear guidance
//!   - Member: seals `DoorDeviceAddPayload` inside `SealedDeviceAddEnvelope` v2 and submits to
//!     the existing `POST /v2/pens/{group_id}/invites` owner approval queue

use std::collections::{BTreeMap, BTreeSet};
use std::io::IsTerminal;
use std::time::Duration;

use anyhow::{Context, bail};
use hogman_dag::crypto::random_bytes;
use hogman_dag::{
    AddDeviceOp, CanonicalCbor, CloseDoorPayload, DOOR_DEFAULT_TTL_SECS,
    DOOR_HEARTBEAT_INTERVAL_SECS, DOOR_MAX_LIFETIME_KNOCKS, DeviceKeyPop, DoorDeviceAddPayload,
    DoorHeartbeatPayload, DoorOpenerKind, DoorSasInput, Ed25519PublicKey, Ed25519SecretKey,
    Ed25519Signature, HybridKemKeyPair, HybridKemPublicKey, InviteId, InviteSecret, LogOp,
    MemberProfile, OpenDoorPayload, PROTOCOL_VERSION, SealedDoorKnockMeta, SigAlg,
    UnsignedLogEntry, compute_door_knock_commitment, compute_door_sas, compute_owner_ek_hash,
    derive_pen_transport_key, format_verify_code, open_door_knock_meta, parse_door_duration,
    seal_door_device_add_envelope, verify_device_pop, verify_door_knock_pop, wrap_gmk,
};
use subtle::ConstantTimeEq;

use crate::config::resolve_effective_pen_arg;
use crate::ops::{
    load_or_hydrate_directory, load_or_init_master_seed, load_owner_secret_key_opt,
    load_verified_pen_gmk, publish_directory_with_state, resolve_pen,
    sync_authority_state_from_registry, unix_now_secs,
};
use crate::registry_client::{DoorKnockView, RegistryClient};
use crate::state::{ClientStore, LocalFileKeychain};

use super::approve::{ApprovePromptIo, StdApproveIo};
use super::style;
use super::terminal::sanitize_cli_display;
use super::{CliContext, note_implicit_pen};

const DOOR_POLL_INTERVAL: Duration = Duration::from_millis(1500);
const DOOR_MEMBER_DEVICE_ADD_TTL_SECS: u64 = 24 * 3600;

/// Resolves `--for` / `--no-timeout` into `max_duration_secs` (rejects malformed or over-7d values).
pub(crate) fn resolve_door_duration(
    duration: Option<&str>,
    no_timeout: bool,
) -> anyhow::Result<Option<u64>> {
    if no_timeout {
        return Ok(None);
    }
    match duration {
        Some(raw) => Ok(Some(parse_door_duration(raw)?)),
        None => Ok(Some(DOOR_DEFAULT_TTL_SECS)),
    }
}

/// Evaluates whether an owner-door knock collides with the owner's own handle, another member's
/// handle, or is a brand-new member handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnerDoorHandleCase {
    NewMember,
    OwnerOwnDevice,
    OtherMemberCollision,
}

pub(crate) fn classify_owner_door_handle(
    knock_handle: &str,
    owner_handle: Option<&str>,
    active_handles: &BTreeSet<String>,
) -> OwnerDoorHandleCase {
    if let Some(oh) = owner_handle
        && knock_handle == oh
    {
        return OwnerDoorHandleCase::OwnerOwnDevice;
    }
    if active_handles.contains(knock_handle) {
        OwnerDoorHandleCase::OtherMemberCollision
    } else {
        OwnerDoorHandleCase::NewMember
    }
}

pub(super) async fn run_open(
    ctx: &CliContext,
    pen: Option<String>,
    duration: Option<String>,
    no_timeout: bool,
) -> anyhow::Result<()> {
    let max_duration_secs = resolve_door_duration(duration.as_deref(), no_timeout)?;
    if ctx.json {
        bail!("`hogman open` is an interactive foreground command and does not support --json");
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "`hogman open` requires an interactive terminal to verify the 6-digit SAS code and confirm `[y/N]`"
        );
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let resolved_pen = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();

    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    let owner_sk_opt = load_owner_secret_key_opt(&keychain, rec.group_id)?;
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    )?;

    let (mut state, _) = sync_authority_state_from_registry(
        &mut store,
        &client,
        owner_sk_opt.as_ref().unwrap_or(&sk_transport),
        &rec.group_id,
    )
    .await?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
    }

    let opener_kind = match owner_sk_opt {
        Some(ref sk_o) if sk_o.public_key() == state.pk_owner() => DoorOpenerKind::Owner,
        _ => {
            if !state
                .active_devices()
                .contains_key(&sk_transport.public_key())
            {
                bail!(
                    "this device is not an active member of pen '{}'",
                    rec.pen_slug
                );
            }
            DoorOpenerKind::Member
        }
    };
    let sk_auth = match opener_kind {
        DoorOpenerKind::Owner => owner_sk_opt.as_ref().expect("checked above").clone(),
        DoorOpenerKind::Member => sk_transport.clone(),
    };

    let mut hydrated =
        load_or_hydrate_directory(&store, &keychain, &state, Some(&client), &sk_auth).await?;

    // Member doors require a valid Layer-0-committed owner_ek so we can emit SealedDeviceAddEnvelope v2.
    if opener_kind == DoorOpenerKind::Member {
        let Some(expected_ek_hash) = state.owner_ek_hash() else {
            bail!(
                "pen '{}' has not committed an owner encryption key yet; ask the pen owner to run `hogman sync` or `hogman open` directly",
                rec.pen_slug
            );
        };
        let Some(ref dir_ek) = hydrated.snapshot.owner_ek else {
            bail!(
                "pen '{}' directory is missing owner_ek; ask the pen owner to run `hogman sync`",
                rec.pen_slug
            );
        };
        let actual = compute_owner_ek_hash(dir_ek)?;
        if !bool::from(actual.ct_eq(expected_ek_hash)) {
            bail!("directory owner_ek does not match Layer-0 owner_ek_hash commitment");
        }
    }

    let door_kem_kp = HybridKemKeyPair::generate()?;
    let window_id: [u8; 16] = random_bytes()?;
    let nonce: [u8; 16] = random_bytes()?;
    let now_unix = unix_now_secs();
    let open_payload = OpenDoorPayload {
        group_id: rec.group_id,
        owner_epoch: state.owner_epoch(),
        window_id,
        opener_kind,
        opener_pubkey: sk_auth.public_key(),
        opener_device_pubkey: sk_transport.public_key(),
        door_kem_pk: door_kem_kp.public_key()?,
        opened_at_unix: now_unix,
        max_duration_secs,
        nonce,
        genesis_hash: state.genesis_hash(),
        pk_owner: state.pk_owner(),
        owner_ek_hash: state.owner_ek_hash().copied().unwrap_or([0u8; 32]),
    };

    let open_resp = client.open_door(&sk_auth, &open_payload).await?;
    let use_color = style::stdout_color(false);
    let role_banner = match opener_kind {
        DoorOpenerKind::Owner => "owner door (new member or your own device)",
        DoorOpenerKind::Member => "member door (adds your own device; owner approves after)",
    };
    let expiry_text = match open_resp.hard_expires_at_unix {
        Some(ts) => format!("expires at unix {ts} (or on Ctrl-C)"),
        None => "open until Ctrl-C (no timeout)".to_owned(),
    };

    println!();
    println!(
        "{}",
        style::heading(
            &format!("Door open for pen '{}' — {role_banner}", rec.pen_slug),
            use_color
        )
    );
    println!(
        "  Join code:  {}",
        style::code(&open_resp.door_code, use_color)
    );
    println!(
        "  Run this:   {}",
        style::code(&format!("hogman join {}", open_resp.door_code), use_color)
    );
    println!(
        "  Lifetime:   {expiry_text} | cap: {} knocks total",
        open_resp
            .max_knocks
            .max(DOOR_MAX_LIFETIME_KNOCKS.min(open_resp.max_knocks))
    );
    println!("  Press Ctrl-C at any time to close this door immediately.");
    println!();

    // Heartbeat task (monotonic seq=1,2,... every 20s).
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let hb_client = client.clone();
    let hb_sk = sk_auth.clone();
    let hb_gid = rec.group_id;
    let hb_task = tokio::spawn(async move {
        let mut seq: u64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(DOOR_HEARTBEAT_INTERVAL_SECS));
        interval.tick().await; // skip immediate tick
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = interval.tick() => {
                    seq += 1;
                    let hb = DoorHeartbeatPayload {
                        group_id: hb_gid,
                        window_id,
                        seq,
                        timestamp_unix: unix_now_secs(),
                    };
                    match hb_client.door_heartbeat(&hb_sk, &hb).await {
                        Ok(r) if !r.closed => {}
                        Ok(_) => {
                            eprintln!("Door closed by registry.");
                            break;
                        }
                        Err(err) => {
                            eprintln!("Door heartbeat failed ({err}); closing.");
                            break;
                        }
                    }
                }
            }
        }
    });

    let mut challenged_nonces: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let mut handled_knocks: BTreeSet<String> = BTreeSet::new();
    let mut std_io = StdApproveIo;
    let deadline = max_duration_secs.map(|s| tokio::time::Instant::now() + Duration::from_secs(s));

    let exit_reason = loop {
        if let Some(dl) = deadline
            && tokio::time::Instant::now() >= dl
        {
            break "door duration reached";
        }

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break "closed by Ctrl-C";
            }
            _ = tokio::time::sleep(DOOR_POLL_INTERVAL) => {}
        }

        let knocks = match client
            .list_door_knocks(&sk_auth, &rec.group_id, &window_id)
            .await
        {
            Ok(k) => k,
            Err(err) => {
                eprintln!("Door poll ended ({err}).");
                break "door no longer open";
            }
        };

        for knock in knocks {
            if handled_knocks.contains(&knock.knock_id_hex) {
                continue;
            }
            match knock.state.as_str() {
                "committed" => {
                    if !challenged_nonces.contains_key(&knock.knock_id_hex) {
                        let n_o: [u8; 32] = random_bytes()?;
                        if client
                            .challenge_door_knock(
                                &sk_auth,
                                &rec.group_id,
                                &window_id,
                                &knock.knock_id_hex,
                                &n_o,
                            )
                            .await
                            .is_ok()
                        {
                            challenged_nonces.insert(knock.knock_id_hex.clone(), n_o);
                        }
                    }
                }
                "waiting_approval" => {
                    let Some(&n_opener) = challenged_nonces.get(&knock.knock_id_hex) else {
                        continue;
                    };
                    handled_knocks.insert(knock.knock_id_hex.clone());
                    let res = handle_revealed_knock(
                        &mut store,
                        &keychain,
                        &client,
                        &rec,
                        &mut state,
                        &mut hydrated,
                        opener_kind,
                        &sk_auth,
                        &sk_transport,
                        &door_kem_kp,
                        &window_id,
                        &knock,
                        &n_opener,
                        use_color,
                        &mut std_io,
                    )
                    .await;
                    if let Err(err) = res {
                        eprintln!(
                            "{}",
                            style::warn(&format!("Knock rejected: {err}"), use_color)
                        );
                        let _ = client
                            .resolve_door_knock(
                                &sk_auth,
                                &rec.group_id,
                                &window_id,
                                &knock.knock_id_hex,
                                "rejected",
                                Some("verification failed or rejected by opener"),
                                None,
                                None,
                                &[],
                                None,
                            )
                            .await;
                    }
                }
                "approved" | "rejected" | "pending_owner_approval" | "expired" => {
                    handled_knocks.insert(knock.knock_id_hex.clone());
                }
                _ => {}
            }
        }
    };

    let _ = stop_tx.send(true);
    let _ = hb_task.await;
    let close_payload = CloseDoorPayload {
        group_id: rec.group_id,
        window_id,
        timestamp_unix: unix_now_secs(),
    };
    let _ = client.close_door(&sk_auth, &close_payload).await;
    println!(
        "{}",
        style::dim(&format!("Door closed ({exit_reason})."), use_color)
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_revealed_knock<IO: ApprovePromptIo>(
    store: &mut ClientStore,
    keychain: &LocalFileKeychain,
    client: &RegistryClient,
    rec: &crate::state::PenClientRecord,
    state: &mut hogman_dag::AuthorityState,
    hydrated: &mut crate::ops::HydratedDirectory,
    opener_kind: DoorOpenerKind,
    sk_auth: &Ed25519SecretKey,
    sk_transport: &Ed25519SecretKey,
    door_kem_kp: &HybridKemKeyPair,
    window_id: &[u8; 16],
    knock: &DoorKnockView,
    n_opener: &[u8; 32],
    use_color: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let knock_id_arr: [u8; 16] = hex::decode(&knock.knock_id_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid knock_id length"))?;
    let commitment: [u8; 32] = hex::decode(&knock.commitment_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid commitment length"))?;
    let pk_joiner = Ed25519PublicKey::from_hex(
        knock
            .pk_joiner_hex
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("missing pk_joiner"))?,
    )?;
    let kem_cbor = hex::decode(
        knock
            .joiner_kem_pub_cbor_hex
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("missing joiner_kem_pub"))?,
    )?;
    let joiner_kem_pub = HybridKemPublicKey::from_canonical_cbor(&kem_cbor)?;
    let n_j: [u8; 32] = hex::decode(
        knock
            .n_j_hex
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("missing n_j"))?,
    )?
    .try_into()
    .map_err(|_| anyhow::anyhow!("invalid n_j length"))?;
    let pop_sig = Ed25519Signature(
        hex::decode(
            knock
                .pop_sig_hex
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing pop_sig"))?,
        )?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid pop_sig length"))?,
    );
    let device_pop = DeviceKeyPop {
        signature: Ed25519Signature(
            hex::decode(
                knock
                    .device_pop_sig_hex
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("missing device_pop_sig"))?,
            )?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid device_pop_sig length"))?,
        ),
    };

    // Independently verify commit-then-reveal binding + PoPs.
    let expected_c = compute_door_knock_commitment(&pk_joiner, &joiner_kem_pub, &n_j)?;
    if !bool::from(expected_c.ct_eq(&commitment)) {
        bail!("knock commitment mismatch (possible MITM)");
    }
    verify_door_knock_pop(&pk_joiner, window_id, &knock_id_arr, &commitment, &pop_sig)?;
    verify_device_pop(&pk_joiner, &rec.group_id, &joiner_kem_pub, &device_pop)?;

    // Decrypt joiner metadata.
    let sealed_meta =
        SealedDoorKnockMeta::from_canonical_cbor(&hex::decode(&knock.sealed_meta_cbor_hex)?)?;
    let meta = open_door_knock_meta(
        &sealed_meta,
        door_kem_kp,
        &rec.group_id,
        window_id,
        &knock_id_arr,
    )?;

    let owner_ek_hash = state.owner_ek_hash().copied().unwrap_or([0u8; 32]);
    let (transcript_hash, sas_code) = compute_door_sas(&DoorSasInput {
        genesis_hash: state.genesis_hash(),
        pk_owner: state.pk_owner(),
        owner_epoch: state.owner_epoch(),
        owner_ek_hash,
        window_id: *window_id,
        pk_opener_device: sk_transport.public_key(),
        pk_joiner,
        joiner_kem_pub: joiner_kem_pub.clone(),
        n_opener: *n_opener,
        n_j,
    })?;
    let sas_fmt = format_verify_code(sas_code);
    let safe_handle = sanitize_cli_display(&meta.handle);
    let safe_dev = sanitize_cli_display(&meta.device_name);

    // Refresh Layer-0 state before deciding.
    let (fresh_state, _) =
        sync_authority_state_from_registry(store, client, sk_auth, &rec.group_id).await?;
    *state = fresh_state;
    if state.active_devices().contains_key(&pk_joiner)
        || state.revoked_pubkeys().contains(&pk_joiner)
    {
        bail!("device key is already enrolled or revoked");
    }

    match opener_kind {
        DoorOpenerKind::Owner => {
            let active_handles: BTreeSet<String> = state
                .active_devices()
                .keys()
                .filter_map(|pk| hydrated.snapshot.members.get(pk).map(|m| m.handle.clone()))
                .collect();
            let owner_handle = hydrated
                .snapshot
                .members
                .get(&sk_transport.public_key())
                .map(|m| m.handle.as_str());
            let case = classify_owner_door_handle(&meta.handle, owner_handle, &active_handles);
            match case {
                OwnerDoorHandleCase::OtherMemberCollision => {
                    let msg = "handle taken: pick another, or have them run hogman open on one of their existing devices";
                    println!("{}", style::warn(msg, use_color));
                    client
                        .resolve_door_knock(
                            sk_auth,
                            &rec.group_id,
                            window_id,
                            &knock.knock_id_hex,
                            "rejected",
                            Some(msg),
                            None,
                            None,
                            &[],
                            None,
                        )
                        .await?;
                    return Ok(());
                }
                OwnerDoorHandleCase::OwnerOwnDevice => {
                    println!(
                        "{}",
                        style::warn(
                            "WARNING: This join request is for a device claiming to be YOURS (same handle as you).",
                            use_color
                        )
                    );
                    println!(
                        "  Device: {} | SAS code: {}",
                        style::heading(&safe_dev, use_color),
                        style::code(&sas_fmt, use_color)
                    );
                    println!(
                        "  Compare this code over a channel outside Hogman (in person, phone call, or chat)."
                    );
                    io.write_prompt(&format!(
                        "Approve a device claiming to be YOURS (\"{safe_dev}\", personal non-host device)? [y/N]: "
                    ))?;
                    let answer = io.read_line()?.unwrap_or_default();
                    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                        client
                            .resolve_door_knock(
                                sk_auth,
                                &rec.group_id,
                                window_id,
                                &knock.knock_id_hex,
                                "rejected",
                                Some("declined by pen owner"),
                                None,
                                None,
                                &[],
                                None,
                            )
                            .await?;
                        return Ok(());
                    }
                }
                OwnerDoorHandleCase::NewMember => {
                    println!(
                        "  NEW member \"{}\" ({}) | SAS code: {}",
                        style::heading(&safe_handle, use_color),
                        safe_dev,
                        style::code(&sas_fmt, use_color)
                    );
                    println!(
                        "  Compare this code over a channel outside Hogman (in person, phone call, or chat)."
                    );
                    io.write_prompt(&format!(
                        "Approve NEW member \"{safe_handle}\" (\"{safe_dev}\")? [y/N]: "
                    ))?;
                    let answer = io.read_line()?.unwrap_or_default();
                    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                        client
                            .resolve_door_knock(
                                sk_auth,
                                &rec.group_id,
                                window_id,
                                &knock.knock_id_hex,
                                "rejected",
                                Some("declined by pen owner"),
                                None,
                                None,
                                &[],
                                None,
                            )
                            .await?;
                        return Ok(());
                    }
                }
            }

            let gmk = load_verified_pen_gmk(keychain, state)?;
            let device_wrap = wrap_gmk(
                &gmk,
                &joiner_kem_pub,
                &rec.group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &pk_joiner,
            )?;
            let add_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: sk_auth.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(device_wrap.wrap_alg),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: pk_joiner,
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: joiner_kem_pub,
                    device_pop,
                    is_host: false,
                    device_wrap,
                })),
            }
            .sign(sk_auth)?;
            state.apply_entry(add_entry.clone(), None)?;
            store.persist_pending_op(&add_entry)?;
            client
                .append_entry(sk_auth, &rec.group_id, &add_entry, None, &[])
                .await?;
            store.clear_pending_op(&rec.group_id, add_entry.body.seq)?;

            hydrated.snapshot.members.insert(
                pk_joiner,
                MemberProfile {
                    handle: meta.handle.clone(),
                    device_name: meta.device_name.clone(),
                },
            );
            let next_dir_seq = hydrated.dir_seq + 1;
            let _ = publish_directory_with_state(
                store,
                keychain,
                state,
                Some(client),
                sk_auth,
                hydrated.snapshot.clone(),
                next_dir_seq,
            )
            .await
            .context("failed publishing updated directory snapshot")?;
            hydrated.dir_seq = next_dir_seq;
            store.save_pen_authority_log(state)?;
            store.mutate_pen_atomic(&rec.group_id, |r| {
                r.record_verified_authority_head(state);
                r.directory = Some(hydrated.snapshot.clone());
                r.directory_seq = next_dir_seq;
                Ok(())
            })?;

            let relay_urls: Vec<String> = rec
                .allowed_relay_urls
                .iter()
                .map(|u| u.to_string())
                .collect();
            client
                .resolve_door_knock(
                    sk_auth,
                    &rec.group_id,
                    window_id,
                    &knock.knock_id_hex,
                    "approved",
                    Some("approved"),
                    Some(&rec.pen_slug),
                    Some(&rec.pen_apex),
                    &relay_urls,
                    None,
                )
                .await?;
            println!(
                "{}",
                style::ok(
                    &format!("Approved '{safe_handle}' ({safe_dev})."),
                    use_color
                )
            );
        }
        DoorOpenerKind::Member => {
            println!(
                "  Add your own device \"{}\" | SAS code: {}",
                style::heading(&safe_dev, use_color),
                style::code(&sas_fmt, use_color)
            );
            println!(
                "  Compare this code over a channel outside Hogman (in person, phone call, or chat)."
            );
            io.write_prompt(&format!(
                "Vouch for adding your device \"{safe_dev}\" (pen owner will approve next)? [y/N]: "
            ))?;
            let answer = io.read_line()?.unwrap_or_default();
            if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                client
                    .resolve_door_knock(
                        sk_auth,
                        &rec.group_id,
                        window_id,
                        &knock.knock_id_hex,
                        "rejected",
                        Some("declined by member"),
                        None,
                        None,
                        &[],
                        None,
                    )
                    .await?;
                return Ok(());
            }

            let owner_ek = hydrated
                .snapshot
                .owner_ek
                .clone()
                .ok_or_else(|| anyhow::anyhow!("missing owner_ek in directory"))?;
            let expected_ek_hash = state
                .owner_ek_hash()
                .ok_or_else(|| anyhow::anyhow!("missing Layer-0 owner_ek_hash"))?;
            let invite_secret = InviteSecret::generate()?;
            let invite_id = InviteId::from_bytes(*invite_secret.invite_id().as_bytes());
            let submit_token_hash = invite_secret.submit_token().hash();
            let expires_at_unix =
                unix_now_secs().saturating_add(DOOR_MEMBER_DEVICE_ADD_TTL_SECS as i64);
            let payload = DoorDeviceAddPayload {
                pk_new_device: pk_joiner,
                new_kem_pub: joiner_kem_pub,
                device_name: meta.device_name.clone(),
                door_transcript_hash: transcript_hash,
                device_pop,
            };
            let sealed_env = seal_door_device_add_envelope(
                &payload,
                &owner_ek,
                expected_ek_hash,
                rec.group_id,
                state.owner_epoch(),
                invite_id,
                sk_transport,
                expires_at_unix,
            )?;
            let reg_resp = client
                .register_door_device_add_invite(
                    sk_transport,
                    &rec.group_id,
                    &invite_id,
                    &submit_token_hash,
                    DOOR_MEMBER_DEVICE_ADD_TTL_SECS,
                    &pk_joiner,
                    &sealed_env,
                )
                .await?;
            let relay_urls: Vec<String> = rec
                .allowed_relay_urls
                .iter()
                .map(|u| u.to_string())
                .collect();
            client
                .resolve_door_knock(
                    sk_auth,
                    &rec.group_id,
                    window_id,
                    &knock.knock_id_hex,
                    "pending_owner_approval",
                    Some("vouched — waiting for pen owner to run `hogman approve`"),
                    Some(&rec.pen_slug),
                    Some(&rec.pen_apex),
                    &relay_urls,
                    Some(&reg_resp.invite_id),
                )
                .await?;
            println!(
                "{}",
                style::ok(
                    &format!(
                        "Sent \"{safe_dev}\" to the pen owner for approval (`hogman approve`)."
                    ),
                    use_color
                )
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn door_handle_classification() {
        let mut active = BTreeSet::new();
        active.insert("owner".to_owned());
        active.insert("bob".to_owned());

        assert_eq!(
            classify_owner_door_handle("alice", Some("owner"), &active),
            OwnerDoorHandleCase::NewMember
        );
        assert_eq!(
            classify_owner_door_handle("owner", Some("owner"), &active),
            OwnerDoorHandleCase::OwnerOwnDevice
        );
        assert_eq!(
            classify_owner_door_handle("bob", Some("owner"), &active),
            OwnerDoorHandleCase::OtherMemberCollision
        );
    }

    #[test]
    fn resolve_door_duration_cases() {
        assert_eq!(resolve_door_duration(None, false).unwrap(), Some(300));
        assert_eq!(resolve_door_duration(None, true).unwrap(), None);
        assert_eq!(
            resolve_door_duration(Some("2h"), false).unwrap(),
            Some(7200)
        );
        assert!(resolve_door_duration(Some("8d"), false).is_err());
        assert!(resolve_door_duration(Some("bad"), false).is_err());
    }
}
