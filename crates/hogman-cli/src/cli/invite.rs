//! Two-step invite workflow command handlers: `invite`, `join`, and `approve`.

use std::io::BufRead;
use std::path::Path;

use anyhow::{Context, bail};
use url::Url;
use zeroize::Zeroize;

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{
    CanonicalCbor, Ed25519PublicKey, EntryHash, GroupId, HybridKemKeyPair, InviteId, InviteSecret,
    InviteSubmission, SigAlg, derive_pen_transport_key,
};

use crate::ops::{approve_invite, create_invite, parse_invite_id_hex};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, LocalFileKeychain, PenClientRecord, validate_control_plane_url,
};

use super::{
    CliContext, DEFAULT_PEN_APEX, DEFAULT_REGISTRY_URL, load_or_init_master_seed,
    store_device_hybrid_kem,
};

#[derive(serde::Serialize)]
struct JoinOutput {
    group_id: String,
    genesis_hash: String,
    pk_owner: String,
    invite_id: String,
    device_pubkey: String,
    min_owner_epoch: u64,
    is_host: bool,
    registry_synced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    submit_token: Option<String>,
}

struct PreparedJoin {
    group_id: GroupId,
    genesis_hash: EntryHash,
    pk_owner: Ed25519PublicKey,
    invite_id: InviteId,
    device_pubkey: Ed25519PublicKey,
    min_owner_epoch: u64,
    submit_token: hogman_dag::SubmitToken,
    submission: InviteSubmission,
}

pub(super) async fn run_invite(
    ctx: &CliContext,
    pen: String,
    ttl_secs: u64,
    offline: bool,
) -> anyhow::Result<()> {
    let store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let out = create_invite(
        &store,
        &keychain,
        &pen,
        ttl_secs,
        offline,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "genesis_hash": out.genesis_hash.to_hex(),
                "pk_owner": out.pk_owner.to_hex(),
                "invite_id": hex::encode(out.invite_id.as_bytes()),
                "invite_secret_oob": &*out.invite_secret_oob,
                "submit_token_hash_for_registry": hex::encode(out.submit_token_hash.as_bytes()),
                "ttl_secs": out.ttl_secs,
                "registry_synced": out.registry_synced,
            }))?
        );
    } else {
        println!("Created 2-step invite for pen '{pen}' (TTL: {ttl_secs}s)");
        println!("  GroupID:           {}", out.group_id.to_hex());
        println!("  GenesisHash:       {}", out.genesis_hash.to_hex());
        println!("  OwnerPubkey:       {}", out.pk_owner.to_hex());
        println!("  InviteID:          {}", hex::encode(out.invite_id.as_bytes()));
        println!(
            "  SubmitTokenHash:   {} ({})",
            hex::encode(out.submit_token_hash.as_bytes()),
            if out.registry_synced {
                "registered on hogman-registry"
            } else {
                "offline - register on hogman-registry"
            }
        );
        println!(
            "  InviteSecret OOB:  {} (share out-of-band; bind_key never sent to registry)",
            &*out.invite_secret_oob
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_join(
    ctx: &CliContext,
    group_id: String,
    genesis_hash: String,
    pk_owner: String,
    invite_id: String,
    registry: Url,
    relays: Vec<Url>,
    pen: Option<String>,
    apex: String,
    invite_secret_stdin: bool,
    host: bool,
    offline: bool,
) -> anyhow::Result<()> {
    if !invite_secret_stdin {
        bail!(
            "pass --invite-secret-stdin and pipe the hex invite_secret on stdin (never put secrets in argv)"
        );
    }
    validate_control_plane_url("registry", &registry, ctx.allow_insecure_http)?;
    for relay in &relays {
        validate_control_plane_url("relay", relay, ctx.allow_insecure_http)?;
    }
    validate_pen_apex(&apex)?;
    if let Some(ref slug) = pen {
        validate_pen_slug(slug)?;
    }

    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let mut secret_raw = hex::decode(line.trim()).context("invalid hex invite_secret")?;
    line.zeroize();
    let secret_arr: [u8; 32] = secret_raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invite_secret must be 32 bytes"))?;
    secret_raw.zeroize();
    let invite_secret = InviteSecret::from_bytes(secret_arr);

    let prepared = prepare_join_with_secret(
        &ctx.state_dir,
        &group_id,
        &genesis_hash,
        &pk_owner,
        &invite_id,
        &invite_secret,
        host,
        registry.clone(),
        relays,
        pen,
        apex,
    )?;

    let mut registry_synced = false;
    if !offline {
        let client = RegistryClient::new(registry, ctx.allow_insecure_http)?;
        let sub_cbor = prepared.submission.to_canonical_cbor()?;
        client
            .submit_invite(
                &prepared.group_id,
                &prepared.invite_id,
                &prepared.submit_token,
                &sub_cbor,
            )
            .await?;
        registry_synced = true;
    }

    let out = JoinOutput {
        group_id: prepared.group_id.to_hex(),
        genesis_hash: prepared.genesis_hash.to_hex(),
        pk_owner: prepared.pk_owner.to_hex(),
        invite_id: hex::encode(prepared.invite_id.as_bytes()),
        device_pubkey: prepared.device_pubkey.to_hex(),
        min_owner_epoch: prepared.min_owner_epoch,
        is_host: host,
        registry_synced,
        submit_token: offline.then(|| hex::encode(prepared.submit_token.as_bytes())),
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

pub(super) async fn run_approve(
    ctx: &CliContext,
    pen: String,
    invite_id: String,
    is_host: bool,
    handle: Option<String>,
    device_name: Option<String>,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let out = approve_invite(
        &mut store,
        &keychain,
        &pen,
        &invite_id,
        is_host,
        handle,
        device_name,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "invite_id": out.invite_id,
                "approved_device_pubkey": out.approved_device_pubkey.to_hex(),
                "is_host": out.is_host,
                "entry_seq": out.entry_seq,
                "gmk_epoch": out.gmk_epoch,
                "wrapped_gmk_bytes": out.wrapped_gmk_bytes,
                "directory_seq": out.directory_seq,
                "directory_published": out.directory_published,
            }))?
        );
    } else {
        println!(
            "Approved device {} for pen '{}' (seq={}, gmk_epoch={}, wrap={} B).",
            out.approved_device_pubkey.to_hex(),
            out.pen_slug,
            out.entry_seq,
            out.gmk_epoch,
            out.wrapped_gmk_bytes,
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn prepare_join_with_secret(
    state_dir: &Path,
    group_id: &str,
    genesis_hash: &str,
    pk_owner: &str,
    invite_id: &str,
    invite_secret: &InviteSecret,
    _host: bool,
    registry: Url,
    relays: Vec<Url>,
    pen_slug_hint: Option<String>,
    apex: String,
) -> anyhow::Result<PreparedJoin> {
    let gid = GroupId::from_hex(group_id)?;
    let pinned_genesis_hash = EntryHash::from_hex(genesis_hash)?;
    if pinned_genesis_hash == EntryHash::ZERO {
        bail!("--genesis-hash must be a non-zero 64-hex Genesis entry hash");
    }
    let pinned_pk_owner = Ed25519PublicKey::from_hex(pk_owner)?;
    pinned_pk_owner.validate()?;
    let inv_id = parse_invite_id_hex(invite_id)?;

    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &gid);
    let kem = HybridKemKeyPair::generate()?;
    let ek = kem.public_key()?;

    // Persist the device's hybrid PQ decapsulation keypair (0600) BEFORE any network call!
    store_device_hybrid_kem(&keychain, gid, &kem)?;

    let submission = InviteSubmission::create(
        invite_secret,
        gid,
        pinned_genesis_hash,
        pinned_pk_owner,
        inv_id,
        &sk_transport,
        SigAlg::Ed25519,
        ek,
    )?;
    let submit_token = invite_secret.submit_token();

    // Immediately persist the verified Genesis pin into ClientStore before any network call!
    let mut rec = PenClientRecord::new_joined_pin(
        gid,
        pinned_genesis_hash,
        pinned_pk_owner,
        sk_transport.public_key(),
    );
    rec.registry_url = registry;
    rec.allowed_relay_urls = relays;
    rec.pen_apex = apex;
    if let Some(slug) = pen_slug_hint {
        rec.pen_slug = slug;
    }
    store.upsert_pen(rec)?;
    let persisted = store.get_pen(&gid).expect("just upserted");

    Ok(PreparedJoin {
        group_id: gid,
        genesis_hash: pinned_genesis_hash,
        pk_owner: pinned_pk_owner,
        invite_id: inv_id,
        device_pubkey: sk_transport.public_key(),
        min_owner_epoch: persisted.min_owner_epoch,
        submit_token,
        submission,
    })
}

/// Executes Step-2 `hogman join`, creating the MAC-bound [`InviteSubmission`] AND
/// immediately persisting a pinned [`PenClientRecord`] (`group_id`, `genesis_hash`,
/// `genesis_pk_owner`, `min_owner_epoch = 1`) and `0600` hybrid KEM keypair into
/// [`ClientStore`] / [`LocalFileKeychain`] (`#4324 #2c`).
pub fn execute_join_with_secret(
    state_dir: &Path,
    group_id: &str,
    genesis_hash: &str,
    pk_owner: &str,
    invite_id: &str,
    invite_secret: &InviteSecret,
    host: bool,
) -> anyhow::Result<serde_json::Value> {
    let prepared = prepare_join_with_secret(
        state_dir,
        group_id,
        genesis_hash,
        pk_owner,
        invite_id,
        invite_secret,
        host,
        Url::parse(DEFAULT_REGISTRY_URL).expect("default registry URL is valid"),
        Vec::new(),
        None,
        DEFAULT_PEN_APEX.to_string(),
    )?;

    Ok(serde_json::to_value(JoinOutput {
        group_id: prepared.group_id.to_hex(),
        genesis_hash: prepared.genesis_hash.to_hex(),
        pk_owner: prepared.pk_owner.to_hex(),
        invite_id: hex::encode(prepared.invite_id.as_bytes()),
        device_pubkey: prepared.device_pubkey.to_hex(),
        min_owner_epoch: prepared.min_owner_epoch,
        is_host: host,
        registry_synced: false,
        submit_token: Some(hex::encode(prepared.submit_token.as_bytes())),
    })?)
}
