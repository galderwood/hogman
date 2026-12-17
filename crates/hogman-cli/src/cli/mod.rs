//! `clap` command-line interface definition and command execution for `hogman` V2.

mod args;
mod invite;
mod pen;
mod runtime;
mod share;
mod sync;

#[cfg(test)]
mod tests;

use std::ffi::OsStr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use tracing::warn;
use url::Url;

use hogman_dag::{
    AuthorityState, Ed25519SecretKey, Gmk, GroupId, HybridKemKeyPair, compute_key_commit,
};

use crate::state::{
    KeySyncPolicy, KeychainSlot, KeychainStore, decode_hybrid_kem_keypair,
    encode_hybrid_kem_keypair, validate_control_plane_url,
};

pub use args::{
    BrowserTarget, Cli, CliGameProto, Commands, GameCommand, ShareCommand, SubpenCommand,
};
pub use invite::execute_join_with_secret;

/// Production Hogman V2 dedicated pen apex domain (`p.hogpen.network`).
pub use hogman_dag::DEFAULT_PEN_APEX;

/// Default registry URL placeholder used when `--registry` is omitted.
pub const DEFAULT_REGISTRY_URL: &str = "https://registry.hogman.network";

struct CliContext {
    state_dir: PathBuf,
    json: bool,
    allow_insecure_http: bool,
}

fn resolve_default_state_dir(
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> anyhow::Result<PathBuf> {
    if let Some(xdg) = xdg_state_home
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("hogman"));
    }
    if let Some(home) = home
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(".hogman"));
    }
    bail!(
        "cannot determine local Hogman state directory: neither XDG_STATE_HOME nor HOME is set \
         (pass --state-dir or set HOGMAN_STATE_DIR explicitly)"
    )
}

/// Resolves the default local state directory cleanly without embedding personal paths
/// or falling back to world-shared `/tmp`.
pub fn default_state_dir() -> anyhow::Result<PathBuf> {
    let xdg = std::env::var_os("XDG_STATE_HOME");
    let home = std::env::var_os("HOME");
    #[cfg(windows)]
    {
        if xdg.as_deref().is_none_or(|v| v.is_empty())
            && home.as_deref().is_none_or(|v| v.is_empty())
        {
            if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
                && !local_app_data.is_empty()
            {
                return Ok(PathBuf::from(local_app_data).join("hogman"));
            }
            if let Some(user_profile) = std::env::var_os("USERPROFILE")
                && !user_profile.is_empty()
            {
                return Ok(PathBuf::from(user_profile).join(".hogman"));
            }
        }
    }
    resolve_default_state_dir(xdg.as_deref(), home.as_deref())
}

/// Executes a parsed [`Cli`] invocation.
pub async fn run_cli(cli: Cli) -> anyhow::Result<()> {
    if cli.allow_insecure_http {
        warn!(
            "--allow-insecure-http is active; plaintext http:// control-plane URLs are restricted strictly to loopback hosts and must not be used in production"
        );
    }
    let state_dir = match cli.state_dir {
        Some(dir) => dir,
        None => default_state_dir()?,
    };
    let default_sock = state_dir.join("daemon.sock");
    let ctx = CliContext {
        state_dir,
        json: cli.json,
        allow_insecure_http: cli.allow_insecure_http,
    };

    match cli.command {
        Commands::Init {
            pen,
            name,
            apex,
            handle,
            device_name,
            registry,
            relays,
            is_host,
            offline,
        } => {
            pen::run_init(
                &ctx,
                pen,
                name,
                apex,
                handle,
                device_name,
                registry,
                relays,
                is_host,
                offline,
            )
            .await
        }
        Commands::Invite {
            pen,
            ttl_secs,
            offline,
        } => invite::run_invite(&ctx, pen, ttl_secs, offline).await,
        Commands::Join {
            group_id,
            genesis_hash,
            pk_owner,
            invite_id,
            registry,
            relays,
            pen,
            apex,
            invite_secret_stdin,
            host,
            offline,
        } => {
            invite::run_join(
                &ctx,
                group_id,
                genesis_hash,
                pk_owner,
                invite_id,
                registry,
                relays,
                pen,
                apex,
                invite_secret_stdin,
                host,
                offline,
            )
            .await
        }
        Commands::Approve {
            pen,
            invite_id,
            is_host,
        } => invite::run_approve(&ctx, pen, invite_id, is_host).await,
        Commands::Sync {
            group_id,
            pen,
            registry,
            save_registry,
        } => sync::run_sync(&ctx, group_id, pen, registry, save_registry).await,
        Commands::IssueGrant {
            pen,
            host_pubkey,
            subpen,
            scope_salt,
            ttl_days,
            offline,
        } => share::run_issue_grant(&ctx, pen, host_pubkey, subpen, scope_salt, ttl_days, offline).await,
        Commands::Kick {
            pen,
            device,
            confirm,
        } => pen::run_kick(&ctx, pen, device, confirm).await,
        Commands::Subpen { action } => share::run_subpen(&ctx, action).await,
        Commands::Share { action } => share::run_share(&ctx, action),
        Commands::Game { action } => runtime::run_game(&ctx, action).await,
        Commands::Recover {
            pen,
            rollback_to_seq,
            authority_log,
        } => pen::run_recover(&ctx, pen, rollback_to_seq, authority_log),
        Commands::Admin { pairing_ttl_secs } => runtime::run_admin(&ctx, pairing_ttl_secs).await,
        Commands::Doctor {
            relays,
            proxy,
            socket,
        } => runtime::run_doctor_cmd(&ctx, default_sock, relays, proxy, socket).await,
        Commands::NativeHost {
            socket,
            print_manifest,
            extension_ids,
        } => runtime::run_native_host(&ctx, default_sock, socket, print_manifest, extension_ids).await,
        Commands::Daemon { socket, admin } => runtime::run_daemon(&ctx, default_sock, socket, admin).await,
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn load_owner_secret_key(
    keychain: &dyn KeychainStore,
    group_id: GroupId,
) -> anyhow::Result<Ed25519SecretKey> {
    let raw = keychain
        .load_secret(&KeychainSlot::owner_key(group_id))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "owner signing key sk_owner not found in local keychain for pen {}",
                group_id.to_hex()
            )
        })?;
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("corrupt sk_owner length in local keychain"))?;
    Ok(Ed25519SecretKey::from_bytes(arr))
}

fn store_device_hybrid_kem(
    keychain: &dyn KeychainStore,
    group_id: GroupId,
    kem: &HybridKemKeyPair,
) -> anyhow::Result<()> {
    let encoded = encode_hybrid_kem_keypair(kem)?;
    keychain.store_secret(
        &KeychainSlot::device_hybrid_kem(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        &encoded,
    )?;
    Ok(())
}

fn load_device_hybrid_kem(
    keychain: &dyn KeychainStore,
    group_id: GroupId,
) -> anyhow::Result<HybridKemKeyPair> {
    let raw = keychain
        .load_secret(&KeychainSlot::device_hybrid_kem(group_id))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "device hybrid PQ KEM keypair not found in local keychain for pen {}",
                group_id.to_hex()
            )
        })?;
    Ok(decode_hybrid_kem_keypair(&raw)?)
}

fn store_pen_gmk(
    keychain: &dyn KeychainStore,
    group_id: GroupId,
    gmk: &Gmk,
) -> anyhow::Result<()> {
    keychain.store_secret(
        &KeychainSlot::pen_gmk(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        gmk.as_bytes(),
    )?;
    Ok(())
}

fn load_pen_gmk(keychain: &dyn KeychainStore, group_id: GroupId) -> anyhow::Result<Option<Gmk>> {
    let Some(raw) = keychain.load_secret(&KeychainSlot::pen_gmk(group_id))? else {
        return Ok(None);
    };
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("corrupt persisted GMK length in local keychain"))?;
    Ok(Some(Gmk::from_bytes(arr)))
}

fn load_verified_pen_gmk(
    keychain: &dyn KeychainStore,
    state: &AuthorityState,
) -> anyhow::Result<Gmk> {
    let gmk = load_pen_gmk(keychain, state.group_id())?.ok_or_else(|| {
        anyhow::anyhow!(
            "current GMK not found in local keychain for pen {} (run `hogman sync` first)",
            state.group_id().to_hex()
        )
    })?;
    let commit = compute_key_commit(
        &state.group_id(),
        state.owner_epoch(),
        state.gmk_epoch(),
        &gmk,
    );
    if !commit.ct_eq(&state.key_commit()) {
        bail!(
            "local persisted GMK does not match Layer-0 key_commit at owner_epoch={}, gmk_epoch={} (run `hogman sync`)",
            state.owner_epoch(),
            state.gmk_epoch()
        );
    }
    Ok(gmk)
}

fn parse_and_validate_relays(
    raw_urls: &[String],
    allow_insecure_http: bool,
) -> anyhow::Result<Vec<Url>> {
    let mut out = Vec::with_capacity(raw_urls.len());
    for raw in raw_urls {
        let u = Url::parse(raw).with_context(|| format!("invalid relay URL {raw:?}"))?;
        validate_control_plane_url("relay", &u, allow_insecure_http)?;
        out.push(u);
    }
    Ok(out)
}

fn load_or_init_master_seed(keychain: &dyn KeychainStore) -> anyhow::Result<[u8; 32]> {
    let slot = KeychainSlot::device_transport_master_seed();
    if let Some(existing) = keychain.load_secret(&slot)? {
        let arr: [u8; 32] = existing
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("corrupt device transport master seed length"))?;
        return Ok(arr);
    }
    let mut seed = [0u8; 32];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut seed)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating master seed"))?;
    keychain.store_secret(&slot, KeySyncPolicy::ThisDeviceOnlyNonSynchronizable, &seed)?;
    Ok(seed)
}
