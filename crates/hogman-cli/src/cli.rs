//! `clap` command-line interface definition and command execution for `hogman` V2.

use std::ffi::OsStr;
use std::io::BufRead;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand, ValueEnum};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use url::Url;
use zeroize::Zeroize;

use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, CertGrantScope, CheckpointBlob, DirectorySnapshot,
    Ed25519PublicKey, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GrantId, GrantSubPenAdminOp, GroupId, HybridKemKeyPair, InviteId, InviteSecret,
    InviteSubmission, IssueCertGrantOp, LogOp, MemberProfile, PROTOCOL_VERSION, RecoveryPhrase,
    RevokeDeviceOp, ScopeSalt, SigAlg, SubPenId, SubPenProfile, UnsignedLogEntry, WrapAlg,
    WrappedGmk, compute_dns_scope_commit, compute_key_commit, decrypt_directory,
    derive_pen_transport_key, encrypt_directory, sign_acme_root_grant, sign_acme_subpen_delegation,
    sign_acme_subpen_grant, sign_device_pop, unwrap_gmk, wrap_gmk,
};
use hogman_dag::names::{ShareLabel, validate_pen_apex, validate_pen_slug, validate_subpen_slug};
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::transport::PeerEndpointAddr;

use crate::admin_ui::{
    AdminDashboardSnapshot, AdminPenView, AdminUiConfig, AdminUiServer, DEFAULT_PAIRING_TTL,
    DenyAllOwnerConfirmGate,
};
use crate::doctor::{DoctorConfig, run_doctor};
use crate::game_client::{
    DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, GameClientTunnel, GameProtocol, GameTunnelConfig,
};
use crate::native_host::{
    NativeHostSnapshot, NativePenEntry, chrome_native_manifest_json, firefox_native_manifest_json,
    run_native_host_loop,
};
use crate::pac::{PacPenEntry, generate_static_pac};
use crate::registry_client::{EntriesMeta, RegistryClient, StoredEntry, WrapUpload};
use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
    PenLifecycleStatus, assert_owner_transport_key_separation, decode_hybrid_kem_keypair,
    encode_hybrid_kem_keypair, find_reactivated_devices_on_rollback,
    format_reactivated_devices_warning, load_authority_state_from_file_with_pin,
    validate_control_plane_url,
};

/// Production Hogman V2 dedicated pen apex domain (`p.hogpen.network`).
pub use hogman_dag::DEFAULT_PEN_APEX;

/// Default registry URL placeholder used when `--registry` is omitted.
pub const DEFAULT_REGISTRY_URL: &str = "https://registry.hogman.network";

/// Top-level `hogman` V2 CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "hogman",
    version = crate::CRATE_VERSION,
    about = "Hogman V2 private HTTPS and direct-only game sharing client"
)]
pub struct Cli {
    /// Local state directory storing pen metadata, pending ops, and local 0600 keys.
    #[arg(long, env = "HOGMAN_STATE_DIR", global = true)]
    pub state_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output where supported.
    #[arg(long, global = true)]
    pub json: bool,

    /// Explicitly allow plaintext `http://` control-plane URLs (registry/relay/ns1) for local tests.
    #[arg(long, global = true)]
    pub allow_insecure_http: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize a new pen, generating a 24-word offline recovery phrase and signed Genesis op.
    Init {
        /// Short pen slug (`3..=20` lowercase RFC 1123 chars, no `--`).
        #[arg(long)]
        pen: String,

        /// Human-readable pen display name (stored only inside GMK-encrypted directory).
        #[arg(long)]
        name: String,

        /// Dedicated pen apex domain (default: `p.hogpen.network`).
        #[arg(long, default_value = DEFAULT_PEN_APEX)]
        apex: String,

        /// Member handle for the founding owner device.
        #[arg(long, default_value = "owner")]
        handle: String,

        /// Device display name for the founding device.
        #[arg(long, default_value = "primary")]
        device_name: String,

        /// Registry base URL.
        #[arg(long, default_value = DEFAULT_REGISTRY_URL)]
        registry: Url,

        /// Authoritative allowed relay URL(s) for this pen.
        #[arg(long = "relay")]
        relays: Vec<Url>,

        /// Mark the founding device as a `hostd` server.
        #[arg(long)]
        is_host: bool,

        /// Create Genesis locally without POSTing to `hogman-registry`.
        #[arg(long)]
        offline: bool,
    },

    /// Create a domain-separated 2-step invite (`submit_token` hash for registry + local `bind_key`).
    Invite {
        /// Pen slug to invite a device into.
        #[arg(long)]
        pen: String,

        /// Invite TTL in seconds (default 24 hours).
        #[arg(long, default_value_t = 86_400)]
        ttl_secs: u64,

        /// Generate invite credentials locally without registering on `hogman-registry`.
        #[arg(long)]
        offline: bool,
    },

    /// Join a pen using an out-of-band V2 invite payload (produces and submits Step-2 `InviteSubmission`).
    Join {
        /// Hex-encoded `GroupID` (64 hex chars).
        #[arg(long)]
        group_id: String,

        /// Hex-encoded pinned Genesis entry hash (64 hex chars) from the out-of-band invite.
        #[arg(long)]
        genesis_hash: String,

        /// Hex-encoded pinned Genesis `pk_owner` (64 hex chars) from the out-of-band invite.
        #[arg(long)]
        pk_owner: String,

        /// Hex-encoded `InviteId` (32 hex chars).
        #[arg(long)]
        invite_id: String,

        /// Registry base URL.
        #[arg(long, default_value = DEFAULT_REGISTRY_URL)]
        registry: Url,

        /// Authoritative allowed relay URL(s) for this pen.
        #[arg(long = "relay")]
        relays: Vec<Url>,

        /// Optional pen slug hint (overwritten from decrypted Layer-1 directory on sync).
        #[arg(long)]
        pen: Option<String>,

        /// Dedicated pen apex domain (default: `p.hogpen.network`).
        #[arg(long, default_value = DEFAULT_PEN_APEX)]
        apex: String,

        /// Read hex-encoded 32-byte `invite_secret` from stdin (never put secrets in argv).
        #[arg(long)]
        invite_secret_stdin: bool,

        /// Whether this device acts as a `hostd` server.
        #[arg(long, alias = "is-host")]
        host: bool,

        /// Persist Genesis pin locally without POSTing Step-2 submission to `hogman-registry`.
        #[arg(long)]
        offline: bool,
    },

    /// Owner Step 3: verify a submitted Step-2 invite with local `bind_key` and countersign `AddDevice`.
    Approve {
        /// Pen slug.
        #[arg(long)]
        pen: String,

        /// Hex-encoded `InviteId` (32 hex chars).
        #[arg(long)]
        invite_id: String,

        /// Authorize the approved device as a `hostd` server (`is_host = true`).
        #[arg(long, alias = "host")]
        is_host: bool,
    },

    /// Catch up the Layer-0 authority log from `hogman-registry` and unwrap hybrid PQ `GMK`.
    Sync {
        /// Hex-encoded `GroupID` (64 hex chars).
        #[arg(long)]
        group_id: Option<String>,

        /// Pen slug (alternative to `--group-id`).
        #[arg(long)]
        pen: Option<String>,

        /// Optional one-off registry base URL override (does not overwrite pinned `registry_url` unless `--save-registry` is also passed).
        #[arg(long)]
        registry: Option<Url>,

        /// Permanently save the `--registry` override into this pen's stored `registry_url`.
        #[arg(long, requires = "registry")]
        save_registry: bool,
    },

    /// Issue a Layer-0 ACME `CertGrant` (Root-Pen or Sub-Pen scope) with zero-CBOR `ns1` attestation.
    IssueGrant {
        /// Pen slug.
        #[arg(long)]
        pen: String,

        /// Target active host Ed25519 public key (64 hex chars).
        #[arg(long)]
        host_pubkey: String,

        /// Optional Sub-Pen slug for Sub-Pen-scoped grants (omit for Root-Pen scope).
        #[arg(long)]
        subpen: Option<String>,

        /// Hex-encoded 32-byte Sub-Pen `scope_salt` (required with `--subpen` unless cached locally).
        #[arg(long)]
        scope_salt: Option<String>,

        /// Grant validity duration in days (`1..=90`, default 30).
        #[arg(long, default_value_t = 30)]
        ttl_days: u64,

        /// Append grant locally without POSTing to `hogman-registry`.
        #[arg(long)]
        offline: bool,
    },

    /// Revoke a device from a pen (high-privilege Owner operation rotating `GMK` and
    /// posting `RevokeDevice` + rotated wraps atomically to `hogman-registry`).
    Kick {
        /// Pen slug.
        #[arg(long)]
        pen: String,

        /// Hex-encoded Ed25519 `device_pubkey` to revoke.
        #[arg(long)]
        device: String,

        /// Confirm high-privilege Owner revocation interactively.
        #[arg(long)]
        confirm: bool,
    },

    /// Manage Sub-Pens and Sub-Pen scope commitments.
    Subpen {
        #[command(subcommand)]
        action: SubpenCommand,
    },

    /// Inspect share URLs and generate static 1-line PAC scripts.
    Share {
        #[command(subcommand)]
        action: ShareCommand,
    },

    /// Connect to a Direct-Only `ALPN_GAME` port share (0 game bytes relayed).
    Game {
        #[command(subcommand)]
        action: GameCommand,
    },

    /// Recover pen ownership using a 24-word BIP-39 offline recovery phrase (read from stdin).
    Recover {
        /// Pen slug to recover.
        #[arg(long)]
        pen: String,

        /// Sequence number to roll back to (`RotateOwner`).
        #[arg(long)]
        rollback_to_seq: u64,

        /// Optional explicit path to a persisted Layer-0 authority log file used to inspect
        /// devices reactivated by rolling back to `rollback_to_seq`.
        #[arg(long)]
        authority_log: Option<PathBuf>,
    },

    /// Launch the hardened direct `http://127.0.0.1:<ephemeral>/` Local Admin UI.
    Admin {
        /// Pairing code validity window in seconds (default 120 s).
        #[arg(long, default_value_t = 120)]
        pairing_ttl_secs: u64,
    },

    /// Run V2 diagnostics (relay V3/proxy preflight, socket permissions, Safari Private Relay).
    Doctor {
        /// Relay URL(s) to probe with `/ping`.
        #[arg(long = "relay")]
        relays: Vec<Url>,

        /// Optional explicit upstream corporate HTTP proxy URL.
        #[arg(long)]
        proxy: Option<Url>,

        /// Local daemon Unix socket path to verify (`0600` + UID ownership).
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    /// Run the read-only Chrome/Firefox Native Messaging host (`network.hogman.browser`).
    NativeHost {
        /// Local daemon Unix socket path (`0600`) or Windows named pipe.
        #[arg(long)]
        socket: Option<PathBuf>,

        /// Print Chrome or Firefox Native Messaging manifest JSON instead of running stdio loop.
        #[arg(long, value_enum)]
        print_manifest: Option<BrowserTarget>,

        /// Extension ID(s) embedded when using `--print-manifest`.
        #[arg(long = "extension-id")]
        extension_ids: Vec<String>,
    },

    /// Run the desktop client daemon (local `0600` snapshot socket + optional Local Admin UI).
    Daemon {
        /// Local daemon Unix socket path (`0600`).
        #[arg(long)]
        socket: Option<PathBuf>,

        /// Also start the direct `http://127.0.0.1:<ephemeral>/` Local Admin UI.
        #[arg(long)]
        admin: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum SubpenCommand {
    /// Compute a salted Layer-0 `dns_scope_commit` for a new Sub-Pen.
    Commit {
        /// Pen slug.
        #[arg(long)]
        pen: String,

        /// Sub-Pen slug (`1..=19` lowercase RFC 1123 chars, no `--`).
        #[arg(long)]
        subpen: String,
    },

    /// Create a Sub-Pen on Layer-0 (`GrantSubPenAdmin` with salted `dns_scope_commit`).
    Create {
        /// Pen slug.
        #[arg(long)]
        pen: String,

        /// Sub-Pen slug (`1..=19` lowercase RFC 1123 chars, no `--`).
        #[arg(long)]
        subpen: String,

        /// Optional active device pubkey (64 hex chars) granted `SubPenAdmin` (defaults to this device).
        #[arg(long)]
        admin_device: Option<String>,

        /// Record Sub-Pen creation locally without POSTing to `hogman-registry`.
        #[arg(long)]
        offline: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ShareCommand {
    /// Validate and print a V2 single-label share URL (`https://<share>--<pen>.<apex>/`).
    Url {
        #[arg(long)]
        pen: String,
        #[arg(long)]
        share: String,
        #[arg(long)]
        subpen: Option<String>,
        #[arg(long, default_value = DEFAULT_PEN_APEX)]
        apex: String,
    },

    /// Generate a static 1-line PAC (`FindProxyForURL`) script for one active pen.
    Pac {
        #[arg(long)]
        pen: String,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value = DEFAULT_PEN_APEX)]
        apex: String,
        /// Do not emit fail-closed apex fallback line.
        #[arg(long)]
        no_fail_closed: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum GameCommand {
    /// Connect a local TCP/UDP game port to a remote peer strictly over Direct-Only `ALPN_GAME`.
    Connect {
        /// Pen slug.
        #[arg(long)]
        pen: String,

        /// Target game share FQDN (e.g. `valheim--myfarm.pens.example`).
        #[arg(long)]
        share_fqdn: String,

        /// Remote host Ed25519 peer public key (64 hex chars).
        #[arg(long)]
        peer: String,

        /// Direct IP:port hint for the remote game host.
        #[arg(long = "addr")]
        direct_addrs: Vec<SocketAddr>,

        /// Local loopback TCP port (`0` for ephemeral).
        #[arg(long, default_value_t = 0)]
        local_tcp_port: u16,

        /// Local loopback UDP port (`0` for ephemeral).
        #[arg(long, default_value_t = 0)]
        local_udp_port: u16,

        /// Optional explicit loopback UDP client address to lock game replies to.
        #[arg(long)]
        client_addr: Option<SocketAddr>,

        /// Protocol(s) to tunnel locally.
        #[arg(long, value_enum, default_value_t = CliGameProto::TcpAndUdp)]
        proto: CliGameProto,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliGameProto {
    Tcp,
    Udp,
    TcpAndUdp,
}

impl From<CliGameProto> for GameProtocol {
    fn from(v: CliGameProto) -> Self {
        match v {
            CliGameProto::Tcp => Self::Tcp,
            CliGameProto::Udp => Self::Udp,
            CliGameProto::TcpAndUdp => Self::TcpAndUdp,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BrowserTarget {
    Chrome,
    Firefox,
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
            validate_pen_slug(&pen)?;
            validate_pen_apex(&apex)?;
            validate_control_plane_url("registry", &registry, cli.allow_insecure_http)?;
            for relay in &relays {
                validate_control_plane_url("relay", relay, cli.allow_insecure_http)?;
            }

            let mut store = ClientStore::open(state_dir.clone())?;
            let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;

            let sk_owner = Ed25519SecretKey::generate()?;
            let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
                &sk_owner.public_key(),
                WrapAlg::X25519MlKem768,
            )?;
            let master_seed = load_or_init_master_seed(&keychain)?;
            let sk_transport = derive_pen_transport_key(&master_seed, &group_id);
            assert_owner_transport_key_separation(&sk_owner, &sk_transport)?;

            let dev_kem = HybridKemKeyPair::generate()?;
            let dev_ek = dev_kem.public_key()?;
            let dev_pop = sign_device_pop(&sk_transport, &group_id, &dev_ek)?;

            let gmk = Gmk::generate()?;
            let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
            let dev_wrap = wrap_gmk(
                &gmk,
                &dev_ek,
                &group_id,
                1,
                1,
                &sk_transport.public_key(),
            )?;
            let rec_wrap = wrap_gmk(
                &gmk,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                1,
                &rec_bundle.pk_recovery,
            )?;

            let mut dir_snap = DirectorySnapshot {
                pen_name: name,
                pen_slug: pen.clone(),
                ..Default::default()
            };
            dir_snap.members.insert(
                sk_transport.public_key(),
                MemberProfile {
                    handle,
                    device_name,
                },
            );
            let enc_dir = encrypt_directory(
                &gmk,
                &group_id,
                1,
                1,
                1,
                &sk_owner.public_key(),
                &dir_snap,
            )?;

            let genesis = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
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
                    pk_recovery: rec_bundle.pk_recovery,
                    recovery_key_alg: SigAlg::Ed25519,
                    ek_recovery: rec_bundle.ek_recovery.clone(),
                    enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                    initial_device_pubkey: sk_transport.public_key(),
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: dev_ek,
                    initial_device_pop: dev_pop,
                    initial_device_is_host: is_host,
                    initial_device_wrap: dev_wrap,
                    recovery_wrap: rec_wrap,
                    key_commit,
                    directory: enc_dir,
                    min_sig_alg: SigAlg::Ed25519,
                    min_wrap_alg: WrapAlg::X25519MlKem768,
                })),
            }
            .sign(&sk_owner)?;

            // Verify locally against the formal V2 AuthorityState reducer before persisting!
            let state_check = AuthorityState::from_genesis(genesis.clone())?;
            let genesis_hash = state_check.genesis_hash();
            state_check.verify_genesis_and_epoch_pin(&genesis_hash, &sk_owner.public_key(), 1)?;
            let pending = store.persist_pending_op(&genesis)?;

            keychain.store_secret(
                &KeychainSlot::owner_key(group_id),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                sk_owner.as_bytes(),
            )?;
            store_device_hybrid_kem(&keychain, group_id, &dev_kem)?;
            store_pen_gmk(&keychain, group_id, &gmk)?;

            let mut effective_relays = relays;
            let mut registry_synced = false;
            if !offline {
                let client = RegistryClient::new(registry.clone(), cli.allow_insecure_http)?;
                let create_resp = client.create_pen(&sk_owner, &genesis, &[]).await?;
                store.clear_pending_op(&group_id, genesis.body.seq)?;
                let registry_relays = parse_and_validate_relays(
                    &create_resp.allowed_relay_urls,
                    cli.allow_insecure_http,
                )?;
                if effective_relays.is_empty() {
                    effective_relays = registry_relays;
                }
                registry_synced = true;
            }

            let relay_url_out = effective_relays.first().map(Url::to_string);
            let mut rec = PenClientRecord::new_active(
                group_id,
                genesis_hash,
                pen.clone(),
                apex.clone(),
                sk_transport.public_key(),
                sk_owner.public_key(),
                rec_bundle.pk_recovery,
                state_check.owner_epoch(),
                state_check.recovery_epoch(),
                state_check.gmk_epoch(),
                state_check.head_seq(),
                pending.entry_hash,
                registry.clone(),
                effective_relays,
                Some(dir_snap),
            );
            rec.set_gmk(gmk)?;
            store.upsert_pen(rec)?;
            store.save_pen_authority_log(&state_check)?;

            let words = rec_bundle.phrase.to_phrase_string();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": group_id.to_hex(),
                        "genesis_hash": genesis_hash.to_hex(),
                        "pk_owner": sk_owner.public_key().to_hex(),
                        "device_pubkey": sk_transport.public_key().to_hex(),
                        "pk_recovery": rec_bundle.pk_recovery.to_hex(),
                        "pen_slug": pen,
                        "pen_apex": apex,
                        "recovery_phrase": &*words,
                        "registry_url": registry.to_string(),
                        "relay_url": relay_url_out,
                        "registry_synced": registry_synced,
                    }))?
                );
            } else {
                println!("Initialized pen '{pen}' (GroupID: {})", group_id.to_hex());
                if registry_synced {
                    println!("Genesis committed to registry {} (seq=1).", registry);
                } else {
                    println!("Genesis op persisted locally for exact-byte POST (seq=1, offline).");
                }
                println!("Write down your 24-word offline recovery phrase (shown ONCE):");
                println!("  {}", &*words);
            }
            Ok(())
        }

        Commands::Invite {
            pen,
            ttl_secs,
            offline,
        } => {
            let store = ClientStore::open(state_dir.clone())?;
            let Some(rec) = store.find_by_slug(&pen).cloned() else {
                bail!("pen '{pen}' not found in local state");
            };
            let invite_id = InviteId::generate()?;
            let invite_secret = InviteSecret::generate()?;
            let submit_token = invite_secret.submit_token();
            let submit_hash = submit_token.hash();
            let bind_key = invite_secret.bind_key();

            let mut registry_synced = false;
            if !offline {
                let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
                let sk_owner = load_owner_secret_key(&keychain, rec.group_id)?;
                let client =
                    RegistryClient::new(rec.registry_url.clone(), cli.allow_insecure_http)?;
                client
                    .register_invite(&sk_owner, &rec.group_id, &invite_id, &submit_hash, ttl_secs)
                    .await?;
                registry_synced = true;
            }
            store.save_pending_invite_bind_key(&rec.group_id, &invite_id, &bind_key)?;

            let invite_secret_hex = zeroize::Zeroizing::new(hex::encode(invite_secret.as_bytes()));
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": rec.group_id.to_hex(),
                        "genesis_hash": rec.genesis_hash.to_hex(),
                        "pk_owner": rec.genesis_pk_owner.to_hex(),
                        "invite_id": hex::encode(invite_id.as_bytes()),
                        "invite_secret_oob": &*invite_secret_hex,
                        "submit_token_hash_for_registry": hex::encode(submit_hash.as_bytes()),
                        "ttl_secs": ttl_secs,
                        "registry_synced": registry_synced,
                    }))?
                );
            } else {
                println!("Created 2-step invite for pen '{pen}' (TTL: {ttl_secs}s)");
                println!("  GroupID:           {}", rec.group_id.to_hex());
                println!("  GenesisHash:       {}", rec.genesis_hash.to_hex());
                println!("  OwnerPubkey:       {}", rec.genesis_pk_owner.to_hex());
                println!("  InviteID:          {}", hex::encode(invite_id.as_bytes()));
                println!(
                    "  SubmitTokenHash:   {} ({})",
                    hex::encode(submit_hash.as_bytes()),
                    if registry_synced {
                        "registered on hogman-registry"
                    } else {
                        "offline - register on hogman-registry"
                    }
                );
                println!(
                    "  InviteSecret OOB:  {} (share out-of-band; bind_key never sent to registry)",
                    &*invite_secret_hex
                );
            }
            Ok(())
        }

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
            if !invite_secret_stdin {
                bail!(
                    "pass --invite-secret-stdin and pipe the hex invite_secret on stdin (never put secrets in argv)"
                );
            }
            validate_control_plane_url("registry", &registry, cli.allow_insecure_http)?;
            for relay in &relays {
                validate_control_plane_url("relay", relay, cli.allow_insecure_http)?;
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
                &state_dir,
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
                let client = RegistryClient::new(registry, cli.allow_insecure_http)?;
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

        Commands::Approve {
            pen,
            invite_id,
            is_host,
        } => {
            let mut store = ClientStore::open(state_dir.clone())?;
            let Some(rec) = store.find_by_slug(&pen).cloned() else {
                bail!("pen '{pen}' not found in local state");
            };
            let inv_id = parse_invite_id_hex(&invite_id)?;
            let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
            let sk_owner = load_owner_secret_key(&keychain, rec.group_id)?;
            let bind_key = store
                .load_pending_invite_bind_key(&rec.group_id, &inv_id)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "pending invite bind_key not found locally for invite_id {invite_id}"
                    )
                })?;

            let client = RegistryClient::new(rec.registry_url.clone(), cli.allow_insecure_http)?;
            let submission = client
                .get_invite_submission(&sk_owner, &rec.group_id, &inv_id)
                .await?;
            // Fail-closed cryptographic verification using local registry-blind bind_key.
            submission.verify(
                &bind_key,
                &rec.group_id,
                &rec.genesis_hash,
                &rec.genesis_pk_owner,
                &inv_id,
            )?;

            // Sync latest authoritative Layer-0 state before signing AddDevice.
            let (mut state, meta) =
                sync_authority_state_from_registry(&mut store, &client, &sk_owner, &rec.group_id)
                    .await?;
            let current_gmk = load_verified_pen_gmk(&keychain, &state)?;
            let device_wrap = wrap_gmk(
                &current_gmk,
                &submission.device_ek,
                &rec.group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &submission.device_pubkey,
            )?;
            let wrapped_gmk_bytes = device_wrap.to_canonical_cbor()?.len();

            let next_seq = state.head_seq() + 1;
            let add_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: next_seq,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(device_wrap.wrap_alg),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: submission.device_pubkey,
                    device_key_alg: submission.device_key_alg,
                    device_ek: submission.device_ek,
                    device_pop: submission.device_pop,
                    is_host,
                    device_wrap,
                })),
            }
            .sign(&sk_owner)?;

            state.apply_entry(add_entry.clone(), None)?;
            store.persist_pending_op(&add_entry)?;
            let commit = client
                .append_entry(&sk_owner, &rec.group_id, &add_entry, None, &[])
                .await?;
            store.clear_pending_op(&rec.group_id, add_entry.body.seq)?;
            store.delete_pending_invite_bind_key(&rec.group_id, &inv_id)?;

            let mut updated_rec = store
                .get_pen(&rec.group_id)
                .cloned()
                .unwrap_or_else(|| rec.clone());
            updated_rec.head_seq = state.head_seq();
            updated_rec.head_hash = state.head_hash();
            updated_rec.owner_epoch = state.owner_epoch();
            updated_rec.recovery_epoch = state.recovery_epoch();
            updated_rec.gmk_epoch = state.gmk_epoch();
            let relays = parse_and_validate_relays(
                &commit.allowed_relay_urls,
                cli.allow_insecure_http,
            )
            .or_else(|_| {
                parse_and_validate_relays(&meta.allowed_relay_urls, cli.allow_insecure_http)
            })?;
            if !relays.is_empty() {
                updated_rec.allowed_relay_urls = relays;
            }
            store.upsert_pen(updated_rec)?;
            store.save_pen_authority_log(&state)?;

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": rec.group_id.to_hex(),
                        "invite_id": hex::encode(inv_id.as_bytes()),
                        "approved_device_pubkey": submission.device_pubkey.to_hex(),
                        "entry_seq": commit.seq,
                        "gmk_epoch": commit.gmk_epoch,
                        "wrapped_gmk_bytes": wrapped_gmk_bytes,
                    }))?
                );
            } else {
                println!(
                    "Approved device {} for pen '{}' (seq={}, gmk_epoch={}, wrap={} B).",
                    submission.device_pubkey.to_hex(),
                    rec.pen_slug,
                    commit.seq,
                    commit.gmk_epoch,
                    wrapped_gmk_bytes,
                );
            }
            Ok(())
        }

        Commands::Sync {
            group_id,
            pen,
            registry,
            save_registry,
        } => {
            let mut store = ClientStore::open(state_dir.clone())?;
            let rec = resolve_pinned_pen(&store, group_id.as_deref(), pen.as_deref())?.clone();
            let target_registry = match registry {
                Some(ref url) => {
                    validate_control_plane_url("registry", url, cli.allow_insecure_http)?;
                    url.clone()
                }
                None => rec.registry_url.clone(),
            };

            let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
            let master_seed = load_or_init_master_seed(&keychain)?;
            let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
            if sk_transport.public_key() != rec.device_pubkey {
                bail!(
                    "derived local device_pubkey {} does not match pinned pen record {}",
                    sk_transport.public_key().to_hex(),
                    rec.device_pubkey.to_hex()
                );
            }
            let owner_sk_opt = load_owner_secret_key(&keychain, rec.group_id).ok();
            let client = RegistryClient::new(target_registry.clone(), cli.allow_insecure_http)?;

            let fetch_res = client
                .fetch_entries_paginated(&sk_transport, &rec.group_id, 0)
                .await;

            let (stored_entries, meta, auth_sk) = match fetch_res {
                Ok((entries, meta)) => (entries, meta, &sk_transport),
                Err(err) if err.http_status() == Some(403) => {
                    if let Some(ref sk_owner) = owner_sk_opt
                        && let Ok((entries, meta)) = client
                            .fetch_entries_paginated(sk_owner, &rec.group_id, 0)
                            .await
                    {
                        (entries, meta, sk_owner)
                    } else {
                        let previously_active = rec.head_seq > 0
                            || rec.gmk_epoch > 0
                            || rec.is_quarantined()
                            || load_pen_gmk(&keychain, rec.group_id)?.is_some();
                        if !previously_active {
                            return Err(err.into());
                        }
                        // NEVER wipe GMK or quarantine on a bare unsigned HTTP 403 from
                        // hogman-registry (zero cloud kill-switch). Only wipe & quarantine if
                        // cryptographically verified Layer-0 AuthorityState confirms revocation!
                        if let Some(local_state) = store.load_pen_authority_log(&rec.group_id)? {
                            let local_revoked = local_state
                                .revoked_pubkeys()
                                .contains(&rec.device_pubkey);
                            if local_revoked {
                                keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
                                store.quarantine_pen(
                                    &rec.group_id,
                                    "RevokeDevice(self) confirmed in verified Layer-0 authority log",
                                    Some(local_state.head_seq()),
                                )?;
                                if cli.json {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&serde_json::json!({
                                            "group_id": rec.group_id.to_hex(),
                                            "head_seq": local_state.head_seq(),
                                            "owner_epoch": local_state.owner_epoch(),
                                            "gmk_epoch": local_state.gmk_epoch(),
                                            "device_pubkey": rec.device_pubkey.to_hex(),
                                            "wrapped_gmk_bytes": 0,
                                            "gmk_unwrap_ok": false,
                                            "revoked": true,
                                            "layer0_revocation_confirmed": true,
                                            "registry_access_denied": true,
                                            "allowed_relay_urls": Vec::<String>::new(),
                                        }))?
                                    );
                                } else {
                                    println!(
                                        "Device {} revocation confirmed in Layer-0 at seq={} (GMK wiped; pen Quarantined).",
                                        rec.device_pubkey.to_hex(),
                                        local_state.head_seq()
                                    );
                                }
                                return Ok(());
                            }
                            if local_state.is_frozen() {
                                keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
                                let mut frozen_rec = store
                                    .get_pen(&rec.group_id)
                                    .cloned()
                                    .unwrap_or_else(|| rec.clone());
                                frozen_rec.zeroize_gmk_and_caches();
                                frozen_rec.status = PenLifecycleStatus::Frozen {
                                    equiv_seq: local_state
                                        .equiv_seq()
                                        .unwrap_or(local_state.head_seq()),
                                };
                                store.upsert_pen(frozen_rec)?;
                                if cli.json {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&serde_json::json!({
                                            "group_id": rec.group_id.to_hex(),
                                            "head_seq": local_state.head_seq(),
                                            "owner_epoch": local_state.owner_epoch(),
                                            "gmk_epoch": local_state.gmk_epoch(),
                                            "device_pubkey": rec.device_pubkey.to_hex(),
                                            "wrapped_gmk_bytes": 0,
                                            "gmk_unwrap_ok": false,
                                            "revoked": false,
                                            "layer0_revocation_confirmed": true,
                                            "registry_access_denied": true,
                                            "allowed_relay_urls": Vec::<String>::new(),
                                        }))?
                                    );
                                } else {
                                    println!(
                                        "Pen {} frozen by verified Layer-0 equivocation at seq={} (GMK wiped pending RotateOwner).",
                                        rec.group_id.to_hex(),
                                        local_state.head_seq()
                                    );
                                }
                                return Ok(());
                            }
                        }

                        warn!(
                            group_id = %rec.group_id.to_hex(),
                            device_pubkey = %rec.device_pubkey.to_hex(),
                            "hogman-registry returned HTTP 403 Forbidden without signed Layer-0 revocation proof; preserving local GMK and pen state"
                        );
                        let preserved_relays: Vec<String> = rec
                            .allowed_relay_urls
                            .iter()
                            .map(Url::to_string)
                            .collect();
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "group_id": rec.group_id.to_hex(),
                                    "head_seq": rec.head_seq,
                                    "owner_epoch": rec.owner_epoch,
                                    "gmk_epoch": rec.gmk_epoch,
                                    "device_pubkey": rec.device_pubkey.to_hex(),
                                    "wrapped_gmk_bytes": 0,
                                    "gmk_unwrap_ok": false,
                                    "revoked": false,
                                    "layer0_revocation_confirmed": false,
                                    "registry_access_denied": true,
                                    "allowed_relay_urls": preserved_relays,
                                }))?
                            );
                        } else {
                            println!(
                                "Registry denied access (HTTP 403) for device {} in pen {} without signed Layer-0 revocation; local GMK and state preserved.",
                                rec.device_pubkey.to_hex(),
                                rec.group_id.to_hex()
                            );
                        }
                        return Ok(());
                    }
                }
                Err(err) => return Err(err.into()),
            };

            let state = reconstruct_and_verify_entries(
                &mut store,
                &client,
                auth_sk,
                &rec.group_id,
                stored_entries,
            )
            .await?;

            let device_revoked = state.revoked_pubkeys().contains(&rec.device_pubkey);
            if device_revoked {
                keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
                store.save_pen_authority_log(&state)?;
                store.quarantine_pen(
                    &rec.group_id,
                    "RevokeDevice(self) confirmed in Layer-0 authority log",
                    Some(state.head_seq()),
                )?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "group_id": rec.group_id.to_hex(),
                            "head_seq": state.head_seq(),
                            "owner_epoch": state.owner_epoch(),
                            "gmk_epoch": state.gmk_epoch(),
                            "device_pubkey": rec.device_pubkey.to_hex(),
                            "wrapped_gmk_bytes": 0,
                            "gmk_unwrap_ok": false,
                            "revoked": true,
                            "layer0_revocation_confirmed": true,
                            "registry_access_denied": false,
                            "allowed_relay_urls": Vec::<String>::new(),
                        }))?
                    );
                } else {
                    println!(
                        "Device {} revoked in Layer-0 at seq={} (GMK wiped; pen Quarantined).",
                        rec.device_pubkey.to_hex(),
                        state.head_seq()
                    );
                }
                return Ok(());
            }

            if !state.active_devices().contains_key(&rec.device_pubkey) {
                bail!(
                    "device {} is not active in pen {} authority log (seq={})",
                    rec.device_pubkey.to_hex(),
                    rec.group_id.to_hex(),
                    state.head_seq()
                );
            }

            if state.is_frozen() {
                keychain.delete_secret(&KeychainSlot::pen_gmk(rec.group_id))?;
                let mut frozen_rec = store
                    .get_pen(&rec.group_id)
                    .cloned()
                    .unwrap_or_else(|| rec.clone());
                frozen_rec.zeroize_gmk_and_caches();
                frozen_rec.status = PenLifecycleStatus::Frozen {
                    equiv_seq: state.equiv_seq().unwrap_or(state.head_seq()),
                };
                store.upsert_pen(frozen_rec)?;
                store.save_pen_authority_log(&state)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "group_id": rec.group_id.to_hex(),
                            "head_seq": state.head_seq(),
                            "owner_epoch": state.owner_epoch(),
                            "gmk_epoch": state.gmk_epoch(),
                            "device_pubkey": rec.device_pubkey.to_hex(),
                            "wrapped_gmk_bytes": 0,
                            "gmk_unwrap_ok": false,
                            "revoked": false,
                            "layer0_revocation_confirmed": true,
                            "registry_access_denied": false,
                            "allowed_relay_urls": Vec::<String>::new(),
                        }))?
                    );
                } else {
                    println!(
                        "Pen {} frozen by verified Layer-0 equivocation at seq={} (GMK wiped pending RotateOwner).",
                        rec.group_id.to_hex(),
                        state.head_seq()
                    );
                }
                return Ok(());
            }

            let wrapped = match client
                .fetch_device_wrap(
                    &sk_transport,
                    &rec.group_id,
                    state.owner_epoch(),
                    state.gmk_epoch(),
                    &rec.device_pubkey,
                )
                .await?
            {
                Some(w) => w,
                None => find_inline_wrap_for_device(&state, &rec.device_pubkey).ok_or_else(
                    || {
                        anyhow::anyhow!(
                            "no WrappedGmk found for device {} at owner_epoch={}, gmk_epoch={}",
                            rec.device_pubkey.to_hex(),
                            state.owner_epoch(),
                            state.gmk_epoch()
                        )
                    },
                )?,
            };
            let wrapped_gmk_bytes = wrapped.to_canonical_cbor()?.len();
            let kem_kp = load_device_hybrid_kem(&keychain, rec.group_id)?;
            let gmk = unwrap_gmk(
                &wrapped,
                &kem_kp,
                &rec.group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &rec.device_pubkey,
                &state.key_commit(),
            )?;
            store_pen_gmk(&keychain, rec.group_id, &gmk)?;

            let decrypted_dir = decrypt_latest_directory(&state, &gmk);
            let allowed_relays = parse_and_validate_relays(
                &meta.allowed_relay_urls,
                cli.allow_insecure_http,
            )?;

            let mut updated_rec = store
                .get_pen(&rec.group_id)
                .cloned()
                .unwrap_or_else(|| rec.clone());
            if save_registry {
                updated_rec.registry_url = target_registry;
            }
            updated_rec.head_seq = state.head_seq();
            updated_rec.head_hash = state.head_hash();
            updated_rec.owner_epoch = state.owner_epoch();
            updated_rec.min_owner_epoch = updated_rec.min_owner_epoch.max(state.owner_epoch());
            updated_rec.recovery_epoch = state.recovery_epoch();
            updated_rec.gmk_epoch = state.gmk_epoch();
            updated_rec.pk_owner = state.pk_owner();
            updated_rec.pk_recovery = state.pk_recovery();
            if !allowed_relays.is_empty() {
                updated_rec.allowed_relay_urls = allowed_relays;
            }
            updated_rec.status = if state.is_frozen() {
                PenLifecycleStatus::Frozen {
                    equiv_seq: state.equiv_seq().unwrap_or(state.head_seq()),
                }
            } else {
                PenLifecycleStatus::Active
            };
            if let Some(dir) = decrypted_dir {
                let placeholder_slug = format!("pen-{}", &rec.group_id.to_hex()[..12]);
                if updated_rec.pen_slug == placeholder_slug
                    && validate_pen_slug(&dir.pen_slug).is_ok()
                {
                    updated_rec.pen_slug = dir.pen_slug.clone();
                }
                updated_rec.directory = Some(dir);
            }
            store.upsert_pen(updated_rec)?;
            store.save_pen_authority_log(&state)?;

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": rec.group_id.to_hex(),
                        "head_seq": state.head_seq(),
                        "owner_epoch": state.owner_epoch(),
                        "gmk_epoch": state.gmk_epoch(),
                        "device_pubkey": rec.device_pubkey.to_hex(),
                        "wrapped_gmk_bytes": wrapped_gmk_bytes,
                        "gmk_unwrap_ok": true,
                        "revoked": false,
                        "layer0_revocation_confirmed": false,
                        "registry_access_denied": false,
                        "allowed_relay_urls": meta.allowed_relay_urls,
                    }))?
                );
            } else {
                println!(
                    "Synced pen {} (head_seq={}, owner_epoch={}, gmk_epoch={}, wrap={} B, GMK unwrapped OK).",
                    rec.group_id.to_hex(),
                    state.head_seq(),
                    state.owner_epoch(),
                    state.gmk_epoch(),
                    wrapped_gmk_bytes,
                );
            }
            Ok(())
        }

        Commands::IssueGrant {
            pen,
            host_pubkey,
            subpen,
            scope_salt,
            ttl_days,
            offline,
        } => {
            if !(1..=90).contains(&ttl_days) {
                bail!("--ttl-days must be between 1 and 90 (got {ttl_days})");
            }
            let host_pk = Ed25519PublicKey::from_hex(&host_pubkey)?;
            host_pk.validate()?;

            let mut store = ClientStore::open(state_dir.clone())?;
            let Some(rec) = store.find_by_slug(&pen).cloned() else {
                bail!("pen '{pen}' not found in local state");
            };
            let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
            let sk_owner = load_owner_secret_key(&keychain, rec.group_id)?;

            let (mut state, client_opt) = sync_owner_log_or_local(
                &mut store,
                &rec,
                &sk_owner,
                cli.allow_insecure_http,
                offline,
            )
            .await?;

            let grant_id = GrantId::generate()?;
            let now_unix = unix_now_secs();
            let expires_at_unix = now_unix
                .checked_add((ttl_days as i64).saturating_mul(86_400))
                .ok_or_else(|| anyhow::anyhow!("grant expiry timestamp overflow"))?;

            let (scope, scope_str, subpen_id_out, commit_out, ns1_grant_sig) = match subpen {
                None => {
                    if scope_salt.is_some() {
                        bail!("--scope-salt can only be passed together with --subpen");
                    }
                    let sig = sign_acme_root_grant(
                        &sk_owner,
                        &rec.group_id,
                        state.owner_epoch(),
                        &grant_id,
                        &host_pk,
                        expires_at_unix,
                    );
                    (CertGrantScope::RootPen, "root", None, None, sig)
                }
                Some(subpen_slug) => {
                    validate_subpen_slug(&subpen_slug)?;
                    let salt = match scope_salt {
                        Some(ref s) => ScopeSalt::from_hex(s)?,
                        None => rec
                            .directory
                            .as_ref()
                            .and_then(|d| {
                                d.subpens
                                    .values()
                                    .find(|sp| sp.slug == subpen_slug)
                                    .map(|sp| sp.scope_salt)
                            })
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "--scope-salt is required for Sub-Pen '{subpen_slug}' (not cached locally)"
                                )
                            })?,
                    };
                    let dns_scope_commit =
                        compute_dns_scope_commit(&rec.group_id, &subpen_slug, &salt)?;
                    let subpen_id = state
                        .subpen_commits()
                        .iter()
                        .find_map(|(id, commit)| {
                            if commit.ct_eq(&dns_scope_commit) {
                                Some(*id)
                            } else {
                                None
                            }
                        })
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "no active Sub-Pen matching (subpen='{subpen_slug}', scope_salt) found in Layer-0 state"
                            )
                        })?;
                    let sig = sign_acme_subpen_grant(
                        &sk_owner,
                        &rec.group_id,
                        state.owner_epoch(),
                        &grant_id,
                        &host_pk,
                        &dns_scope_commit,
                        expires_at_unix,
                    );
                    (
                        CertGrantScope::SubPen {
                            subpen_id,
                            dns_scope_commit,
                        },
                        "subpen",
                        Some(subpen_id.to_hex()),
                        Some(dns_scope_commit.to_hex()),
                        sig,
                    )
                }
            };

            let next_seq = state.head_seq() + 1;
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: next_seq,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::IssueCertGrant(IssueCertGrantOp {
                    grant_id,
                    host_pubkey: host_pk,
                    scope,
                    expires_at_unix,
                    ns1_grant_sig,
                }),
            }
            .sign(&sk_owner)?;

            state.apply_entry(entry.clone(), None)?;
            store.persist_pending_op(&entry)?;
            let mut registry_synced = false;
            if let Some(client) = client_opt {
                client
                    .append_entry(&sk_owner, &rec.group_id, &entry, None, &[])
                    .await?;
                store.clear_pending_op(&rec.group_id, entry.body.seq)?;
                registry_synced = true;
            }

            let mut updated_rec = store
                .get_pen(&rec.group_id)
                .cloned()
                .unwrap_or_else(|| rec.clone());
            updated_rec.head_seq = state.head_seq();
            updated_rec.head_hash = state.head_hash();
            updated_rec.owner_epoch = state.owner_epoch();
            store.upsert_pen(updated_rec)?;
            store.save_pen_authority_log(&state)?;

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": rec.group_id.to_hex(),
                        "grant_id": grant_id.to_hex(),
                        "host_pubkey": host_pk.to_hex(),
                        "signer_pubkey": sk_owner.public_key().to_hex(),
                        "scope": scope_str,
                        "subpen_id": subpen_id_out,
                        "dns_scope_commit": commit_out,
                        "owner_epoch": state.owner_epoch(),
                        "expires_at_unix": expires_at_unix,
                        "entry_seq": entry.body.seq,
                        "registry_synced": registry_synced,
                    }))?
                );
            } else {
                println!(
                    "Issued {scope_str} ACME CertGrant {} for host {} in pen '{}' (seq={}, expires_at={}).",
                    grant_id.to_hex(),
                    host_pk.to_hex(),
                    rec.pen_slug,
                    entry.body.seq,
                    expires_at_unix,
                );
            }
            Ok(())
        }

        Commands::Kick {
            pen,
            device,
            confirm,
        } => {
            if !confirm {
                bail!(
                    "RevokeDevice is a high-privilege Owner mutation; pass --confirm to proceed"
                );
            }
            let target_pk = Ed25519PublicKey::from_hex(&device)?;
            let mut store = ClientStore::open(state_dir.clone())?;
            let Some(rec) = store.find_by_slug(&pen).cloned() else {
                bail!("pen '{pen}' not found");
            };
            let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
            let sk_owner = load_owner_secret_key(&keychain, rec.group_id)?;

            let client = RegistryClient::new(rec.registry_url.clone(), cli.allow_insecure_http)?;
            let (mut state, _meta) =
                sync_authority_state_from_registry(&mut store, &client, &sk_owner, &rec.group_id)
                    .await?;

            if !state.active_devices().contains_key(&target_pk) {
                bail!(
                    "device {} is not an active device in pen '{}'",
                    target_pk.to_hex(),
                    rec.pen_slug
                );
            }

            let new_gmk = Gmk::generate()?;
            let owner_epoch = state.owner_epoch();
            let next_gmk_epoch = state.max_seen_gmk_epoch() + 1;
            let next_seq = state.head_seq() + 1;
            let key_commit =
                compute_key_commit(&rec.group_id, owner_epoch, next_gmk_epoch, &new_gmk);
            let recovery_wrap = wrap_gmk(
                &new_gmk,
                state.ek_recovery(),
                &rec.group_id,
                owner_epoch,
                next_gmk_epoch,
                &state.pk_recovery(),
            )?;

            let mut dir_snap = rec.directory.clone().unwrap_or_else(|| DirectorySnapshot {
                pen_name: rec.pen_slug.clone(),
                pen_slug: rec.pen_slug.clone(),
                ..Default::default()
            });
            dir_snap.members.remove(&target_pk);
            let enc_dir = encrypt_directory(
                &new_gmk,
                &rec.group_id,
                owner_epoch,
                next_gmk_epoch,
                next_seq,
                &sk_owner.public_key(),
                &dir_snap,
            )?;

            let revoke_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: rec.group_id,
                seq: next_seq,
                prev_hash: state.head_hash(),
                owner_epoch,
                recovery_epoch: state.recovery_epoch(),
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(state.ek_recovery().wrap_alg),
                op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                    device_pubkey: target_pk,
                    gmk_epoch: next_gmk_epoch,
                    key_commit,
                    recovery_wrap,
                    directory: enc_dir,
                })),
            }
            .sign(&sk_owner)?;

            state.apply_entry(revoke_entry.clone(), None)?;

            // Wrap rotated GMK to every remaining active device (excluding the revoked device).
            let mut wraps = Vec::with_capacity(state.active_devices().len());
            for (dev_pk, dev_rec) in state.active_devices() {
                let wrapped = wrap_gmk(
                    &new_gmk,
                    &dev_rec.ek,
                    &rec.group_id,
                    owner_epoch,
                    next_gmk_epoch,
                    dev_pk,
                )?;
                wraps.push(WrapUpload::from_wrapped_gmk(
                    owner_epoch,
                    next_gmk_epoch,
                    dev_pk,
                    &wrapped,
                )?);
            }

            store.persist_pending_op(&revoke_entry)?;
            client
                .append_entry(&sk_owner, &rec.group_id, &revoke_entry, None, &wraps)
                .await?;
            store.clear_pending_op(&rec.group_id, revoke_entry.body.seq)?;
            let registry_synced = true;

            store_pen_gmk(&keychain, rec.group_id, &new_gmk)?;
            let mut updated_rec = store
                .get_pen(&rec.group_id)
                .cloned()
                .unwrap_or_else(|| rec.clone());
            updated_rec.head_seq = state.head_seq();
            updated_rec.head_hash = state.head_hash();
            updated_rec.gmk_epoch = state.gmk_epoch();
            updated_rec.directory = Some(dir_snap);
            store.upsert_pen(updated_rec)?;
            store.save_pen_authority_log(&state)?;

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": rec.group_id.to_hex(),
                        "revoked_device": target_pk.to_hex(),
                        "gmk_epoch": next_gmk_epoch,
                        "gmk_rotated": true,
                        "entry_seq": revoke_entry.body.seq,
                        "registry_synced": registry_synced,
                    }))?
                );
            } else {
                println!(
                    "Revoked device {} in pen '{}' (GroupID: {}, seq: {}, new GMK epoch: {}, registry_synced: {})",
                    target_pk.to_hex(),
                    rec.pen_slug,
                    rec.group_id.to_hex(),
                    revoke_entry.body.seq,
                    next_gmk_epoch,
                    registry_synced,
                );
            }
            Ok(())
        }

        Commands::Subpen { action } => match action {
            SubpenCommand::Commit { pen, subpen } => {
                validate_subpen_slug(&subpen)?;
                let store = ClientStore::open(state_dir)?;
                let Some(rec) = store.find_by_slug(&pen) else {
                    bail!("pen '{pen}' not found");
                };
                let subpen_id = SubPenId::generate()?;
                let salt = ScopeSalt::generate()?;
                let commit = compute_dns_scope_commit(&rec.group_id, &subpen, &salt)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": rec.group_id.to_hex(),
                        "subpen_id": subpen_id.to_hex(),
                        "subpen_slug": subpen,
                        "scope_salt": salt.to_hex(),
                        "dns_scope_commit": commit.to_hex(),
                    }))?
                );
                Ok(())
            }
            SubpenCommand::Create {
                pen,
                subpen,
                admin_device,
                offline,
            } => {
                validate_subpen_slug(&subpen)?;
                let mut store = ClientStore::open(state_dir.clone())?;
                let Some(rec) = store.find_by_slug(&pen).cloned() else {
                    bail!("pen '{pen}' not found");
                };
                let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
                let sk_owner = load_owner_secret_key(&keychain, rec.group_id)?;

                let (mut state, client_opt) = sync_owner_log_or_local(
                    &mut store,
                    &rec,
                    &sk_owner,
                    cli.allow_insecure_http,
                    offline,
                )
                .await?;

                let admin_pk = match admin_device {
                    Some(ref hex_pk) => {
                        let pk = Ed25519PublicKey::from_hex(hex_pk)?;
                        pk.validate()?;
                        pk
                    }
                    None => rec.device_pubkey,
                };
                if !state.active_devices().contains_key(&admin_pk) {
                    bail!(
                        "Sub-Pen admin device {} is not an active device in pen '{}'",
                        admin_pk.to_hex(),
                        rec.pen_slug
                    );
                }

                let subpen_id = SubPenId::generate()?;
                let salt = ScopeSalt::generate()?;
                let dns_scope_commit = compute_dns_scope_commit(&rec.group_id, &subpen, &salt)?;
                let ns1_delegation_sig = sign_acme_subpen_delegation(
                    &sk_owner,
                    &rec.group_id,
                    state.owner_epoch(),
                    &subpen_id,
                    &admin_pk,
                    &dns_scope_commit,
                );

                let next_seq = state.head_seq() + 1;
                let entry = UnsignedLogEntry {
                    protocol_version: PROTOCOL_VERSION,
                    group_id: rec.group_id,
                    seq: next_seq,
                    prev_hash: state.head_hash(),
                    owner_epoch: state.owner_epoch(),
                    recovery_epoch: state.recovery_epoch(),
                    author: sk_owner.public_key(),
                    co_signer: None,
                    sig_alg: SigAlg::Ed25519,
                    wrap_alg: None,
                    op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
                        subpen_id,
                        device_pubkey: admin_pk,
                        dns_scope_commit,
                        ns1_delegation_sig,
                    }),
                }
                .sign(&sk_owner)?;

                state.apply_entry(entry.clone(), None)?;
                store.persist_pending_op(&entry)?;
                let mut registry_synced = false;
                if let Some(client) = client_opt {
                    client
                        .append_entry(&sk_owner, &rec.group_id, &entry, None, &[])
                        .await?;
                    store.clear_pending_op(&rec.group_id, entry.body.seq)?;
                    registry_synced = true;
                }

                let mut updated_rec = store
                    .get_pen(&rec.group_id)
                    .cloned()
                    .unwrap_or_else(|| rec.clone());
                updated_rec.head_seq = state.head_seq();
                updated_rec.head_hash = state.head_hash();
                let dir = updated_rec.directory.get_or_insert_with(|| DirectorySnapshot {
                    pen_name: updated_rec.pen_slug.clone(),
                    pen_slug: updated_rec.pen_slug.clone(),
                    ..Default::default()
                });
                dir.subpens.insert(
                    subpen_id,
                    SubPenProfile {
                        name: subpen.clone(),
                        slug: subpen.clone(),
                        scope_salt: salt,
                    },
                );
                store.upsert_pen(updated_rec)?;
                store.save_pen_authority_log(&state)?;

                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "group_id": rec.group_id.to_hex(),
                            "subpen_id": subpen_id.to_hex(),
                            "subpen_slug": subpen,
                            "scope_salt": salt.to_hex(),
                            "dns_scope_commit": dns_scope_commit.to_hex(),
                            "entry_seq": entry.body.seq,
                            "registry_synced": registry_synced,
                        }))?
                    );
                } else {
                    println!(
                        "Created Sub-Pen '{subpen}' (subpen_id={}, seq={}, registry_synced={}).",
                        subpen_id.to_hex(),
                        entry.body.seq,
                        registry_synced,
                    );
                }
                Ok(())
            }
        },

        Commands::Share { action } => match action {
            ShareCommand::Url {
                pen,
                share,
                subpen,
                apex,
            } => {
                let label = ShareLabel::new(&share, subpen.as_deref(), &pen)?;
                let fqdn = label.to_fqdn(&apex)?;
                let url = format!("https://{fqdn}/");
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "fqdn": fqdn,
                            "url": url,
                        }))?
                    );
                } else {
                    println!("{url}");
                }
                Ok(())
            }
            ShareCommand::Pac {
                pen,
                port,
                apex,
                no_fail_closed,
            } => {
                let entry = PacPenEntry::new(pen, apex, port)?;
                let script = generate_static_pac(&[entry], !no_fail_closed)?;
                print!("{script}");
                Ok(())
            }
        },

        Commands::Game { action } => match action {
            GameCommand::Connect {
                pen,
                share_fqdn,
                peer,
                direct_addrs,
                local_tcp_port,
                local_udp_port,
                client_addr,
                proto,
            } => {
                let store = ClientStore::open(state_dir.clone())?;
                let Some(rec) = store.find_by_slug(&pen) else {
                    bail!("pen '{pen}' not found");
                };
                if rec.is_quarantined() {
                    bail!("pen '{pen}' is Quarantined; run `hogman recover` before connecting");
                }
                for relay in &rec.allowed_relay_urls {
                    validate_control_plane_url("relay", relay, cli.allow_insecure_http)?;
                }
                let peer_pk = Ed25519PublicKey::from_hex(&peer)?;
                let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
                let master_seed = load_or_init_master_seed(&keychain)?;
                let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);

                let mut ep_cfg = PenEndpointConfig::new(
                    *rec.group_id.as_bytes(),
                    *sk_transport.as_bytes(),
                    rec.allowed_relay_urls.clone(),
                );
                ep_cfg.allow_insecure_http = cli.allow_insecure_http;
                if ep_cfg.allowed_relay_urls.is_empty() {
                    ep_cfg.allow_relay_disabled = true;
                }
                let endpoint = ManagedPenEndpoint::bind(ep_cfg).await?;

                let mut host_addr = PeerEndpointAddr::new(*peer_pk.as_bytes());
                for addr in direct_addrs {
                    host_addr = host_addr.with_direct_addr(addr);
                }
                for relay in &rec.allowed_relay_urls {
                    host_addr = host_addr.with_relay_url(relay.clone());
                }

                let tunnel = GameClientTunnel::start(
                    endpoint.clone(),
                    GameTunnelConfig {
                        share_fqdn,
                        host_addr,
                        protocol: proto.into(),
                        local_tcp_port,
                        local_udp_port,
                        auto_reconnect: true,
                        client_addr,
                        udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
                    },
                )
                .await?;

                if let Some(tcp) = tunnel.local_tcp_addr() {
                    println!("Direct-Only Game TCP listening on {tcp}");
                }
                if let Some(udp) = tunnel.local_udp_addr() {
                    println!("Direct-Only Game UDP listening on {udp}");
                }
                println!("Press Ctrl-C to stop.");
                let _ = tokio::signal::ctrl_c().await;
                tunnel.shutdown().await;
                endpoint.shutdown().await;
                Ok(())
            }
        },

        Commands::Recover {
            pen,
            rollback_to_seq,
            authority_log,
        } => {
            let mut store = ClientStore::open(state_dir)?;
            let Some(rec) = store.find_by_slug(&pen).cloned() else {
                bail!("pen '{pen}' not found");
            };
            eprintln!("Enter 24-word BIP-39 recovery phrase on stdin:");
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            let phrase = RecoveryPhrase::parse(line.trim())?;
            line.zeroize();

            let derived = phrase.derive_secrets();
            if derived.pk_recovery() != rec.pk_recovery {
                bail!(
                    "derived recovery public key does not match pinned pk_recovery for pen '{pen}'"
                );
            }

            let loaded_state = match authority_log {
                Some(ref path) => {
                    let st = load_authority_state_from_file_with_pin(
                        path,
                        &rec.genesis_hash,
                        &rec.genesis_pk_owner,
                        rec.min_owner_epoch,
                    )?;
                    rec.verify_authority_state(&st)?;
                    Some(st)
                }
                None => store.load_pen_authority_log(&rec.group_id)?,
            };
            let reactivated = match loaded_state {
                Some(ref st) => find_reactivated_devices_on_rollback(
                    st,
                    rollback_to_seq,
                    rec.directory.as_ref(),
                )?,
                None => Vec::new(),
            };
            let warning = format_reactivated_devices_warning(&reactivated, rollback_to_seq);

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "pen_slug": rec.pen_slug,
                        "group_id": rec.group_id.to_hex(),
                        "owner_epoch": rec.owner_epoch,
                        "next_owner_epoch": rec.owner_epoch + 1,
                        "rollback_to_seq": rollback_to_seq,
                        "reactivated_devices": reactivated,
                        "warning": warning,
                    }))?
                );
            } else {
                println!(
                    "Verified pinned pk_recovery for pen '{}' (owner_epoch={} -> {}, rollback_to_seq={rollback_to_seq}).",
                    rec.pen_slug,
                    rec.owner_epoch,
                    rec.owner_epoch + 1
                );
                if let Some(msg) = warning {
                    println!("\n{msg}");
                }
            }
            Ok(())
        }

        Commands::Admin { pairing_ttl_secs } => {
            let store = ClientStore::open(state_dir)?;
            let snapshot = build_dashboard_snapshot(&store);
            let server = AdminUiServer::start(AdminUiConfig {
                pairing_ttl: Duration::from_secs(pairing_ttl_secs.max(10)),
                owner_confirm_gate: Arc::new(DenyAllOwnerConfirmGate),
                initial_snapshot: snapshot,
                ..AdminUiConfig::default()
            })
            .await?;

            println!("Hogman V2 Local Admin UI: {}", server.url());
            println!(
                "Single-use pairing code (TTL {}s): {}",
                pairing_ttl_secs,
                server.initial_pairing_code()
            );
            println!("Press Ctrl-C to stop.");
            let _ = tokio::signal::ctrl_c().await;
            server.shutdown().await;
            Ok(())
        }

        Commands::Doctor {
            relays,
            proxy,
            socket,
        } => {
            let report = run_doctor(&DoctorConfig {
                relay_urls: relays,
                proxy_url: proxy,
                daemon_socket_path: Some(socket.unwrap_or(default_sock)),
                state_dir: Some(state_dir),
                allow_insecure_http: cli.allow_insecure_http,
                ..DoctorConfig::default()
            })
            .await;

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", report.render_plain());
            }
            if !report.is_healthy() {
                bail!("hogman doctor detected one or more failures");
            }
            Ok(())
        }

        Commands::NativeHost {
            socket,
            print_manifest,
            extension_ids,
        } => {
            if let Some(browser) = print_manifest {
                let exe = std::env::current_exe()?;
                let ids: Vec<&str> = extension_ids.iter().map(String::as_str).collect();
                let manifest = match browser {
                    BrowserTarget::Chrome => chrome_native_manifest_json(&exe, &ids),
                    BrowserTarget::Firefox => firefox_native_manifest_json(&exe, &ids),
                };
                println!("{manifest}");
                return Ok(());
            }

            let sock_path = socket.unwrap_or(default_sock);
            let cancel = CancellationToken::new();

            #[cfg(unix)]
            let source: Arc<dyn crate::native_host::DaemonSnapshotSource> = Arc::new(
                crate::native_host::UnixSocketSnapshotSource::new(sock_path),
            );
            #[cfg(windows)]
            let source: Arc<dyn crate::native_host::DaemonSnapshotSource> = Arc::new(
                crate::native_host::NamedPipeSnapshotSource::new(
                    sock_path.to_string_lossy().into_owned(),
                ),
            );

            run_native_host_loop(
                tokio::io::stdin(),
                tokio::io::stdout(),
                source,
                None,
                cancel,
            )
            .await?;
            Ok(())
        }

        Commands::Daemon { socket, admin } => {
            let store = ClientStore::open(state_dir)?;
            let sock_path = socket.unwrap_or(default_sock);
            let entries: Vec<NativePenEntry> = store
                .list_pens()
                .into_iter()
                .filter_map(|p| {
                    NativePenEntry::new(p.pen_slug.clone(), p.pen_apex.clone(), 0, false).ok()
                })
                .collect();
            let initial_snap = NativeHostSnapshot::v2(entries);

            #[cfg(unix)]
            let daemon_ipc =
                crate::native_host::UnixDaemonSnapshotServer::bind(sock_path.clone(), initial_snap)?;
            #[cfg(not(unix))]
            let _ = (&sock_path, &initial_snap);

            let admin_server = if admin {
                let srv = AdminUiServer::start(AdminUiConfig {
                    pairing_ttl: DEFAULT_PAIRING_TTL,
                    owner_confirm_gate: Arc::new(DenyAllOwnerConfirmGate),
                    initial_snapshot: build_dashboard_snapshot(&store),
                    ..AdminUiConfig::default()
                })
                .await?;
                println!("Local Admin UI: {}", srv.url());
                println!("Pairing code:   {}", srv.initial_pairing_code());
                Some(srv)
            } else {
                None
            };

            println!("Hogman V2 daemon running (socket: {}). Press Ctrl-C to stop.", sock_path.display());
            let _ = tokio::signal::ctrl_c().await;

            if let Some(srv) = admin_server {
                srv.shutdown().await;
            }
            #[cfg(unix)]
            daemon_ipc.shutdown().await;

            let _ = (IpAddr::V4(Ipv4Addr::LOCALHOST), watch::channel::<()>(()));
            Ok(())
        }
    }
}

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

#[allow(clippy::too_many_arguments)]
fn prepare_join_with_secret(
    state_dir: &std::path::Path,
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
    state_dir: &std::path::Path,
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

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn parse_invite_id_hex(raw: &str) -> anyhow::Result<InviteId> {
    let id_raw = hex::decode(raw).context("invalid hex invite_id")?;
    let id_arr: [u8; 16] = id_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("invite_id must be 16 bytes (32 hex chars)"))?;
    Ok(InviteId(id_arr))
}

fn resolve_pinned_pen<'a>(
    store: &'a ClientStore,
    group_id: Option<&str>,
    pen: Option<&str>,
) -> anyhow::Result<&'a PenClientRecord> {
    match (group_id, pen) {
        (Some(gid_hex), Some(slug)) => {
            let gid = GroupId::from_hex(gid_hex)?;
            let by_gid = store
                .get_pen(&gid)
                .ok_or_else(|| anyhow::anyhow!("unpinned pen {gid_hex}; run `hogman init` or `hogman join` first"))?;
            if by_gid.pen_slug != slug {
                bail!(
                    "--group-id {gid_hex} refers to pen '{}', not '--pen {slug}'",
                    by_gid.pen_slug
                );
            }
            Ok(by_gid)
        }
        (Some(gid_hex), None) => {
            let gid = GroupId::from_hex(gid_hex)?;
            store
                .get_pen(&gid)
                .ok_or_else(|| anyhow::anyhow!("unpinned pen {gid_hex}; run `hogman init` or `hogman join` first"))
        }
        (None, Some(slug)) => store
            .find_by_slug(slug)
            .ok_or_else(|| anyhow::anyhow!("pen '{slug}' not found in local state")),
        (None, None) => bail!("pass either --group-id <hex64> or --pen <slug>"),
    }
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

async fn sync_owner_log_or_local(
    store: &mut ClientStore,
    rec: &PenClientRecord,
    sk_owner: &Ed25519SecretKey,
    allow_insecure_http: bool,
    offline: bool,
) -> anyhow::Result<(AuthorityState, Option<RegistryClient>)> {
    if offline {
        let state = store
            .load_pen_authority_log(&rec.group_id)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no local authority log found for pen '{}' in --offline mode",
                    rec.pen_slug
                )
            })?;
        Ok((state, None))
    } else {
        let client = RegistryClient::new(rec.registry_url.clone(), allow_insecure_http)?;
        let (state, _meta) =
            sync_authority_state_from_registry(store, &client, sk_owner, &rec.group_id).await?;
        Ok((state, Some(client)))
    }
}

async fn sync_authority_state_from_registry(
    store: &mut ClientStore,
    client: &RegistryClient,
    signer_sk: &Ed25519SecretKey,
    group_id: &GroupId,
) -> anyhow::Result<(AuthorityState, EntriesMeta)> {
    let (stored, meta) = client
        .fetch_entries_paginated(signer_sk, group_id, 0)
        .await?;
    let state =
        reconstruct_and_verify_entries(store, client, signer_sk, group_id, stored).await?;
    Ok((state, meta))
}

async fn reconstruct_and_verify_entries(
    store: &mut ClientStore,
    client: &RegistryClient,
    signer_sk: &Ed25519SecretKey,
    group_id: &GroupId,
    mut stored: Vec<StoredEntry>,
) -> anyhow::Result<AuthorityState> {
    if stored.is_empty() {
        bail!("registry returned zero authority log entries for pen {}", group_id.to_hex());
    }
    stored.sort_by_key(|e| e.seq);

    let mut pairs: Vec<(hogman_dag::SignedLogEntry, Option<CheckpointBlob>)> =
        Vec::with_capacity(stored.len());
    for item in stored {
        let blob = if let LogOp::EmitCheckpoint(ref cp_op) = item.entry.body.op {
            Some(
                client
                    .fetch_checkpoint_blob(signer_sk, group_id, &cp_op.checkpoint_blob_hash)
                    .await?,
            )
        } else {
            None
        };
        pairs.push((item.entry, blob));
    }

    let contiguous = pairs
        .iter()
        .enumerate()
        .all(|(idx, (e, _))| e.body.seq == (idx as u64) + 1);
    let latest_cp_idx = pairs
        .iter()
        .enumerate()
        .skip(1)
        .rfind(|(_, (e, b))| matches!(e.body.op, LogOp::EmitCheckpoint(_)) && b.is_some())
        .map(|(i, _)| i);
    let reconstruct_from_cp =
        |store: &mut ClientStore, cp_idx: usize| -> anyhow::Result<AuthorityState> {
            let genesis = &pairs[0].0;
            let spine: Vec<_> = pairs[1..cp_idx]
                .iter()
                .filter(|(e, _)| e.body.op.is_spine_op())
                .map(|(e, _)| e.clone())
                .collect();
            let (cp_entry, cp_blob_opt) = &pairs[cp_idx];
            let cp_blob = cp_blob_opt
                .as_ref()
                .expect("checkpoint blob checked present");
            let tail = &pairs[cp_idx + 1..];
            Ok(store.verify_and_load_cold_start_spine(
                group_id, genesis, &spine, cp_entry, cp_blob, tail,
            )?)
        };
    let state = if contiguous {
        match store.verify_and_sync_entries(group_id, pairs.clone()) {
            Ok(st) => st,
            Err(crate::CliError::Dag(hogman_dag::DagError::RollbackRejected(_)))
                if latest_cp_idx.is_some() =>
            {
                // Active chain after RotateOwner rollback past a GMK-rotating op may jump over
                // rolled-back gmk_epochs; verify cleanly via spine + checkpoint.
                reconstruct_from_cp(store, latest_cp_idx.expect("checked Some"))?
            }
            Err(err) => return Err(err.into()),
        }
    } else {
        let cp_idx = latest_cp_idx.ok_or_else(|| {
            anyhow::anyhow!("compacted registry log is missing checkpoint entry/blob")
        })?;
        reconstruct_from_cp(store, cp_idx)?
    };
    Ok(state)
}

fn find_inline_wrap_for_device(
    state: &AuthorityState,
    device_pubkey: &Ed25519PublicKey,
) -> Option<WrappedGmk> {
    let target_owner_epoch = state.owner_epoch();
    let target_gmk_epoch = state.gmk_epoch();
    let mut cur_gmk_epoch = 1u64;
    let mut found: Option<WrappedGmk> = None;
    for seq in 1..=state.head_seq() {
        let Some(entry) = state.entry(seq) else {
            continue;
        };
        if let Some((op_gmk_epoch, _, _)) = entry.body.op.recovery_wrap_info() {
            cur_gmk_epoch = op_gmk_epoch;
        }
        if entry.body.owner_epoch != target_owner_epoch || cur_gmk_epoch != target_gmk_epoch {
            continue;
        }
        match &entry.body.op {
            LogOp::Genesis(g) if g.initial_device_pubkey == *device_pubkey => {
                found = Some(g.initial_device_wrap.clone());
            }
            LogOp::AddDevice(a) if a.device_pubkey == *device_pubkey => {
                found = Some(a.device_wrap.clone());
            }
            _ => {}
        }
    }
    found
}

fn decrypt_latest_directory(state: &AuthorityState, gmk: &Gmk) -> Option<DirectorySnapshot> {
    let target_owner_epoch = state.owner_epoch();
    let target_gmk_epoch = state.gmk_epoch();
    for seq in (1..=state.head_seq()).rev() {
        let Some(entry) = state.entry(seq) else {
            continue;
        };
        let (op_gmk_epoch, enc_dir, alt_author) = match &entry.body.op {
            LogOp::Genesis(g) => (1, &g.directory, None),
            LogOp::RevokeDevice(r) => (r.gmk_epoch, &r.directory, None),
            LogOp::Relink(r) => (r.gmk_epoch, &r.directory, None),
            LogOp::RotateOwner(r) => (r.gmk_epoch, &r.directory, Some(r.pk_owner_new)),
            LogOp::RotateRecoveryKey(r) => (r.gmk_epoch, &r.directory, None),
            _ => continue,
        };
        if entry.body.owner_epoch != target_owner_epoch || op_gmk_epoch != target_gmk_epoch {
            continue;
        }
        if let Ok(snap) = decrypt_directory(
            gmk,
            &state.group_id(),
            entry.body.owner_epoch,
            op_gmk_epoch,
            entry.body.seq,
            &entry.body.author,
            enc_dir,
        ) {
            return Some(snap);
        }
        if let Some(pk) = alt_author
            && let Ok(snap) = decrypt_directory(
                gmk,
                &state.group_id(),
                entry.body.owner_epoch,
                op_gmk_epoch,
                entry.body.seq,
                &pk,
                enc_dir,
            )
        {
            return Some(snap);
        }
    }
    None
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

fn build_dashboard_snapshot(store: &ClientStore) -> AdminDashboardSnapshot {
    let pens = store
        .list_pens()
        .into_iter()
        .map(|p| AdminPenView {
            pen_slug: p.pen_slug.clone(),
            pen_apex: p.pen_apex.clone(),
            pen_name: p
                .directory
                .as_ref()
                .map(|d| d.pen_name.clone())
                .unwrap_or_else(|| p.pen_slug.clone()),
            status: match &p.status {
                PenLifecycleStatus::Active => "active".to_string(),
                PenLifecycleStatus::Frozen { equiv_seq } => format!("frozen(seq={equiv_seq})"),
                PenLifecycleStatus::Quarantined { reason, .. } => format!("quarantined({reason})"),
            },
            owner_epoch: p.owner_epoch,
            gmk_epoch: p.gmk_epoch,
            head_seq: p.head_seq,
            proxy_port: None,
            members: Vec::new(),
            subpens: Vec::new(),
            shares: Vec::new(),
        })
        .collect();
    AdminDashboardSnapshot {
        pens,
        applied_mutations: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::CanonicalCbor;

    #[test]
    fn clap_parses_all_v2_subcommands() {
        for argv in [
            vec!["hogman", "init", "--pen", "myfarm", "--name", "My Farm"],
            vec!["hogman", "init", "--pen", "myfarm", "--name", "My Farm", "--offline"],
            vec!["hogman", "invite", "--pen", "myfarm"],
            vec!["hogman", "invite", "--pen", "myfarm", "--offline"],
            vec![
                "hogman",
                "join",
                "--group-id",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--genesis-hash",
                "1111111111111111111111111111111111111111111111111111111111111111",
                "--pk-owner",
                "2222222222222222222222222222222222222222222222222222222222222222",
                "--invite-id",
                "00000000000000000000000000000000",
                "--registry",
                "https://registry.example.net",
                "--relay",
                "https://relay.example.net",
                "--pen",
                "myfarm",
                "--apex",
                "p.hogpen.network",
                "--invite-secret-stdin",
                "--offline",
            ],
            vec![
                "hogman",
                "approve",
                "--pen",
                "myfarm",
                "--invite-id",
                "00000000000000000000000000000000",
                "--is-host",
            ],
            vec![
                "hogman",
                "sync",
                "--group-id",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ],
            vec!["hogman", "sync", "--pen", "myfarm"],
            vec![
                "hogman",
                "sync",
                "--pen",
                "myfarm",
                "--registry",
                "https://alt-registry.example.net",
            ],
            vec![
                "hogman",
                "sync",
                "--pen",
                "myfarm",
                "--registry",
                "https://alt-registry.example.net",
                "--save-registry",
            ],
            vec![
                "hogman",
                "issue-grant",
                "--pen",
                "myfarm",
                "--host-pubkey",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--ttl-days",
                "30",
            ],
            vec![
                "hogman",
                "issue-grant",
                "--pen",
                "myfarm",
                "--host-pubkey",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--subpen",
                "dev",
                "--scope-salt",
                "3333333333333333333333333333333333333333333333333333333333333333",
            ],
            vec![
                "hogman",
                "kick",
                "--pen",
                "myfarm",
                "--device",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--confirm",
            ],
            vec!["hogman", "subpen", "commit", "--pen", "myfarm", "--subpen", "dev"],
            vec!["hogman", "subpen", "create", "--pen", "myfarm", "--subpen", "dev"],
            vec!["hogman", "share", "url", "--pen", "myfarm", "--share", "photos"],
            vec!["hogman", "share", "pac", "--pen", "myfarm", "--port", "54321"],
            vec![
                "hogman",
                "game",
                "connect",
                "--pen",
                "myfarm",
                "--share-fqdn",
                "valheim--myfarm.hogmanpens.example",
                "--peer",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ],
            vec!["hogman", "recover", "--pen", "myfarm", "--rollback-to-seq", "3"],
            vec!["hogman", "admin"],
            vec!["hogman", "doctor"],
            vec!["hogman", "native-host"],
            vec!["hogman", "daemon", "--admin"],
        ] {
            assert!(
                Cli::try_parse_from(argv.clone()).is_ok(),
                "failed parsing {argv:?}"
            );
        }

        for argv in [
            vec![
                "hogman",
                "kick",
                "--pen",
                "myfarm",
                "--device",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--confirm",
                "--offline",
            ],
            vec!["hogman", "sync", "--pen", "myfarm", "--save-registry"],
        ] {
            assert!(
                Cli::try_parse_from(argv.clone()).is_err(),
                "expected invalid CLI invocation to fail closed: {argv:?}"
            );
        }
    }

    #[test]
    fn cli_defaults_pen_apex_to_production_p_hogpen_network() {
        assert_eq!(DEFAULT_PEN_APEX, "p.hogpen.network");

        let init = Cli::try_parse_from(["hogman", "init", "--pen", "myfarm", "--name", "My Farm"])
            .expect("parse init");
        match init.command {
            Commands::Init { apex, .. } => assert_eq!(apex, "p.hogpen.network"),
            other => panic!("unexpected command: {other:?}"),
        }

        let share_url =
            Cli::try_parse_from(["hogman", "share", "url", "--pen", "myfarm", "--share", "photos"])
                .expect("parse share url");
        match share_url.command {
            Commands::Share {
                action: ShareCommand::Url { apex, .. },
            } => assert_eq!(apex, "p.hogpen.network"),
            other => panic!("unexpected command: {other:?}"),
        }

        let share_pac =
            Cli::try_parse_from(["hogman", "share", "pac", "--pen", "myfarm", "--port", "54321"])
                .expect("parse share pac");
        match share_pac.command {
            Commands::Share {
                action: ShareCommand::Pac { apex, .. },
            } => assert_eq!(apex, "p.hogpen.network"),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn default_state_dir_errors_when_xdg_and_home_unset_without_tmp_fallback() {
        assert_eq!(
            resolve_default_state_dir(Some(OsStr::new("/srv/state")), Some(OsStr::new("/srv/home")))
                .expect("xdg wins"),
            PathBuf::from("/srv/state/hogman")
        );
        assert_eq!(
            resolve_default_state_dir(None, Some(OsStr::new("/srv/home"))).expect("home fallback"),
            PathBuf::from("/srv/home/.hogman")
        );
        assert_eq!(
            resolve_default_state_dir(Some(OsStr::new("")), Some(OsStr::new("/srv/home")))
                .expect("empty xdg falls back to home"),
            PathBuf::from("/srv/home/.hogman")
        );

        let err_none = resolve_default_state_dir(None, None)
            .expect_err("must fail closed when XDG_STATE_HOME and HOME are unset");
        assert!(err_none.to_string().contains("XDG_STATE_HOME"));

        let err_empty = resolve_default_state_dir(Some(OsStr::new("")), Some(OsStr::new("")))
            .expect_err("must fail closed when XDG_STATE_HOME and HOME are empty");
        assert!(err_empty.to_string().contains("HOGMAN_STATE_DIR"));
    }

    #[tokio::test]
    async fn init_refuses_http_by_default_and_pins_deterministic_group_id_and_genesis_hash() {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut r)
            .expect("rng");
        let dir = std::env::temp_dir().join(format!("hogman-cli-init-test-{}", hex::encode(r)));

        // Plaintext http:// registry rejected by default.
        let cli_http_denied = Cli::try_parse_from([
            "hogman",
            "--state-dir",
            dir.to_str().unwrap(),
            "init",
            "--pen",
            "myfarm",
            "--name",
            "My Farm",
            "--registry",
            "http://127.0.0.1:8080",
        ])
        .unwrap();
        assert!(
            run_cli(cli_http_denied).await.is_err(),
            "http:// registry must be refused without --allow-insecure-http"
        );

        // Plaintext http:// relay also rejected by default.
        let cli_relay_denied = Cli::try_parse_from([
            "hogman",
            "--state-dir",
            dir.to_str().unwrap(),
            "init",
            "--pen",
            "myfarm",
            "--name",
            "My Farm",
            "--relay",
            "http://127.0.0.1:3340",
        ])
        .unwrap();
        assert!(
            run_cli(cli_relay_denied).await.is_err(),
            "http:// relay must be refused without --allow-insecure-http"
        );

        // Non-loopback http:// MUST STILL be rejected even with --allow-insecure-http (#4324)!
        let cli_remote_http_denied = Cli::try_parse_from([
            "hogman",
            "--state-dir",
            dir.to_str().unwrap(),
            "--allow-insecure-http",
            "init",
            "--pen",
            "myfarm",
            "--name",
            "My Farm",
            "--registry",
            "http://registry.example.com",
        ])
        .unwrap();
        assert!(
            run_cli(cli_remote_http_denied).await.is_err(),
            "non-loopback http:// registry MUST be rejected even with --allow-insecure-http"
        );

        // Explicit --allow-insecure-http succeeds for loopback (offline) and pins deterministic GroupId + genesis_hash.
        let cli_ok = Cli::try_parse_from([
            "hogman",
            "--state-dir",
            dir.to_str().unwrap(),
            "--allow-insecure-http",
            "init",
            "--pen",
            "myfarm",
            "--name",
            "My Farm",
            "--registry",
            "http://127.0.0.1:8080",
            "--relay",
            "http://127.0.0.1:3340",
            "--offline",
        ])
        .unwrap();
        run_cli(cli_ok).await.expect("init with opt-in succeeds");

        let mut store = ClientStore::open(dir.clone()).unwrap();
        let rec = store.find_by_slug("myfarm").expect("pen stored").clone();
        assert_eq!(
            rec.group_id,
            GenesisOp::deterministic_group_id(&rec.pk_owner, &rec.pk_recovery),
            "hogman init must derive deterministic GroupId bound to (pk_owner, pk_recovery)"
        );
        assert_ne!(rec.genesis_hash, EntryHash::ZERO);
        assert_eq!(rec.min_owner_epoch, 1);

        let loaded = store
            .load_pen_authority_log(&rec.group_id)
            .unwrap()
            .expect("genesis log saved");
        loaded
            .verify_genesis_and_epoch_pin(&rec.genesis_hash, &rec.genesis_pk_owner, rec.min_owner_epoch)
            .expect("saved genesis passes pin check");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn join_persists_genesis_pin_and_load_enforces_it_fail_closed() {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut r)
            .expect("rng");
        let dir = std::env::temp_dir().join(format!("hogman-cli-join-pin-{}", hex::encode(r)));

        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let dev_sk = Ed25519SecretKey::generate().unwrap();
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        let dev_ek = dev_kem.public_key().unwrap();
        let gmk1 = Gmk::generate().unwrap();
        let make_genesis = |gmk: &Gmk| {
            UnsignedLogEntry {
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
                    ek_recovery: rec_bundle.ek_recovery.clone(),
                    enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                    initial_device_pubkey: dev_sk.public_key(),
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: dev_ek.clone(),
                    initial_device_pop: sign_device_pop(&dev_sk, &group_id, &dev_ek).unwrap(),
                    initial_device_is_host: false,
                    initial_device_wrap: wrap_gmk(
                        gmk,
                        &dev_ek,
                        &group_id,
                        1,
                        1,
                        &dev_sk.public_key(),
                    )
                    .unwrap(),
                    recovery_wrap: wrap_gmk(
                        gmk,
                        &rec_bundle.ek_recovery,
                        &group_id,
                        1,
                        1,
                        &rec_bundle.pk_recovery,
                    )
                    .unwrap(),
                    key_commit: compute_key_commit(&group_id, 1, 1, gmk),
                    directory: encrypt_directory(
                        gmk,
                        &group_id,
                        1,
                        1,
                        1,
                        &owner_sk.public_key(),
                        &DirectorySnapshot::default(),
                    )
                    .unwrap(),
                    min_sig_alg: SigAlg::Ed25519,
                    min_wrap_alg: WrapAlg::X25519MlKem768,
                })),
            }
            .sign(&owner_sk)
            .unwrap()
        };

        let real_state = AuthorityState::from_genesis(make_genesis(&gmk1)).unwrap();
        let real_genesis_hash = real_state.genesis_hash();
        let invite_id = InviteId::generate().unwrap();
        let invite_secret = InviteSecret::generate().unwrap();

        let join_out = execute_join_with_secret(
            &dir,
            &group_id.to_hex(),
            &real_genesis_hash.to_hex(),
            &owner_sk.public_key().to_hex(),
            &hex::encode(invite_id.as_bytes()),
            &invite_secret,
            false,
        )
        .expect("hogman join must succeed and persist Genesis pin");
        assert_eq!(join_out["min_owner_epoch"], 1);
        assert_eq!(join_out["registry_synced"], false);
        assert!(
            join_out.get("bind_mac").is_none(),
            "join stdout MUST NOT emit bind_mac"
        );
        assert_eq!(
            join_out["submit_token"].as_str().unwrap().len(),
            64,
            "offline join output must include submit_token for manual Step-2 submission"
        );

        // Verify ClientStore immediately holds the pinned PenClientRecord!
        let mut store = ClientStore::open(dir.clone()).unwrap();
        let pinned = store
            .get_pen(&group_id)
            .expect("hogman join must immediately persist PenClientRecord pin");
        assert_eq!(pinned.genesis_hash, real_genesis_hash);
        assert_eq!(pinned.genesis_pk_owner, owner_sk.public_key());
        assert_eq!(pinned.min_owner_epoch, 1);

        // Matching Genesis saves and reloads cleanly under the join pin.
        store
            .save_pen_authority_log(&real_state)
            .expect("matching Genesis log passes join pin");
        let reloaded = store
            .load_pen_authority_log(&group_id)
            .expect("load_pen_authority_log passes matching Genesis")
            .expect("log file exists");
        assert_eq!(reloaded.genesis_hash(), real_genesis_hash);

        // Swapped Genesis with different genesis_hash under same group_id MUST fail closed!
        let alt_gmk = Gmk::generate().unwrap();
        let alt_state = AuthorityState::from_genesis(make_genesis(&alt_gmk)).unwrap();
        assert_ne!(alt_state.genesis_hash(), real_genesis_hash);
        assert!(
            store.save_pen_authority_log(&alt_state).is_err(),
            "swapped Genesis MUST be rejected by join pin"
        );

        // Overwriting disk log with swapped Genesis MUST fail closed on load_pen_authority_log!
        let tampered_log = serde_json::json!({
            "entries_cbor_hex": [hex::encode(alt_state.entry(1).unwrap().to_canonical_cbor().unwrap())],
            "checkpoints_cbor_hex": {},
        });
        std::fs::write(
            dir.join("logs").join(format!("{}.json", group_id.to_hex())),
            serde_json::to_vec(&tampered_log).unwrap(),
        )
        .unwrap();
        assert!(
            store.load_pen_authority_log(&group_id).is_err(),
            "tampered disk log violating join pin MUST fail load_pen_authority_log closed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
