//! `clap` command-line interface definition and command execution for `hogman` V2.

use std::ffi::OsStr;
use std::io::BufRead;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand, ValueEnum};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use url::Url;
use zeroize::Zeroize;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HybridKemKeyPair, InviteId, InviteSecret,
    InviteSubmission, LogOp, MemberProfile, PROTOCOL_VERSION, RecoveryPhrase, ScopeSalt, SigAlg,
    SubPenId, UnsignedLogEntry, WrapAlg, compute_dns_scope_commit, compute_key_commit,
    derive_pen_transport_key, encrypt_directory, sign_device_pop, wrap_gmk,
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
use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
    PenLifecycleStatus, assert_owner_transport_key_separation, find_reactivated_devices_on_rollback,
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
    },

    /// Create a domain-separated 2-step invite (`submit_token` hash for registry + local `bind_key`).
    Invite {
        /// Pen slug to invite a device into.
        #[arg(long)]
        pen: String,

        /// Invite TTL in seconds (default 24 hours).
        #[arg(long, default_value_t = 86_400)]
        ttl_secs: u64,
    },

    /// Join a pen using an out-of-band V2 invite payload (produces Step-2 `InviteSubmission`).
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

        /// Hex-encoded 32-byte `invite_secret` (read from stdin when omitted).
        #[arg(long)]
        invite_secret_stdin: bool,

        /// Whether this device acts as a `hostd` server.
        #[arg(long)]
        host: bool,
    },

    /// Revoke a device from a pen (high-privilege Owner operation rotating `GMK`).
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
                    initial_device_is_host: false,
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
                registry,
                relays,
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
                        "pen_slug": pen,
                        "pen_apex": apex,
                        "pk_owner": sk_owner.public_key().to_hex(),
                        "pk_recovery": rec_bundle.pk_recovery.to_hex(),
                        "genesis_hash": genesis_hash.to_hex(),
                        "recovery_phrase": &*words,
                    }))?
                );
            } else {
                println!("Initialized pen '{pen}' (GroupID: {})", group_id.to_hex());
                println!("Genesis op persisted locally for exact-byte POST (seq=1).");
                println!("Write down your 24-word offline recovery phrase (shown ONCE):");
                println!("  {}", &*words);
            }
            Ok(())
        }

        Commands::Invite { pen, ttl_secs } => {
            let store = ClientStore::open(state_dir)?;
            let Some(rec) = store.find_by_slug(&pen) else {
                bail!("pen '{pen}' not found in local state");
            };
            let invite_id = InviteId::generate()?;
            let invite_secret = InviteSecret::generate()?;
            let submit_token = invite_secret.submit_token();
            let submit_hash = submit_token.hash();
            let _bind_key = invite_secret.bind_key();

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": rec.group_id.to_hex(),
                        "genesis_hash": rec.genesis_hash.to_hex(),
                        "pk_owner": rec.genesis_pk_owner.to_hex(),
                        "invite_id": hex::encode(invite_id.as_bytes()),
                        "submit_token_hash_for_registry": hex::encode(submit_hash.as_bytes()),
                        "invite_secret_oob": hex::encode(invite_secret.as_bytes()),
                        "ttl_secs": ttl_secs,
                    }))?
                );
            } else {
                println!("Created 2-step invite for pen '{pen}' (TTL: {ttl_secs}s)");
                println!("  GroupID:           {}", rec.group_id.to_hex());
                println!("  GenesisHash:       {}", rec.genesis_hash.to_hex());
                println!("  OwnerPubkey:       {}", rec.genesis_pk_owner.to_hex());
                println!("  InviteID:          {}", hex::encode(invite_id.as_bytes()));
                println!(
                    "  SubmitTokenHash:   {} (register on hogman-registry)",
                    hex::encode(submit_hash.as_bytes())
                );
                println!(
                    "  InviteSecret OOB:  {} (share out-of-band; bind_key never sent to registry)",
                    hex::encode(invite_secret.as_bytes())
                );
            }
            Ok(())
        }

        Commands::Join {
            group_id,
            genesis_hash,
            pk_owner,
            invite_id,
            invite_secret_stdin,
            host,
        } => {
            if !invite_secret_stdin {
                bail!("pass --invite-secret-stdin and pipe the hex invite_secret on stdin (never put secrets in argv)");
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

            let out = execute_join_with_secret(
                &state_dir,
                &group_id,
                &genesis_hash,
                &pk_owner,
                &invite_id,
                &invite_secret,
                host,
            )?;
            println!("{}", serde_json::to_string_pretty(&out)?);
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
            let store = ClientStore::open(state_dir)?;
            let Some(rec) = store.find_by_slug(&pen) else {
                bail!("pen '{pen}' not found");
            };
            let target_pk = Ed25519PublicKey::from_hex(&device)?;
            println!(
                "Prepared Owner RevokeDevice for device {} in pen '{}' (GroupID: {}, next GMK epoch: {})",
                target_pk.to_hex(),
                rec.pen_slug,
                rec.group_id.to_hex(),
                rec.gmk_epoch + 1
            );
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
                println!("https://{fqdn}/");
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

/// Executes Step-2 `hogman join`, creating the MAC-bound [`InviteSubmission`] AND
/// immediately persisting a pinned [`PenClientRecord`] (`group_id`, `genesis_hash`,
/// `genesis_pk_owner`, `min_owner_epoch = 1`) into [`ClientStore`] (`#4324 #2c`).
pub fn execute_join_with_secret(
    state_dir: &std::path::Path,
    group_id: &str,
    genesis_hash: &str,
    pk_owner: &str,
    invite_id: &str,
    invite_secret: &InviteSecret,
    host: bool,
) -> anyhow::Result<serde_json::Value> {
    let gid = GroupId::from_hex(group_id)?;
    let pinned_genesis_hash = EntryHash::from_hex(genesis_hash)?;
    if pinned_genesis_hash == EntryHash::ZERO {
        bail!("--genesis-hash must be a non-zero 64-hex Genesis entry hash");
    }
    let pinned_pk_owner = Ed25519PublicKey::from_hex(pk_owner)?;
    pinned_pk_owner.validate()?;

    let id_raw = hex::decode(invite_id).context("invalid hex invite_id")?;
    let id_arr: [u8; 16] = id_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("invite_id must be 16 bytes"))?;
    let inv_id = InviteId(id_arr);

    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &gid);
    let kem = HybridKemKeyPair::generate()?;
    let ek = kem.public_key()?;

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

    // Immediately persist the verified Genesis pin into ClientStore before any log sync!
    let rec = PenClientRecord::new_joined_pin(
        gid,
        pinned_genesis_hash,
        pinned_pk_owner,
        sk_transport.public_key(),
    );
    store.upsert_pen(rec)?;
    let persisted = store.get_pen(&gid).expect("just upserted");

    Ok(serde_json::json!({
        "group_id": gid.to_hex(),
        "genesis_hash": pinned_genesis_hash.to_hex(),
        "pk_owner": pinned_pk_owner.to_hex(),
        "min_owner_epoch": persisted.min_owner_epoch,
        "invite_id": hex::encode(inv_id.as_bytes()),
        "submit_token": hex::encode(submit_token.as_bytes()),
        "device_pubkey": sk_transport.public_key().to_hex(),
        "is_host": host,
        "bind_mac": hex::encode(submission.bind_mac.as_bytes()),
    }))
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
            vec!["hogman", "invite", "--pen", "myfarm"],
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
                "--invite-secret-stdin",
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

        // Explicit --allow-insecure-http succeeds for loopback and pins deterministic GroupId + genesis_hash.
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
