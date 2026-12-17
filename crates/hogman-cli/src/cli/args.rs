//! `clap` argument, subcommand, and value-enum definitions for `hogman` V2.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use url::Url;

use crate::game_client::GameProtocol;

use super::{DEFAULT_PEN_APEX, DEFAULT_REGISTRY_URL};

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

        /// Human-readable pen display name (defaults to `--pen` slug; stored only inside GMK-encrypted directory).
        #[arg(long)]
        name: Option<String>,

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

        /// Optional member handle recorded in the GMK-encrypted directory snapshot.
        #[arg(long)]
        handle: Option<String>,

        /// Optional device display name recorded in the GMK-encrypted directory snapshot.
        #[arg(long)]
        device_name: Option<String>,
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

    /// Inspect share URLs, manage directory shares, and generate static 1-line PAC scripts.
    Share {
        #[command(subcommand)]
        action: ShareCommand,
    },

    /// Generate and manage `hogman-hostd` host daemon configuration files.
    Hostd {
        #[command(subcommand)]
        action: HostdCommand,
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

    /// Add or update a share entry in the pen's GMK-encrypted directory snapshot.
    Add {
        /// Pen slug.
        #[arg(long)]
        pen: String,
        /// Share slug (`1..=20` lowercase RFC 1123 chars, no `--`).
        #[arg(long)]
        share: String,
        /// Active host device Ed25519 public key (64 hex chars).
        #[arg(long)]
        host_pubkey: String,
        /// Optional human-readable display name (defaults to `--share`).
        #[arg(long)]
        display_name: Option<String>,
        /// Optional Sub-Pen slug for Sub-Pen-scoped shares.
        #[arg(long)]
        subpen: Option<String>,
        /// Optional associated Layer-0 ACME `CertGrant` ID (32 hex chars).
        #[arg(long)]
        grant_id: Option<String>,
        /// Persist updated directory locally without PUTting to `hogman-registry`.
        #[arg(long)]
        offline: bool,
    },

    /// Remove a share entry from the pen's GMK-encrypted directory snapshot.
    Remove {
        /// Pen slug.
        #[arg(long)]
        pen: String,
        /// Share slug.
        #[arg(long)]
        share: String,
        /// Optional Sub-Pen slug if removing a Sub-Pen-scoped share.
        #[arg(long)]
        subpen: Option<String>,
        /// Persist updated directory locally without PUTting to `hogman-registry`.
        #[arg(long)]
        offline: bool,
    },

    /// List shares present in the pen's locally decrypted directory snapshot.
    List {
        /// Pen slug or 64-hex `GroupID`.
        #[arg(long)]
        pen: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum HostdCommand {
    /// Generate a ready-to-run `0600` `hostd.key` and `hostd.json` for this enrolled host device.
    InitConfig {
        /// Pen slug or 64-hex `GroupID`.
        #[arg(long)]
        pen: String,
        /// Output path for the `0600` `hostd.json` config file.
        #[arg(long)]
        out: PathBuf,
        /// Output path for the `0600` `hostd.key` Ed25519 seed file (never printed to stdout).
        #[arg(long)]
        key_out: PathBuf,
        /// Optional `ns1` (`challenge-dns`) HTTPS base URL for ACME DNS-01 issuance.
        #[arg(long)]
        acme_ns1: Option<Url>,
        /// Optional ACME CA directory URL (e.g. Let's Encrypt staging or Pebble).
        #[arg(long)]
        acme_dir: Option<Url>,
        /// Optional persistent directory for ACME single-SAN certificate storage.
        #[arg(long)]
        acme_storage_dir: Option<PathBuf>,
        /// Optional ACME contact URI (`mailto:...`).
        #[arg(long)]
        acme_contact: Option<String>,
        /// Optional explicit socket bind address(es) (`<ip>:<port>`) for `iroh::Endpoint`.
        #[arg(long = "bind-addr")]
        bind_addrs: Vec<SocketAddr>,
        /// Write config even if this device is not yet verified as an active host in the synced Layer-0 log.
        #[arg(long)]
        force: bool,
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
