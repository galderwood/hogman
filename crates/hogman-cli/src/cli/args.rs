//! `clap` argument, subcommand, and value-enum definitions for `hogman` V2.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use hogman_hostd::stream_host::{
    DEFAULT_STREAM_MAX_BODY_BYTES, DEFAULT_STREAM_MAX_CONCURRENT, DEFAULT_STREAM_MAX_PER_PEER,
    DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS, MAX_STREAM_MAX_BODY_BYTES,
    MAX_STREAM_MAX_CONCURRENT, MAX_STREAM_MAX_PER_PEER,
    MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
    MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
};
use url::Url;

fn parse_stream_max_body_bytes(raw: &str) -> Result<u64, String> {
    let val: u64 = raw
        .parse()
        .map_err(|_| format!("invalid byte count '{raw}'"))?;
    if val == 0 || val > MAX_STREAM_MAX_BODY_BYTES {
        return Err(format!(
            "max-body-bytes must be in 1..={MAX_STREAM_MAX_BODY_BYTES} (512 MiB)"
        ));
    }
    Ok(val)
}

fn parse_stream_max_streams_per_peer(raw: &str) -> Result<usize, String> {
    let val: usize = raw
        .parse()
        .map_err(|_| format!("invalid stream count '{raw}'"))?;
    if val == 0 || val > MAX_STREAM_MAX_PER_PEER {
        return Err(format!(
            "max-streams-per-peer must be in 1..={MAX_STREAM_MAX_PER_PEER}"
        ));
    }
    Ok(val)
}

fn parse_stream_max_concurrent_streams(raw: &str) -> Result<usize, String> {
    let val: usize = raw
        .parse()
        .map_err(|_| format!("invalid stream count '{raw}'"))?;
    if val == 0 || val > MAX_STREAM_MAX_CONCURRENT {
        return Err(format!(
            "max-concurrent-streams must be in 1..={MAX_STREAM_MAX_CONCURRENT}"
        ));
    }
    Ok(val)
}

fn parse_stream_response_header_timeout_secs(raw: &str) -> Result<u64, String> {
    let val: u64 = raw
        .parse()
        .map_err(|_| format!("invalid timeout seconds '{raw}'"))?;
    if !(MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS
        ..=MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS)
        .contains(&val)
    {
        return Err(format!(
            "response-header-timeout must be in {MIN_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS}..={MAX_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS} seconds"
        ));
    }
    Ok(val)
}

use crate::game_client::GameProtocol;

use super::DEFAULT_PEN_APEX;

/// Top-level `hogman` V2 CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = crate::dev_guard::CLI_BINARY_NAME,
    version = crate::CLI_VERSION_DISPLAY,
    about = "Hogman private HTTPS and direct-only game sharing client"
)]
pub struct Cli {
    /// Local state directory storing pen metadata, pending ops, and local 0600 keys.
    #[arg(long, env = "HOGMAN_STATE_DIR", global = true, hide = true)]
    pub state_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output where supported.
    #[arg(long, global = true)]
    pub json: bool,

    /// Show detailed protocol, service, and debug tracing output (includes pen and peer IDs; avoid pasting publicly).
    #[arg(long, global = true)]
    pub verbose: bool,

    /// Explicitly allow plaintext `http://` control-plane URLs (registry/relay/ns1) for local tests.
    #[arg(long, global = true, hide = true)]
    pub allow_insecure_http: bool,

    /// Read the local owner vault password from a `0600`/`0400` file (`-` for stdin; never passed on argv).
    #[arg(long, global = true, hide = true, value_name = "PATH")]
    pub password_file: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize a new pen, generating a 24-word offline recovery phrase and signed Genesis op.
    Init(Box<InitArgs>),

    /// Show local read-only status of joined pens, members, and devices (zero network calls).
    Status {
        /// Filter status output to a specific pen slug.
        #[arg(long)]
        pen: Option<String>,
    },

    /// Stream live daemon metadata events (directory, membership, shares, PO Box) without enabling api.sock.
    Events {
        /// Filter events to a specific pen slug or 64-hex `GroupId` (omit to stream all pens).
        #[arg(long)]
        pen: Option<String>,
    },

    /// Print the local loopback HTTP CONNECT proxy URL (`http://127.0.0.1:<port>`) for a running pen.
    ProxyUrl {
        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long, conflicts_with = "all")]
        pen: Option<String>,

        /// List proxy URLs for all active pens with running daemon proxies.
        #[arg(long, conflicts_with = "pen")]
        all: bool,
    },

    /// Manage personal devices in a pen (add another device for your member account).
    Device {
        #[command(subcommand)]
        action: DeviceCommand,
    },

    /// Enable or disable hosting on an active pen device (Owner-only).
    Server {
        #[command(subcommand)]
        action: ServerCommand,
    },

    /// Open a PO Box public drop-slot door (`hgd1.`) for new members/servers or your own device.
    Open {
        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Open a single-use own-device door to pair another device of yours (no handle needed).
        #[arg(long, conflicts_with = "show")]
        own_device: bool,

        /// Door lifetime (`10m`, `1h`, `24h`, `7d`, `<N>s/m/h/d`, or integer seconds; default `1h`, max `7d`).
        #[arg(long, alias = "for", hide = true, conflicts_with = "show")]
        ttl: Option<String>,

        /// Maximum number of pending unacknowledged knocks buffered at once (`1..=100`, default `100`; `1` auto-closes after one approval).
        #[arg(
            long,
            hide = true,
            value_parser = clap::value_parser!(u8).range(1..=100),
            conflicts_with = "show"
        )]
        max_drops: Option<u8>,

        /// Display the reconstructed `hgd1.` key of the currently open door on this pen without opening a new door.
        #[arg(long)]
        show: bool,
    },

    /// Knock on a PO Box public drop-slot door using a strict `hgd1.` door key.
    Knock(Box<KnockArgs>),

    /// Close an open PO Box drop-slot door and wipe its local ephemeral secret.
    ///
    /// With no arguments: closes the sole open door immediately, or prompts to pick a pen when
    /// multiple pens have open doors.
    Close {
        /// Pen slug to close (defaults to sole open door, or prompts if multiple pens are open).
        #[arg(long)]
        pen: Option<String>,

        /// Close open doors across all pens on this device.
        #[arg(long, conflicts_with_all = ["pen", "door_id_flag", "door_id_pos"])]
        all: bool,

        /// Specific 32-hex `door_id` to close (flag form, optional).
        #[arg(long = "door-id", value_name = "DOOR_ID")]
        door_id_flag: Option<String>,

        /// Specific 32-hex `door_id` to close (positional form, optional).
        #[arg(value_name = "DOOR_ID", conflicts_with = "door_id_flag")]
        door_id_pos: Option<String>,
    },

    /// Approve pending PO Box `JoinPen` door drops and owner-lane `DeviceAddRequest`s.
    Approve {
        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Optional 32-hex `door_id` to target a specific open door.
        #[arg(long)]
        door_id: Option<String>,

        /// Do not record local `0600` automatic 90-day `CertGrant` renewal when approving a `--server`.
        #[arg(long, hide = true)]
        no_auto_renew: bool,
    },

    /// Send an end-to-end encrypted direct message, sealed secret, or typed `--app` payload.
    Msg(Box<MsgArgs>),

    /// Post a GMK-encrypted shout to a pen (use `--pin` as owner to pin an announcement).
    Shout {
        /// Shout message text.
        text: String,

        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Pin this shout as the pen owner.
        #[arg(long)]
        pin: bool,
    },

    /// Inspect synced direct messages, shouts, sealed-secret metadata, and agent-result metadata.
    Inbox(InboxArgs),

    #[command(
        about = "Manage content-blind PO Box HTTPS wake hooks for sleeping bots.",
        long_about = "Manage content-blind PO Box HTTPS wake hooks for sleeping bots.\n\nWaking a bot sends direct HTTPS POST requests from THIS machine to the bot's webhook host. The external webhook provider will see this machine's public egress IP address and wake timestamps (never message content)."
    )]
    Wake {
        #[command(subcommand)]
        action: WakeCommand,
    },

    /// Catch up the Layer-0 authority log from `hogman-registry` and unwrap hybrid PQ `GMK`.
    Sync {
        /// Hex-encoded `GroupID` (64 hex chars).
        #[arg(long, hide = true)]
        group_id: Option<String>,

        /// Pen slug (omit to sync all joined pens).
        #[arg(long)]
        pen: Option<String>,

        /// Optional one-off registry base URL override (does not overwrite pinned `registry_url` unless `--save-registry` is also passed).
        #[arg(long, hide = true)]
        registry: Option<Url>,

        /// Permanently save the `--registry` override into this pen's stored `registry_url`.
        #[arg(long, requires = "registry", hide = true)]
        save_registry: bool,
    },

    /// Manage Layer-0 ACME host `CertGrant`s (Owner operation).
    Grant {
        #[command(subcommand)]
        action: GrantCommand,
    },

    /// Manage local owner-key password vault custody (`status`, `lock`, `passwd`, `unlock-to-file`).
    Key {
        #[command(subcommand)]
        action: KeyCommand,
    },

    /// Issue a Layer-0 ACME `CertGrant` with zero-CBOR `ns1` attestation.
    #[command(hide = true)]
    IssueGrant {
        /// Pen target (`<pen>`).
        #[arg(long)]
        pen: String,

        /// Target active host (`<handle|machine|64-hex>`).
        #[arg(long)]
        server: String,

        /// Grant validity duration in days (`1..=90`, default 90).
        #[arg(long, default_value_t = 90, hide = true)]
        ttl_days: u64,

        /// Opt in to local `0600` automatic `CertGrant` renewal for this grant (preserving `--ttl-days`).
        #[arg(long, hide = true)]
        auto_renew: bool,

        /// Append grant locally without POSTing to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },

    /// Revoke a device from a pen (Owner operation rotating `GMK` and posting `RevokeDevice` atomically).
    Kick {
        /// Pen slug (required when multiple active pens exist).
        #[arg(long)]
        pen: Option<String>,

        /// Target member handle, unique machine name, or 64-hex `device_pubkey`.
        target: Option<String>,

        /// Narrow a multi-device handle or select a device directly (`<machine-name|64-hex>`).
        #[arg(long)]
        device: Option<String>,

        /// Revoke all active devices belonging to the target handle (excluding owner's own device).
        #[arg(long, hide = true)]
        all: bool,

        /// Confirm high-privilege Owner revocation non-interactively.
        #[arg(long = "yes", alias = "confirm")]
        yes: bool,
    },

    /// Manage pen members (Owner-only handle rename).
    Member {
        #[command(subcommand)]
        action: MemberCommand,
    },

    /// Manage pens and pen-level settings (list, default pen, relays, deletion, and delete cancellation).
    Pen {
        #[command(subcommand)]
        action: PenCommand,
    },

    /// List locally configured pens (alias for `hogman pen list`, read-only).
    #[command(hide = true)]
    Pens,

    /// Leave a pen and securely wipe local keys, shares, and state on this device.
    Leave {
        /// Pen slug (or 64-hex `GroupID`) to leave (explicitly required).
        pen: String,

        /// Confirm leaving non-interactively without prompting.
        #[arg(short = 'y', long)]
        yes: bool,

        /// Wipe local state without contacting `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },

    /// Publish a local web/folder/game share (`hogman share <name> <target>`), list shares (`hogman share list`), or assign a share slug (`hogman share assign`).
    Share(ShareArgs),

    /// Remove a local host share from `shares.json` and publish updated `SignedHostShares`.
    Unshare {
        /// Share slug to remove (`3..=20` lowercase RFC 1123 chars).
        name: String,

        /// Pen target (`<pen>`).
        #[arg(long)]
        pen: Option<String>,

        /// Optional override path to the local `0600` `shares.json` file.
        #[arg(long, hide = true)]
        shares_file: Option<PathBuf>,

        /// Optional override path to the local `0600` `hostd.pid` file.
        #[arg(long, hide = true)]
        pid_file: Option<PathBuf>,

        /// Update local `shares.json` without uploading `SignedHostShares` to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },

    /// Generate `hogman hostd` configuration files for dedicated servers.
    #[command(hide = true)]
    Hostd {
        #[command(subcommand)]
        action: HostdCommand,
    },

    /// Connect to a Direct-Only `ALPN_GAME` port share (0 game bytes relayed).
    Game {
        #[command(subcommand)]
        action: GameCommand,
    },

    /// Expose a local loopback TCP port or Unix socket over direct-first `ALPN_STREAM`
    /// (requires `is_host=true` on this device; only the pen owner can enable hosting with
    /// `hogman server enable`).
    Listen {
        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// List persistent and active ephemeral `ALPN_STREAM` listeners.
        #[arg(
            long,
            conflicts_with_all = [
                "persist",
                "remove",
                "service",
                "target",
                "allow_peers",
                "allow_sensitive_port",
                "allow_relay",
                "http_identity",
                "allow_loopback_identity_headers",
                "log_requests",
            ]
        )]
        list: bool,

        /// Persist this listener in `<state_dir>/pens/<gid>/streams.json` (idempotent upsert
        /// managed by `hogman daemon` across restarts).
        #[arg(long, conflicts_with_all = ["list", "remove"])]
        persist: bool,

        /// Remove a persistent listener by service slug from `<state_dir>/pens/<gid>/streams.json`.
        #[arg(
            long,
            value_name = "SERVICE",
            conflicts_with_all = [
                "list",
                "persist",
                "service",
                "target",
                "allow_peers",
                "allow_sensitive_port",
                "allow_relay",
                "http_identity",
                "allow_loopback_identity_headers",
                "log_requests",
            ]
        )]
        remove: Option<String>,

        /// Service slug (`3..=20` lowercase ASCII `[a-z0-9-]`, no `--`, not reserved).
        #[arg(required_unless_present_any = ["list", "remove"])]
        service: Option<String>,

        /// Local target to expose (`127.0.0.1:<port>`, `[::1]:<port>`, or `/path/to.sock`).
        #[arg(required_unless_present_any = ["list", "remove"])]
        target: Option<String>,

        /// Allowed remote peer(s): 64-hex `peer_id` or `@handle/device` (required, repeatable).
        #[arg(long = "allow-peer", required_unless_present_any = ["list", "remove"], value_name = "PEER")]
        allow_peers: Vec<String>,

        /// Explicitly allow exposing a privileged or D-92 sensitive port (e.g. 22, 5432, 6379).
        #[arg(long)]
        allow_sensitive_port: bool,

        /// Explicitly permit relay fallback through `hogman-relay` (default: direct P2P only; dual-sided opt-in: both listener and dialer must pass `--allow-relay`).
        #[arg(long)]
        allow_relay: bool,

        /// Bridge strictly one HTTP/1.1 request per QUIC bi-stream, stripping untrusted ingress
        /// headers and injecting verified GMK-free identity headers (`X-Hogman-Peer-Id`,
        /// `X-Hogman-Group-Id`, `X-Hogman-Service`, `X-Hogman-Scope: root`).
        ///
        /// For Unix socket targets, the backend trust domain is the daemon UID (any same-UID
        /// local process can connect directly to that socket; co-located containers must use
        /// the dual-socket pattern and never mount the identity-trusted socket).
        #[arg(long)]
        http_identity: bool,

        /// Explicitly allow `--http-identity` with a loopback TCP target (requires `--http-identity`;
        /// any same-host process on loopback can connect directly and spoof identity headers).
        #[arg(long, requires = "http_identity")]
        allow_loopback_identity_headers: bool,

        /// Maximum HTTP/1.1 request body size in bytes for `--http-identity` (`1..=536870912`, default `67108864` = 64 MiB).
        #[arg(
            long,
            default_value_t = DEFAULT_STREAM_MAX_BODY_BYTES,
            value_parser = parse_stream_max_body_bytes
        )]
        max_body_bytes: u64,

        /// Maximum concurrent streams per remote peer (`1..=64`, default `8`).
        #[arg(
            long,
            default_value_t = DEFAULT_STREAM_MAX_PER_PEER,
            value_parser = parse_stream_max_streams_per_peer
        )]
        max_streams_per_peer: usize,

        /// Maximum total concurrent streams for this service (`1..=256`, default `32`).
        #[arg(
            long,
            default_value_t = DEFAULT_STREAM_MAX_CONCURRENT,
            value_parser = parse_stream_max_concurrent_streams
        )]
        max_concurrent_streams: usize,

        /// Bounded timeout in seconds waiting for local HTTP/1.1 upstream response headers in
        /// `--http-identity` mode (`1..=600`, default `30`). Raise for cold LLM loads or slow RPC/MCP calls.
        #[arg(
            long = "response-header-timeout",
            value_name = "SECS",
            default_value_t = DEFAULT_STREAM_UPSTREAM_RESPONSE_HEADER_TIMEOUT_SECS,
            value_parser = parse_stream_response_header_timeout_secs
        )]
        response_header_timeout: u64,

        /// Log accepted streams, HTTP status codes (in `--http-identity` mode), and allowlist
        /// denials to stderr/tracing (logs only 12-hex peer prefix, service name, and outcome/status;
        /// never request headers, query strings, or bodies).
        #[arg(long)]
        log_requests: bool,
    },

    /// Dial a remote peer's `ALPN_STREAM` service (remote listener must have hosting enabled
    /// with `is_host=true`; stdio pipe, ephemeral local forwarder, or daemon-managed `--persist`).
    Dial {
        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// List persistent and active daemon-proxied ephemeral `ALPN_STREAM` dials.
        #[arg(
            long,
            conflicts_with_all = [
                "persist",
                "remove",
                "service",
                "peer",
                "bind",
                "name",
                "http",
                "allow_relay",
            ]
        )]
        list: bool,

        /// Persist this dial in `<state_dir>/pens/<gid>/dials.json` (idempotent upsert managed
        /// lazily on-demand by `hogman daemon`; requires fixed `--bind`).
        #[arg(long, requires = "bind", conflicts_with_all = ["list", "remove"])]
        persist: bool,

        /// Remove a persistent dial by its unique `name` from `<state_dir>/pens/<gid>/dials.json`.
        #[arg(
            long,
            value_name = "NAME",
            conflicts_with_all = [
                "list",
                "persist",
                "service",
                "peer",
                "bind",
                "name",
                "http",
                "allow_relay",
            ]
        )]
        remove: Option<String>,

        /// Unique per-pen alias for a `--persist` dial (defaults to `<SERVICE>` when omitted).
        #[arg(
            long,
            value_name = "ALIAS",
            requires = "persist",
            conflicts_with_all = ["list", "remove"]
        )]
        name: Option<String>,

        /// Remote service slug (`3..=32` lowercase ASCII `[a-z0-9-]`).
        #[arg(required_unless_present_any = ["list", "remove"])]
        service: Option<String>,

        /// Remote host peer (`is_host=true`): 64-hex `peer_id` or `@handle/device`.
        /// Optional when exactly one active non-self host advertises `<SERVICE>` in
        /// `SignedHostShares` (fails closed on 0 or >= 2 matches; production/automated dials
        /// should pass `--peer` explicitly).
        #[arg(long, value_name = "PEER")]
        peer: Option<String>,

        /// Bind a hardened local forwarder (`127.0.0.1:0`, `127.0.0.1:<port>`, `[::1]:<port>`, or `/path/to.sock`) instead of bridging stdio.
        #[arg(long, value_name = "ADDR_OR_SOCK")]
        bind: Option<String>,

        /// Allow validated HTTP/1.1 requests on a loopback TCP or Unix socket `--bind`
        /// (origin-form target, loopback/localhost `Host`, no `Origin`/`Upgrade`, `Sec-Fetch-Site` absent or `none`).
        #[arg(long)]
        http: bool,

        /// Explicitly permit relay fallback through `hogman-relay` (default: direct P2P only; dual-sided opt-in: both listener and dialer must pass `--allow-relay`).
        #[arg(long)]
        allow_relay: bool,
    },

    /// Recover pen ownership forward-only using a 24-word BIP-39 offline recovery phrase (read from stdin).
    ///
    /// By default, revokes every active Layer-0 device except this local device (when active)
    /// and revokes all active ACME CertGrants so zero thief-added devices, shares, or grants survive.
    /// Prints a preview plan and requires typing the pen slug to confirm (or `--yes` non-interactively);
    /// pass `--dry-run` to preview without signing or mutating state.
    Recover(Box<RecoverArgs>),

    /// Run V2 diagnostics (relay V3/proxy preflight, socket permissions, Safari Private Relay, certs).
    Doctor {
        /// Relay URL(s) to probe with `/ping`.
        #[arg(long = "relay")]
        relays: Vec<Url>,

        /// Optional explicit upstream corporate HTTP proxy URL.
        #[arg(long)]
        proxy: Option<Url>,

        /// Local daemon Unix socket path to verify (`0600` + UID ownership).
        #[arg(long, hide = true)]
        socket: Option<PathBuf>,

        /// Move the local state directory to a timestamped sibling backup (preserving all keys and
        /// logs) and initialize a clean `0700` state directory after explicit `RESET` confirmation.
        #[arg(long)]
        reset_state: bool,
    },

    /// Run the read-only Chrome/Firefox Native Messaging host (`network.hogman.browser`).
    #[command(hide = true)]
    NativeHost(Box<NativeHostArgs>),

    /// Manage the unified per-user `hogman-daemon` background service (zero `sudo`).
    Service {
        #[command(subcommand)]
        action: ServiceCommand,
    },

    /// Register or manage browser Native Messaging manifests (`network.hogman.browser.json`, zero `sudo`).
    BrowserSetup(Box<BrowserSetupArgs>),

    /// Verify and install a dual-signed (`Ed25519` + `ML-DSA-87`) Hogman V2 client release.
    Update {
        /// Verify the latest release manifest, dual signatures, and anti-rollback serial without modifying the installed binary.
        #[arg(long)]
        check_only: bool,

        /// Specific release version tag to verify or install (e.g. `v2.0.0`). Defaults to `/releases/latest`.
        #[arg(long)]
        version: Option<String>,

        /// Custom releases base URL (strictly `https://` in release builds; loopback `http://` allowed only in debug/test builds).
        #[arg(long, hide = true)]
        releases_base_url: Option<Url>,
    },

    /// Run the desktop client daemon (local `0600` snapshot socket).
    #[command(hide = true)]
    Daemon {
        /// Local daemon Unix socket path (`0600`).
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    /// Open the live pen console (VT100 terminal)
    Vt100 {
        /// Initial pen slug to focus (optional; switch pens inside [1] Pens with j/k)
        #[arg(long)]
        pen: Option<String>,
        /// Periodic state refresh interval in seconds (2..=300; overrides vt100.json)
        #[arg(long, value_parser = clap::value_parser!(u64).range(2..=300))]
        refresh_secs: Option<u64>,
    },

    /// Reconcile local shares, persistent listeners, and persistent dials from a declarative `hogman.toml`.
    Apply(ApplyArgs),

    /// Export this machine's local shares, persistent listeners, and persistent dials as `hogman.toml` (read-only, zero network, secret-free).
    Export(ExportArgs),
}

/// Arguments for `hogman apply`.
#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Path to the declarative manifest file (defaults to `./hogman.toml` in the current directory; never walks parent directories).
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,

    /// Target only a single pen slug from the manifest.
    #[arg(long, value_name = "SLUG")]
    pub pen: Option<String>,

    /// Preview planned changes and security elevations without writing files or publishing to the registry.
    #[arg(long)]
    pub dry_run: bool,

    /// Remove unlisted shares, persistent listeners, and persistent dials in targeted pen(s) only.
    #[arg(long)]
    pub prune: bool,

    /// Skip interactive confirmation prompt (required in non-TTY mode).
    #[arg(long, hide = true)]
    pub yes: bool,

    /// Authorize newly introduced or retargeted security elevations (`trusted_site`, `allow_lan_identity_headers`, `allow_sensitive_port`, `allow_loopback_identity_headers`).
    #[arg(long, hide = true)]
    pub allow_unsafe: bool,

    /// Commit locally without syncing or uploading `SignedHostShares` to the registry.
    #[arg(long, hide = true)]
    pub offline: bool,
}

/// Arguments for `hogman export`.
#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Export only a single pen slug (omit to export all active pens on this machine).
    #[arg(long, value_name = "SLUG")]
    pub pen: Option<String>,

    /// Write clean UTF-8 TOML atomically to a file instead of stdout (normal user permissions; rejects symlinks).
    #[arg(short = 'o', long = "out", value_name = "FILE")]
    pub out: Option<PathBuf>,
}

/// Arguments for `hogman init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Optional single-use `PIG-XXXX-XXXX` sign-up code.
    #[arg(
        value_name = "CODE",
        conflicts_with_all = ["code_flag", "claim_code_file", "claim_code_stdin", "admission_voucher_file"]
    )]
    pub code: Option<String>,

    /// Optional single-use `PIG-XXXX-XXXX` sign-up code (flag form).
    #[arg(
        long = "code",
        value_name = "CODE",
        hide = true,
        conflicts_with_all = ["code", "claim_code_file", "claim_code_stdin", "admission_voucher_file"]
    )]
    pub code_flag: Option<String>,

    /// Short pen slug (`3..=20` lowercase RFC 1123 chars, no `--`). Prompted interactively if omitted in a TTY.
    #[arg(long)]
    pub pen: Option<String>,

    /// Human-readable pen display name (defaults to `--pen` slug; stored only inside GMK-encrypted directory).
    #[arg(long, hide = true)]
    pub name: Option<String>,

    /// Dedicated pen apex domain (defaults to `config.json` `apex` or `p.hogpen.network`).
    #[arg(long, hide = true)]
    pub apex: Option<String>,

    /// Member handle for the founding owner device (`[a-z0-9_-]`). Prompted interactively if omitted in a TTY.
    #[arg(long)]
    pub handle: Option<String>,

    /// Device display name for the founding device (`^[a-z0-9][a-z0-9-]{0,31}$`). Prompted interactively if omitted in a TTY.
    #[arg(long)]
    pub device_name: Option<String>,

    /// Registry base URL (defaults to `config.json` `registry_url` or `https://registry.hogman.network`).
    #[arg(long, hide = true)]
    pub registry: Option<Url>,

    /// Authoritative allowed relay URL(s) for this pen.
    #[arg(long = "relay", hide = true)]
    pub relays: Vec<Url>,

    /// Mark the founding device as a `hostd` server (default on unless `--client-only` is set).
    #[arg(long, hide = true, conflicts_with = "client_only")]
    pub server: bool,

    /// Keep this device as a cold-owner client only (disables default hosting on `hogman init`).
    #[arg(long, conflicts_with = "server")]
    pub client_only: bool,

    /// Skip launching the system browser automatically during `/cli` hand-off (prints the link instead).
    #[arg(long, hide = true)]
    pub no_browser_open: bool,

    /// Create Genesis locally without POSTing to `hogman-registry`.
    #[arg(long, hide = true)]
    pub offline: bool,

    /// Skip automatic per-user background service installation (also honored via `HOGMAN_NO_SERVICE=1`).
    #[arg(long, hide = true)]
    pub no_service: bool,

    /// Skip automatic browser Native Messaging host registration.
    #[arg(long, hide = true)]
    pub no_browser_setup: bool,

    /// Path to a JSON `SignupAdmissionVoucher` file (`-` for stdin; never passed directly on argv).
    #[arg(
        long,
        hide = true,
        env = "HOGMAN_ADMISSION_VOUCHER_FILE",
        conflicts_with_all = ["code", "code_flag", "claim_code_file", "claim_code_stdin", "email"]
    )]
    pub admission_voucher_file: Option<PathBuf>,

    /// Path to a file containing a single-use `PIG-XXXX-XXXX` signup claim code (`<= 256 B`, `O_NOFOLLOW`).
    #[arg(
        long,
        hide = true,
        conflicts_with_all = ["code", "code_flag", "claim_code_stdin", "admission_voucher_file"]
    )]
    pub claim_code_file: Option<PathBuf>,

    /// Read a single-use `PIG-XXXX-XXXX` signup claim code from stdin (or interactive no-echo prompt).
    #[arg(
        long,
        hide = true,
        conflicts_with_all = ["code", "code_flag", "claim_code_file", "admission_voucher_file"]
    )]
    pub claim_code_stdin: bool,

    /// Optional email address for claim-code signup admission.
    #[arg(long, hide = true, conflicts_with = "admission_voucher_file")]
    pub email: Option<String>,

    /// Signup admission service base URL (strictly `https://` in release builds).
    #[arg(long, hide = true)]
    pub signup_url: Option<Url>,

    /// Seal the new pen's local owner key with a local owner password from creation (zero plaintext written to disk).
    #[arg(long, hide = true)]
    pub lock: bool,
}

/// Arguments for `hogman knock`.
#[derive(Debug, Args)]
pub struct KnockArgs {
    /// Strict `hgd1.<door_id>.<payload_pin>.<door_secret>` door key from `hogman open`.
    pub door_key: Option<String>,

    /// Read the `hgd1.` door key from stdin (avoids shell history and argv exposure).
    #[arg(long, conflicts_with = "door_key")]
    pub stdin: bool,

    /// Member handle to request when joining a pen (prompted if omitted).
    #[arg(long)]
    pub handle: Option<String>,

    /// Device display name (`^[a-z0-9][a-z0-9-]{0,31}$`). Prompted if omitted.
    #[arg(long)]
    pub device_name: Option<String>,

    /// Request hosting server authority (requires exact `SERVER` owner confirmation).
    #[arg(long)]
    pub server: bool,

    /// Print the 6-digit verification code and return immediately after submitting the knock without waiting up to 120s for owner approval (recommended for scripted/bot joins).
    #[arg(long)]
    pub no_wait: bool,

    /// Skip automatic per-user background service installation (also honored via `HOGMAN_NO_SERVICE=1`).
    #[arg(long, hide = true)]
    pub no_service: bool,

    /// Skip automatic browser Native Messaging host registration.
    #[arg(long, hide = true)]
    pub no_browser_setup: bool,

    /// Registry base URL (defaults to `config.json` `registry_url` or `https://registry.hogman.network`).
    #[arg(long, hide = true)]
    pub registry: Option<Url>,
}

/// Arguments for `hogman msg`.
#[derive(Debug, Args)]
pub struct MsgArgs {
    /// Positional arguments: `<recipient> [text]` for handle DMs, or optional inline
    /// `<payload>` when `--peer` is set.
    #[arg(value_name = "ARGS")]
    pub args: Vec<String>,

    /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
    #[arg(long)]
    pub pen: Option<String>,

    /// Target single active device (`64-hex peer_id` or `@handle/device`; required for `--app`).
    #[arg(long, value_name = "PEER")]
    pub peer: Option<String>,

    /// Typed `AgentResult` application namespace (`^[a-z0-9][a-z0-9._/-]{0,63}$`, requires `--peer`).
    #[arg(long, requires = "peer", conflicts_with = "secret_file")]
    pub app: Option<String>,

    /// MIME `<type>/<subtype>` for `--app` `AgentResult` payloads (default: `application/json`, e.g. `text/plain` or `application/octet-stream`).
    #[arg(long, requires = "app")]
    pub content_type: Option<String>,

    /// Read payload bytes from stdin (mutually exclusive with `--file` and inline payload).
    #[arg(long, conflicts_with_all = ["file", "secret_file"])]
    pub stdin: bool,

    /// Read payload bytes from a private file (`<= 44 KiB` CBOR envelope, mutually exclusive with `--stdin` and inline payload).
    #[arg(long, conflicts_with_all = ["stdin", "secret_file"])]
    pub file: Option<PathBuf>,

    /// Path to a private file to send as a sealed `SecretDrop` (mutually exclusive with text and `--app`).
    #[arg(long, conflicts_with_all = ["app", "stdin", "file"])]
    pub secret_file: Option<PathBuf>,
}

/// Arguments for `hogman recover`.
#[derive(Debug, Args)]
pub struct RecoverArgs {
    /// Pen slug to recover (explicitly required).
    #[arg(long)]
    pub pen: String,

    /// Explicit 64-hex active device pubkey(s) to KEEP during default revoke-all-others
    /// recovery (repeatable).
    #[arg(long = "keep-device", conflicts_with = "keep_all_others")]
    pub keep_devices: Vec<String>,

    /// Preview the exact devices, grants, shares, and relays affected without signing,
    /// submitting, or modifying any local or remote state.
    #[arg(long)]
    pub dry_run: bool,

    /// Skip the interactive pen-slug confirmation prompt (required for non-interactive runs).
    #[arg(short = 'y', long, hide = true)]
    pub yes: bool,

    /// Explicit 64-hex device pubkey(s) to revoke atomically during `RotateOwner` (repeatable).
    /// By default all other active devices are revoked; pass `--keep-all-others` to revoke
    /// ONLY the explicitly listed `--revoke` device(s).
    #[arg(long = "revoke", hide = true)]
    pub revoke: Vec<String>,

    /// Keep all currently active devices except those explicitly listed via `--revoke`
    /// (surgical revocation mode; overrides the safe revoke-all-others default).
    #[arg(long = "keep-all-others", hide = true, conflicts_with_all = ["keep_devices", "revoke_all_others"])]
    pub keep_all_others: bool,

    /// Explicitly revoke every active Layer-0 device except this local device (safe default).
    #[arg(
        long = "revoke-all-others",
        hide = true,
        conflicts_with = "keep_all_others"
    )]
    pub revoke_all_others: bool,

    /// Optional explicit path to a persisted Layer-0 authority log file.
    #[arg(long, hide = true)]
    pub authority_log: Option<PathBuf>,

    /// Build and persist `RotateOwner` locally without POSTing to `hogman-registry`.
    #[arg(long, hide = true)]
    pub offline: bool,

    /// Seal the rotated owner key with a new local owner password (zero plaintext written to disk).
    #[arg(long, hide = true, conflicts_with = "no_lock")]
    pub lock: bool,

    /// Store the rotated owner key as an unencrypted local `0600` file even if this pen was previously password-sealed.
    #[arg(long, hide = true, conflicts_with = "lock")]
    pub no_lock: bool,
}

/// Arguments for `hogman native-host`.
#[derive(Debug, Args)]
pub struct NativeHostArgs {
    /// Local daemon Unix socket path (`0600`) or Windows named pipe.
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Print Chrome or Firefox Native Messaging manifest JSON instead of running stdio loop.
    #[arg(long, value_enum)]
    pub print_manifest: Option<BrowserTarget>,

    /// Windows Chromium `--parent-window=<hwnd>` argument (optional, hidden).
    #[arg(long = "parent-window", hide = true)]
    pub parent_window: Option<String>,

    /// Debug/test-only extension ID override (compiled out of release builds).
    #[cfg(any(test, debug_assertions))]
    #[arg(long = "extension-id")]
    pub extension_ids: Vec<String>,

    /// Debug/test-only bypass of browser caller origin verification (compiled out of release builds).
    #[cfg(any(test, debug_assertions))]
    #[arg(long, hide = true)]
    pub insecure_allow_no_origin: bool,

    /// Browser-supplied caller origin arguments (e.g. `chrome-extension://<id>/` or `<manifest_path> <gecko_id>`).
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "ORIGIN_ARGS"
    )]
    pub origin_args: Vec<String>,
}

/// Arguments for `hogman browser-setup`.
#[derive(Debug, Args)]
pub struct BrowserSetupArgs {
    /// Inspect registered browser manifests and the `hogman-native-host` launcher without making changes.
    #[arg(long, conflicts_with = "uninstall")]
    pub status: bool,

    /// Remove all `network.hogman.browser.json` manifests and the `hogman-native-host` launcher.
    #[arg(long, conflicts_with = "status")]
    pub uninstall: bool,

    /// Register manifests for all supported browsers on this OS even if no profile directory exists yet.
    #[arg(long, conflicts_with_all = ["status", "uninstall"])]
    pub all: bool,

    /// Explicit absolute path to the `hogman` executable (defaults to the current executable).
    #[arg(long, hide = true)]
    pub binary: Option<PathBuf>,

    /// Debug/test-only unpacked Chrome extension ID (`^[a-p]{32}$`, compiled out of release builds).
    #[cfg(any(test, debug_assertions))]
    #[arg(long = "chrome-id", hide = true)]
    pub chrome_ids: Vec<String>,

    /// Debug/test-only unpacked Firefox Gecko extension ID (compiled out of release builds).
    #[cfg(any(test, debug_assertions))]
    #[arg(long = "firefox-id", hide = true)]
    pub firefox_ids: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    /// Inspect `AddOwnDevice` PO Box drops, verify the 6-digit SAS code, and forward to the owner.
    Add {
        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Optional 32-hex `door_id` to target a specific open door.
        #[arg(long)]
        door_id: Option<String>,
    },
}

/// Arguments for `hogman inbox [--pen <slug>]`, `--watch`, `--shouts`, `read-secret`, `read-result`, or `delete`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct InboxArgs {
    #[command(subcommand)]
    pub action: Option<InboxCommand>,

    /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
    #[arg(long)]
    pub pen: Option<String>,

    /// Stream incoming messages (or `#pen` shouts with `--shouts`) as compact single-line NDJSON (with `--json`) via `hogman daemon`.
    #[arg(long, conflicts_with = "reset_clock_guard")]
    pub watch: bool,

    /// Read non-interactive `#pen` shout history, or filter `--watch` strictly to `#pen` shouts (with `--json`, matches `GET /v1/pens/{pen}/shouts`).
    #[arg(long, conflicts_with_all = ["app", "reset_clock_guard"])]
    pub shouts: bool,

    /// Filter `--watch` output strictly to `AgentResult` messages matching this app namespace.
    #[arg(long, requires = "watch")]
    pub app: Option<String>,

    /// Replay existing local messages (or shouts with `--shouts`) before streaming new arrivals (`--watch` only).
    #[arg(long, requires = "watch", conflicts_with = "since")]
    pub from_start: bool,

    /// Resume after a previously seen cursor (works with both `--watch` and `--shouts`: `<msg_id>`, `<sender>:<msg_id>`, `<ts>:<sender>:<msg_id>`, or shout seq for `--shouts`; pass `--from-start` with `--watch` to replay from the beginning).
    #[arg(long, conflicts_with = "from_start")]
    pub since: Option<String>,

    /// Explicitly run `--watch` in standalone mode (acquires `daemon.lock` and syncs directly without `hogman daemon`).
    #[arg(long, hide = true, requires = "watch")]
    pub standalone: bool,

    /// Hidden recovery flag: lower only the replay cache's `max_now_seen_unix` clock watermark
    /// to current time after fixing a backward clock jump (preserving all replay entries/floors).
    #[arg(long, hide = true)]
    pub reset_clock_guard: bool,
}

#[derive(Debug, Subcommand)]
pub enum InboxCommand {
    /// Decrypt a sealed `SecretDrop` envelope into a `0600` file and delete it from the inbox.
    ReadSecret {
        /// 32-hex message ID displayed in `hogman inbox`.
        msg_id: String,

        /// Output path to write the decrypted secret bytes (created with mode `0600`).
        #[arg(long)]
        out: PathBuf,

        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Overwrite an existing output file at `--out`.
        #[arg(long)]
        force: bool,
    },

    /// Read a stored local `AgentResult` payload by sender and message ID without deleting it.
    ReadResult {
        /// Sender device: 64-hex `peer_id` or `@handle/device` (sender-scoped to avoid cross-sender `msg_id` collisions).
        #[arg(long, value_name = "PEER")]
        sender: String,

        /// 32-hex `msg_id` of the local `AgentResult` blob to read.
        msg_id: String,

        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,
    },

    /// Zero-wipe and delete a consumed local `AgentResult` blob and tombstone `replay.json`.
    Delete {
        /// Sender device: 64-hex `peer_id` or `@handle/device` (sender-scoped to avoid cross-sender `msg_id` collisions).
        #[arg(long, value_name = "PEER")]
        sender: String,

        /// 32-hex `msg_id` of the local `AgentResult` blob to delete.
        msg_id: String,

        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ServerCommand {
    /// Enable hosting on a member's device (sets `is_host=true` and issues a 90-day Root-Pen ACME grant).
    Enable {
        /// Member handle (or exact 64-hex device public key).
        handle: String,

        /// Optional device name or 64-hex public key (prompted in a TTY when the member has multiple devices).
        device: Option<String>,

        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Do not record local `0600` automatic 90-day `CertGrant` renewal for this host.
        #[arg(long, hide = true)]
        no_auto_renew: bool,
    },

    /// Disable hosting on a member's device (sets `is_host=false` and revokes all active ACME grants).
    Disable {
        /// Member handle (or exact 64-hex device public key).
        handle: String,

        /// Optional device name or 64-hex public key (prompted in a TTY when the member has multiple devices).
        device: Option<String>,

        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,
    },
}

/// Subcommands for `hogman grant`.
#[derive(Debug, Subcommand)]
pub enum GrantCommand {
    /// Renew expiring host ACME `CertGrant`s (Owner operation; renews tracked auto-renew grants
    /// within 14 days of expiry and untracked active hosts expiring within 30 days).
    Renew {
        /// Pen slug or 64-hex `GroupId` (omit to renew due grants across all locally owned active pens).
        #[arg(long)]
        pen: Option<String>,

        /// Append renewed grants locally without POSTing to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },
}

/// Subcommands for `hogman key`.
#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Show local owner-key custody status (`plaintext-file`, `password-sealed`, or `absent`).
    Status {
        /// Pen slug or 64-hex `GroupId` (omit to inspect all local pens).
        #[arg(long)]
        pen: Option<String>,
    },

    /// Seal local plaintext owner key(s) into a password-protected `HGO1` vault and wipe legacy files.
    Lock {
        /// Pen slug or 64-hex `GroupId` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long, conflicts_with = "all")]
        pen: Option<String>,

        /// Seal all local pens with unencrypted owner keys (and clean any leftover plaintext files).
        #[arg(long, conflicts_with = "pen")]
        all: bool,
    },

    /// Change the local owner password on password-sealed pen vault(s).
    Passwd {
        /// Pen slug or 64-hex `GroupId` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long, conflicts_with = "all")]
        pen: Option<String>,

        /// Change the owner password across all password-sealed pens (verifies old password on all before writing).
        #[arg(long, conflicts_with = "pen")]
        all: bool,
    },

    /// Permanently decrypt a password-sealed owner vault back to an unencrypted `0600` file on disk.
    UnlockToFile {
        /// Pen slug or 64-hex `GroupId` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Required explicit acknowledgement that any same-UID local process can read an unencrypted `0600` owner key file.
        #[arg(long)]
        i_understand_same_uid_risk: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum MemberCommand {
    /// Owner-only: rename a member handle across all of their active devices in the encrypted directory.
    Rename {
        /// Existing member handle to rename.
        old: String,

        /// New member handle (`[a-z0-9_-]`, 1..=32 ASCII chars).
        new: String,

        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Persist updated directory locally without PUTting to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },
}

/// Arguments for `hogman share <name> <target>`, `hogman share list`, or `hogman share assign`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ShareArgs {
    #[command(subcommand)]
    pub action: Option<ShareCommand>,

    /// Share slug (`3..=20` lowercase RFC 1123 chars, no `--`).
    pub name: Option<String>,

    /// Local target to share (`http(s)://...`, `host:port`, existing directory path, or
    /// `<ip>:<port>` / `localhost:<port>` with `--game`).
    pub target: Option<String>,

    /// Pen target (`<pen>`).
    #[arg(long)]
    pub pen: Option<String>,

    /// Publish as a Direct-Only `ALPN_GAME` port share (`tcp`, `udp`, or `tcp_udp`).
    #[arg(long, value_enum)]
    pub game: Option<CliGameProto>,

    /// Require a direct peer-to-peer UDP path for this web or folder share (refuse relay fallback with HTTP 503; host-local only; rejected with `--game`).
    ///
    /// Privacy note: Direct paths reveal each side's public IP and UDP port. Hogman already tries a direct path on every share; `direct_only` only refuses to fall back to a relay when that fails.
    #[arg(long)]
    pub direct_only: bool,

    /// Advisory local loopback port hint for `hogman game connect` (`>= 1024`, non-denylisted).
    #[arg(long, hide = true)]
    pub default_port: Option<u16>,

    /// Optional human-readable display name.
    #[arg(long, hide = true)]
    pub display_name: Option<String>,

    /// Force `Content-Disposition: attachment` downloads for folder shares (disables inline browsing/static-site rendering).
    #[arg(long, conflicts_with = "trusted_site")]
    pub download_only: bool,

    /// Disable the folder opaque-origin sandbox CSP (only use for folders whose HTML/JS you fully trust).
    #[arg(long, hide = true, conflicts_with = "download_only")]
    pub trusted_site: bool,

    /// Inject verified `X-Hogman-Peer-Id`, `X-Hogman-Scope`, and `X-Hogman-Share` headers to local HTTP/HTTPS web upstreams (loopback only unless `--allow-lan-identity-headers` is also passed).
    #[arg(long)]
    pub identity_headers: bool,

    /// Permit `--identity-headers` on non-loopback LAN HTTP/HTTPS web upstreams (requires `--identity-headers`).
    #[arg(long, hide = true, requires = "identity_headers")]
    pub allow_lan_identity_headers: bool,

    /// Optional override path to the local `0600` `shares.json` file.
    #[arg(long, hide = true)]
    pub shares_file: Option<PathBuf>,

    /// Optional override path to the local `0600` `hostd.pid` file.
    #[arg(long, hide = true)]
    pub pid_file: Option<PathBuf>,

    /// Skip waiting for HTTPS certificate readiness after publishing a share.
    #[arg(long, hide = true)]
    pub no_wait: bool,

    /// Update local `shares.json` without uploading `SignedHostShares` to `hogman-registry`.
    #[arg(long, hide = true)]
    pub offline: bool,
}

#[derive(Debug, Subcommand)]
pub enum PenCommand {
    /// List locally configured pens, active status, default marker, and member/share counts (read-only).
    #[command(visible_alias = "ls")]
    List,

    /// Set, inspect, or clear the default pen in `~/.hogman/config.json`.
    Use {
        /// Active pen slug to set as the default pen.
        #[arg(conflicts_with = "clear")]
        slug: Option<String>,

        /// Clear the configured default pen in `config.json`.
        #[arg(long, conflicts_with = "slug")]
        clear: bool,
    },

    /// Display owner-signed and active/registry relay URLs for a pen.
    Relays {
        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        pen: Option<String>,

        /// Explicit pen slug override (flag form).
        #[arg(long = "pen", hide = true, conflicts_with = "pen")]
        pen_flag: Option<String>,
    },

    /// Sign and publish an authoritative owner-signed relay URL allowlist (`DirectorySnapshot.allowed_relay_urls`).
    SetRelays {
        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        pen: Option<String>,

        /// Explicit pen slug override (flag form).
        #[arg(long = "pen", hide = true, conflicts_with = "pen")]
        pen_flag: Option<String>,

        /// Authoritative HTTPS DNS relay URL(s) to sign (`1..=8` unique URLs; zero silent drops or truncation).
        #[arg(long = "relay", conflicts_with = "clear")]
        relays: Vec<Url>,

        /// Clear the owner-signed relay URL allowlist (publishes an empty list in `DirectorySnapshot`).
        #[arg(long, conflicts_with = "relays")]
        clear: bool,

        /// Persist locally without PUTting the signed `DirectorySnapshot` to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },

    /// Request owner-signed deletion of a pen (72-hour freeze window; permanently retires the slug).
    Delete {
        /// Pen slug (or 64-hex `GroupID`) to delete (explicitly required).
        pen: String,

        /// Exact pen slug confirmation required for non-interactive deletion.
        #[arg(long)]
        confirm: Option<String>,

        /// Cancel an active paid Stripe subscription via the signup service before deleting the pen.
        #[arg(long)]
        cancel_subscription: bool,

        /// Signup service base URL (strictly `https://` in release builds).
        #[arg(long, hide = true)]
        signup_url: Option<Url>,

        /// Record `DeletePen` locally without POSTing to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },

    /// Cancel a pending pen deletion within the 72-hour freeze window (owner key or recovery phrase).
    CancelDelete {
        /// Pen slug (or 64-hex `GroupID`) whose pending deletion should be cancelled (explicitly required).
        pen: String,

        /// Prompt for the 24-word BIP-39 offline recovery phrase instead of using the local owner key.
        #[arg(long)]
        recovery: bool,

        /// Read the 24-word BIP-39 offline recovery phrase from a file (`-` for stdin; never passed on argv).
        #[arg(long)]
        phrase_file: Option<PathBuf>,

        /// Record `CancelDelete` locally without POSTing to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },

    /// Register an offline-initialized local pen on `hogman-registry` with an admission voucher or claim code.
    #[command(hide = true)]
    Register(Box<PenRegisterArgs>),
}

#[derive(Debug, Args)]
pub struct PenRegisterArgs {
    /// Existing local pen slug or 64-hex `GroupID`.
    pub pen: String,

    /// Optional registry base URL override (defaults to the pen's stored `registry_url`).
    #[arg(long)]
    pub registry: Option<Url>,

    /// Path to a JSON `SignupAdmissionVoucher` file (`-` for stdin; never passed directly on argv).
    #[arg(
        long,
        env = "HOGMAN_ADMISSION_VOUCHER_FILE",
        conflicts_with_all = ["claim_code_file", "claim_code_stdin", "email"]
    )]
    pub admission_voucher_file: Option<PathBuf>,

    /// Path to a file containing a single-use `PIG-XXXX-XXXX` signup claim code (`<= 256 B`, `O_NOFOLLOW`).
    #[arg(long, conflicts_with_all = ["claim_code_stdin", "admission_voucher_file"])]
    pub claim_code_file: Option<PathBuf>,

    /// Read a single-use `PIG-XXXX-XXXX` signup claim code from stdin (or interactive no-echo prompt).
    #[arg(long, conflicts_with_all = ["claim_code_file", "admission_voucher_file"])]
    pub claim_code_stdin: bool,

    /// Optional email address for claim-code signup admission.
    #[arg(long, conflicts_with = "admission_voucher_file")]
    pub email: Option<String>,

    /// Signup admission service base URL (strictly `https://` in release builds).
    #[arg(long)]
    pub signup_url: Option<Url>,
}

#[derive(Debug, Subcommand)]
pub enum ShareCommand {
    /// Validate and print a V2 single-label share URL (`https://<share>--<pen>.<apex>/`).
    #[command(hide = true)]
    Url {
        /// Pen target (`<pen>`).
        #[arg(long)]
        pen: String,
        #[arg(long)]
        share: String,
        #[arg(long, default_value = DEFAULT_PEN_APEX)]
        apex: String,
    },

    /// Generate a static 1-line PAC (`FindProxyForURL`) script for one active pen.
    #[command(hide = true)]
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

    /// Add or update an Owner-authoritative share entry in the pen's GMK-encrypted directory snapshot.
    #[command(hide = true)]
    Add {
        /// Pen slug.
        #[arg(long)]
        pen: String,
        /// Share slug (`3..=20` lowercase RFC 1123 chars, no `--`).
        #[arg(long)]
        share: String,
        /// Active host device Ed25519 public key (64 hex chars).
        #[arg(long)]
        host_pubkey: String,
        /// Optional human-readable display name (defaults to `--share`).
        #[arg(long)]
        display_name: Option<String>,
        /// Optional associated Layer-0 ACME `CertGrant` ID (32 hex chars).
        #[arg(long)]
        grant_id: Option<String>,
        /// Persist updated directory locally without PUTting to `hogman-registry`.
        #[arg(long)]
        offline: bool,
    },

    /// Remove an Owner-authoritative share entry from the pen's GMK-encrypted directory snapshot.
    #[command(hide = true)]
    Remove {
        /// Pen slug.
        #[arg(long)]
        pen: String,
        /// Share slug.
        #[arg(long)]
        share: String,
        /// Persist updated directory locally without PUTting to `hogman-registry`.
        #[arg(long)]
        offline: bool,
    },

    /// Assign (or reassign) a share slug to an active server via an Owner-signed directory snapshot.
    Assign {
        /// Share slug (`3..=20` lowercase RFC 1123 chars, no `--`).
        slug: String,

        /// Target active server (`is_host=true`): device name, unambiguous member handle, hex pubkey prefix, or 64-hex pubkey.
        #[arg(long)]
        device: String,

        /// Pen target (`<pen>` or 64-hex `GroupID`; defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Optional human-readable display name (defaults to existing display name or `<slug>`).
        #[arg(long)]
        display_name: Option<String>,

        /// Persist updated Owner-signed directory locally without PUTting to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },

    /// List verified shares in a pen (with live HTTPS certificate status when available).
    List {
        /// Pen target (`<pen>` or 64-hex `GroupID`).
        #[arg(long)]
        pen: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct HostdInitConfigArgs {
    /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
    #[arg(long)]
    pub pen: Option<String>,
    /// Output path for the `0600` `hostd.json` config file (defaults to `<state_dir>/hostd.json`).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Output path for the `0600` `hostd.key` Ed25519 seed file (never printed to stdout; defaults to `<state_dir>/hostd.key`).
    #[arg(long)]
    pub key_out: Option<PathBuf>,
    /// Optional `ns1` (`challenge-dns`) HTTPS base URL for ACME DNS-01 issuance (defaults to `https://acme.hogman.network` for HTTPS registries unless `--no-acme` is set).
    #[arg(long)]
    pub acme_ns1: Option<Url>,
    /// Disable automatic ACME DNS-01 configuration when `--acme-ns1` is omitted.
    #[arg(long, conflicts_with_all = ["acme_ns1", "acme_dir", "acme_contact"])]
    pub no_acme: bool,
    /// Optional ACME CA directory URL (e.g. Let's Encrypt staging or Pebble).
    #[arg(long)]
    pub acme_dir: Option<Url>,
    /// Optional persistent directory for ACME single-SAN certificate storage.
    #[arg(long)]
    pub acme_storage_dir: Option<PathBuf>,
    /// Optional ACME contact URI (`mailto:...`).
    #[arg(long)]
    pub acme_contact: Option<String>,
    /// Optional explicit socket bind address(es) (`<ip>:<port>`) for `iroh::Endpoint`.
    #[arg(long = "bind-addr")]
    pub bind_addrs: Vec<SocketAddr>,
    /// Write config even if this device is not yet verified as an active host in the synced Layer-0 log.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Subcommand)]
pub enum HostdCommand {
    /// Generate a ready-to-run `0600` `hostd.key` and `hostd.json` for this enrolled host device.
    #[command(hide = true)]
    InitConfig(Box<HostdInitConfigArgs>),

    /// Publish all effective shares from a `hostd.json` (and optional `shares_file`) as a
    /// host-signed, GMK-encrypted `SignedHostShares` blob without modifying `hostd` config files.
    #[command(hide = true)]
    PublishShares {
        /// Path to local-only JSON hostd configuration file (must be 0600/0400 owned by current user).
        #[arg(long, env = "HOGMAN_HOSTD_CONFIG")]
        config: PathBuf,
        /// Optional pen slug or 64-hex `GroupID` cross-checked against `hostd.json`'s `group_id`.
        #[arg(long)]
        pen: Option<String>,
        /// Optional path to a 0400/0600 owner-only host secret key file override.
        #[arg(long, env = "HOGMAN_HOSTD_KEY_FILE")]
        key_file: Option<PathBuf>,
        /// Optional path to a 0600/0400 local shares JSON file override.
        #[arg(long, env = "HOGMAN_HOSTD_SHARES_FILE")]
        shares_file: Option<PathBuf>,
        /// Optional path to a 0600/0400 local streams JSON file override.
        #[arg(long, env = "HOGMAN_HOSTD_STREAMS_FILE")]
        streams_file: Option<PathBuf>,
        /// Validate, sign, and update local state pins without uploading `SignedHostShares` to `hogman-registry`.
        #[arg(long)]
        offline: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum GameCommand {
    /// Connect a local loopback TCP/UDP game port to a remote peer strictly over Direct-Only `ALPN_GAME`.
    Connect {
        /// Pen target (`<pen>`).
        #[arg(long)]
        pen: Option<String>,

        /// Verified game share slug from `SignedHostShares` / `DirectorySnapshot` (resolves host, FQDN, protocol, and advisory default port).
        share_name: Option<String>,

        /// Explicit target game share FQDN override (required if `share_name` is omitted).
        #[arg(long, hide = true)]
        share_fqdn: Option<String>,

        /// Explicit remote host Ed25519 peer public key (64 hex chars; required if `share_name` is omitted).
        #[arg(long, hide = true)]
        peer: Option<String>,

        /// Direct IP:port hint for the remote game host.
        #[arg(long = "addr", hide = true)]
        direct_addrs: Vec<SocketAddr>,

        /// Explicit local loopback (`127.0.0.1`) TCP port (`0` uses advisory default_port or ephemeral).
        #[arg(long, default_value_t = 0, hide = true)]
        local_tcp_port: u16,

        /// Explicit local loopback (`127.0.0.1`) UDP port (`0` uses advisory default_port or ephemeral).
        #[arg(long, default_value_t = 0, hide = true)]
        local_udp_port: u16,

        /// Optional explicit loopback UDP client address to lock game replies to.
        #[arg(long, hide = true)]
        client_addr: Option<SocketAddr>,

        /// Protocol(s) to tunnel locally (defaults to share's declared protocol, or `tcp_udp` when connecting explicitly).
        #[arg(long, value_enum)]
        proto: Option<CliGameProto>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliGameProto {
    Tcp,
    Udp,
    #[value(name = "tcp_udp", alias = "tcp-and-udp")]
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

impl From<CliGameProto> for hogman_dag::GameProtocol {
    fn from(v: CliGameProto) -> Self {
        match v {
            CliGameProto::Tcp => Self::Tcp,
            CliGameProto::Udp => Self::Udp,
            CliGameProto::TcpAndUdp => Self::TcpUdp,
        }
    }
}

impl From<hogman_dag::GameProtocol> for GameProtocol {
    fn from(v: hogman_dag::GameProtocol) -> Self {
        match v {
            hogman_dag::GameProtocol::Tcp => Self::Tcp,
            hogman_dag::GameProtocol::Udp => Self::Udp,
            hogman_dag::GameProtocol::TcpUdp => Self::TcpAndUdp,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BrowserTarget {
    Chrome,
    Firefox,
}

#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Install and start the unified per-user `hogman-daemon` background service.
    Install {
        /// Deprecated: per-user `hogman-hostd` has been unified into `hogman daemon`.
        #[arg(long, hide = true)]
        hostd: bool,

        /// Explicit absolute path to the service binary (defaults to the current `hogman` executable).
        #[arg(long, hide = true)]
        binary: Option<PathBuf>,
    },

    /// Show per-user background service installation and runtime status.
    Status {
        /// Check legacy `hogman-hostd` service status instead of `hogman-daemon`.
        #[arg(long)]
        hostd: bool,
    },

    /// Start the installed per-user `hogman-daemon` background service.
    Start {
        /// Deprecated: per-user `hogman-hostd` has been unified into `hogman daemon`.
        #[arg(long, hide = true)]
        hostd: bool,
    },

    /// Stop a running per-user background service.
    Stop {
        /// Stop a legacy `hogman-hostd` service instead of `hogman-daemon`.
        #[arg(long)]
        hostd: bool,
    },

    /// Restart the installed per-user `hogman-daemon` background service.
    Restart {
        /// Deprecated: per-user `hogman-hostd` has been unified into `hogman daemon`.
        #[arg(long, hide = true)]
        hostd: bool,
    },

    /// Stop, disable/unload, and remove installed per-user background service files.
    Uninstall {
        /// Uninstall a legacy `hogman-hostd` service instead of `hogman-daemon`.
        #[arg(long, conflicts_with = "all")]
        hostd: bool,

        /// Uninstall both `hogman-daemon` and any legacy `hogman-hostd` service cleanly.
        #[arg(long, conflicts_with = "hostd")]
        all: bool,
    },
}

const WAKE_CONFIG_FILE_AFTER_HELP: &str = "\
--config-file JSON schema (strict: unknown fields rejected, mode 0600/0400 on Unix, <= 8 KiB):
  target_url         string (required)  Public https:// webhook URL (ASCII domain, port 443, no IP literals)
  authorization      string (optional)  HTTP Authorization header value (1..=512 printable ASCII)
  accept             string (optional)  HTTP Accept header value (1..=128 printable ASCII)
  static_body        object (optional)  Static JSON object body (default {}, 2..=512 B, max depth 16)
  min_interval_secs  integer (optional) Cooldown floor in seconds (30..=86400, default 60)
  max_per_day        integer (optional) Daily wake cap (1..=500, default 100)
  expires_in_days    integer (optional) Relative expiry in days (1..=365; mutually exclusive with expires_at_unix)
  expires_at_unix    integer (optional) Absolute Unix expiry timestamp (<= 365d ahead; default 365d)

Minimal example:
  {\"target_url\":\"https://hooks.example.com/v1/wake\",\"static_body\":{}}";

/// Subcommands for `hogman wake` (content-blind PO Box HTTPS wake hooks).
#[derive(Debug, Subcommand)]
pub enum WakeCommand {
    /// Publish a bot-signed wake hook to explicit authorized waker device(s) over PO Box direct mail.
    #[command(after_help = WAKE_CONFIG_FILE_AFTER_HELP)]
    Publish {
        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Authorized waker device(s): `@handle/device` or 64-hex `peer_id` (repeatable, required; bare `@handle` forbidden).
        #[arg(long = "to", required = true, value_name = "PEER")]
        to: Vec<String>,

        /// Path to a `0600`/`0400` JSON wake config file (`-` for stdin; omit to prompt interactively without echo).
        #[arg(long, value_name = "PATH")]
        config_file: Option<PathBuf>,
    },

    /// Send a signed wake `Clear` to listed `--to` wakers (or all `published_wakers`) and prune local records.
    Revoke {
        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Specific waker device(s) to revoke: `@handle/device` or 64-hex `peer_id` (omit to revoke all published wakers).
        #[arg(long = "to", value_name = "PEER")]
        to: Vec<String>,
    },

    /// Bind a local manual wake hook (`source=local_manual`) on this waker for a target bot device.
    #[command(after_help = WAKE_CONFIG_FILE_AFTER_HELP)]
    Set {
        /// Target bot device: `@handle/device` or 64-hex `peer_id`.
        peer: String,

        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Path to a `0600`/`0400` JSON wake config file (`-` for stdin; omit to prompt interactively without echo).
        #[arg(long, value_name = "PATH")]
        config_file: Option<PathBuf>,

        /// Confirm host pinning and egress-IP disclosure non-interactively (required with `--config-file -` or non-TTY).
        #[arg(long)]
        yes: bool,
    },

    /// List local wake bindings for a pen without revealing webhook URLs, paths, headers, or bodies.
    List {
        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,
    },

    /// Explicitly trust a bot's wake binding, pinning its ASCII webhook host and clearing any circuit breaker.
    Trust {
        /// Target bot device: `@handle/device` or 64-hex `peer_id`.
        peer: String,

        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Expected lowercase ASCII/punycode webhook host to pin (required when passing `--yes`).
        #[arg(long, value_name = "HOST")]
        host: Option<String>,

        /// Confirm trusting this wake host non-interactively (strictly requires `--host <HOST>`).
        #[arg(long)]
        yes: bool,

        /// Optional local minimum cooldown override in seconds (`30..=86400`; cannot relax bot floor).
        #[arg(
            long,
            hide = true,
            value_parser = clap::value_parser!(u32).range(30..=86_400)
        )]
        min_interval: Option<u32>,

        /// Optional local daily wake cap override (`1..=500`; cannot exceed bot ceiling).
        #[arg(
            long,
            hide = true,
            value_parser = clap::value_parser!(u32).range(1..=500)
        )]
        max_per_day: Option<u32>,
    },

    /// Send one rate-limited test wake POST to a trusted, half-open, or circuit-broken bot binding.
    Test {
        /// Target bot device: `@handle/device` or 64-hex `peer_id`.
        peer: String,

        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,
    },

    /// Zero-wipe and remove local wake binding(s) while preserving anti-replay sequence floors.
    Remove {
        /// Target bot device: `@handle/device` or 64-hex `peer_id`.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        peer: Option<String>,

        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Remove all local wake bindings in this pen (preserves `published_wakers` and anti-replay floors).
        #[arg(long, conflicts_with = "peer")]
        all: bool,
    },

    /// Show secret-free wake binding counts, daily totals, path changes, and revoked-waker rotation warnings.
    Status {
        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,
    },
}
