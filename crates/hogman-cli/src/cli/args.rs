//! `clap` argument, subcommand, and value-enum definitions for `hogman` V2.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use url::Url;

use crate::game_client::GameProtocol;

use super::DEFAULT_PEN_APEX;

/// Top-level `hogman` V2 CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "hogman",
    version = crate::CRATE_VERSION,
    about = "Hogman V2 private HTTPS and direct-only game sharing client"
)]
pub struct Cli {
    /// Local state directory storing pen metadata, pending ops, and local 0600 keys.
    #[arg(long, env = "HOGMAN_STATE_DIR", global = true, hide = true)]
    pub state_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output where supported.
    #[arg(long, global = true)]
    pub json: bool,

    /// Show detailed protocol and service plumbing output
    #[arg(long, global = true)]
    pub verbose: bool,

    /// Explicitly allow plaintext `http://` control-plane URLs (registry/relay/ns1) for local tests.
    #[arg(long, global = true, hide = true)]
    pub allow_insecure_http: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize a new pen, generating a 24-word offline recovery phrase and signed Genesis op.
    Init {
        /// Optional single-use `PIG-XXXX-XXXX` sign-up code.
        #[arg(
            value_name = "CODE",
            conflicts_with_all = ["code_flag", "claim_code_file", "claim_code_stdin", "admission_voucher_file"]
        )]
        code: Option<String>,

        /// Optional single-use `PIG-XXXX-XXXX` sign-up code (flag form).
        #[arg(
            long = "code",
            value_name = "CODE",
            hide = true,
            conflicts_with_all = ["code", "claim_code_file", "claim_code_stdin", "admission_voucher_file"]
        )]
        code_flag: Option<String>,

        /// Short pen slug (`3..=20` lowercase RFC 1123 chars, no `--`). Prompted interactively if omitted in a TTY.
        #[arg(long)]
        pen: Option<String>,

        /// Human-readable pen display name (defaults to `--pen` slug; stored only inside GMK-encrypted directory).
        #[arg(long, hide = true)]
        name: Option<String>,

        /// Dedicated pen apex domain (defaults to `config.json` `apex` or `p.hogpen.network`).
        #[arg(long, hide = true)]
        apex: Option<String>,

        /// Member handle for the founding owner device (`[a-z0-9_-]`). Prompted interactively if omitted in a TTY.
        #[arg(long)]
        handle: Option<String>,

        /// Device display name for the founding device (`^[a-z0-9][a-z0-9-]{0,31}$`). Prompted interactively if omitted in a TTY.
        #[arg(long)]
        device_name: Option<String>,

        /// Registry base URL (defaults to `config.json` `registry_url` or `https://registry.hogman.network`).
        #[arg(long, hide = true)]
        registry: Option<Url>,

        /// Authoritative allowed relay URL(s) for this pen.
        #[arg(long = "relay", hide = true)]
        relays: Vec<Url>,

        /// Mark the founding device as a `hostd` server (default on unless `--client-only` is set).
        #[arg(long, hide = true, conflicts_with = "client_only")]
        server: bool,

        /// Keep this device as a cold-owner client only (disables default hosting on `hogman init`).
        #[arg(long, conflicts_with = "server")]
        client_only: bool,

        /// Skip launching the system browser automatically during `/cli` hand-off (prints the link instead).
        #[arg(long, hide = true)]
        no_browser_open: bool,

        /// Create Genesis locally without POSTing to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,

        /// Skip automatic per-user background service installation (also honored via `HOGMAN_NO_SERVICE=1`).
        #[arg(long, hide = true)]
        no_service: bool,

        /// Skip automatic browser Native Messaging host registration.
        #[arg(long, hide = true)]
        no_browser_setup: bool,

        /// Path to a JSON `SignupAdmissionVoucher` file (`-` for stdin; never passed directly on argv).
        #[arg(
            long,
            hide = true,
            env = "HOGMAN_ADMISSION_VOUCHER_FILE",
            conflicts_with_all = ["code", "code_flag", "claim_code_file", "claim_code_stdin", "email"]
        )]
        admission_voucher_file: Option<PathBuf>,

        /// Path to a file containing a single-use `PIG-XXXX-XXXX` signup claim code (`<= 256 B`, `O_NOFOLLOW`).
        #[arg(
            long,
            hide = true,
            conflicts_with_all = ["code", "code_flag", "claim_code_stdin", "admission_voucher_file"]
        )]
        claim_code_file: Option<PathBuf>,

        /// Read a single-use `PIG-XXXX-XXXX` signup claim code from stdin (or interactive no-echo prompt).
        #[arg(
            long,
            hide = true,
            conflicts_with_all = ["code", "code_flag", "claim_code_file", "admission_voucher_file"]
        )]
        claim_code_stdin: bool,

        /// Optional email address for claim-code signup admission.
        #[arg(long, hide = true, conflicts_with = "admission_voucher_file")]
        email: Option<String>,

        /// Signup admission service base URL (strictly `https://` in release builds).
        #[arg(long, hide = true)]
        signup_url: Option<Url>,
    },

    /// Show local read-only status of joined pens, members, devices, and Sub-Pens (zero network calls).
    Status {
        /// Filter status output to a specific pen slug.
        #[arg(long)]
        pen: Option<String>,
    },

    /// Create a 1-key `hoginv_` invite for a new member (encrypted bundle + registry-blind local `0600` record).
    Invite {
        /// Pen slug to invite a new member into (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Invite TTL in seconds (default 24 hours, max 7 days).
        #[arg(long, default_value_t = 86_400, hide = true)]
        ttl_secs: u64,

        /// Generate invite credentials locally without registering on `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },

    /// Manage personal devices in a pen (add another device for your member account).
    Device {
        #[command(subcommand)]
        action: DeviceCommand,
    },

    /// Enable or disable `hogman-hostd` hosting on an active pen device (Owner-only).
    Server {
        #[command(subcommand)]
        action: ServerCommand,
    },

    /// Open a foreground Timed Door (`hogman join <code>`) with a fresh 8-character code and 6-digit SAS.
    Open {
        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Maximum door duration (`^[1-9][0-9]*[smhd]$`, max `7d`; default `5m`).
        #[arg(long = "for", value_name = "DUR", conflicts_with = "no_timeout")]
        duration: Option<String>,

        /// Keep the door open until Ctrl-C (still guarded by 60s signed heartbeat lease and knock cap).
        #[arg(long, conflicts_with = "duration")]
        no_timeout: bool,
    },

    /// Join a pen using a 1-key `hoginv_` invite token or an 8-character Timed Door code (`hogman open`).
    Join {
        /// Optional positional 1-key invite token (`hoginv_...`). Omit for interactive no-echo prompt or use `--stdin`.
        invite_token: Option<String>,

        /// Member handle to claim in this pen (prompted interactively in a TTY for new-member invites; omitted for device-add invites).
        #[arg(long)]
        handle: Option<String>,

        /// Device display name (`^[a-z0-9][a-z0-9-]{0,31}$`). Prompted interactively in a TTY if omitted.
        #[arg(long)]
        device_name: Option<String>,

        /// Request `hogman-hostd` server authority (grants hosting & ACME rights; requires owner confirmation).
        #[arg(long)]
        server: bool,

        /// Read the `hoginv_...` invite token from stdin.
        #[arg(long, hide = true)]
        stdin: bool,

        /// Registry base URL (defaults to `config.json` `registry_url` or `https://registry.hogman.network`).
        #[arg(long, hide = true)]
        registry: Option<Url>,

        /// Persist Genesis pin locally without fetching/submitting against `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,

        /// Skip automatic per-user background service installation (also honored via `HOGMAN_NO_SERVICE=1`).
        #[arg(long, hide = true)]
        no_service: bool,

        /// Skip automatic browser Native Messaging host registration.
        #[arg(long, hide = true)]
        no_browser_setup: bool,

        /// Offline-only: hex-encoded `GroupID` (64 hex chars).
        #[arg(long, requires = "offline", hide = true)]
        group_id: Option<String>,

        /// Offline-only: hex-encoded pinned Genesis entry hash (64 hex chars).
        #[arg(long, requires = "offline", hide = true)]
        genesis_hash: Option<String>,

        /// Offline-only: hex-encoded pinned Genesis `pk_owner` (64 hex chars).
        #[arg(long, requires = "offline", hide = true)]
        pk_owner: Option<String>,

        /// Offline-only: hex-encoded `InviteId` (32 hex chars).
        #[arg(long, requires = "offline", hide = true)]
        invite_id: Option<String>,

        /// Offline-only: authoritative allowed relay URL(s) for this pen.
        #[arg(long = "relay", requires = "offline", hide = true)]
        relays: Vec<Url>,

        /// Offline-only: optional pen slug hint (overwritten from decrypted Layer-1 directory on sync).
        #[arg(long, requires = "offline", hide = true)]
        pen: Option<String>,

        /// Offline-only: dedicated pen apex domain (defaults to `config.json` `apex` or `p.hogpen.network`).
        #[arg(long, hide = true)]
        apex: Option<String>,
    },

    /// Owner Step 3: verify a submitted join request via 6-digit verify code and countersign `AddDevice`.
    Approve {
        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// 6-digit verification code read back by the joiner (`DDD-DDD` or `DDDDDD`).
        verify_code: Option<String>,

        /// Optional hex-encoded `InviteId` (32 hex chars) to target or disambiguate a specific invite.
        #[arg(long, hide = true)]
        invite_id: Option<String>,

        /// Optional Ed25519 device public key (64 hex chars) or prefix fingerprint (`16..=64` hex chars)
        /// verifying the joining device (required in `--yes` mode if no 6-digit verify code is given).
        #[arg(long, hide = true)]
        device: Option<String>,

        /// Optional alternate handle assigned by the Owner to resolve a new-member handle collision (`#4395`).
        #[arg(long)]
        handle: Option<String>,

        /// Confirm approval non-interactively (skip interactive `[y/N]` prompt).
        #[arg(long)]
        yes: bool,

        /// Required in non-interactive (`--yes` / non-TTY) mode when approving a SERVER (`--server`) request.
        #[arg(long, hide = true)]
        confirm_server: bool,

        /// Do not record local `0600` automatic 90-day `CertGrant` renewal when approving a `--server`.
        #[arg(long, hide = true)]
        no_auto_renew: bool,

        /// Explicit comma-separated Sub-Pen slug(s) to enroll an additional member device into
        /// (Sub-Pen membership is NEVER inherited implicitly).
        #[arg(long, hide = true)]
        add_to_subpens: Option<String>,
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

    /// Issue a Layer-0 ACME `CertGrant` (Root-Pen or Sub-Pen scope) with zero-CBOR `ns1` attestation.
    #[command(hide = true)]
    IssueGrant {
        /// Pen or Sub-Pen target (`<pen>` or `<pen>/<subpen>`).
        #[arg(long)]
        pen: String,

        /// Target active host (`<handle|machine|64-hex>`).
        #[arg(long)]
        server: String,

        /// Optional hex-encoded 32-byte Sub-Pen `scope_salt` override (auto-loaded from verified local directory when omitted).
        #[arg(long, hide = true)]
        scope_salt: Option<String>,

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

    /// Manage pen-level settings (default pen, relays, deletion, and delete cancellation).
    Pen {
        #[command(subcommand)]
        action: PenCommand,
    },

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

    /// Manage Sub-Pens and Sub-Pen membership (`<pen>/<subpen>`).
    Subpen {
        #[command(subcommand)]
        action: SubpenCommand,
    },

    /// Publish a local web/folder/game share (`hogman share <name> <target>`) or list shares (`hogman share list`).
    Share(ShareArgs),

    /// Remove a local host share from `shares.json`, publish updated `SignedHostShares`, and `SIGHUP` `hogman-hostd`.
    Unshare {
        /// Share slug to remove (`3..=20` lowercase RFC 1123 chars).
        name: String,

        /// Pen or Sub-Pen target (`<pen>` or `<pen>/<subpen>`).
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

    /// Generate and manage `hogman-hostd` host daemon configuration files.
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

    /// Recover pen ownership using a 24-word BIP-39 offline recovery phrase (read from stdin).
    Recover {
        /// Pen slug to recover (explicitly required).
        #[arg(long)]
        pen: String,

        /// Sequence number to roll back to (`RotateOwner`).
        #[arg(long)]
        rollback_to_seq: u64,

        /// Optional explicit 64-hex device pubkey(s) to revoke atomically during `RotateOwner`.
        #[arg(long = "revoke", hide = true)]
        revoke: Vec<String>,

        /// Optional explicit path to a persisted Layer-0 authority log file used to inspect
        /// devices reactivated by rolling back to `rollback_to_seq`.
        #[arg(long, hide = true)]
        authority_log: Option<PathBuf>,

        /// Build and persist `RotateOwner` locally without POSTing to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },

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
    },

    /// Run the read-only Chrome/Firefox Native Messaging host (`network.hogman.browser`).
    #[command(hide = true)]
    NativeHost {
        /// Local daemon Unix socket path (`0600`) or Windows named pipe.
        #[arg(long)]
        socket: Option<PathBuf>,

        /// Print Chrome or Firefox Native Messaging manifest JSON instead of running stdio loop.
        #[arg(long, value_enum)]
        print_manifest: Option<BrowserTarget>,

        /// Windows Chromium `--parent-window=<hwnd>` argument (optional, hidden).
        #[arg(long = "parent-window", hide = true)]
        parent_window: Option<String>,

        /// Debug/test-only extension ID override (compiled out of release builds).
        #[cfg(any(test, debug_assertions))]
        #[arg(long = "extension-id")]
        extension_ids: Vec<String>,

        /// Debug/test-only bypass of browser caller origin verification (compiled out of release builds).
        #[cfg(any(test, debug_assertions))]
        #[arg(long, hide = true)]
        insecure_allow_no_origin: bool,

        /// Browser-supplied caller origin arguments (e.g. `chrome-extension://<id>/` or `<manifest_path> <gecko_id>`).
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "ORIGIN_ARGS"
        )]
        origin_args: Vec<String>,
    },

    /// Manage per-user background services (`hogman-daemon` / `hogman-hostd`, zero `sudo`).
    Service {
        #[command(subcommand)]
        action: ServiceCommand,
    },

    /// Register or manage browser Native Messaging manifests (`network.hogman.browser.json`, zero `sudo`).
    BrowserSetup {
        /// Inspect registered browser manifests and the `hogman-native-host` launcher without making changes.
        #[arg(long, conflicts_with = "uninstall")]
        status: bool,

        /// Remove all `network.hogman.browser.json` manifests and the `hogman-native-host` launcher.
        #[arg(long, conflicts_with = "status")]
        uninstall: bool,

        /// Register manifests for all supported browsers on this OS even if no profile directory exists yet.
        #[arg(long, conflicts_with_all = ["status", "uninstall"])]
        all: bool,

        /// Explicit absolute path to the `hogman` executable (defaults to the current executable).
        #[arg(long, hide = true)]
        binary: Option<PathBuf>,

        /// Debug/test-only unpacked Chrome extension ID (`^[a-p]{32}$`, compiled out of release builds).
        #[cfg(any(test, debug_assertions))]
        #[arg(long = "chrome-id", hide = true)]
        chrome_ids: Vec<String>,

        /// Debug/test-only unpacked Firefox Gecko extension ID (compiled out of release builds).
        #[cfg(any(test, debug_assertions))]
        #[arg(long = "firefox-id", hide = true)]
        firefox_ids: Vec<String>,
    },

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
        /// Initial pen slug to focus (optional; switch pens inside with Tab, 1-9, or /pen)
        #[arg(long)]
        pen: Option<String>,
        /// Periodic state refresh interval in seconds (clamped to 2..=300)
        #[arg(long, default_value_t = 5)]
        refresh_secs: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    /// Generate a single-use invite key to add another personal device to your own member account.
    Add {
        /// Pen slug (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,

        /// Invite TTL in seconds (default 24 hours, max 7 days).
        #[arg(long, hide = true)]
        ttl_secs: Option<u64>,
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

/// Arguments for `hogman share <name> <target>` OR `hogman share list`.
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

    /// Pen or Sub-Pen target (`<pen>` or `<pen>/<subpen>`).
    #[arg(long)]
    pub pen: Option<String>,

    /// Publish as a Direct-Only `ALPN_GAME` port share (`tcp`, `udp`, or `tcp_udp`).
    #[arg(long, value_enum)]
    pub game: Option<CliGameProto>,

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

    /// Allow sandboxed directory listing for folder shares without an index file (enabled by default).
    #[arg(long, hide = true)]
    pub allow_dir_listing: bool,

    /// Optional override path to the local `0600` `shares.json` file.
    #[arg(long, hide = true)]
    pub shares_file: Option<PathBuf>,

    /// Optional override path to the local `0600` `hostd.pid` file.
    #[arg(long, hide = true)]
    pub pid_file: Option<PathBuf>,

    /// Skip waiting for HTTPS certificate readiness after signaling `hogman-hostd`.
    #[arg(long, hide = true)]
    pub no_wait: bool,

    /// Update local `shares.json` without uploading `SignedHostShares` to `hogman-registry`.
    #[arg(long, hide = true)]
    pub offline: bool,
}

#[derive(Debug, Subcommand)]
pub enum PenCommand {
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
pub enum SubpenCommand {
    /// Compute a salted Layer-0 `dns_scope_commit` for a new Sub-Pen (`<pen>/<subpen>`).
    #[command(hide = true)]
    Commit {
        /// Target `<pen>/<subpen>`.
        target: String,
    },

    /// Create a Sub-Pen on Layer-0 (`GrantSubPenAdmin` with salted `dns_scope_commit`).
    Create {
        /// Target `<pen>/<subpen>`.
        target: String,

        /// Optional active device granted `SubPenAdmin` (`<handle|machine|64-hex>`, defaults to this device).
        #[arg(long)]
        admin: Option<String>,

        /// Record Sub-Pen creation locally without POSTing to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },

    /// Add a member's personal devices (`<pen>/<subpen> <handle>`) or a specific server
    /// (`<pen>/<subpen> --server <device>`) to a Sub-Pen.
    Add {
        /// Target `<pen>/<subpen>`.
        target: String,

        /// Member handle whose personal devices should be added to the Sub-Pen (never adds servers).
        #[arg(conflicts_with_all = ["handle_flag", "server"])]
        handle: Option<String>,

        /// Member handle (legacy flag form).
        #[arg(long = "handle", hide = true, conflicts_with_all = ["handle", "server"])]
        handle_flag: Option<String>,

        /// Active server device (`<device-name|64-hex>`) to authorize for Sub-Pen hosting + 90-day Sub-Pen CertGrant.
        #[arg(long, conflicts_with_all = ["handle", "handle_flag"])]
        server: Option<String>,

        /// Do not record local `0600` automatic `CertGrant` renewal for an added `--server`.
        #[arg(long, hide = true)]
        no_auto_renew: bool,

        /// Skip interactive `[y/N]` confirmation prompt.
        #[arg(long)]
        yes: bool,

        /// Record locally without POSTing to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },

    /// Remove a member's personal devices (`<pen>/<subpen> <handle>`) or a specific server
    /// (`<pen>/<subpen> --server <device>`) from a Sub-Pen (revokes Sub-Pen `CertGrant`s).
    Remove {
        /// Target `<pen>/<subpen>`.
        target: String,

        /// Member handle whose personal devices should be removed from the Sub-Pen.
        #[arg(conflicts_with_all = ["handle_flag", "server"])]
        handle: Option<String>,

        /// Member handle (legacy flag form).
        #[arg(long = "handle", hide = true, conflicts_with_all = ["handle", "server"])]
        handle_flag: Option<String>,

        /// Active server device (`<device-name|64-hex>`) to remove from the Sub-Pen (revokes Sub-Pen CertGrants).
        #[arg(long, conflicts_with_all = ["handle", "handle_flag"])]
        server: Option<String>,

        /// Skip interactive `[y/N]` confirmation prompt.
        #[arg(long)]
        yes: bool,

        /// Record locally without POSTing to `hogman-registry`.
        #[arg(long, hide = true)]
        offline: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ShareCommand {
    /// Validate and print a V2 single-label share URL (`https://<share>--<pen>.<apex>/`).
    #[command(hide = true)]
    Url {
        /// Pen or Sub-Pen target (`<pen>` or `<pen>/<subpen>`).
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

    /// Remove an Owner-authoritative share entry from the pen's GMK-encrypted directory snapshot.
    #[command(hide = true)]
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

    /// List verified shares in a pen (with live HTTPS certificate status when available).
    List {
        /// Pen or Sub-Pen target (`<pen>` or `<pen>/<subpen>`, or 64-hex `GroupID`).
        #[arg(long)]
        pen: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum HostdCommand {
    /// Generate a ready-to-run `0600` `hostd.key` and `hostd.json` for this enrolled host device.
    #[command(hide = true)]
    InitConfig {
        /// Pen slug or 64-hex `GroupID` (defaults to sole active pen or `config.json` `default_pen`).
        #[arg(long)]
        pen: Option<String>,
        /// Output path for the `0600` `hostd.json` config file (defaults to `<state_dir>/hostd.json`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Output path for the `0600` `hostd.key` Ed25519 seed file (never printed to stdout; defaults to `<state_dir>/hostd.key`).
        #[arg(long)]
        key_out: Option<PathBuf>,
        /// Optional `ns1` (`challenge-dns`) HTTPS base URL for ACME DNS-01 issuance (defaults to `https://acme.hogman.network` for HTTPS registries unless `--no-acme` is set).
        #[arg(long)]
        acme_ns1: Option<Url>,
        /// Disable automatic ACME DNS-01 configuration when `--acme-ns1` is omitted.
        #[arg(long, conflicts_with_all = ["acme_ns1", "acme_dir", "acme_contact"])]
        no_acme: bool,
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
    /// Connect a local loopback TCP/UDP game port to a remote peer strictly over Direct-Only `ALPN_GAME`.
    Connect {
        /// Pen or Sub-Pen target (`<pen>` or `<pen>/<subpen>`).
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
    /// Install and start the per-user background service (`hogman-daemon` by default, or `--hostd`).
    Install {
        /// Install the `hogman-hostd` server background service instead of `hogman-daemon`.
        #[arg(long)]
        hostd: bool,

        /// Explicit absolute path to the service binary (defaults to the current `hogman` executable).
        #[arg(long, hide = true)]
        binary: Option<PathBuf>,

        /// Explicit absolute path to the `hogman-hostd` binary when installing with `--hostd`.
        #[arg(long, hide = true)]
        hostd_binary: Option<PathBuf>,

        /// Optional explicit `hostd.json` path for `--hostd` (defaults to `<state_dir>/hostd.json`).
        #[arg(long, hide = true)]
        config: Option<PathBuf>,
    },

    /// Show per-user background service installation and runtime status.
    Status {
        /// Check `hogman-hostd` status instead of `hogman-daemon`.
        #[arg(long)]
        hostd: bool,
    },

    /// Start an installed per-user background service.
    Start {
        /// Start `hogman-hostd` instead of `hogman-daemon`.
        #[arg(long)]
        hostd: bool,
    },

    /// Stop a running per-user background service.
    Stop {
        /// Stop `hogman-hostd` instead of `hogman-daemon`.
        #[arg(long)]
        hostd: bool,
    },

    /// Restart an installed per-user background service.
    Restart {
        /// Restart `hogman-hostd` instead of `hogman-daemon`.
        #[arg(long)]
        hostd: bool,
    },

    /// Stop, disable/unload, and remove installed per-user background service files.
    Uninstall {
        /// Uninstall `hogman-hostd` instead of `hogman-daemon`.
        #[arg(long, conflicts_with = "all")]
        hostd: bool,

        /// Uninstall both `hogman-daemon` and `hogman-hostd` services cleanly.
        #[arg(long, conflicts_with = "hostd")]
        all: bool,
    },
}
