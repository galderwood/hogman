# Hogman

**One private space where every computer already knows who's talking.**

Hogman is an open-source, invite-only peer-to-peer network written in Rust. Your computers, your friends, and your AI agents join a private **pen** where machines talk straight to each other over end-to-end encrypted QUIC (`iroh` + post-quantum `aws-lc-rs`) — invisible to everyone outside it, with cryptographic key identity built in.

**[Website & Docs](https://hogman.network)** · **[Compare vs. Tailscale / Cloudflare Tunnel](https://hogman.network/docs/compare.html)** · **[Architecture & Threat Model](docs/architecture.md)** · **[Developer API](docs/developer-api.md)** · **[`hogman.toml` Recipes](docs/compute-recipes.md)**

## What you can do with it

- **Open home web apps in your browser:** Reach Proxmox, Home Assistant, Jellyfin, Open WebUI, or static folders on private `https://<app>--<pen>.p.hogpen.network` addresses with real TLS certificates, right alongside your existing OS VPN (Mullvad, corporate VPN, Tailscale).
- **Connect and message AI agents & local models:** Give coding agents and cloud workers direct access to local Ollama, MCP servers, or internal APIs, and let them send encrypted direct messages, live JSON streams, and wakes — each with its own verified key identity and one-command revocation.
- **Host private game servers & TCP/UDP tunnels:** Share Minecraft, Valheim, Factorio, SSH, or Unix sockets directly peer-to-peer with per-member allowlists (`hogman listen` / `hogman connect`).
- **Send huge files straight to `@name`:** Resumable, BLAKE3-verified, direct-only peer-to-peer file and folder transfers (`hogman send @bob ./folder`).

## Why Hogman

- **Runs beside your existing VPN:** Operates in user space without touching your OS routing table — your work VPN or Mullvad stays active.
- **Cryptographic identity built in:** Every member and device has its own locally generated keypair you approve once. Hosted apps can trust verified `X-Hogman-*` identity headers automatically.
- **Direct-first & content-blind:** Machines connect straight peer-to-peer whenever NAT allows, falling back to an end-to-end encrypted relay when needed. Free for up to 16 devices; all client and host code is `AGPL-3.0`.

## Install

Install the signed `hogman` binary without `sudo` or UAC:

**macOS / Linux:**

```sh
curl -fsSL https://hogman.network/install.sh | sh
```

**Windows (PowerShell):**

```powershell
irm https://hogman.network/install.ps1 | iex
```

Windows supports the native unified daemon (over named pipes), hosting/ACME, TCP/UDP `listen`/`connect`, `hogman send` / `hogman inbox receive`, `hogman vt100`, and Task Scheduler `[services.*]` units; Unix-socket listener/connect targets and opt-in `api.sock` are Unix-only (macOS/Linux).

The installer verifies the release's Ed25519 signature (plus the dedicated promotion signature on `latest`) and the binary's SHA-256 before installing. When the installer script is fetched from the GitHub release itself, verify it independently first (`gh attestation verify install.sh -R galderwood/hogman`, or compare its SHA-256 against the signed `hogman-SHA256SUMS`). After install, `hogman update` enforces dual Ed25519 + ML-DSA-87 signatures, promotion attestations, and anti-rollback serials.

## Quickstart

```sh
# 1. Create a pen on your host machine (opens the browser sign-up hand-off;
#    free pens get an automatic 8-char name assigned by the signup service;
#    hosting is enabled by default)
hogman init --handle alice

# 2. Share a local web app or static folder, or expose a TCP/UDP/Unix service
hogman share notes http://127.0.0.1:8080
#    Add --direct-only for high-bandwidth web/folder shares that should refuse relay fallback:
#    hogman share movies http://127.0.0.1:8096 --direct-only
#    Expose a TCP/UDP port (or Unix socket on macOS/Linux) directly peer-to-peer:
#    hogman listen game 127.0.0.1:25565 --proto tcp_udp --allow @bob
#    hogman connect game                                    # on a peer device
#    For persistent multi-resource config and managed addon services, declare hogman.toml (see docs/compute-recipes.md):
#    hogman apply hogman.toml

# 3. Open a PO Box door to invite a new member (owner-only) or pair another device of your own
hogman open                        # owner-only: prints an hgd1.<id>.<pin>.<secret> timed auto-approve door key (pass --verify for 6-digit approval)
hogman open --own-device           # owner or member: prints a single-use own-device key (requires 6-digit approval; no handle needed on knock)
hogman knock hgd1.<...>            # on the joining device (or `hogman knock --stdin`)
hogman inbox approve               # confirm a pending 6-digit code or member own-device request
hogman open --close                # optional: close an open door early

# 4. Send encrypted messages, app envelopes, and pen shouts via the PO Box
hogman msg @bob "hello"            # direct message (or --peer @bob/laptop --app <ns> for typed app envelopes, <= 44 KiB)
hogman msg --all "dinner at 6"     # GMK-encrypted #pen shout (<= 16 KiB)
hogman inbox                       # sync and display messages (`hogman inbox --watch --json` streams live via daemon)

# 5. Send a file or folder directly peer-to-peer (direct-only, pull-only, refuses relay fallback)
hogman send @bob report.pdf        # on the sender (offers transfer over PO Box and waits for recipient to pull)
hogman inbox receive               # on the recipient (accepts the offer and pulls directly from the sender)
```

**Choosing between `hogman send`, `hogman share`, `hogman listen`, and `hogman msg`:**
- `hogman send <target> <file-or-folder>`: ad-hoc, direct-only, pull-only P2P file or folder transfer between two pen devices built on ephemeral peer-authenticated `ALPN_STREAM` tokens and PO Box offers (`crates/hogman-send`). Requires no hosting role or ACME certificate, verifies every `256 KiB` chunk with BLAKE3, resumes interrupted transfers safely, stamps macOS `com.apple.quarantine` / Windows `Zone.Identifier` before commit, and refuses relay fallback (aborting if the direct path drops). Recipients explicitly pull via `hogman inbox receive` — nothing is written to disk automatically.
- `hogman share <name> <target>`: always-on hosted HTTPS web app or confined static folder served by a host device (`is_host=true`).
- `hogman listen` / `hogman connect`: peer-authenticated TCP, UDP, TCP+UDP, or Unix-socket tunnels over unified `ALPN_STREAM` (with optional `http_identity = true` for `X-Hogman-*` headers).
- `hogman msg <@handle>` / `hogman msg --all`: offline, store-and-forward E2E encrypted PO Box envelopes (`<= 44 KiB` direct, `<= 16 KiB` shouts). PO Box envelopes are **not** for raw secrets: decrypted payloads appear in `hogman inbox` and `/v1/pens/{pen}/messages`. Use `hogman send` for sensitive file transfers (direct-only, pull-only P2P), or encrypt secrets at the app layer before sending over `hogman msg --app`.

Default `hogman init` requires no `sudo` and prints your 24-word recovery phrase once. Note that `hogman init --json` emits `recovery_phrase` on stdout, so avoid piping it to logs or shared terminals. Although `hogman daemon` never loads the owner private key (`sk_owner`) into memory, on a default install the owner key is still stored on the same machine under the same OS user account — so anything running as that user (including a compromised daemon or `[services.*]` addon) can reach it unless protected by the opt-in `HGO1` local passphrase vault or kept on a dedicated owner machine that does not host shares (with shares hosted from a separate device enrolled via `hogman open` / `hogman knock` / `hogman inbox approve`). Always compare the 6-digit verification code over a channel outside Hogman.

Install the Hogman browser extension ([browser-ext/README.md](browser-ext/README.md)) to open `https://notes--myfarm.p.hogpen.network/` in Chrome or Firefox alongside any OS VPN, and run `hogman vt100` whenever you want the live pen console.

## Configuration & `hogman.toml`

- **Local defaults (`~/.hogman/config.json`):** Optional `0600` settings supporting `default_pen` (also manageable via `hogman pen use`), `device_name`, and `proxy` (`http://` or `https://` only; covers registry sync, daemon SSE, and relay WebSockets, never direct peer UDP/QUIC; loopback targets bypass the proxy). Ambient `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` environment variables are ignored.
- **Declarative host & tunnel manifest (`hogman.toml`):** Declare a machine's shares, persistent `ALPN_STREAM` listeners, persistent connects, and managed local addon services in a `version = 1` manifest, and run `hogman apply [FILE] [--pen <slug>] [--dry-run] [--yes]` to reconcile declared pens in a single publish and daemon reload. Every pen declared under `[pens.<slug>]` prunes unlisted shares, listeners, and connects by default (prompting `[y/N]` on an interactive TTY or requiring `--yes` / `-y` in non-TTY, piped-stdout, or `--json` mode), while undeclared pens and an omitted `[services]` section remain untouched. `hogman.toml` never stores keys or secrets, though it does name LAN IPs, filesystem paths, and peer handles — review before committing to a public repository.
- **Declarative OS-native addon services (`[services.<name>]` in `hogman.toml`):** Keep user-space companion tools (such as `hogman-auth-bridge`, `hogman-webhook`, `penhq`, or `hogpool`) running across reboots using per-user OS services — macOS `launchd` LaunchAgents, Linux `systemd --user` units (`After=hogman-daemon.service`), or Windows Task Scheduler XML 1.2 `ONLOGON` tasks (`LeastPrivilege`) — with zero process supervision inside `hogman-daemon`:

  ```toml
  version = 1

  [services.auth-bridge]
  exec = ["{home}/.local/bin/hogman-auth-bridge", "--config", "{home}/.config/hogman-auth-bridge/config.json"]

  [pens.home-pen.shares.movies]
  target = "http://127.0.0.1:8097"
  ```

  - **Trust model:** `[services.<name>]` registers commands that **run arbitrary local code as your OS user at every login**. Only apply `hogman.toml` files you wrote or inspected yourself. `hogman apply` always prints the full resolved `exec` and `cwd` plan to stderr (even under `--yes`), resolves `exec[0]` to its real file and verifies that file and every parent directory (owner, not group/world-writable), requires `cwd` to be a real non-symlink directory with the same ownership/permission checks, refuses to run as `root` / under `sudo`, and never stores unit paths in `<state_dir>/services.json`.
  - **Portable paths & scoping:** Only the two built-in placeholders `{home}` and `{state_dir}` are expanded in `[services.<name>]` — use `{{` and `}}` for literal braces in `exec` args (any other `{...}`, stray brace, or `$` fails closed). Omitting `[services]` in `hogman.toml` leaves existing managed services untouched, while `services = {}` removes all managed addon services.
  - **Raw Unix-socket listener peer-identity preambles (`peer_identity_key`, `D-130`):** Non-HTTP Unix-socket listeners under `[pens.<pen>.listeners.<name>]` can set `peer_identity_key = "{home}/.../peer_identity.key"` (`proto = "tcp"`, `http_identity = false`, `0700` non-symlink parent dir outside `HOGMAN_STATE_DIR`, per-dial `O_NOFOLLOW` + `0600` exact 32-byte key read). Both `listeners.*.target` and `listeners.*.peer_identity_key` support `{home}` expansion and `{{`/`}}` escapes (rejecting `{state_dir}`, other `{...}`, stray `}`, and `$`).
    - **Security contract:** Setting `peer_identity_key` with `allow = "all"` delegates peer authorization to the backend listening on the Unix socket — that backend MUST verify the `HGPI\x01` HMAC-SHA256 preamble and enforce its own allowlist. Pointing `peer_identity_key` + `allow = "all"` at a backend that ignores the preamble opens that socket to every member of the pen.
  - **Browser Exits (`browser_exit = true`, `D-131`):** Any persistent loopback TCP connect under `[pens.<pen>.connects.<name>]` bound to `127.0.0.1:<1024..=65535>` pointing at a standard RFC 1928 SOCKS5 proxy listener (such as `hogman-labs/hogman-exit` or any raw TCP SOCKS5 backend; `proto = "tcp"`, `http_identity = false`) can set `browser_exit = true`:

    ```toml
    [pens.home-pen.connects.home-exit]
    service = "home-exit"
    bind = "127.0.0.1:1080"
    browser_exit = true
    ```

    When configured, `hogman native-host` exposes the exit read-only in its local snapshot and the Chrome/Firefox browser extension reveals a 1-click **Browser Exit** toggle (hidden when unused) that routes browser HTTP/HTTPS + DNS through `SOCKS5 127.0.0.1:<port>` while keeping `*.p.hogpen.network` pen shares and loopback hosts (`localhost`, `*.localhost`, `127.0.0.1`, `::1`) routed directly to their local targets.
    - **Scope & fail-closed behavior:** Browser Exit routes browser HTTP/HTTPS and remote DNS only (not terminal or OS apps; optional `privacy` permission enables WebRTC `disable_non_proxied_udp`). If the exit goes offline, the host is revoked, or the daemon disconnects while an exit is ON, the extension fails closed via `0.0.0.0:1` until you click **Off (Direct)**.
    - **Shared-machine loopback note:** Because the connect listens on `127.0.0.1:<port>`, other local processes running on the same machine can also reach that loopback port (or bind it if `hogman-daemon` is stopped). Only enable `browser_exit = true` on machines where you trust local user processes.
  - **Runtime details:** macOS and Linux units inject fixed non-secret `HOGMAN_STATE_DIR` and `HOGMAN_BIN` variables (without modifying `PATH`); Windows Task Scheduler XML 1.2 has no environment block, so Windows addons fall back to the default state directory and `PATH`. On macOS, addon output writes to `0600` `<state_dir>/logs/addon-<name>.log` (truncated above `10 MiB` when `hogman apply` installs/updates a service or on `hogman service start|restart`). Inspect or control units with `hogman service status` and `hogman service start|stop|restart|uninstall [name] [--all]` (no argument targets `hogman-daemon` only).
- **Direct-only transport privacy note (`hogman send`, `--direct-only` / `direct_only = true`):** Direct paths reveal each side's public IP and UDP port. Direct-only mode exists strictly to keep bulk file and share bytes off the relay, not to hide peer IP addresses: `hogman send` requires a direct peer-to-peer UDP path and fails closed if NAT or firewalls prevent one, while `hogman share --direct-only` refuses relay fallback on that share.
- **Upstream HTTPS root trust (`hogman-hostd`):** Embedded `hogman-hostd` upstream HTTPS proxies verify certificates strictly against Mozilla WebPKI roots (`webpki_roots`), dropping the Linux OS CA bundle and ignoring `SSL_CERT_FILE`. Private-CA or self-signed HTTPS upstreams fail closed; configure `tls_pin` (leaf SPKI SHA-256 hex digest) on the share in `hogman.toml` and apply with `hogman apply` (see `hogman share --help`).

## Workspace Layout

| Crate | Type | Role |
|---|---|---|
| `crates/hogman-dag` | Library | Canonical RFC 8949 CBOR codec, linear Layer-0 signed authority log, 24-word recovery + `RotateOwner` rollback, hybrid `X25519 + ML-KEM-768` (`aws-lc-rs`) `GMK` wraps |
| `crates/hogman-net` | Library | Internal transport traits over `iroh` / `noq`, lazy per-active-pen `Endpoint` manager (`tls-aws-lc-rs`), unified `ALPN_STREAM` (TCP, framed UDP, ephemeral peer-authenticated streams, `hyper` HTTP/1.1 bridge), authenticated proxy forwarder |
| `crates/hogman-acme` | Library | Pure-Rust ACME DNS-01 client (`instant-acme` + `rustls` + `aws-lc-rs`), Let's Encrypt -> lazy GTS EAB failover, directory-checked ARI, atomic cert store |
| `crates/hogman-hostd` | Library | Embedded host library: RFC 9113 triple-lock + `Set-Cookie` guard, `cap-std` confined static folders, unified `ALPN_STREAM` listener host, `shares.json` / `streams.json` schemas |
| `crates/hogman-client-core` | Library | Local client state (`client_state.json`, `connects.json`, PO Box `EnvelopeView` store), OS file/ACL hardening, keychain/DPAPI hot storage |
| `crates/hogman-owner-keys` | Library | Cold `sk_owner` custody and opt-in `HGO1` passphrase-sealed owner vault (never loaded by `hogman-daemon`) |
| `crates/hogman-client-ops` | Library | Client operations (pen lifecycle, sync, doors, PO Box, share/stream publishing, per-user OS service management for `hogman-daemon` and `[services.*]` addons) |
| `crates/hogman-api-server` | Library | Local event bus (`DaemonEvent`), opt-in Unix `api.sock` developer API, and `api/{dial,listen}.sock` ephemeral bridges |
| `crates/hogman-daemon` | Library | Unified `sk_owner`-free background daemon (`PenInboundRouter`, embedded hosting, persistent `connects`, SSE `/watch`, owner-only `ipc.sock` / Windows named pipe) |
| `crates/hogman-send` | Library | Isolated pull-only, direct-only P2P file/folder transfer leaf crate built strictly on ephemeral `ALPN_STREAM` and PO Box app envelopes |
| `crates/hogman-tui` | Library | Live `hogman vt100` terminal console and interactive admin modals |
| `crates/hogman-cli` | Lib + `hogman` | CLI entrypoint, `hogman.toml` (`apply`), blind `CONNECT` PQ proxy, read-only Native Messaging host, `hogman doctor`, dual-signed updater |
| `crates/hogman-darwin-proc` / `crates/hogman-win-proc` | Library | Platform process/peer-UID/SID/SDDL helpers |
| `crates/hogman-test-support` | Library | Shared offline test builders (strictly `dev-dependencies` only) |

All client and host code that runs on users' machines is open source in this repository. The hosted payload-blind registry and relay services are maintained separately in private operations infrastructure.

## Building & Checking

```bash
cargo check --workspace --all-targets
cargo test --workspace
```

## License

Licensed under the GNU Affero General Public License v3.0 ([LICENSE](LICENSE)). See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for contribution and vulnerability reporting policies.
