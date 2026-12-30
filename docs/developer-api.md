# Developer API & Agent Integration Reference

This document describes the local CLI, `ALPN_STREAM` tunnel, PO Box messaging, and opt-in `api.sock` interfaces for building services, scripts, and agents on top of Hogman V2.

All interfaces are local-only, fail-closed by default, and enforce Layer-0 pen membership and revocation.

---

## 1. Read-Only Pen Status (`hogman status --json`)

`hogman status [--pen <slug>] --json` reads local state only (zero network calls, zero file writes) and never prints keys, secrets, invite IDs, tokens, or grant material.

Top-level fields include `state_dir`, `default_pen`, `daemon_socket_ready`, `api_socket_ready` (`<state_dir>/api/api.sock` present and `0600` owner-verified on Unix), and `dial_socket_ready` (`<state_dir>/api/dial.sock` present and `0600` owner-verified on Unix).

Key fields per entry in `pens[]`:

- `pen_slug`, `pen_apex`, `status` (`"active"`, `"pending approval"`, `"pending delete"`, `"quarantined"`, `"frozen"`)
- `group_id`: 64-hex pen `GroupId`
- `this_peer_id`: 64-hex Ed25519 transport public key of the local device
- `this_handle`: local device's member handle from the verified pen directory (`null` if directory not yet hydrated)
- `this_member_id`: 32-char lowercase hex stable member ID when Layer-1 Phase-B member IDs are active (`null` otherwise)
- `this_is_host`: `true` when this device is an active server (`is_host=true`) in verified Layer-0 state for an active pen, `false` otherwise
- `is_owner`: `true` if this device holds the active `sk_owner` key for the pen
- `owner_handle`: pen owner's member handle when determinable from verified local state (`null` otherwise)
- `owner_peer_id`: 64-hex device `peer_id` of the pen owner when determinable (`null` otherwise)
- `head_seq`, `owner_epoch`, `gmk_epoch`, `dir_seq`, `directory_etag`, `member_ids_active`, `members_can_host`
- `stream_service_count`: total advertised `ALPN_STREAM` / `ALPN_GAME` connect services across active hosts in this pen (present including `0` once authority state is synced)
- `members[].devices[]`:
  - `device_name`, `fingerprint` (`XXXX-XXXX`), `peer_id` (64-hex)
  - `role`: `"SERVER"` or `"personal"`
  - `is_host`: `true` when `role == "SERVER"` and hosting is active in Layer-0 state, `false` otherwise
  - `is_this_device`: `bool`
  - `share_count`: emitted on every host entry (`0` or more `Web` / `Folder` HTTPS shares; omitted on personal devices)
  - `stream_service_count`: emitted unconditionally on every host entry (`0` or more advertised TCP/UDP listeners; omitted on personal devices)

```sh
hogman status --pen dev-lab --json
```

---

## 1b. Verified Web Share Identity Headers (`ALPN_WEB`)

On HTTPS Web shares (`hogman share` or `[pens.<pen>.shares.<slug>]` with `target = "http(s)://..."`), `hogman-hostd` always strips untrusted ingress headers (`X-Hogman-*`, `X_Hogman_*`, `X-Forwarded-*`, `X_Forwarded_*`, `Forwarded`, `X-Real-IP`, `Remote-User`, `X-Remote-User`, `X-WEBAUTH-*`) before forwarding requests upstream, and injects `X-Forwarded-Proto: https` and `X-Forwarded-Host: <verified_fqdn>`.

Verified peer identity header injection follows a strict upstream-locality rule (no per-share toggle):

- **Loopback (`127.0.0.1`, `[::1]`, `localhost`) and Unix-socket upstreams:** identity headers are **always ON**.
- **LAN IP upstreams:** identity headers are **always OFF** (untrusted ingress headers are still stripped unconditionally).

Headers injected on loopback and Unix-socket web upstreams:

| Header | Layer | Value & Guarantees |
| --- | --- | --- |
| `X-Hogman-Peer-Id` | Layer-0 | 64-hex Ed25519 `peer_id` of the authenticated remote device |
| `X-Hogman-Scope` | Layer-0 | `root` |
| `X-Hogman-Share` | Layer-0 | Triple-Lock-verified share FQDN (`<slug>--<pen>.<apex>`) |
| `X-Hogman-Handle` | Layer-1 (Phase-B) | Normalized member handle (`^[a-z0-9][a-z0-9_-]{0,31}$`) |
| `X-Hogman-Member-Id` | Layer-1 (Phase-B) | 32-char lowercase hex stable member UUID (`16` random bytes) |

Layer-1 Phase-B fail-closed rules:

- `X-Hogman-Handle` and `X-Hogman-Member-Id` are injected **strictly together** by the unified `hogman daemon` only when `member_ids_active == true` for the pen (enabled automatically on new v0.2.15+ pens, or after `hogman pen upgrade-format` on older pens) and the active device has a verified handle and non-zero `member_id`.
- Pre-upgrade pens and GMK-free standalone/sealed `hogman-hostd` sidecars omit both `X-Hogman-Handle` and `X-Hogman-Member-Id` fail-closed while preserving the three Layer-0 headers.
- Key application accounts on `X-Hogman-Member-Id` rather than `X-Hogman-Handle` when you want accounts to survive member handle renames (`X-Hogman-Member-Id` stays constant across device adds/replaces and renames, and retired handles cannot be reused without explicit `hogman member restore`).
- **Local-process spoofing boundary on loopback TCP:** any local process on the same host can connect directly to `127.0.0.1` / `[::1]` and send forged `X-Hogman-*` headers bypassing `hogman-hostd`. Backends that trust `X-Hogman-*` headers must listen **only** on loopback or a `0600` Unix domain socket (never `0.0.0.0`), and should prefer a `0600` owner-only Unix socket inside a `0700` directory on multi-user machines (the same trust-boundary principle as `E2` for `ALPN_STREAM` listeners).

---

## 2. Exposing Local Services (`hogman listen` and `hogman.toml`)

`hogman listen` exposes a local loopback TCP, UDP, TCP+UDP, or Unix domain socket service to explicitly allowlisted pen peers (`ALPN_STREAM` for TCP; direct-only `ALPN_GAME` for UDP and TCP+UDP).

### Hosting requirement (`is_host=true`)

`hogman listen` (and `[pens.<pen>.listeners.*]` in `hogman.toml`) requires `is_host=true` on the listening device. By default (`members_can_host = true`), desktop devices can host once enabled in the pen; owners can also grant or restrict hosting with:

```sh
hogman server enable <handle> [device] --pen <slug>
hogman pen policy <slug> --members-can-host on|off
```

### Persistent `hogman listen` CLI vs. declarative `hogman.toml`

`hogman listen` persists listeners into per-pen `0600` `streams.json` (max `16` per pen) and publishes discovery-only metadata in `SignedHostShares` (surviving restarts and automatically republished by `hogman daemon` / `hogman sync` after GMK rotations):

```sh
# Persistent TCP listener (direct-only by default; survives restarts; auto-discoverable)
hogman listen my-api 127.0.0.1:18080 --allow @alice/laptop --pen dev-lab

# Persistent UDP or TCP+UDP listener (direct-only)
hogman listen game-srv 127.0.0.1:25565 --proto tcp_udp --allow all --pen dev-lab

# Inspect or remove listeners
hogman listen list [--pen <slug>] [--json]
hogman listen remove my-api [--pen <slug>] [--json]
```

Pass hidden `--temp` on `hogman listen` for a foreground temporary listener tethered to the CLI process (never written to `streams.json` or published in `SignedHostShares`; clients connect with `--peer`).

**Unix-socket targets, `http_identity = true`, `direct_only = false` (relay fallback), sensitive ports (`< 1024` or D-92 denylist such as `22`, `5432`, `6379`), and persistent connects are configured declaratively in `hogman.toml` + `hogman apply`** (run `hogman export -o hogman.toml` on existing hosts to generate a manifest from current state):

```toml
version = 1

[pens.dev-lab.listeners.my-api]
target = "/run/user/1000/my-api/app.sock"  # 0600 socket in 0700 dir (preferred for http_identity)
allow = ["@alice/laptop"]
http_identity = true
direct_only = true

[pens.dev-lab.listeners.dev-http]
target = "127.0.0.1:18080"                 # loopback TCP + http_identity triggers apply elevation gate
allow = ["@alice/laptop"]
http_identity = true
direct_only = true

[pens.dev-lab.listeners.game-srv]
target = "127.0.0.1:25565"
proto = "tcp_udp"                          # "tcp" (default), "udp", or "tcp_udp"
allow = "all"                              # "all" or explicit ["@handle/device", "<64-hex>"]
direct_only = true
```

```sh
hogman apply hogman.toml --dry-run [--json]   # preview structured plan and required elevations
hogman apply hogman.toml [--yes]              # additive upsert + single SignedHostShares publish + daemon reload
hogman apply hogman.toml --prune [--yes]      # also remove unlisted shares/listeners/connects in targeted pens
```

- `<name>`: strict share slug (`3..=20` lowercase ASCII `[a-z0-9-]`, no `--`, not reserved) enforced for listeners and shares (the wire `ALPN_STREAM` preamble and `hogman connect` accept `3..=32` lowercase `[a-z0-9-]`). Reserved share slugs blocked by `hogman-dag` (`is_reserved_share_slug`): `home`, `admin`, `console`, `_psl`, `_dmarc`, plus any slug starting with `ns` (`ns*`).
- **Persistence & discovery:** listeners persist into per-pen `0600` `streams.json` (`version = 2`, max `16` per pen) and publish discovery-only metadata in `SignedHostShares` carrying **only** the slug, kind (`Stream` for TCP or `Game` for UDP/TCP+UDP), `proto`/`default_port`, `http_identity`, and `direct_only` policy — local targets, Unix socket paths, and `allow` lists never leave the host. When a GMK rotation occurs (e.g. `hogman kick`), active hosts automatically re-validate local `shares.json` + `streams.json` from disk and republish under the new epoch (jittered in `hogman daemon`, immediate on `hogman sync`).
- `target`: loopback IP literal (`127.0.0.1:<port>` or `[::1]:<port>`) or strictly absolute Unix domain socket path inside an existing `0700` owner-only directory (`hogman.toml` only).
- `allow`: required (default-deny). Accepts `"all"` (every verified active pen member) or an explicit list of `@handle/device` / 64-hex `peer_id` entries. `allow = "all"` is **unconditionally forbidden** with sensitive ports (`< 1024` or D-92 denylist) or `http_identity = true`.
- `direct_only`: default `true` (direct P2P only). Set `direct_only = false` on a TCP listener in `hogman.toml` to allow relay fallback through `hogman-relay` (clamped to `256 KiB` windows); `hogman connect` honors the host's verified `direct_only` setting automatically. UDP and `tcp_udp` listeners are unconditionally direct-only (`direct_only = false` is rejected).
- **Fixed internal listener bounds:** TCP listeners enforce `32` max concurrent streams, `8` max streams per peer, `64 MiB` max HTTP body (`D-56` reject-don't-truncate with `413 Payload Too Large`), and `30 s` upstream response-header timeout.

### Listing active listeners (`hogman listen list`)

Inspect persistent and active ephemeral listeners currently registered with the running `hogman daemon` (this reflects daemon service registration, not whether the local upstream backend is accepting connections):

```sh
hogman listen list [--pen <slug>] [--json]
```

JSON output includes `daemon_running` and `services[]` entries with `pen_slug`, `group_id`, `service`, `target`, `proto`, `persistent`, `http_identity`, `direct_only`, `allow_all`, `allowed_peers_count`, and `active_streams`. When the daemon is stopped, `hogman listen list` falls back to listing persisted entries from `streams.json`.

### Verified HTTP/1.1 identity bridge (`http_identity = true` in `hogman.toml`)

When `http_identity = true` is set on a TCP `[pens.<pen>.listeners.<name>]` entry (with explicit `allow = [...]`; forbidden with `allow = "all"`), `hogman-hostd` terminates HTTP/1.1 on each QUIC bi-stream, strips all hop-by-hop and untrusted ingress headers (`X-Hogman-*`, `X_Hogman_*`, `X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `Remote-User`, `X-Remote-User`, `X-WEBAUTH-*`, etc.), and injects exactly **four** GMK-free verified headers:

| Header | Value |
| --- | --- |
| `X-Hogman-Peer-Id` | 64-hex Ed25519 `peer_id` of the authenticated remote device |
| `X-Hogman-Group-Id` | 64-hex `GroupId` of the pen |
| `X-Hogman-Service` | Validated `<service>` slug |
| `X-Hogman-Scope` | `root` |

Protocol rules enforced by `http_identity = true`:

- **Strictly 1 HTTP/1.1 request per QUIC bi-stream:** `Connection: close` is forced in both directions; keep-alive and HTTP `Upgrade` (including WebSockets and upstream `101 Switching Protocols`) are rejected.
- **Strict framing:** origin-form request targets (`/...`) only; rejects `CONNECT`, duplicate/conflicting `Content-Length`, `Content-Length` + `Transfer-Encoding`, non-`chunked` `Transfer-Encoding`, `obs-fold`, and bare CR/LF before dialing upstream; inbound chunked trailers are dropped unconditionally.
- **SSE & streaming cancellation:** active responses (including idle `text/event-stream` streams) reset idle timers on I/O and abort immediately on `hogman kick`, service stop, host demotion, or direct-path loss.

#### `0600` Unix socket vs. loopback TCP `hogman apply` elevation gate

- **Unix socket targets (`target = "/abs/path.sock"`):** the trust domain for `http_identity = true` is the **daemon's effective UID**. The parent directory must be `0700` and the socket file `0600`, both owned by that UID, and `hostd` verifies `O_NOFOLLOW` + `SO_PEERCRED` on every upstream connect. Because same-host non-owner processes cannot connect to a `0600` socket, Unix-socket `http_identity = true` listeners do **not** trigger the loopback elevation gate.
- **Mandatory dual-socket rule for co-located containers:** never bind-mount the identity-trusted backend socket into an untrusted or co-located container. If a backend serves both remote pen peers and local containers, expose two separate sockets: one private `0700`/`0600` daemon-UID socket exclusively for `http_identity = true` listeners (never mounted into containers), and a separate socket for container-local callers that does not trust `X-Hogman-*` headers.
- **Loopback TCP targets (`target = "127.0.0.1:<port>"` or `"[::1]:<port>"`):** any local process on the host can connect directly to loopback TCP and spoof `X-Hogman-*` headers. Setting `http_identity = true` on a loopback TCP target triggers the **`hogman apply` elevation gate (`http_identity`)** on initial enable or target change — requiring explicit interactive confirmation in a TTY, or both `--yes --allow-unsafe` non-interactively. Prefer a `0600` owner-only Unix socket whenever your backend supports it.

---

## 3. Connecting to Remote Services (`hogman connect` and `hogman.toml`)

`hogman connect` connects to a remote active server (`is_host=true`) that has allowlisted this device, automatically detecting TCP (`ALPN_STREAM`) vs. UDP/TCP+UDP (`ALPN_GAME`), HTTP/1.1 framing (`http_identity`), `direct_only`, and advisory default port from verified `SignedHostShares`.

```sh
# Foreground local loopback forwarder (auto-discovers host and TOFU-pins on first connect)
hogman connect <name> [--pen <slug>] [--port <local_port>] [--json]

# Stdio pipe for SSH ProxyCommand / scripts (TCP listeners only)
hogman connect <name> --stdio [--pen <slug>]

# Inspect, remove, or update TOFU host pins
hogman connect list [--pen <slug>] [--json]
hogman connect remove <name> [--pen <slug>] [--json]
hogman connect trust <name> --peer <64-hex> [--pen <slug>] [--json]
```

Pass hidden `--peer <64-hex|@handle/device>` on `hogman connect` to target an unadvertised `--temp` listener or explicitly override a host without mutating the saved TOFU pin. If the target peer has no active listener for `<name>` (or did not allow this device), `hogman connect` reports a plain-English error naming the peer and service.

**Persistent daemon-managed connects and Unix-socket binds live in `hogman.toml` + `hogman apply`:**

```toml
version = 1

[pens.dev-lab.connects.my-api]
service = "my-api"
bind = "127.0.0.1:18080"                      # or "/run/user/1000/connects/my-api.sock"
peer = "@alice/srv"                           # optional; TOFU-pinned automatically when omitted
```

### TOFU host pinning & `hogman connect trust`

- On first connect without `--peer`, Hogman looks up active remote hosts advertising `<name>` in verified `SignedHostShares` (excluding this device):
  - **0 matches:** fails closed (hinting `--peer` for unadvertised `--temp` listeners).
  - **1 unique match:** atomically pins `<name> -> <host_peer_id>` in `pinned_stream_hosts` and prints `Pinned '<name>' -> @handle/device [XXXX-XXXX] (first connect)` to stderr.
  - **2 or more matches:** fails closed listing every candidate and requiring `hogman connect trust <name> --peer <64-hex>`.
- **Host-change protection:** if a different host later advertises a pinned slug (or the pinned host is revoked/demoted and the slug becomes orphaned), `hogman connect` fails closed with a `HOST CHANGED` / orphaned warning until you verify the new host and run `hogman connect trust <name> --peer <64-hex>`.
- Discovered services can also be listed with `hogman share list [--pen <slug>] [--json]` and `GET /v1/pens/{pen}/shares` on `api.sock`.

Three forwarding modes are supported:

1. **Stdio pipe (`hogman connect <name> --stdio`):** splices stdin/stdout directly to one bound `ALPN_STREAM` bi-stream (for tools like `ssh -o ProxyCommand="hogman connect box-ssh --stdio"`). `--json` is disallowed because stdout carries raw stream bytes.
2. **Unix domain socket forwarder (`bind = "/abs/path.sock"` in `hogman.toml`):**
   - The parent directory must already exist with mode `0700` owned by the current UID (Hogman verifies permissions and refuses to mutate or weaken them).
   - Creates a `0600` socket via atomic staging and checks `SO_PEERCRED` UID on every `accept()`, unlinking cleanly on exit.
   - To expose a connected service to a same-UID Linux container, place the socket in a dedicated `0700` directory and bind-mount that directory `:ro` into the container (Linux permits `connect()` to an existing Unix socket inside a `:ro` mount).
3. **Loopback TCP/UDP forwarder (`hogman connect <name> [--port <port>]` or `bind = "127.0.0.1:<port>"` in `hogman.toml`):**
   - **Raw TCP mode (`http_identity = false`):** unconditionally blocks leading HTTP/1.x and h2c prefixes (`GET `, `POST `, `PUT `, `DELETE `, `HEAD `, `OPTIONS `, `PATCH `, `CONNECT `, `TRACE `, `PRI `) before touching the remote peer to prevent same-host browser cross-protocol smuggling.
   - **HTTP mode (auto-detected when host sets `http_identity = true`):** validates each HTTP/1.1 request head before opening a remote stream, enforcing browser CSRF and DNS-rebinding guards: single loopback `Host:<bound_port>` (or loopback-only `Host` on Unix binds), absent `Origin`, `Sec-Fetch-Site` absent or `none`, unambiguous single-request framing (`Connection: close`), and unconditional client-to-remote QUIC FIN half-close after the single request body.
   - With `--json` on foreground `hogman connect`, prints `{"service":"...","proto":"tcp","addr":"127.0.0.1:<port>","tcp_addr":"127.0.0.1:<port>","relayed":false}` on stdout once ready.

### Caveats, persistent connects, and local 2-device development

- **Self-connect refusal & 2-device local dev recipe:** `hogman connect` and `hogman apply` refuse to connect to the local device's own `peer_id` (connect directly to the local service instead). To test `listen` + `connect` on a single machine, enroll two separate devices using distinct state directories: run the host (`is_host=true`) with `HOGMAN_STATE_DIR=/tmp/hogman-host` and the client with `HOGMAN_STATE_DIR=/tmp/hogman-client`, both joined to the same pen.
- **Persistent daemon-managed connects (`[pens.<pen>.connects.<name>]` + `hogman apply` / `hogman connect list`):**
  - Declarative connects write entries to per-pen `0600` `connects.json` (max `32` per pen, `64` total; fixed loopback port `>= 1024` or strictly absolute Unix socket `<= 103` bytes).
  - `hogman daemon`'s `ConnectSupervisor` keeps the local TCP/UDP port or `0600` Unix socket permanently bound in `"idle"` state, opens and caches a QUIC session lazily on traffic (`5 s` keepalive, `5 m` idle close), runs transparent 1-shot reconnect on remote/daemon restarts and sleep/wake, enforces same-UID and HTTP/CSRF guards, and immediately tears down active sessions on Layer-0 revocation or host demotion.
  - For containers using persistent Unix socket connects, mount the `0700` parent directory (`-v /path/to/egress:/egress:ro`), not the individual `.sock` file, so daemon restarts (atomic socket replace) are transparent.
  - `DialGuard` blocks forwarding loops: a listener or share target cannot point at any active or persisted connect TCP port or Unix socket path.

### Declarative 11-Field `hogman.toml` (`hogman apply` / `hogman export`)

Start from existing host state with zero network calls:

```sh
hogman export -o hogman.toml
hogman apply hogman.toml --dry-run --json
hogman apply hogman.toml [--prune] [--yes]
```

`hogman apply --dry-run --json` returns a structured JSON plan (`status: "dry_run"`, top-level `elevations[]`, and per-pen `shares`, `listeners`, `connects` `create`/`update`/`remove`/`unchanged` diffs plus `elevations[]`) matching the human-readable plan without touching disk or network.

`hogman.toml` (`version = 1`) defines exactly **11 distinct pen/resource fields** (unknown or retired `v0.2.14` keys fail closed with one-line migration hints):

```toml
version = 1

[pens.dev-lab]
accept_incoming_sends = false               # (1) pen-level background P2P file receive opt-in

[pens.dev-lab.shares.app]
target = "https://127.0.0.1:8443"           # (2) web share upstream URL (XOR with `path`)
tls_pin = "sha256:0123...abcd"              # (3) optional leaf SPKI SHA-256 pin for https://
direct_only = false                         # (4) optional host-local direct-P2P-only flag

[pens.dev-lab.shares.docs]
path = "/srv/docs"                          # (5) folder share absolute path (XOR with `target`)

[pens.dev-lab.listeners.my-api]
target = "/run/user/1000/my-api/app.sock"   # (2) loopback IP:port OR absolute Unix socket path
allow = ["@alice/laptop"]                   # (6) "all" OR explicit ["@handle/device", "<64-hex>"]
proto = "tcp"                               # (7) "tcp" (default), "udp", or "tcp_udp"
direct_only = true                          # (4) default true (false permits relay on TCP)
http_identity = true                        # (8) HTTP/1.1 identity bridge (TCP + explicit allow)

[pens.dev-lab.connects.my-api]
service = "my-api"                          # (9) remote listener service slug
bind = "127.0.0.1:18080"                    # (10) fixed loopback IP:port OR absolute Unix socket
peer = "@alice/srv"                         # (11) optional explicit host peer (TOFU when omitted)
```

Three typed elevation triggers require explicit TTY confirmation or `--yes --allow-unsafe`:

1. `sensitive_port`: listener targeting a privileged (`< 1024`) or D-92 denylisted port (re-triggers on initial bind, target change, or adding peers to `allow`).
2. `http_identity`: listener with `http_identity = true` targeting loopback TCP (`0600` Unix sockets are exempt).
3. `accept_incoming_sends`: enabling `accept_incoming_sends = true` on a machine holding owner-vault custody for that pen.

Privacy notes:
- **Direct-only shares/listeners:** Direct paths reveal each side's public IP and UDP port. Hogman already tries a direct path on every share; `direct_only` only refuses to fall back to a relay when that fails.
- **Public-repo check-in:** `hogman.toml` never stores keys, secrets, `group_id`s, or `grant_id`s, though it still names LAN IPs, filesystem paths, and peer handles — review or scrub before committing to a public repository.

---

## 4. PO Box Messaging & Inbox CLI

PO Box messages are end-to-end encrypted and stored in the pen's local state directory after daemon sync.

### Sending messages (`hogman msg`, `hogman shout`)

- **Typed single-device `AgentResult` (`--peer` + `--app`):**

```sh
hogman msg --pen <slug> --peer <64-hex|@handle/device> --app <namespace> [--content-type <type/subtype>] '{"ok":true}'
hogman msg --pen <slug> --peer @bob/worker --app ci/v1 --stdin < result.json
hogman msg --pen <slug> --peer @bob/worker --app ci/v1 --file ./result.json
```

  - `--app`: `^[a-z0-9][a-z0-9._/-]{0,63}$`.
  - `--content-type` (visible on `hogman msg --help`): MIME `<type>/<subtype>`, default `application/json` (e.g. `text/plain` or `application/octet-stream`; JSON nesting depth `<= 32` is enforced on send for `application/json`).
  - Canonical CBOR envelope limit is `44 KiB` (`D-56` reject-don't-truncate).
  - `--peer` targets strictly one verified active device (never fans out to a multi-device handle).
- **Direct messages & shouts:** `hogman msg <handle> "<text>"`, `hogman msg <handle> --secret-file <path>`, and `hogman shout [--pen <slug>] [--pin] "<text>"` (`--pin` is owner-only).

### Reading, deleting, and watching (`hogman inbox`)

- **One-shot inbox summary (`hogman inbox [--pen <slug>] [--json]`):**
  - Syncs local PO Box state and returns the raw local summary object: `{"pen", "messages": [...], "sealed_secrets": [...], "agent_results": [...]}` (plus `"warnings"` if a sync step warned).
  - Note that this raw summary uses local store field names — `messages[]` items carry `kind` (`"direct_text" | "shout" | "pinned_shout"`), `sender_pubkey_hex`, `msg_id_hex`, `sent_at_unix`, `received_at_unix`, optional `shout_seq`, and `body_text`; `sealed_secrets[]` carries metadata only (`sender_pubkey_hex`, `msg_id_hex`, `expires_at_unix`); `agent_results[]` carries metadata only (`sender_pubkey_hex`, `msg_id_hex`, `sent_at_unix`, `received_at_unix`, `expires_at_unix`, `byte_len`, optional `app`/`content_type`).
  - By contrast, `inbox --watch --json`, `inbox --shouts --json`, `inbox read-result --json`, and `api.sock` (`GET /messages`, `GET /shouts`) all emit the unified `UnifiedMessageView` schema: `kind` (`"dm" | "shout" | "secret_drop" | "agent_result"`), `pen`, `msg_id`, `sender_peer_id`, optional `sender_handle`, optional `sender_device_name`, `received_at_unix`, optional `sent_at_unix`/`shout_seq`/`pinned`/`app`/`content_type`/`envelope_valid`/`byte_len`/`expires_at_unix`, `body` or `body_b64`, and `cursor`.
- **Read one stored `AgentResult` without deleting it:**

```sh
hogman inbox read-result --sender <64-hex|@handle/device> <msg_id> [--pen <slug>] [--json]
```

  - Reads strictly from the local `agent_results/` store (never decrypts `SecretDrop`s).
  - Fault-isolated: malformed CBOR or invalid/deeply-nested JSON returns `envelope_valid: false` with `body_b64` in `--json` mode, or `<binary N bytes; pass --json for body_b64>` in human mode.
  - `--sender` accepts a 64-hex `peer_id` or an unambiguous `@handle/device` (bare or ambiguous handles fail closed).
- **Delete a consumed `AgentResult`:**

```sh
hogman inbox delete --sender <64-hex|@handle/device> <msg_id> [--pen <slug>] [--json]
```

  - Zero-wipes the local `.bin` file, removes its index entry, and tombstones `(sender, msg_id)` in `replay.json` so it cannot resurrect.
- **Stream live arrivals (`--watch`):**

```sh
hogman inbox --watch [--pen <slug>] [--app <namespace>] [--from-start | --since <cursor>] --json
hogman inbox --watch --shouts [--pen <slug>] [--from-start | --since <cursor>] --json
```

  - Streams indefinitely until interrupted (`SIGINT`/`SIGTERM`), the daemon disconnects, or the pen is revoked (for bounded snapshots, use `hogman inbox --json` or `hogman inbox --shouts --json`).
  - Connects to the running daemon over `<state_dir>/ipc.sock` (`op: "events"`, zero polling; does not require `api.sock` to be enabled).
  - Emits compact single-line NDJSON (`UnifiedMessageView`) flushed per line when `--json` is set.
  - Default cold-start streams only newly arriving messages after startup; pass `--from-start` to replay existing local history first, or `--since <cursor>` to resume after a prior cursor (`<msg_id>`, `<sender>:<msg_id>`, `<ts>:<sender>:<msg_id>`, or numeric shout sequence for `--shouts`).
  - Combining `--watch --shouts` filters both initial replay and live events strictly to `#pen` shouts.
  - Running `hogman inbox --shouts [--since <seq>] [--json]` without `--watch` returns local shout history one-shot (`{"pen", "shouts": [UnifiedMessageView...], "next_cursor": "<seq>" | null}`).

### Content-blind wake hooks (`hogman wake`)

Sleeping bots and serverless agents can publish a bot-signed HTTPS wake webhook to explicit authorized waker devices over per-waker encrypted PO Box direct mail (`MailBody::WakeConfig`, tag `5`). Outbound wake POSTs always send only the static JSON body configured in the hook — message text and `AgentResult` payloads never leave the pen.

#### `--config-file` JSON schema

Both `hogman wake publish` and `hogman wake set` accept `--config-file <path>` (owner-only mode `0600`/`0400` on Unix, `<= 8 KiB`) or `--config-file -` (stdin). Unknown fields are rejected fail-closed (`#[serde(deny_unknown_fields)]`). Omit `--config-file` in an interactive TTY to enter secrets without terminal echo.

| Field | Type | Required | Constraints & Default |
| --- | --- | --- | --- |
| `target_url` | `string` | yes | Public `https://` URL targeting an ASCII/punycode domain (`>= 2` labels, port omitted or `443`, no IP literals, userinfo, fragments, dot segments, or local/internal/metadata hosts; `1..=1024` bytes) |
| `authorization` | `string` | no | Printable ASCII HTTP `Authorization` header (`1..=512` bytes, no leading/trailing spaces or control chars) |
| `accept` | `string` | no | Printable ASCII HTTP `Accept` header (`1..=128` bytes, no leading/trailing spaces or control chars) |
| `static_body` | `object` | no | Static JSON object sent as the POST body (default `{}`, `2..=512` serialized bytes, nesting depth `<= 16`) |
| `min_interval_secs` | `integer` | no | Cooldown floor between wake POSTs in seconds (`30..=86400`, default `60`) |
| `max_per_day` | `integer` | no | Daily wake cap (`1..=500`, default `100`) |
| `expires_in_days` | `integer` | no | Relative expiry in days (`1..=365`; mutually exclusive with `expires_at_unix`) |
| `expires_at_unix` | `integer` | no | Absolute Unix timestamp in the future (`<= 365` days ahead; defaults to `now + 365d` when both expiry fields are omitted) |

Minimal valid config file:

```json
{
  "target_url": "https://hooks.example.com/v1/wake",
  "static_body": {}
}
```

#### Host-to-waker workflow

1. **Bot publishes hook to explicit waker device(s)** (bare `@handle` is rejected; target `@handle/device` or 64-hex `peer_id`):

```sh
chmod 600 ./wake.json
hogman wake publish --pen dev-lab --to @alice/laptop --config-file ./wake.json
```

   On the publishing bot, `hogman wake list [--json]` shows outbound targets under `Published wake targets:` (`published_to[]` in `--json`, containing only secret-free metadata: `waker_peer_id`, `waker_prefix`, optional `handle`/`device_name`, `url_host`, `config_seq`, and `published_at_unix`). Use `hogman wake revoke [--to <peer>]` to send a signed `Clear` and rotate credentials at your webhook provider.

2. **Waker ingests the direct-mail config and explicitly pins the host:**
   - When `hogman daemon` is running on the waker, tag-5 `WakeConfig` direct mail is ingested automatically in the background.
   - **Standalone bots / wakers without `hogman daemon`:** run `hogman inbox [--pen <slug>]` (one-shot direct sync) or `hogman inbox --watch --standalone [--pen <slug>]` to ingest pending tag-5 wake configs. Both `hogman wake list --json` and `hogman wake status --json` expose `last_inbox_poll_unix` (Unix timestamp of the last successful direct-inbox sync, or `null` if never polled) so automation can confirm whether direct mail has been synced.
   - Inspect bindings and pin the ASCII webhook host before any outbound HTTPS wake can fire:

```sh
hogman wake list --pen dev-lab --json
hogman wake trust @bot/worker --pen dev-lab --host hooks.example.com --yes
hogman wake test @bot/worker --pen dev-lab
hogman wake status --pen dev-lab --json
```

   Wakers can also bind a local manual hook directly with `hogman wake set @bot/worker --pen dev-lab --config-file ./wake.json --yes` or wipe local bindings with `hogman wake remove <peer|--all>`.

#### Windows PowerShell quoting tip

On Windows, avoid passing raw JSON inline or writing config files with Windows PowerShell 5.1's `>` redirection operator (which writes UTF-16LE with a BOM that strict UTF-8 JSON parsing rejects). Write UTF-8 without BOM to a file and pass `--config-file <path>`, or pipe UTF-8 bytes into `--config-file -`:

```powershell
$json = '{"target_url":"https://hooks.example.com/v1/wake","static_body":{}}'
[System.IO.File]::WriteAllText("$PWD\wake.json", $json, (New-Object System.Text.UTF8Encoding($false)))
hogman wake publish --pen dev-lab --to @alice/laptop --config-file .\wake.json

# Or pipe UTF-8 JSON via stdin:
$json | hogman wake publish --pen dev-lab --to @alice/laptop --config-file -
```

---

## 5. Read-Only Live Event Stream (`hogman events`)

`hogman events` streams live daemon metadata events over host-only `<state_dir>/ipc.sock` without enabling `api.sock` or creating `developer_api.json`:

```sh
hogman events [--pen <slug>] [--json]
```

- **Read-only & zero `api.sock` required:** opens local state read-only (`ClientStore::open_readonly`), uses an `ipc.sock` permit pool (`16`) partitioned from `hogman inbox --watch` (`16`) and `hogman vt100` (`4`), and flushes stdout immediately on every event (compact single-line NDJSON under `--json`, sanitized 1-line text by default).
- **Event types:** `directory_updated`, `member_joined`, `member_revoked`, `share_updated`, `stream_share_updated`, `message_received`, `shout_received`, `pen_revoked`, host-only `dial_state_changed` (`state`: `"idle" | "connected" | "reconnecting" | "denied" | "bind_error" | "stopped"`, damped at `>= 1s` per dial), and host-only direct P2P transfer lifecycle events (`transfer_offer_received`, `transfer_progress`, `transfer_completed`, `transfer_failed`, `transfer_declined` — carrying strictly sanitized metadata and fixed reason tokens, never host filesystem paths).
- **Exit status:** exits `0` on `SIGINT`/`SIGTERM`, downstream `BrokenPipe` (e.g. `| head -n 1`), or `pen_revoked` matching `--pen <slug>` (after flushing that event). Exits non-zero on unexpected EOF or daemon/lag disconnect with a hint to resync via `hogman status --json`.

---

## 6. Opt-In Local HTTP/JSON Daemon API (`api.sock`)

For programs or containers that prefer HTTP/JSON over shelling out to `hogman`, `hogman daemon` supports an opt-in local Unix domain socket at `<state_dir>/api/api.sock` (and optional sibling `<state_dir>/api/dial.sock`, see §7).

### Canonical API directory discovery

Tools and SDKs should locate the daemon API directory using this lookup order:

1. `$HOGMAN_API_DIR` (when explicitly set, e.g. `/run/hogman-api` inside a container)
2. `$HOGMAN_STATE_DIR/api`
3. `$XDG_STATE_HOME/hogman/api` (when `XDG_STATE_HOME` is set)
4. `~/.hogman/api`

Inside that directory, `api.sock` serves the HTTP/JSON/SSE control plane and `dial.sock` serves programmatic `ALPN_STREAM` dialing.

### Enabling `api.sock` and `dial.sock`

Both sockets are **off by default**. Enable them by creating `<state_dir>/developer_api.json` with mode `0600` (owned by your user) and **restarting `hogman daemon`** (`developer_api.json` is loaded strictly at daemon startup — there is no hot-reload; on startup, any stale `api.sock` or `dial.sock` whose feature is disabled is automatically unlinked):

```json
{
  "enabled": true,
  "allowed_pens": ["dev-lab"],
  "allowed_dial_services": ["ollama", "whisper"],
  "allow_dial_relay": false
}
```

- `enabled` (required `bool`): master enable switch. Omitting it fails closed with both sockets off.
- `allowed_pens` (`string[]`, max `256`): validated pen slugs, canonical 64-hex `GroupId`s, or `"*"`. Empty list fails closed (exposes zero pens and disables `dial.sock`). **Prefer narrow explicit pen lists** (pen slugs or pinned 64-hex `GroupId`s) over `"*"` so callers can only access the specific pens they require.
  - **Slug-collision fail-closed guard:** if more than one active pen shares a `pen_slug` that is permitted *only* by slug in `allowed_pens` (neither `"*"` nor that pen's exact 64-hex `GroupId`), both colliding pens are omitted from `GET /v1/pens` and fail closed with `409 Conflict` (`api.sock`) or `"code": "conflict"` (`dial.sock`) even when addressed by 64-hex `group_id`. Pin the exact 64-hex `GroupId` in `allowed_pens` to disambiguate.
- `allowed_dial_services` (optional `string[]`, default `[]`, max `256`): `ALPN_STREAM` service slugs (`3..=32` lowercase `[a-z0-9-]`) or `"*"` allowed on `dial.sock`. Omitting it or leaving it empty keeps `dial.sock` disabled while allowing `api.sock` to run normally. **Prefer narrow explicit service lists** over `"*"` so `dial.sock` callers can only reach intended services.
- `allow_dial_relay` (optional `bool`, default `false`): fail-closed opt-in allowing `allow_relay: true` requests on `dial.sock`.
- Bad permissions (anything wider than `0600`/`0400`), symlinks, invalid JSON, unknown fields, or invalid entries fail closed with both sockets disabled (and never break normal daemon sync or `hogman kick`).
- Both sockets live in the isolated `0700` `<state_dir>/api/` directory and are replaced via `0600` atomic rename on daemon restart, so mounting `<state_dir>/api:/run/hogman-api:ro` into a trusted same-UID Linux container survives daemon restarts without exposing keys or state files.
  - **Security warning (`api.sock` + `dial.sock` co-location):** mounting `<state_dir>/api/` exposes **both** `api.sock` **and** `dial.sock` whenever `allowed_dial_services` is configured, granting the container stream egress to every service in `allowed_dial_services` across every allowed pen. **Never** mount `<state_dir>/api/` into sealed or prompt-injectable containers; instead, bind-mount a dedicated per-agent `:ro` directory containing only that agent's static `bind_unix` socket(s) (see `deploy/sidecar/compose.sealed-agent.yml`).
- Every connection is verified with Unix `SO_PEERCRED` UID equality (permitting Linux cross-PID-namespace `pid == 0` on matching UID).

### Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /v1/status` | Daemon status (`version`, `healthy`, `dial_socket_available`, `allowed_active_pens`, and allowed active pen summaries) |
| `GET /v1/pens` | Allowed active pens (`role`, `is_host`, epochs, `directory_etag`, `proxy_url`, `unread_count`) |
| `GET /v1/events[?pen=<slug\|gid>]` | Live metadata event stream (SSE `text/event-stream` by default, or NDJSON with `Accept: application/x-ndjson`; includes `stream_share_updated` and `directory_updated` on `is_host` role transitions even for unpublished workers; strictly excludes host-only `dial_state_changed`, wake events, and `transfer_*` P2P file-send events) |
| `GET /v1/pens/{pen}/members` | Active verified devices (`handle`, `device_name`, `peer_id`, `fingerprint`, `is_host`, `is_self`) |
| `GET /v1/pens/{pen}/shares` | Verified `Web`/`Folder`/`Game` shares (`shares[]`: `share_slug`, `fqdn`, `kind`, `host_peer_id`, `cert_ready`, `local_owned`) and discovered `ALPN_STREAM` services (`stream_services[]`: `slug`, `host_peer_id`, `host_handle`, `host_device_name`, `http_identity`, `allow_relay`, `local_owned`) |
| `GET /v1/pens/{pen}/messages[?app=&since=&limit=]` | Local DMs, `AgentResult`s, and metadata-only `SecretDrop` entries |
| `POST /v1/pens/{pen}/messages` | Send a text DM (`peer_id` or `recipient` + `text`) or typed `AgentResult` (`peer_id` + `app` + `body`/`body_b64`) |
| `GET /v1/pens/{pen}/shouts[?since=&limit=]` | Local `#pen` shout history |
| `POST /v1/pens/{pen}/shouts` | Post a non-pinned `#pen` shout (`{"text":"..."}`) |
| `DELETE /v1/pens/{pen}/messages/{sender_peer_id}/{msg_id}` | Zero-wipe and tombstone a local `AgentResult` (non-idempotent: repeat `DELETE` returns `404`) |

### Key request/response shapes

- **Shouts write/read asymmetry:** `POST /v1/pens/{pen}/shouts` accepts `{"text":"..."}` (passing `"pin":true` returns `403 Forbidden`) and returns `200 OK` with `seq`:

```json
{"pen":"dev-lab","msg_id":"<32-hex>","gmk_epoch":1,"pinned":false,"seq":42}
```

  Whereas `GET /v1/pens/{pen}/shouts` returns `200 OK` with `UnifiedMessageView` items in `shouts[]` whose message content is in `body` (not `text`), alongside `shout_seq`, `cursor`, and top-level `next_cursor` (`null` when `shouts` is empty):

```json
{
  "pen": "dev-lab",
  "shouts": [
    {
      "kind": "shout",
      "pen": "dev-lab",
      "msg_id": "<32-hex>",
      "sender_peer_id": "<64-hex>",
      "sender_handle": "alice",
      "sender_device_name": "laptop",
      "sent_at_unix": 1750000000,
      "received_at_unix": 1750000001,
      "shout_seq": 42,
      "pinned": false,
      "body": "deploy complete",
      "byte_len": 15,
      "cursor": "42"
    }
  ],
  "next_cursor": "42"
}
```

- **Messages read/write/delete:**
  - `GET /v1/pens/{pen}/messages[?app=&since=&limit=]` returns `{"pen":"<slug>","messages":[<UnifiedMessageView>...],"next_cursor":"<cursor>"|null}` (DMs, `AgentResult`s, and metadata-only `SecretDrop`s; shouts are served separately by `GET /shouts`).
  - `POST /v1/pens/{pen}/messages` returns `{"pen":"<slug>","target_devices":1,"accepted":["<32-hex>"],"rejected":[]}` (each `rejected[]` item contains `recipient_device_pubkey`, `msg_id`, and `reason`).
  - `DELETE /v1/pens/{pen}/messages/{sender_peer_id}/{msg_id}` (64-hex `sender_peer_id`, 32-hex `msg_id`) returns `200 OK` with `{"deleted":true,"pen":"<slug>","sender_peer_id":"<64-hex>","msg_id":"<32-hex>"}` on first deletion, and `404 Not Found` (`{"error":"agent result not found"}`) on any repeat `DELETE` once deleted.

### Compile-time `sk_owner` exclusion and read/send separation

- **Compile-time `sk_owner` exclusion & host-only P2P send isolation:** `api.sock` never opens or touches `sk_owner`. Owner-only operations (approving knocks, kicking devices, rotating keys, enabling/disabling servers, pinning shouts), `SecretDrop` decryption, and host-filesystem P2P file transfers (`hogman send` / `hogman receive`, `transfer_*` events) do not exist on `api.sock` — containers attached to `api.sock` cannot inspect, trigger, accept, or decline host file transfers.
- **Lethal Trifecta note (reads + sends on one socket):** `api.sock` exposes both read endpoints (`GET`) and outbound send endpoints (`POST /v1/pens/{pen}/messages`, `POST /v1/pens/{pen}/shouts`) on a single socket. If an agent or worker processes untrusted external input alongside private pen data and should only have read access, do **not** mount `api.sock` directly into that worker — place a small external `GET`-only Unix socket proxy in front of `api.sock` (blocking `POST` and `DELETE`) so prompt injection cannot exfiltrate data through outbound messages.

---

## 7. Programmatic Stream Dial Primitive (`dial.sock`)

`<state_dir>/api/dial.sock` is an opt-in local Unix domain socket (Linux and macOS; Windows hosts run inside WSL2) that lets pool routers, reverse proxies, MCP aggregators, and language SDKs open pooled `ALPN_STREAM` connections to `(pen, peer_id, service)` without spawning a subprocess or managing static ports in `dials.json`.

`dial.sock` is enabled only when `developer_api.json` sets `"enabled": true` with non-empty `allowed_pens` and non-empty `allowed_dial_services` (and `hogman daemon` is restarted). Check readiness via `hogman status --json` (`dial_socket_ready`) or `GET /v1/status` on `api.sock` (`dial_socket_available`).

### Wire protocol

1. Connect to `<api_dir>/dial.sock` (verified with `SO_PEERCRED` UID equality).
2. Send **one** UTF-8 JSON line terminated by `\n` (`<= 4096` bytes, unknown fields rejected). **Do not send stream payload bytes until you read the response line** — pre-ack pipelining is rejected if detected (best-effort buffer check) with `"code": "bad_request"`:

```json
{"pen":"dev-lab","peer_id":"<64-hex>","service":"ollama","allow_relay":false,"timeout_ms":5000}
```

   - `pen` (required): validated pen slug or 64-char lowercase hex `GroupId`.
   - `peer_id` (required): 64-char lowercase hex Ed25519 `peer_id` of an active remote server (`is_host=true`; self-dial is rejected).
   - `service` (required): `3..=32` char stream service slug permitted by `allowed_dial_services`.
   - `allow_relay` (optional `bool`, default `false`): rejected with `"forbidden"` unless `developer_api.json` sets `"allow_dial_relay": true`.
   - `timeout_ms` (optional `u64`): clamped to `500..=15000` (default `5000` direct, `10000` relay), bounding QUIC connect + `open_bi` + `StreamBindAck`.

3. Read **one** `\n`-terminated JSON response line:

   - **Success:**
     ```json
     {"ok":true,"pen":"dev-lab","group_id":"<64-hex>","peer_id":"<64-hex>","service":"ollama","relayed":false}
     ```
     Immediately after the `\n`, the Unix socket switches to raw full-duplex `64 KiB` byte splicing to the bound `ALPN_STREAM` bi-stream (`STOP_SENDING`-safe).

   - **Error** (flushed, half-closed, and closed):
     ```json
     {"ok":false,"code":"rate_limited","error":"dial rate limit exceeded","retry_after_ms":250}
     ```
     Canonical `code` values: `bad_request`, `forbidden`, `not_found`, `conflict`, `rate_limited`, `direct_required`, `denied`, `timeout`, `unavailable`. `retry_after_ms` is populated on `rate_limited` and negative-connect backoff rejections (backoff capped at `2000 ms`). Remote `StreamBindAck::Denied` always returns `"denied"` with a fixed uniform message.

### Pooling, limits, and revocation

- **Lock-free in-memory authorization:** `dial.sock` authorizes strictly against live in-memory pen route tables (zero disk I/O, zero `store_lock`, zero keychain access — audited under `#5608`).
- **Connection pool isolation:** QUIC connections are pooled per pen by `(peer_id, service, allow_relay)` (cap `64` per pen, LRU-idle eviction only among idle slots, `5 min` idle close; if all 64 slots are busy, an uncached one-shot connection is opened). Two services with different `allow_relay` policies on the same host never share or poison a pooled QUIC connection.
- **Bounds:** `32` concurrent handshakes (`5 s` request read timeout), `256` global active streams, `32` active streams per `peer_id`, `128`-burst / `100/sec` global token bucket, single-flight per-key connects (`16` waiters/peer; one caller's short `timeout_ms` never aborts another caller's holepunch).
- **Immediate revocation teardown:** `hogman kick`, `hogman server disable`, pen revocation, or direct-path loss aborts both in-flight connects and active spliced streams immediately.
- **Sealed agent boundary:** never mount `<state_dir>/api/` (`api.sock` or `dial.sock`) into untrusted or prompt-injectable containers; use per-agent static `bind_unix` sockets instead (see `deploy/sidecar/compose.sealed-agent.yml`).

### Coalescing-safe stdlib client helpers

Server-first protocols (SSH, MySQL, PostgreSQL) may send their banner immediately after `StreamBindAck::Ok`, so the kernel can deliver `{"ok":true,...}\n<banner>` in a single `read()`. Never discard bytes read past the `\n`!

#### Python (stdlib `socket`, byte-by-byte header read)

```python
import json, os, socket

def dial_hogman(pen: str, peer_id: str, service: str, timeout_ms: int = 5000) -> tuple[socket.socket, dict]:
    api_dir = os.environ.get("HOGMAN_API_DIR") or os.path.join(
        os.environ.get("HOGMAN_STATE_DIR") or os.path.expanduser("~/.hogman"), "api"
    )
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(os.path.join(api_dir, "dial.sock"))
    req = json.dumps({"pen": pen, "peer_id": peer_id, "service": service, "timeout_ms": timeout_ms}) + "\n"
    sock.sendall(req.encode("utf-8"))
    line = bytearray()
    while not line.endswith(b"\n"):
        ch = sock.recv(1)
        if not ch:
            sock.close()
            raise EOFError("dial.sock closed before response")
        line.extend(ch)
    resp = json.loads(line.decode("utf-8"))
    if not resp.get("ok"):
        sock.close()
        raise RuntimeError(f"dial failed ({resp.get('code')}): {resp.get('error')}")
    return sock, resp
```

#### Go (`net.Dial` + `prefixedConn` + `http.Transport` note)

```go
type prefixedConn struct {
    net.Conn
    r *bufio.Reader
}
func (c *prefixedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func DialHogman(ctx context.Context, dialSock, pen, peerID, service string, timeoutMS int) (net.Conn, error) {
    conn, err := (&net.Dialer{}).DialContext(ctx, "unix", dialSock)
    if err != nil {
        return nil, err
    }
    req, _ := json.Marshal(map[string]any{
        "pen": pen, "peer_id": peerID, "service": service, "timeout_ms": timeoutMS,
    })
    if _, err := conn.Write(append(req, '\n')); err != nil {
        conn.Close()
        return nil, err
    }
    br := bufio.NewReader(conn)
    line, err := br.ReadBytes('\n')
    if err != nil {
        conn.Close()
        return nil, err
    }
    var resp struct {
        OK    bool   `json:"ok"`
        Code  string `json:"code"`
        Error string `json:"error"`
    }
    if err := json.Unmarshal(line, &resp); err != nil || !resp.OK {
        conn.Close()
        return nil, fmt.Errorf("dial.sock %s: %s", resp.Code, resp.Error)
    }
    return &prefixedConn{Conn: conn, r: br}, nil
}
```

> **Go `http.Transport` raw-listen host-key warning:** When dialing a listener with `http_identity = true`, `hogman-hostd` sends `Connection: close` so `http.Transport` never reuses a closed socket across requests. When dialing a *raw* (non-`http_identity`) HTTP service across multiple peers via a single `http.Transport`, route each peer under a distinct synthetic host (e.g. `http://<peer_id>.hogman/...`) or set `DisableKeepAlives: true`; otherwise `http.Transport` keys its keep-alive pool by URL host and will reuse Peer A's socket for a request intended for Peer B.

#### Rust (`tokio::net::UnixStream` + `BufReader` remainder)

```rust
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

pub async fn dial_hogman(
    dial_sock: &std::path::Path,
    pen: &str,
    peer_id: &str,
    service: &str,
) -> anyhow::Result<(serde_json::Value, impl AsyncRead + Unpin, tokio::net::unix::OwnedWriteHalf)> {
    let stream = UnixStream::connect(dial_sock).await?;
    let (read_half, mut write_half) = stream.into_split();
    let req = serde_json::json!({ "pen": pen, "peer_id": peer_id, "service": service });
    write_half.write_all(format!("{req}\n").as_bytes()).await?;
    write_half.flush().await?;
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let resp: serde_json::Value = serde_json::from_str(line.trim_end())?;
    anyhow::ensure!(resp["ok"] == true, "dial.sock {}: {}", resp["code"], resp["error"]);
    // Preserve any server-first bytes coalesced behind the JSON ack line.
    let prefix = std::io::Cursor::new(reader.buffer().to_vec());
    let combined_read = prefix.chain(reader.into_inner());
    Ok((resp, combined_read, write_half))
}
```

### Building a pool router (`hogpool`) on top of `api.sock` + `dial.sock`

External routers (`hogpool`, Olla/LiteLLM connectors, MCP aggregators) compose cleanly outside Hogman core with zero custom QUIC ALPNs:

1. **Discover workers via `api.sock`:** call `GET /v1/pens/{pen}/shares` (`stream_services[]` matching e.g. `"ollama"`), cross-check `GET /v1/pens/{pen}/members` (`is_host: true`), and subscribe to `GET /v1/events` (`stream_share_updated`, `member_revoked`, `directory_updated` — emitted even when `hogman server disable` demotes an unpublished worker — and `pen_revoked`). Support optional static worker `peer_id` overrides for GMK-free `hogman hostd sidecar` nodes so routing keeps working across `gmk_epoch` rotations before an operator re-runs `publish-shares`.
2. **Probe real application health over `dial.sock`:** open short streams (`timeout_ms: 1500`) to each worker and query real endpoints (`GET /api/tags`, `GET /api/ps`, `GET /health`) to route by loaded model, VRAM, and latency.
3. **Declare pool workers in `hogman.toml`** (each listener supports up to `8` concurrent streams per peer and `32` concurrent streams total, with a `30 s` response header timeout; loopback TCP with `http_identity = true` triggers the `hogman apply` elevation gate, so prefer a `0600` Unix socket when available) and apply with `hogman apply hogman.toml --yes --allow-unsafe`:
   ```toml
   version = 1

   [pens.lab.listeners.ollama]
   target = "127.0.0.1:11434"
   allow = ["@router/box"]
   direct_only = true
   http_identity = true
   ```
4. **Pause/drain a host without pruning `hogman.toml`:** stop the local backend (returns `502` under `http_identity = true`) or drain via a local proxy returning `503` so `streams.json` and `allowed_peers` stay intact while the router shifts traffic to healthy peers.
