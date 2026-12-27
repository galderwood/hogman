# Developer API & Agent Integration Reference

This document describes the local CLI, `ALPN_STREAM` tunnel, PO Box messaging, and opt-in `api.sock` interfaces for building services, scripts, and agents on top of Hogman V2.

All interfaces are local-only, fail-closed by default, and enforce Layer-0 pen membership and revocation.

---

## 1. Read-Only Pen Status (`hogman status --json`)

`hogman status [--pen <slug>] --json` reads local state only (zero network calls, zero file writes) and never prints keys, secrets, invite IDs, tokens, or grant material.

Key fields per entry in `pens[]`:

- `pen_slug`, `pen_apex`, `status` (`"active"`, `"pending approval"`, `"pending delete"`, `"quarantined"`, `"frozen"`)
- `group_id`: 64-hex pen `GroupId`
- `this_peer_id`: 64-hex Ed25519 transport public key of the local device
- `is_owner`: `true` if this device holds the active `sk_owner` key for the pen
- `owner_handle`: pen owner's member handle when determinable from verified local state (`null` otherwise)
- `owner_peer_id`: 64-hex device `peer_id` of the pen owner when determinable (`null` otherwise)
- `head_seq`, `owner_epoch`, `gmk_epoch`, `dir_seq`, `directory_etag`
- `members[].devices[]`:
  - `device_name`, `fingerprint` (`XXXX-XXXX`), `peer_id` (64-hex)
  - `role`: `"SERVER"` or `"personal"`
  - `is_host`: `true` when `role == "SERVER"` and hosting is active in Layer-0 state, `false` otherwise
  - `is_this_device`: `bool`
  - `share_count`: present on hosts (`Web` / `Folder` / `Game` shares)
  - `stream_service_count`: present on hosts advertising persistent `ALPN_STREAM` services (`HostShareKind::Stream`)

```sh
hogman status --pen dev-lab --json
```

---

## 2. Exposing Local Services (`hogman listen`)

`hogman listen` exposes a local loopback TCP port or Unix domain socket over direct-first `ALPN_STREAM` (`hogman-stream/1`) to explicitly allowlisted pen peers.

### Hosting requirement (`is_host=true`, owner-only)

`hogman listen` requires `is_host=true` on the listening device. Only the pen **owner** can grant hosting authority to a device:

- During enrollment: the device knocks with `hogman knock --server`, and the owner confirms `SERVER` in `hogman approve`.
- On an existing device: the pen owner runs:

```sh
hogman server enable <handle> [device] --pen <slug>
```

Non-owner devices with `is_host=false` cannot run `hogman listen` until the pen owner enables hosting on that device.

### Basic usage, persistence, and flags

```sh
# Ephemeral foreground listener (stops on Ctrl-C; never touches streams.json or SignedHostShares)
hogman listen [--pen <slug>] <service> <target> \
  --allow-peer <64-hex|@handle/device> [...] \
  [--http-identity] \
  [--allow-loopback-identity-headers] \
  [--max-body-bytes <bytes>] \
  [--max-streams-per-peer <1..=64>] \
  [--max-concurrent-streams <1..=256>] \
  [--allow-sensitive-port] \
  [--allow-relay] \
  [--log-requests]

# Daemon-managed persistent listener (persists to <state_dir>/pens/<gid>/streams.json,
# survives daemon restarts, and publishes HostShareKind::Stream in SignedHostShares)
hogman listen --persist [--pen <slug>] <service> <target> \
  --allow-peer <64-hex|@handle/device> [...] [flags]

# Remove a persistent listener (updates streams.json and republishes SignedHostShares)
hogman listen --remove <service> [--pen <slug>]
```

- `<service>`: `3..=32` lowercase ASCII `[a-z0-9-]` for ephemeral listeners, or strict share slug (`3..=20` chars, no `--`, not reserved) for `--persist`.
- `--persist`: idempotent upsert into per-pen `0600` `streams.json` (max 16 per pen). Automatically publishes a discovery-only `HostShareKind::Stream` (`kind=4`) entry in `SignedHostShares` carrying **only** the slug, kind, and display-only `http_identity`/`allow_relay` hints — local targets, Unix socket paths, and `allowed_peers` never leave the host. Re-running `--persist` updates an existing persistent service in place without dropping unrelated listeners.
- `--remove <service>`: removes a persistent service from `streams.json`, republishes `SignedHostShares`, and tears down active streams for that service.
- `<target>`: loopback IP literal (`127.0.0.1:<port>` or `[::1]:<port>`) or Unix domain socket path inside an existing `0700` owner-only directory.
- `--allow-peer`: required, repeatable (default-deny). Accepts 64-hex `peer_id` or unambiguous `@handle/device` (resolved once at startup; ambiguous selectors fail closed listing candidate fingerprints and 64-hex IDs).
- `--max-body-bytes`: `1..=536870912` (default `67108864` = 64 MiB). Enforced in `--http-identity` mode with `D-56` reject-don't-truncate (`413 Payload Too Large`).
- `--max-streams-per-peer`: `1..=64` (default `8`).
- `--max-concurrent-streams`: `1..=256` (default `32`).
- `--allow-sensitive-port`: required to expose privileged or denylisted ports (such as `22`, `5432`, `6379`).
- `--allow-relay`: opt in to relay fallback through `hogman-relay` (clamped to `256 KiB` windows); default is direct P2P only. Relay fallback is dual-sided opt-in: both the listener (`hogman listen --allow-relay`) and the dialer (`hogman dial --allow-relay`) must pass `--allow-relay`.
- `--log-requests`: opt-in observability (default off). Logs concise stream and HTTP events to stderr and daemon `tracing` (`hogman::stream_request`), recording **only** the 12-hex `peer_id` prefix, service name, and outcome or HTTP status (`accepted`, `denied_allowlist`, `http_response`, `http_rejected`). Request headers, paths, query strings, and bodies are never logged.

Sample `--log-requests` stderr lines:

```text
[stream] service=my-api peer=0123456789ab outcome=http_response status=200
[stream] service=my-api peer=0123456789ab outcome=accepted
```

### Listing active listeners (`hogman listen --list`)

Inspect active `ALPN_STREAM` services currently registered with the running `hogman daemon` (this reflects daemon service registration, not whether the local upstream TCP port or Unix socket backend is alive or accepting connections):

```sh
hogman listen --list [--pen <slug>] [--json]
```

JSON output includes `daemon_running` and `services[]` entries with `pen_slug`, `group_id`, `service`, `target`, `persistent`, `http_identity`, `allow_relay`, `log_requests`, `allowed_peers_count`, `active_streams`, `max_concurrent_streams`, and `max_streams_per_peer`. When the daemon is stopped, `--list` falls back to listing persisted entries from `streams.json`.

### Verified HTTP/1.1 identity bridge (`hogman listen --http-identity`)

When `--http-identity` is set, `hogman-hostd` terminates HTTP/1.1 on each QUIC bi-stream, strips all hop-by-hop and untrusted ingress headers (`X-Hogman-*`, `X_Hogman_*`, `X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `Remote-User`, `X-Remote-User`, `X-WEBAUTH-*`, etc.), and injects exactly **four** GMK-free verified headers:

| Header | Value |
| --- | --- |
| `X-Hogman-Peer-Id` | 64-hex Ed25519 `peer_id` of the authenticated remote device |
| `X-Hogman-Group-Id` | 64-hex `GroupId` of the pen |
| `X-Hogman-Service` | Validated `<service>` slug |
| `X-Hogman-Scope` | `root` |

Protocol rules enforced by `--http-identity`:

- **Strictly 1 HTTP/1.1 request per QUIC bi-stream:** `Connection: close` is forced in both directions; keep-alive and HTTP `Upgrade` (including WebSockets and upstream `101 Switching Protocols`) are rejected.
- **Strict framing:** origin-form request targets (`/...`) only; rejects `CONNECT`, duplicate/conflicting `Content-Length`, `Content-Length` + `Transfer-Encoding`, non-`chunked` `Transfer-Encoding`, `obs-fold`, and bare CR/LF before dialing upstream; inbound chunked trailers are dropped unconditionally.
- **SSE & streaming cancellation:** active responses (including idle `text/event-stream` streams) reset idle timers on I/O and abort immediately on `hogman kick`, service stop, host demotion, or direct-path loss.

#### Daemon-UID trust boundary and dual-socket rule

- **Unix socket targets:** the trust domain for `--http-identity` is the **daemon's effective UID**. The parent directory must be `0700` owned by that UID, and `hostd` verifies `O_NOFOLLOW` + `SO_PEERCRED` on every upstream connect. Any local process running under that same UID can still connect directly to the socket and set arbitrary headers.
- **Mandatory dual-socket rule for co-located containers:** never bind-mount the identity-trusted backend socket into an untrusted or co-located container. If a backend serves both remote pen peers and local containers, expose two separate sockets: one private `0700`/`0600` daemon-UID socket exclusively for `hogman listen --http-identity` (never mounted into containers), and a separate socket for container-local callers that does not trust `X-Hogman-*` headers.
- **Loopback TCP targets:** `--http-identity` over `127.0.0.1:<port>` or `[::1]:<port>` fails closed unless `--allow-loopback-identity-headers` is passed, because any local process on the host can connect directly to loopback and spoof `X-Hogman-*` headers. Prefer a `0700` owner-only Unix socket target.

---

## 3. Dialing Remote Services (`hogman dial`)

`hogman dial` connects to a remote active server (`is_host=true`) that has allowlisted this device via `--allow-peer`.

```sh
# Ephemeral foreground dial
hogman dial [--pen <slug>] <service> [--peer <64-hex|@handle/device>] \
  [--bind <127.0.0.1:0 | 127.0.0.1:<port> | [::1]:<port> | /path/to.sock>] \
  [--http] [--allow-relay] [--json]

# Daemon-managed persistent dial (persists to <state_dir>/pens/<gid>/dials.json;
# keeps local socket/port permanently bound and reconnects lazily across restarts & sleep/wake)
hogman dial --persist [--pen <slug>] <service> [--peer <64-hex|@handle/device>] \
  --bind <127.0.0.1:<port> | [::1]:<port> | /path/to.sock> \
  [--name <alias>] [--http] [--allow-relay] [--json]

# Inspect or remove persistent (and live daemon-proxied ephemeral) dials
hogman dial --list [--pen <slug>] [--json]
hogman dial --remove <name> [--pen <slug>]
```

### Automatic host discovery & `--peer` pinning

- When `--peer` is omitted, `hogman dial <service>` looks up active remote hosts advertising `<service>` in `SignedHostShares` (`HostShareKind::Stream`, excluding this device):
  - **0 matches:** fails closed (use `--peer` for ephemeral or unadvertised listeners).
  - **1 unique match:** resolves that host's exact 64-hex `peer_id`, prints `Resolved stream '<service>' -> @handle/device [XXXX-XXXX] (pin --peer for sensitive services)` to stderr, and — when `--persist` is set — pins that exact 64-hex `peer_id` into `dials.json`.
  - **2 or more matches:** fails closed on ambiguity, listing each competing `@handle/device` and fingerprint.
- **Pin `--peer` for sensitive services:** any active `is_host=true` device in the pen can advertise a stream slug in `SignedHostShares`. For sensitive or automated services, pass `--peer <64-hex|@handle/device>` explicitly so no second host can hijack or cause an ambiguity failure.
- **Hints are display-only:** `stream_http_identity` and `stream_allow_relay` metadata in `SignedHostShares` never auto-enable `--http` or `--allow-relay`; callers always opt in explicitly.
- Discovered stream services can also be listed with `hogman share list [--pen <slug>] [--json]` (`stream_services[]`) and `GET /v1/pens/{pen}/shares` on `api.sock`.

Three modes are supported:

1. **Stdio pipe (default, no `--bind`):** splices stdin/stdout directly to one bound QUIC bi-stream (for tools like `ssh -o ProxyCommand="hogman dial box-ssh --peer @alice/srv"`). `--json` is disallowed because stdout carries raw stream bytes. Note that HTTP/1.1 still requires a `Host:` header (and CRLF framing) even over raw stdio `dial`; for HTTP services, use `--bind 127.0.0.1:0 --http` with a standard HTTP client (`curl`, `httpx`, etc.) instead of hand-crafting raw HTTP on stdio.
2. **Unix domain socket forwarder (`--bind /path/to.sock`):**
   - The parent directory must already exist with mode `0700` owned by the current UID (Hogman verifies permissions and refuses to mutate or weaken them).
   - Creates a `0600` socket via atomic staging and checks `SO_PEERCRED` UID on every `accept()`, unlinking cleanly on exit.
   - To expose a dialed service to a same-UID Linux container, place the socket in a dedicated `0700` directory and bind-mount that directory `:ro` into the container (Linux permits `connect()` to an existing Unix socket inside a `:ro` mount).
3. **Loopback TCP forwarder (`--bind 127.0.0.1:0`):**
   - **Raw mode (default):** unconditionally blocks leading HTTP/1.x and h2c prefixes (`GET `, `POST `, `PUT `, `DELETE `, `HEAD `, `OPTIONS `, `PATCH `, `CONNECT `, `TRACE `, `PRI `) before touching the remote peer to prevent same-host browser cross-protocol smuggling.
   - **HTTP mode (`--bind 127.0.0.1:0 --http`):** validates each HTTP/1.1 request head before opening a remote stream, enforcing browser CSRF and DNS-rebinding guards: single loopback `Host:<bound_port>`, absent `Origin`, `Sec-Fetch-Site` absent or `none`, unambiguous single-request framing (`Connection: close`), and unconditional client-to-remote QUIC FIN half-close after the single request body.
   - With `--json`, prints `{"addr":"127.0.0.1:<port>","relayed":false}` (or the bound UDS path) on stdout once ready.

### Dialing caveats and local 2-device development

- **Dual-sided `--allow-relay`:** relay fallback requires both `hogman listen --allow-relay` on the host and `hogman dial --allow-relay` on the client; otherwise direct P2P is required.
- **Self-dial refusal & 2-device local dev recipe:** `hogman dial` refuses to dial the local device's own `peer_id` (connect directly to the local service instead). To test `listen` + `dial` on a single machine, enroll two separate devices using distinct state directories: run the host (`is_host=true`) with `HOGMAN_STATE_DIR=/tmp/hogman-host` and the client with `HOGMAN_STATE_DIR=/tmp/hogman-client`, both joined to the same pen.
- **Persistent daemon-managed dials (`--persist` / `--remove` / `--list`):**
  - Unlike foreground ephemeral `hogman dial --bind` (which exits when the remote listener stops or QUIC drops), `hogman dial --persist` writes a pinned entry to per-pen `0600` `dials.json` (max 32 per pen, 64 total; fixed loopback port `>= 1024` or Unix socket `<= 103` bytes; `--http` allowed only on TCP; unique `--name <alias>` defaults to `<service>`).
  - `hogman daemon`'s `DialSupervisor` keeps the local TCP port or `0600` Unix socket permanently bound in `"idle"` state, opens and caches a QUIC session lazily on traffic (`15s` keepalive, `5m` idle close), runs transparent 1-shot reconnect on remote/daemon restarts and sleep/wake (`network_change()`), enforces same-UID and HTTP/CSRF guards before dialing or returning `503`, and immediately tears down active streams on Layer-0 revocation or host demotion.
  - For containers using persistent Unix socket dials, mount the `0700` parent directory (`-v /path/to/egress:/egress:ro`), not the individual `.sock` file, so daemon restarts (atomic socket replace) are transparent.
  - `hogman dial --list [--pen <slug>] [--json]` lists both persistent (`persistent: true`, with `state`, `last_error_reason`, `bind`) and live daemon-proxied ephemeral dials (`persistent: false`).
  - `DialGuard` blocks forwarding loops: a `hogman listen` target cannot point at any active or persisted `hogman dial` TCP port or Unix socket path.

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

---

## 5. Read-Only Live Event Stream (`hogman events`)

`hogman events` streams live daemon metadata events over host-only `<state_dir>/ipc.sock` without enabling `api.sock` or creating `developer_api.json`:

```sh
hogman events [--pen <slug>] [--json]
```

- **Read-only & zero `api.sock` required:** opens local state read-only (`ClientStore::open_readonly`), uses an `ipc.sock` permit pool (`16`) partitioned from `hogman inbox --watch` (`16`), and flushes stdout immediately on every event (compact single-line NDJSON under `--json`, sanitized 1-line text by default).
- **Event types:** `directory_updated`, `member_joined`, `member_revoked`, `share_updated`, `stream_share_updated`, `message_received`, `shout_received`, `pen_revoked`, and host-only `dial_state_changed` (`state`: `"idle" | "connected" | "reconnecting" | "denied" | "bind_error" | "stopped"`, damped at `>= 1s` per dial).
- **Exit status:** exits `0` on `SIGINT`/`SIGTERM`, downstream `BrokenPipe` (e.g. `| head -n 1`), or `pen_revoked` matching `--pen <slug>` (after flushing that event). Exits non-zero on unexpected EOF or daemon/lag disconnect with a hint to resync via `hogman status --json`.

---

## 6. Opt-In Local HTTP/JSON Daemon API (`api.sock`)

For programs or containers that prefer HTTP/JSON over shelling out to `hogman`, `hogman daemon` supports an opt-in local Unix domain socket at `<state_dir>/api/api.sock`.

### Enabling `api.sock`

`api.sock` is **off by default**. Enable it by creating `<state_dir>/developer_api.json` with mode `0600` (owned by your user) and restarting `hogman daemon`:

```json
{
  "enabled": true,
  "allowed_pens": ["dev-lab"]
}
```

- `allowed_pens` accepts validated pen slugs, canonical 64-hex `GroupId`s, or `"*"`.
- An empty `allowed_pens` list, bad permissions (anything wider than `0600`/`0400`), symlink, invalid JSON, or unknown field fails closed with `api.sock` disabled (and never breaks normal daemon sync or `hogman kick`).
- `api.sock` lives in an isolated `0700` subdirectory (`<state_dir>/api/`) and is replaced via atomic rename on daemon restart, so mounting `<state_dir>/api:/run/hogman-api:ro` into a same-UID Linux container survives daemon restarts without exposing keys or state files.
- Every connection is verified with Unix `SO_PEERCRED` UID equality.

### Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /v1/status` | Daemon status and allowed active pen summaries |
| `GET /v1/pens` | Allowed active pens (`role`, `is_host`, epochs, `directory_etag`, `proxy_url`, `unread_count`) |
| `GET /v1/events[?pen=<slug\|gid>]` | Live metadata event stream (SSE `text/event-stream` by default, or NDJSON with `Accept: application/x-ndjson`; includes `stream_share_updated`, strictly excludes host-only `dial_state_changed`) |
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

- **Compile-time `sk_owner` exclusion:** `api.sock` never opens or touches `sk_owner`. Owner-only operations (approving knocks, kicking devices, rotating keys, enabling/disabling servers, pinning shouts) and `SecretDrop` decryption do not exist on `api.sock`.
- **Lethal Trifecta note (reads + sends on one socket):** `api.sock` exposes both read endpoints (`GET`) and outbound send endpoints (`POST /v1/pens/{pen}/messages`, `POST /v1/pens/{pen}/shouts`) on a single socket. If an agent or worker processes untrusted external input alongside private pen data and should only have read access, do **not** mount `api.sock` directly into that worker — place a small external `GET`-only Unix socket proxy in front of `api.sock` (blocking `POST` and `DELETE`) so prompt injection cannot exfiltrate data through outbound messages.
