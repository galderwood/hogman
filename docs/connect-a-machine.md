# Design Doc: Connect a Machine & Management Console (`hogman ui`)

**Status:** Implemented (Waves 1–3; Quint lifecycle gate in Wave 4)  
**Scope:** Portal onboarding IA, multiplexed `tag:server` host daemon, and local/remote browser management console (`hogman ui`).  
**Companion Spec:** [Pen Lock Protocol Spec](./security/pen-lock.md) *(shipped first; required for the remote browser console)*.

---

## 1. Problem & Goal

Originally, Hogman had two primitives:
- `hogman join` — joins a personal device (`tag:personal`) to browse a pen.
- `hogman share <name> <target> ['<link>']` — enrolls a single local app or folder onto a pen as its own `tag:server` device.

That works well for a quick one-off share from a laptop or container, but breaks down for **always-on home servers** (a headless desktop, Raspberry Pi, NAS, or Linux box hosting Home Assistant, cameras, media servers, folders, etc.):
1. **N setup links and N SSH sessions:** Sharing 5 apps from a headless box requires SSHing in 5 times with 5 separate one-time codes.
2. **N device slots:** Each shared app registers a separate `tag:server` node, burning 5 device slots on a single physical computer.
3. **No visibility into local exposure:** Users have no easy way to see whether an app they are sharing is bound safely to loopback (`127.0.0.1`) or accidentally listening on their Wi-Fi / LAN (`0.0.0.0` / `*:port`).
4. **No browser management for headless boxes:** Managing shares requires keeping SSH open to the server.

### Goal
Make **Connect a machine** the primary portal flow for always-on servers while keeping one-off CLI/container `hogman share` accessible:
- Run **one** initial setup command (`hogman connect`) once on a headless computer and paste a one-time setup code at the hidden prompt.
- That single command enrolls one multiplexed `tag:server` host daemon on the pen and exposes a private, owner-only web management console in the browser (strictly gated by Pen Lock — **Option A**).
- From then on, the user inspects running servers, spots LAN-exposed ports, and shares/stops apps and folders from their browser with 1 click and zero extra setup codes.

---

## 2. Portal UX & User Journeys

### Two self-service actions in the portal
Every member (**Member**, **Admin**, or **Owner**) who opens `https://home.<pen>/` sees two clearly differentiated self-service connection actions with plain explanatory copy:

| Portal Action | Underlying Code | Plain-Language Description |
|---|---|---|
| **Add another device** | `kind: "personal"` (`d=...`) | *"Browse this pen from your phone, tablet, or another laptop."* |
| **Connect a machine** | `kind: "server"` (`s=...`) | *"Host apps or folders from a home server, Raspberry Pi, or always-on computer — run one initial terminal/SSH command, then manage and share everything on that box from your browser."* |

Regular **Members** already have permission in `core/registrar` and `deploy/control` to create both their own personal devices (`d=...`) and their own server devices (`s=...`), and to claim/release names pointing at their own servers. No new RBAC role is needed. Each member strictly controls their own connected machines, while pen Owners/Admins can see listed shared sites in the pen and kick any server device off the pen.

### Journey A: Headless server (first / primary pen)
1. **Install Hogman once on the server first:** Download and verify the signed Hogman release binary on the headless server as a separate step — **never** pipe machine setup codes or locked-pen tokens through `start.sh` or `start.ps1`.
2. **Mint a setup code (Pen Lock vs. unlocked pen — Option A):**
   - **Pen Lock-enabled pens (required for the remote browser console):** Run `~/hogman lock connect-code` natively on your enrolled laptop/workstation to mint a genesis-pinned machine setup code (`<pen>/<code>.<genesis_aum_hash>`), then run `~/hogman connect` on the machine. The web portal cannot supply `genesis_aum_hash` under Pen Lock (and never puts tokens in `argv`). The control server enforces who may mint server device keys, while Pen Lock enforces out-of-band SAS-verified approval before the server can join the mesh or expose its console.
   - **Unlocked pens / portal setup codes (shares-only):** Generate a single-use server setup code (`kind: "server"`, `s=...`) in the portal (`Devices → Connect a machine` or `Shared → Connect a machine`). Because portal-minted codes do not carry `genesis_aum_hash`, the portal leads with `~/hogman connect --no-console` (Windows: `& "$env:USERPROFILE\hogman.exe" connect --no-console`) so the first command users copy succeeds immediately for shares-only mode (or enable Pen Lock first with `hogman lock init` and use `hogman lock connect-code` → `hogman connect`).
3. User runs `~/hogman connect` (Windows: `& "$env:USERPROFILE\hogman.exe" connect`, or `--no-console` on unlocked pens) **once** on the headless server via terminal or SSH and pastes the one-time setup code at the hidden prompt (never in `argv`). The daemon enrolls as **one `tag:server` device** (1 device slot), holds **zero** signing keys on disk, claims a stable random private hostname for the machine console (`POST /api/names` with `private: true`, `new: true`, `unlisted: true`, `pen_only: true`), and registers it so it appears as **"Home server"** (with an **"Only you"** badge) only on the owning member's portal home page.
4. On their laptop, the user verifies and confirms the server's SAS fingerprint **interactively** via `hogman lock approve <device-or-nodekey>` (and confirms published site hostnames interactively via `hogman lock approve-site <fqdn> <device-or-nodekey>`, never pre-filling `--sas`; revoking a stopped site's attestation uses `hogman lock unshare-site <fqdn>`).
5. User closes SSH and opens the console in their laptop browser. Every request is authenticated statelessly via Pen Lock peer verification (pre-TLS peer pinning + `UniquePeerNodeKeyForIP` + live `tsnet.WhoIs(remoteAddr)` + `PeerResolver` matching the owning member's immutable UUIDv7 `member_id` and `KindPersonal`, with zero remote session cookies). From there they see:
   - **Shared from this computer** (top section) with live loopback vs. LAN exposure badges.
   - **Running servers on this computer** (auto-discovered via `lsof` / `ss`) with 1-click **Share** and inline lockdown instructions for `*:port` apps.
   - **Share a folder** via a sandboxed home-directory picker.
6. Clicking **Share** on an app or folder claims a new hostname on the existing `tag:server` node immediately (passing `new: true` when allocating additional private names) — zero SSH, zero extra setup links. Because the headless server holds zero signing keys, publishing a new hostname on a Pen Lock-enabled pen requires confirming the SAS-verified `SiteAttestation` interactively (`hogman lock approve-site <fqdn> <device-or-nodekey>`, never pre-filling `--sas`) from the owning member's native Hogman client (under `<app>.<handle>.<pen>` for regular members, or top-level `<app>.<pen>` when Owner-signed; see [`docs/security/pen-lock.md`](./security/pen-lock.md)). Stopping a share can revoke its site attestation with `hogman lock unshare-site <fqdn>`.

### Journey B: Connecting the same machine to a second pen
1. User wants the same always-on box to also share an app onto a second pen (e.g., a friend's or work pen).
2. User generates a server setup code from the second pen's portal and pastes it inside the existing console (**Connect to another pen**). The pasted code is consumed in memory for enrollment, **never persisted to disk and never logged**.
3. The host daemon spins up a completely isolated `tsnet` instance + `tag:server` enrollment for the second pen.
4. **Critical rules (primary console pen only):**
   - Connecting a second pen adds a **shares-only** tunnel — it **never** exposes another console URL on the second pen.
   - Running `hogman connect` on a machine that already has a primary console pen defaults to adding a shares-only secondary pen (never silently overwriting the primary pen).
   - If the primary pen is deleted or kicks the machine, the daemon **never auto-promotes** a secondary pen to become the console pen. Changing the primary console pen is strictly a local CLI action (`hogman connect --set-primary-pen <pen>`).

### Journey C: Managing connected pens locally (Local `hogman ui`)
- Running `hogman ui` locally opens `http://127.0.0.1:<ephemeral>/#t=<single-use-launch-token>` (URL fragment never sent in HTTP requests or logs).
- `app.js` strips `#t=...` via `history.replaceState`, exchanges it via `POST /api/auth` for an ephemeral session bearer token kept strictly in JS memory / `sessionStorage` (which browsers isolate strictly by `(scheme, host, port)`), and sends `Authorization: Bearer <token>` + `X-Hogman-CSRF` on every `/api/*` request.
- **No cookies on local `127.0.0.1` `hogman ui`:** RFC 6265 cookies are not port-scoped, so any cookie set on `127.0.0.1:<console-port>` leaks automatically to other local apps (`127.0.0.1:3000`, `127.0.0.1:8096`). Using bearer tokens in `sessionStorage` eliminates cross-port leakage completely.
- **DNS-rebinding guard:** Local `hogman ui` strictly enforces `r.Host == "127.0.0.1:<port>"` only (never accepting arbitrary hosts or `localhost:<port>`).
- **Enrolled pens managed by local `hogman ui`:** Local `hogman ui` manages pens enrolled on that machine via `hogman connect` or added inside the console via **Connect to another pen** (`POST /api/pens/connect`), serving every share on its enrolled `tag:server` identity rather than a personal device IP.

### Journey D: CLI, containers, and automation (no loss of capability)
- Because **Connect a machine** uses the exact same `kind: "server"` (`s=...`) code underneath, CLI and container workflows (`hogman share <name> <target> --link-stdin`, `--enroll-only`, and `hogman connect --no-console` for unlocked pens or locked-down boxes) continue working unchanged.
- In the portal, the one-off CLI/container `hogman share --link-stdin` command stays tucked cleanly inside a collapsible section under Connect a machine so automation and container users have immediate access without cluttering the primary browser-managed workflow.
- Documentation and UI copy stay accurate: describe headless setup as *"one initial terminal/SSH command, then manage and share everything on that box from your browser"* (never *"zero SSH"*).

---

## 3. System Architecture

```mermaid
flowchart LR
    Browser["Owner Browser (Laptop / Phone)"] -->|"WireGuard + TLS (SNI == Host)"| Mux["Multiplexed tag:server Daemon (Primary Pen)"]
    OtherMember["Other Pen Member Browser"] -->|"WireGuard + TLS"| Mux

    subgraph Host["Connected Machine (e.g. Home Server / Pi)"]
        Mux -->|"Host == console FQDN + Pen Lock PeerResolver (owner UUIDv7 member_id + KindPersonal)"| UI["In-Process hogman ui Handler"]
        Mux -->|"Host == app1.pen"| App1["Loopback App (127.0.0.1:8123)"]
        Mux -->|"Host == files.pen"| Folder["Read-Only Folder (os.Root)"]
        UI -.->|"Manages shares & inspects lsof/ss"| Mux
        UI -.->|"Optional 2nd pen (shares only)"| Mux2["Separate tsnet + tag:server (Pen 2)"]
        Mux2 -->|"Host == app2.pen2"| App2["Loopback App (127.0.0.1:8096)"]
    end
```

### Why `tag:server` already fits (zero new RBAC roles)
In `core/registrar` and `deploy/control`, a `device.Kind == "server"` node already has the exact least-privilege permission set required for a multiplexed host daemon:
- **Allowed:** `POST /api/names` (`ServerClaim` / `ServerClaimPrivate`), `DELETE /api/names/{name}` (`ServerRelease` — strictly for names pointing to itself), `POST/DELETE /api/acme/txt`, `POST /api/acme/eab`, and self-delete (`DELETE /api/devices/{id}`).
- **Denied (`403` fail-closed):** All member management, invites, role changes, billing, pen deletion, and touching any other server's names.
- **Mesh ACLs:** `tag:server` cannot initiate outbound connections to personal devices.
- **Kill switch:** Kicking that single server device in the pen portal cleanly disconnects every app hosted by that box on that pen.

### Key backend & daemon design invariants
1. **Simplified member-level resource pool & persistent per-pen ACME account key:** Rather than enforcing separate per-server active-name or daily-cert caps, both `core/registrar` and `deploy/control` enforce a single member-level resource pool shared across all of a member's connected machines and one-off shares:
   - **`50`** active names per member
   - **`4`** ACME EAB mints per day per member
   - **`25`** distinct-name certificates per day per member (SQLite-persisted with hits-refcounted 4xx refund and `429` + `Retry-After`)
   - **`60`** ACME DNS-01 TXT writes per hour per member
   The multiplexed host daemon's `MultiCertManager` (`core/join/internal/hostd/acme.go`) persists and reuses one ACME account key per pen across all hostnames on that machine (only calling `POST /api/acme/txt` for each new share), and never shares ACME account keys across different pens.
2. **Per-hostname TLS certs + strict `SNI == Host`:** Never issue wildcard certs covering both apps and the console. On every incoming HTTPS request, `hostd/router.go` normalizes `r.Host` (stripping only `:443`), rejects missing TLS or empty `r.TLS.ServerName`, and returns `421 Misdirected Request` whenever `normalized(r.Host) != normalized(r.TLS.ServerName)` so HTTP/2 connection coalescing or forged `Host` headers can never cross-route between an app and the console.
3. **In-process console handler (no TCP port, no on-disk Unix socket, no remote cookies):** Running the remote `hogman ui` handler inside the multiplexed daemon eliminates both local TCP ports and same-UID Unix-socket spoofing. Every request is re-verified statelessly against Pen Lock (`ConsoleConnContext` + `UniquePeerNodeKeyForIP` + live `tsnet.WhoIs(remoteAddr)` + `PeerResolver`, stripping inbound `X-Hogman-*` headers on every route and stripping any remote `Set-Cookie` headers as defense in depth).
4. **Per-share resource isolation & console reservation:** `hostd/router.go` enforces per-share concurrency (`DefaultMaxConcurrentPerShare = 32`), `ReadHeaderTimeout`, and per-share transport/idle limits, and reserves an isolated concurrency pool (`DefaultMaxConcurrentConsole = 16`) strictly for the in-process console route so a noisy member or hung upstream on a shared app cannot starve or lock out the owner's console.
5. **Private-only `unlisted` & immutable `pen_only` flags + `new: true` multiplexed private allocation:**
   - Both `unlisted` and `pen_only` are strictly restricted to `private: true` random-label names (`400 Bad Request` on chosen names); members can never retire chosen names, while private names are retired on delete, device removal, or takeover.
   - `pen_only` is immutable once set and refuses any public or front-door gate exposure of a machine console name both server-side and in the daemon.
   - Owners cannot silently take over another member's unlisted name (`409`).
   - Default `POST /api/names {"private": true}` remains idempotent for single-private servers; multiplexed host daemons pass `new: true` to allocate additional distinct private labels on the same server within the member's 50-name pool.
   - **Honest scope of `unlisted`:** `unlisted` hides a machine's console card from other members, admins, and owners in `GET /api/directory` (and redacts it from audit targets and `403`/`409` error strings) for **directory UX clutter reduction only**. It is **not secret** — every per-hostname ACME certificate appears in public Certificate Transparency (CT) logs — and it is **never access control** (Pen Lock enforces access). Both the portal directory card (under the **"Only you"** badge) and this spec state that boundary plainly.
6. **Multi-pen isolation:** Each connected pen runs its own `tsnet` instance with its own `0700` state directory, `0600` symlink-safe store, ACME account key, and `:41645` WireGuard revlog gossip listener. The primary console may list and manage the owner's shares across connected pens, never exposing console access over secondary pens and never auto-promoting a secondary pen.
7. **Immutable UUIDv7 `members.uid` & audit trail:** Both `core/registrar` and `deploy/control` backfill and expose immutable UUIDv7 `members.uid` (never reused across restores) on `/api/me`, `/api/admin/members`, and `/api/admin/herd`, and write pen audit rows recording `actor_uid` and safe non-secret detail for every share/name mutation.

---

## 4. Security Controls & Red-Team Checklist

| Threat | Control | Status |
|---|---|---|
| **Rogue member / `tag:server` accessing console** | Stateless per-request Pen Lock verification in `hostd/auth.go`: pre-TLS `ConsoleConnContext` peer pinning + `UniquePeerNodeKeyForIP` + live `tsnet.WhoIs(remoteAddr)` + `PeerResolver` requiring `MemberID == owner_uid` (UUIDv7) and `KindPersonal`; reject all tagged nodes (`tag:server`); strip inbound `X-Hogman-*` headers on every route; zero remote session cookies (plus defense-in-depth remote `Set-Cookie` stripping). | Shipped (Wave 2, `hostd/auth.go`) |
| **Compromised control plane relabeling `WhoIs` or DNS-01 MitM** | **Option A (Pen Lock required):** Remote machine console refuses unlocked pens (`ErrPenLockRequiredForConsole`). Peer identity and site bindings are verified cryptographically via 2-layer Pen Lock (`tailscale.com/tka` + CBOR `DeviceAttestation` / `SiteAttestation` + `:41645` WG `RevocationLog` gossip); unlocked pens run `--no-console` or enable Pen Lock first. | Shipped (Pen Lock + Wave 2) |
| **Netmap IP / `AllowedIPs` spoofing or IP swap** | `UniquePeerNodeKeyForIP` rejects missing or overlapping `AllowedIPs`; pre-TLS `ConsoleConnContext` binds the peer `NodePubKey` at connection accept and closes the connection immediately with `403` on any mismatch, swap, or TKA lock-pin violation (`503` on revlog gap). Covered by live-TLS adversarial suite in `hostd/adversarial_test.go`. | Shipped (Wave 2, `hostd/adversarial_test.go`) |
| **Multiplexed cross-routing / H2 coalescing** | Strict `normalized(r.Host) == normalized(r.TLS.ServerName)` → `421 Misdirected Request`; per-hostname certs only (no wildcards); fuzzed via `FuzzNormalizeAndVerifySNIHost`. | Shipped (Wave 2, `hostd/router.go`) |
| **Sibling-subdomain (`same-site`) XSS / cookie tossing** | Enforce `Sec-Fetch-Site: same-origin` on **all `/api/*` (`GET` & `POST`)**; send `CORP: same-origin`, `COOP: same-origin`, `X-Frame-Options: DENY`, strict CSP (`script-src 'self'`, zero `innerHTML`); zero remote session cookies. | Shipped (Waves 2–3) |
| **Local `127.0.0.1` cross-port cookie leak / DNS rebinding** | Zero cookies on local `hogman ui`; use URL `#t=<launch-token>` → `POST /api/auth` → `sessionStorage` Bearer token (strictly `(scheme, host, port)`-scoped) + `X-Hogman-CSRF` + strict `r.Host == "127.0.0.1:<port>"`. | Shipped (Wave 3) |
| **Console self-escalation (`docker.sock`, Hogman keys, LAN SSRF)** | Web UI hard-blocks `unix://`, all non-loopback IPs/hosts (explicitly forbidding `0.0.0.0`/`::`, RFC1918, link-local `169.254.0.0/16` / `fe80::/10`, and CGNAT/Tailnet `100.64.0.0/10` — CLI-only), Hogman's own console & proxy ports, `/`, `$HOME`, system roots (`/etc`, `/var`, `/proc`, `/sys`, `/dev`, `/root`), hidden dot-dirs, macOS `~/Library`, Windows `~/AppData`, and `ConfigBase`/`SharesBase`. | Shipped (Wave 3) |
| **TOCTOU symlink escape on folder shares** | Confine every serve-time file read with Go `os.Root` (`openat`-confined), read-only, dotfiles denied. | Verified in `share/handler.go` |
| **Loopback != safe (Docker TCP, DevTools, Redis, Mongo, CUPS, JDWP, etcd)** | Hard-block Docker TCP API (`2375`/`2376`), Chrome DevTools (`9222`), and Node inspector (`9229`); require typed confirmation for known dangerous unauthenticated loopback ports (`6379`, `27017`, `9200`, `631`, JDWP `5005`, etcd `2379`, debug/pprof); resolve `localhost` via `loopbackdns` only. | Shipped (Wave 3) |
| **Process list leaking secrets in `argv`/`env`** | Never serialize full command lines or env over `/api/overview`; expose only port, bind address, process basename, and friendly label. | Shipped (Wave 3) |
| **Setup code leaked to `ps`, disk, or logs** | Always read `s=...` from hidden TTY prompt / stdin (never `argv` in portal or CLI), single-use TTL; pasted Journey B codes and AuthKeys never persisted to disk and never logged. | Shipped (Waves 2–3) |
| **Public CT log fingerprinting / `unlisted` honesty** | Console uses a random `private: true, unlisted: true, pen_only: true` label so the human label stays inside the pen; portal UI and docs state explicitly that `unlisted` is directory UX clutter reduction only — not secret (per-hostname ACME certs appear in public CT logs) and never access control. | Shipped (Waves 1–3) |
| **Self-lockout (stopping console from inside itself)** | `LifecycleState.StopShare` and `Router.RemoveShareRoute` refuse stopping the active console route (`ErrCannotStopConsoleRoute`). | Shipped (Wave 2; Quint-checked in Wave 4) |
| **Cross-share DoS / starvation in multiplexed daemon** | Per-share concurrency (`32`), transport/idle limits, and `ReadHeaderTimeout` + dedicated isolated console pool (`16`). | Shipped (Wave 2, `hostd/router.go`) |
| **Compromised app reading daemon keys** | `0700` state dir & symlink-safe `0600` store per pen; on Linux, `hogman connect` installs a `systemd --user` unit with `UMask=0077` and `NoNewPrivileges=yes` (not a root system unit with `ProtectSystem=strict` — for OS-level isolation between apps and the daemon, run apps under a separate Linux user account); zero signing keys stored on headless servers. | Shipped (Waves 2–3, `state/hostd.go`, `platform/service_templates.go`) |
| **Multi-pen trust bleed / secondary-pen promotion** | Console attaches to **one chosen primary pen only**; secondary pens are shares-only and never auto-promoted (`hostd/lifecycle.go`). | Shipped (Wave 2; Quint-checked in Wave 4) |

---

## 5. Control-Plane Trust Resolution (Option A: Pen Lock-Only Remote Console)

Because **2-layer Pen Lock** ([`docs/security/pen-lock.md`](./security/pen-lock.md)) shipped ahead of Connect a Machine, we chose **Option A**: the remote browser console strictly requires Pen Lock enabled on the primary pen. We intentionally skip console-only WebAuthn Passkeys, browser-submitted pairing codes, and any interim non-Pen-Lock node-key bridge.

### Why we skip WebAuthn Passkeys, browser pairing codes, and interim bridges
- A compromised pen control server can inject or relabel WireGuard peers in `WhoIs` across **every** unauthenticated shared site and `--identity-headers` app, not only the machine console.
- A browser-submitted TOFU pairing code is vulnerable if the control plane is already breached at pairing time: because the control plane owns DNS and ACME DNS-01 (`POST /api/acme/txt`), it can mint a valid Let's Encrypt cert for the console FQDN, point DNS to an attacker box, and intercept the pairing code.
- Maintaining a weaker interim node-key bridge alongside shipped Pen Lock would add manual key-copying UX and a second trust model for zero security gain.

### How Option A works in `hostd`
1. **Fail-closed on unlocked pens:** Connecting a primary pen with remote console enabled requires Pen Lock (`ErrPenLockRequiredForConsole` if unlocked). On unlocked pens, users either pass `--no-console` (shares-only multiplexed server) or enable Pen Lock first (`hogman lock init`).
2. **Zero signing keys on headless servers:** On Pen Lock-enabled pens, a member mints a genesis-pinned machine setup code natively via `hogman lock connect-code`, then runs `hogman connect` on the server and pastes the token at its hidden prompt (never in `argv`, never via `start.sh`/`start.ps1`). The control server enforces who may mint server device keys, while Pen Lock enforces interactive SAS-verified approval on an enrolled personal device (`hogman lock approve <device-or-nodekey>`) before the server can join the mesh or expose its console; site bindings are confirmed interactively (`hogman lock approve-site <fqdn> <device-or-nodekey>`, never pre-filling `--sas`) and revoked with `hogman lock unshare-site <fqdn>`.
3. **Stateless per-request verification (`hostd/auth.go`):** On every HTTPS request to the in-process console, the daemon checks:
   - The peer's `NodePubKey` pinned pre-TLS in `ConsoleConnContext` matches `UniquePeerNodeKeyForIP` (rejecting overlapping `AllowedIPs` or IP swaps) and live `tsnet.WhoIs(remoteAddr)`.
   - Pen Lock `PeerResolver` confirms a valid, non-revoked `DeviceAttestation` whose `MemberID` matches the owning member's immutable UUIDv7 `owner_uid` and whose device kind is `KindPersonal` (rejecting `tag:server` and other members).
   - No TKA lock-pin violation is latched and no `RevocationLog` gap exists (`503` on revlog gap; `403` + immediate connection close on spoof, overlap, or lock violation).
   - Dedicated `:41645` WireGuard revlog gossip keeps the server's revocation view synchronized directly from peers.
4. **Adding another personal device:** Once approved under Pen Lock (`hogman lock approve`), any of the owning member's personal devices automatically gains access to their machine console — no manual per-server allowlist syncing required.

---

## 6. Implementation Waves

1. **Prerequisite (Shipped) — 2-Layer Pen Lock ([`docs/security/pen-lock.md`](./security/pen-lock.md)):** `tailscale.com/tka` + domain-separated CBOR `DeviceAttestation`, `SiteAttestation`, and per-signer `RevocationLog` across desktop, mobile (iOS & Android), and control plane, verified via SHA-pinned Quint protocol model + CI-regenerated Go conformance and fuzz tests.
2. **Wave 1 (Shipped) — Backend Support (`core/registrar` + `deploy/control`):** Immutable UUIDv7 `members.uid` + backfill, simplified member-level resource pool (`50` active names, `4` EAB/day, `25` distinct-name certs/day, `60` ACME TXT/hr), `new: true` multiplexed private name allocation, private-only `unlisted` & immutable `pen_only` flags, refusal of Owner silent takeover of unlisted names (`409`), and `actor_uid` audit rows.
3. **Wave 2 (Shipped) — Multiplexed `tag:server` Host Daemon (`core/join/internal/hostd`):** Pure zero-I/O `LifecycleState`, per-pen isolated `0700` state dir & symlink-safe `0600` store, per-pen `MultiCertManager` (one persistent ACME account key per pen, per-hostname certs), strict `SNI == Host` (`421`) router with inbound `X-Hogman-*` and remote `Set-Cookie` stripping, per-share concurrency budgets + reserved console pool, Option A stateless Pen Lock `WrapConsoleAuth`, `:41645` WG revlog gossip, zero signing keys / AuthKeys on disk, and live-TLS adversarial tests.
4. **Wave 3 (Shipped) — `hogman ui`, `hogman connect` CLI, and Portal IA (`core/join`, `core/portal`):** Local `127.0.0.1` (`#t=` → `sessionStorage` Bearer + strict `Host`) and in-process remote web console (`lsof`/`ss` scanner, dangerous-loopback confirmation, `os.Root` folder picker), `hogman connect` (hidden-prompt setup code, `--no-console`, `--set-primary-pen`, Linux `systemd --user` unit with `UMask=0077` & `NoNewPrivileges=yes`) + `hogman lock connect-code` + `hogman lock unshare-site <fqdn>`, and updated portal IA (**Add another device** vs. **Connect a machine**, portal-minted setup codes leading with `hogman connect --no-console` alongside `hogman lock connect-code` → `hogman connect` Pen Lock guidance, collapsible one-off `hogman share --link-stdin`, and honest `unlisted` **"Only you"** directory cards).
5. **Wave 4 (Next) — Quint Lifecycle Gate:** Formal Quint model of the multi-pen daemon lifecycle with CI-regenerated ITF conformance traces replayed directly against `core/join/internal/hostd/lifecycle.go`.

---

## 7. Formal Verification Scope (Quint + Go Fuzzing)

Most of `Connect a Machine` is Go systems and HTTP hardening — `lsof`/`ss` discovery, `os.Root` folder confinement, `Sec-Fetch-Site` / `CORP` / `COOP` middleware, `sessionStorage` bearer auth, `SNI == Host` (`421`) routing, ACME account reuse, and per-share resource pools. Those are verified by native Go `-race` tests, Go fuzzing (`go test -fuzz`, including `FuzzNormalizeAndVerifySNIHost`), and the live-TLS adversarial integration suite (`hostd/adversarial_test.go`) — **not** formal proof tools.

We apply formal verification narrowly where state transitions benefit:

| Tool | Where to Use It | What It Verifies |
|---|---|---|
| **Quint + Go conformance/fuzz tests** *(Shipped — Pen Lock)* | **Layer 2 `PeerResolver` / `RevocationLog` / `SiteAttestation` kernel** | SHA-pinned Quint in CI verifies the Byzantine-adversary model offline, regenerates and diff-checks conformance traces against `testdata/`, and replays them directly against pure Go `penlock/verify` alongside Go fuzzing ([`docs/security/pen-lock.md` §8](./security/pen-lock.md#8-formal-verification-strategy-sha-pinned-quint--pure-go-conformance--fuzzing)). |
| **Quint + ITF trace replay** *(Wave 4 — Lifecycle Gate)* | **Multi-pen daemon lifecycle & primary-pen isolation (`core/join/internal/hostd/lifecycle.go`)** | Exhaustively checks interleavings of `ConnectPen` (primary, secondary, locked/unlocked, `--no-console`), primary pen disconnect/kick, secondary pen reconnect, local `SetPrimaryPenLocal`, `AddShare`, and `StopShare` — verifying that **no sequence of remote API calls or control-plane events can expose the console on an unlocked pen, expose the console on a secondary pen, auto-promote a secondary pen, or stop the active console route**. |

**Deliberately out of scope for formal methods:** HTTP/TLS framing, browser header policies, OS filesystem/symlink checks (`os.Root`), process scanning (`lsof`/`ss`), ACME client state, and resource pool scheduling — keep these verified by Go `-race` tests, Go fuzzers, and the live-TLS adversarial integration suite in `hostd/adversarial_test.go`.
