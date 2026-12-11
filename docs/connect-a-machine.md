# Design Doc: Connect a Machine & Management Console (`hogman ui`)

**Status:** Revised Draft for Final Spec Sign-Off  
**Scope:** Portal onboarding IA, multiplexed `tag:server` host daemon, and local/remote browser management console (`hogman ui`).  
**Companion Spec:** [Pen Lock Protocol Spec](./security/pen-lock.md).

---

## 1. Problem & Goal

Today, Hogman has two primitives:
- `hogman join` — joins a personal device (`tag:personal`) to browse a pen.
- `hogman share <name> <target> ['<link>']` — enrolls a single local app or folder onto a pen as its own `tag:server` device.

That works well for a quick one-off share from a laptop, but breaks down for **always-on home servers** (a headless desktop, Raspberry Pi, NAS, or Linux box hosting Home Assistant, cameras, media servers, folders, etc.):
1. **N setup links and N SSH sessions:** Sharing 5 apps from a headless box requires SSHing in 5 times with 5 separate one-time codes.
2. **N device slots:** Each shared app registers a separate `tag:server` node, burning 5 device slots on a single physical computer.
3. **No visibility into local exposure:** Users have no easy way to see whether an app they are sharing is bound safely to loopback (`127.0.0.1`) or accidentally listening on their Wi-Fi / LAN (`0.0.0.0` / `*:port`).
4. **No browser management for headless boxes:** Managing shares requires keeping SSH open to the server.

### Goal
Replace per-app setup codes in the portal with a single **Connect a machine** onboarding flow:
- Run **one** initial setup command once on a headless computer.
- That single command enrolls one multiplexed `tag:server` host daemon on the pen and exposes a private, owner-only web management console in the browser.
- From then on, the user inspects running servers, spots LAN-exposed ports, and shares/stops apps and folders from their browser with 1 click and zero extra setup codes.

---

## 2. Portal UX & User Journeys

### Two self-service actions in the portal
Once any member (**Member**, **Admin**, or **Owner**) joins a pen and opens `https://home.<pen>/`, the portal presents two clearly differentiated connection actions with plain explanatory copy right on the page:

| Portal Action | Underlying Code | Plain-Language Description |
|---|---|---|
| **Add another device** | `kind: "personal"` (`d=...`) | *"Browse this pen from your phone, tablet, or another laptop."* |
| **Connect a machine** | `kind: "server"` (`s=...`) | *"Host apps or folders from a home server, Raspberry Pi, or always-on computer — run once to manage and share everything on that box from your browser."* |

Regular **Members** already have permission in `core/registrar` (`devices.go` & `names.go`) to create both their own personal devices (`d=...`) and their own server devices (`s=...`), and to claim/release names pointing at their own servers. No new RBAC role is needed. Each member strictly controls their own connected machines, while pen Owners/Admins can still see all shared sites in the pen and kick any server device off the pen.

### Journey A: Headless server (first / primary pen)
1. On their laptop (already joined to the pen), the user opens **local `hogman ui`** (`127.0.0.1`, signed native binary) — or runs `hogman status --node-key` — to generate the setup command containing `--allow-node <caller-node-pubkey>` directly from the laptop's own local state (truly out-of-band, never trusting portal HTML/JS). The one-time `s=...` setup code is read from stdin/prompt (never `argv`). *(The web portal at `https://home.<pen>/` may also display a convenience copy of the command, but a portal-sourced `--allow-node` value is only trusted when the control plane is honest — users relying on control-plane MitM resistance must source or verify the key fingerprint via their local `hogman` binary.)*
2. User runs that command **once** on the headless server via terminal or SSH and pastes `s=...` at the prompt.
3. The daemon enrolls as **one `tag:server` device** (1 device slot), pins the caller's `member_id` + `<caller-node-pubkey>` in its `0600` local allowlist, **prints the pinned key's fingerprint in the host terminal** (so the user can cross-check it against `hogman status --node-key` on their laptop), claims a stable `--private-name` for the machine console (e.g., `https://k7x9m2p4q8r1.<pen>/`), and registers it with an `unlisted` (owner-only) directory flag so it appears as **"Home server"** only on the owning member's portal home page.
4. User closes SSH and opens the console in their laptop browser. Every request is authenticated directly via `tsnet.WhoIs(remoteAddr)` → `member_id` + pinned `node_pubkey` (no remote session cookies). From there they see:
   - **Shared from this computer** (top section) with live loopback vs. LAN exposure badges.
   - **Running servers on this computer** (auto-discovered via `lsof` / `ss`) with 1-click **Share** and inline lockdown instructions for `*:port` apps.
   - **Share a folder** via a sandboxed home-directory picker.
5. Clicking **Share** on an app or folder claims a new hostname on the existing `tag:server` node immediately — zero SSH, zero extra setup links. *(On **Pen Lock**-enabled pens, the headless server holds **zero** signing keys, so publishing a new hostname prompts confirmation with SAS fingerprint verification in the owning member's native Hogman client to sign the `SiteAttestation` binding `<fqdn> → <server-node-pubkey>` — under `<app>.<handle>.<pen>` for regular members, or top-level `<app>.<pen>` when Owner-signed; see [`docs/security/pen-lock.md`](./security/pen-lock.md).)*

### Journey B: Connecting the same machine to a second pen
1. User wants the same always-on box to also share an app onto a second pen (e.g., a friend's or work pen).
2. User copies **Connect a machine** from the second pen's portal and pastes the `s=...` code inside the existing console (**Connect to another pen**). The pasted `s=...` code is consumed in memory for enrollment, **never persisted to disk and never logged**.
3. The host daemon spins up a completely isolated `tsnet` instance + `tag:server` enrollment for the second pen.
4. **Critical rules (primary console pen only):**
   - Connecting a second pen adds a **shares-only** tunnel — it **never** exposes another console URL on the second pen.
   - Running `hogman connect` on a machine that already has a primary console pen defaults to adding a shares-only secondary pen (never silently overwriting the primary pen).
   - If the primary pen is deleted or kicks the machine, the daemon **never auto-promotes** a secondary pen to become the console pen. Changing the primary console pen is strictly a local CLI action (`hogman connect --set-primary-pen <pen>`).

### Journey C: Sharing from a laptop already joined to the pen (Local `hogman ui`)
- No setup link is needed. Running `hogman ui` locally opens `http://127.0.0.1:<ephemeral>/#t=<single-use-launch-token>` (URL fragment never sent in HTTP requests or logs).
- `app.js` strips `#t=...` via `history.replaceState`, exchanges it via `POST /api/auth` for an ephemeral session bearer token kept strictly in JS memory / `sessionStorage` (which browsers isolate strictly by `(scheme, host, port)`), and sends `Authorization: Bearer <token>` + `X-Hogman-CSRF` on every `/api/*` request.
- **No cookies on local `127.0.0.1` `hogman ui`:** RFC 6265 cookies are not port-scoped, so any cookie set on `127.0.0.1:<console-port>` leaks automatically to other local apps (`127.0.0.1:3000`, `127.0.0.1:8096`). Using bearer tokens in `sessionStorage` eliminates cross-port leakage completely.
- **DNS-rebinding guard:** Local `hogman ui` strictly enforces `r.Host == "127.0.0.1:<port>"` only (never accepting arbitrary hosts or `localhost:<port>`).
- Behind the scenes, the first share auto-mints one `tag:server` host identity via `POST /api/devices {"kind":"server"}` (matching `hogman share` today) so shared apps are never served on the laptop's `tag:personal` IP.

### Journey D: CLI, containers, and automation (no loss of capability)
- Because **Connect a machine** uses the exact same `kind: "server"` (`s=...`) code underneath, CLI and container workflows (`hogman share <name> <target>`, `--enroll-only`, and a `--no-console` flag for locked-down boxes) continue working unchanged.
- Documentation copy stays accurate: describe headless setup as *"one initial terminal/SSH command, then manage everything from your browser"* (never *"zero SSH"*).

---

## 3. System Architecture

```mermaid
flowchart LR
    Browser["Owner Browser (Laptop / Phone)"] -->|"WireGuard + TLS (SNI == Host)"| Mux["Multiplexed tag:server Daemon (Primary Pen)"]
    OtherMember["Other Pen Member Browser"] -->|"WireGuard + TLS"| Mux

    subgraph Host["Connected Machine (e.g. Home Server / Pi)"]
        Mux -->|"Host == console FQDN + WhoIs == owner member_id + pinned node_pubkey"| UI["In-Process hogman ui Handler"]
        Mux -->|"Host == app1.pen"| App1["Loopback App (127.0.0.1:8123)"]
        Mux -->|"Host == files.pen"| Folder["Read-Only Folder (os.Root)"]
        UI -.->|"Manages shares & inspects lsof/ss"| Mux
        UI -.->|"Optional 2nd pen (shares only)"| Mux2["Separate tsnet + tag:server (Pen 2)"]
        Mux2 -->|"Host == app2.pen2"| App2["Loopback App (127.0.0.1:8096)"]
    end
```

### Why `tag:server` already fits (zero new RBAC roles)
In `core/registrar` today, a `device.Kind == "server"` node already has the exact least-privilege permission set required for a multiplexed host daemon:
- **Allowed:** `POST /api/names` (`ServerClaim` / `ServerClaimPrivate`), `DELETE /api/names/{name}` (`ServerRelease` — strictly for names pointing to itself), `POST/DELETE /api/acme/txt`, `POST /api/acme/eab`, and self-delete (`DELETE /api/devices/{id}`).
- **Denied (`403` fail-closed):** All member management, invites, role changes, billing, pen deletion, and touching any other server's names.
- **Mesh ACLs:** `tag:server` cannot initiate outbound connections to personal devices.
- **Kill switch:** Kicking that single server device in the pen portal cleanly disconnects every app hosted by that box on that pen.

### Key backend & daemon design invariants
1. **One persistent ACME account key per pen:** Registrar caps `defaultMaxServerEABPerDay = 2` per server device. The multiplexed daemon persists and reuses one ACME account key per pen across all hostnames on that machine (only calling `POST /api/acme/txt` for each new share), and never shares ACME account keys across different pens.
2. **Per-hostname TLS certs + strict `SNI == Host`:** Never issue wildcard certs covering both apps and the console. On every incoming HTTPS request, normalize `r.Host` (stripping only `:443`), reject missing TLS or empty `r.TLS.ServerName`, and return `421 Misdirected Request` whenever `normalized(r.Host) != normalized(r.TLS.ServerName)` so HTTP/2 connection coalescing or forged `Host` headers can never cross-route between an app and the console.
3. **In-process console handler (no TCP port, no on-disk Unix socket, no remote cookies):** Running the remote `hogman ui` handler inside the multiplexed daemon eliminates both local TCP ports and same-UID Unix-socket spoofing. Identity is re-verified on **every request** directly from `tsnet.WhoIs(remoteAddr)` → `member_id` + pinned `node_pubkey` (never reading `X-Hogman-Handle` in-process; stripping inbound `X-Hogman-*` headers on every route; zero remote session cookies to steal).
4. **Per-share resource isolation & console reservation:** Enforce per-share concurrency, FD, `ReadHeaderTimeout`, and idle limits (`MaxConnsPerHost` per upstream, not global), and reserve a dedicated connection/goroutine budget for the in-process console route so a noisy member or hung upstream on a shared app cannot starve or lock out the owner's console.
5. **Unlisted / owner-only directory flag:** Add an `unlisted` (owner-only) flag on named shares so `GET /api/directory` shows the console card only to its owning `member_id`. Strictly framed as UX clutter reduction — never access control.
6. **Pen-only enforcement:** Refuse any public or front-door gate exposure of a machine console name both server-side (registrar / control engine) and in the daemon.
7. **Multi-pen isolation:** Each connected pen runs its own `tsnet` instance with its own `0700` state directory and ACME account key. The primary console may list and manage the owner's own shares across connected pens, never exposing console access over secondary pens and never auto-promoting a secondary pen.
8. **Server-side caps & audit trail:** Enforce per-member and per-server active-name and daily-cert caps in both `core/registrar` and the multi-tenant control engine before advertising them in the portal. Write a pen audit row (`actor member_id` + action, never secrets or credential-bearing URLs) for every console share/stop action.

---

## 4. Security Controls & Red-Team Checklist

| Threat | Control | Status |
|---|---|---|
| **Rogue member / `tag:server` accessing console** | In-process `tsnet.WhoIs(remoteAddr)` → immutable `member_id` + pinned `node_pubkey` re-checked on **every request** (zero remote session cookies); reject all tagged nodes (`tag:server`); strip inbound `X-Hogman-*` headers on every route. | Spec locked (Phase 3) |
| **Compromised control plane relabeling `WhoIs` or DNS-01 MitM at pairing** | **v1:** Out-of-band `--allow-node <laptop-node-pubkey>` generated by the laptop's **local native `hogman` binary** (`hogman ui` on `127.0.0.1` or `hogman status --node-key`), plus fingerprint printed in host terminal for cross-checking (portal-sourced snippet is convenience-only and trusted only when the control plane is honest). **Phase 4:** Replaced by 2-layer Pen Lock attestations + native-signed `SiteAttestation` across the whole pen. | Spec locked (Phase 3 / 4) |
| **Netmap IP / `AllowedIPs` spoofing against `node_pubkey` pin** | `who.Node.Key` relies on WireGuard cryptokey routing (`AllowedIPs`) binding source IP to the decrypting peer key; verify against delivering peer where feasible, plus mandatory adversarial test (malicious control assigns owner IP to attacker node or overlaps `AllowedIPs` → expect drop or `403`). | Spec locked (Phase 3 test gate) |
| **Multiplexed cross-routing / H2 coalescing** | Strict `normalized(r.Host) == normalized(r.TLS.ServerName)` → `421 Misdirected Request`; per-hostname certs only (no wildcards). | Spec locked (Phase 3) |
| **Sibling-subdomain (`same-site`) XSS / cookie tossing** | Enforce `Sec-Fetch-Site: same-origin` on **all `/api/*` (`GET` & `POST`)**; send `CORP: same-origin`, `COOP: same-origin`, `X-Frame-Options: DENY`, strict CSP (`script-src 'self'`, zero `innerHTML`); zero remote session cookies. | Prototyped on `feat/local-web-console` (pending code-PR review) |
| **Local `127.0.0.1` cross-port cookie leak / DNS rebinding** | Zero cookies on local `hogman ui`; use URL `#t=<launch-token>` → `POST /api/auth` → `sessionStorage` Bearer token (strictly `(scheme, host, port)`-scoped) + strict `r.Host == "127.0.0.1:<port>"`. | Phase 1 follow-up before code PR |
| **Console self-escalation (`docker.sock`, Hogman keys, LAN SSRF)** | Web UI hard-blocks `unix://`, all non-loopback IPs/hosts (explicitly forbidding `0.0.0.0`/`::`, RFC1918, link-local `169.254.0.0/16` / `fe80::/10`, and CGNAT/Tailnet `100.64.0.0/10` — CLI-only), Hogman's own console & proxy ports, `/`, `$HOME`, system roots (`/etc`, `/var`, `/proc`, `/sys`, `/dev`, `/root`), hidden dot-dirs, macOS `~/Library`, Windows `~/AppData`, and `ConfigBase`/`SharesBase`. | Prototyped on `feat/local-web-console` (pending code-PR review) |
| **TOCTOU symlink escape on folder shares** | Confine every serve-time file read with Go `os.Root` (`openat`-confined), read-only, dotfiles denied. | Verified in `share/handler.go` |
| **Loopback != safe (Docker TCP, Redis, Mongo, CUPS)** | Hard-block Docker TCP API (`2375`/`2376`); require typed confirmation for known dangerous unauthenticated loopback ports (`6379`, `27017`, `9200`, `631`, debug/pprof); resolve `localhost` via `loopbackdns` only. | Phase 1 follow-up before code PR |
| **Process list leaking secrets in `argv`/`env`** | Never serialize full command lines or env over `/api/overview`; expose only port, bind address, process basename, and friendly label. | Prototyped in `scanner.go` (pending code-PR review) |
| **Setup code leaked to `ps`, disk, or logs** | Read `s=...` from stdin/prompt (never `argv`), single-use short TTL; pasted Journey B codes never persisted after enrollment and never logged. | Spec locked (Phase 3) |
| **Public CT log fingerprinting of admin endpoint** | Default console to stable `--private-name` (random 12-char label in CT logs; friendly label in owner's portal directory). | Spec locked (Phase 3) |
| **Self-lockout (stopping console from inside itself)** | Refuse `POST /api/shares/stop` targeting the active console route; protect disconnect behind explicit CLI or confirmation. | Prototyped on `feat/local-web-console` (pending code-PR review) |
| **Cross-share DoS / starvation in multiplexed daemon** | Per-share concurrency, FD, and `ReadHeaderTimeout`/idle budgets + reserved pool for in-process console route. | Spec locked (Phase 3) |
| **Compromised app reading daemon keys** | On Linux, run daemon under a dedicated service user with `0700` state dir so compromised apps cannot read `tag:server` keys. | Spec locked (Phase 3) |
| **Multi-pen trust bleed / secondary-pen promotion** | Console attaches to **one chosen primary pen only**; secondary pens are shares-only and never auto-promoted. | Spec locked (Phase 3) |

---

## 5. Control-Plane Trust Resolution (`WhoIs` & Out-of-Band Node-Key Pinning)

Console-only WebAuthn Passkeys are intentionally skipped. Control-plane zero-trust is solved cleanly in two stages: **out-of-band WireGuard `node_pubkey` pinning** in v1 for the machine console, followed by **2-layer Pen Lock** at the mesh layer for the entire pen (see [Pen Lock Protocol Spec](./security/pen-lock.md)).

### Why we skip WebAuthn Passkeys and browser-submitted pairing codes
- A compromised pen control server can inject or relabel WireGuard peers in `WhoIs` across **every** unauthenticated shared site and `--identity-headers` app, not only the machine console.
- A browser-submitted TOFU pairing code is itself vulnerable if the control plane is *already* breached at pairing time: because the control plane owns DNS and ACME DNS-01 (`POST /api/acme/txt`), it can mint a valid Let's Encrypt cert for the console FQDN, point DNS to an attacker box, intercept the pairing code, and get its own `node_pubkey` pinned.

### v1 Control: Out-of-Band WireGuard `node_pubkey` Pinning (~30 lines of Go)
1. **Pin from the local native binary (truly out-of-band):** The `--allow-node <laptop-node-pubkey>` value MUST be sourced from (or verified against) the enrolling user's **local signed `hogman` binary** — either generated by local `hogman ui` (`127.0.0.1`) or printed by `hogman status --node-key` — never blindly trusted from server-served portal HTML/JS. The daemon persists `{member_id, allowed_node_pubkeys: [<laptop-node-pubkey>]}` in `0600` local state and prints the pinned key's short fingerprint in the host terminal so the user can cross-check it locally even if they copied the convenience command from `https://home.<pen>/`.
   - **Honest trust boundary:** A command copied solely from `https://home.<pen>/` without checking against `hogman status --node-key` is only MitM-free when the control plane is honest (because a breached control server controls portal HTML/JS and could substitute its own key into the displayed command). True MitM immunity requires sourcing or verifying `--allow-node` via the local binary.
   - *(If an explicit interactive pairing-code fallback is ever added for terminals without copy/paste, it must cap at 5 attempts before invalidation, use constant-time compare, bind to both the `WhoIs` `member_id` and `node_pubkey` of the first submitter, and display the caller's `node_pubkey` fingerprint in the host terminal for out-of-band confirmation against `hogman status --node-key`.)*
2. **Stateless per-request verification:** On every request to the in-process console, the daemon re-verifies `tsnet.WhoIs(remoteAddr)` → `member_id` and `who.Node.Key` against the pinned `allowed_node_pubkeys` (and verifies against the delivering WireGuard peer where feasible). No remote session cookies are issued.
3. **Why this stops a breached control plane on the console:** A compromised control server can lie about `WhoIs` labels, **but it cannot forge the WireGuard private key** of a pinned device, and WireGuard cryptokey routing (`AllowedIPs`) binds the decrypting peer key to the source IP.
4. **Adding another device or handling node-key rotation:** Hogman disables automatic Tailscale node-key expiry by default. If the user adds a second personal device (phone/tablet) or re-enrolls/rotates a laptop's node key (breaking the pin), they either approve the new `node_pubkey` from an already-pinned console session or run `hogman connect --allow-node <new-node-pubkey>` locally on the machine (writing a local audit line).
5. **Non-owner member default:** Until Pen Lock lands across the pen, non-owner members connecting a box default to local-only (`--no-console`) unless explicitly opted in with `--allow-node`; once Pen Lock ships, the console upgrades its check from pinned `node_pubkey` to Pen Lock's signed identity attestation.

### Honest boundary before Pen Lock ships
- Out-of-band `node_pubkey` pinning protects the **machine console** against `WhoIs` relabeling immediately.
- Other shared apps without their own login still share the pen's existing control-plane trust boundary (including DNS / ACME DNS-01) until **Pen Lock** lands on the unified Hogman control engine.

---

## 6. Phased Rollout

1. **Phase 1 — Local Console Draft PR (`feat/local-web-console`):** Switch local `127.0.0.1` `hogman ui` from cookies to `#t=` → `sessionStorage` Bearer token + strict `r.Host == "127.0.0.1:<port>"`, add Docker TCP `2375`/`2376` hard-block + typed confirmation for dangerous loopback ports (`6379`, `27017`, `9200`, `631`, debug/pprof), then submit code PR for full review.
2. **Phase 2 — Registrar & Control Engine Support:** Verify/enforce per-server and per-member multi-name & daily-cert caps in both backends; add `unlisted` (owner-only) directory flag and pen-only console flag; emit pen audit rows on console share/stop; add immutable UUIDv7 `members.uid` (never reused, even across B2 backup restores).
3. **Phase 3 — Multiplexed `tag:server` Host Daemon + `hogman connect` + Portal IA:** Single `tsnet` per pen, `SNI == Host` (`421`) router, per-share resource budgets + console reservation, persistent per-pen ACME account key, in-process `hogman ui` with stateless per-request `WhoIs` + out-of-band `--allow-node` pinning on primary pen only, adversarial `AllowedIPs`/IP-swap test, stdin setup-code enrollment, in-console multi-pen connect (never auto-promoting secondary pen), lightweight Quint/TLA+ model of the multi-pen daemon lifecycle (Section 7), and updated portal **Add another device** vs. **Connect a machine** UI.
4. **Phase 4 — 2-Layer Pen Lock ([`docs/security/pen-lock.md`](./security/pen-lock.md)):** Ship `tailscale.com/tka` + domain-separated CBOR `DeviceAttestation` + `SiteAttestation` + local-first per-signer `RevocationLog` in the control engine and `core/join` (verified via SHA-pinned Quint protocol model + CI-regenerated Go conformance/fuzz tests in [`docs/security/pen-lock.md` §8](./security/pen-lock.md#8-formal-verification-strategy-sha-pinned-quint--pure-go-conformance--fuzzing)), then swap the console's `node_pubkey` pin for Pen Lock attestation verification.

---

## 7. Formal Verification Scope (Quint + Go Fuzzing)

Most of `Connect a Machine` is Go systems and HTTP hardening — `lsof`/`ss` discovery, `os.Root` folder confinement, `Sec-Fetch-Site` / `CORP` / `COOP` middleware, `sessionStorage` bearer auth, `SNI == Host` (`421`) routing, ACME account reuse, and per-share resource pools. Those belong in native Go `-race` tests, Go fuzzing (`go test -fuzz`), and adversarial integration tests — **not** formal proof tools.

We apply formal verification narrowly where state transitions actually benefit:

| Tool | Where to Use It in `Connect a Machine` | What It Verifies |
|---|---|---|
| **Quint** *(Phase 3 — small state-machine check)* | **Multi-pen daemon lifecycle & primary-pen isolation** (and, if ever added, the optional interactive 5-attempt pairing-code fallback) | Exhaustively checks interleavings of `connect(primary)`, `connect(secondary)`, primary pen kick/deletion, secondary pen reconnect, local `--set-primary-pen`, `POST /api/shares/stop`, and `--allow-node` updates — verifying that **no sequence of remote API calls or control-plane events can expose the console on a secondary pen, auto-promote a secondary pen, or stop the active console route**. |
| **Quint + Go conformance/fuzz tests** *(Phase 4 — Pen Lock)* | **Layer 2 `PeerResolver` / `RevocationLog` / `SiteAttestation` kernel** | Phases 1–3 target/path validation (`ValidateShareTarget`) and `SNI == Host` + pinned `node_pubkey` checks are covered by Go table-driven + fuzz tests. Phase 4 Pen Lock ([`docs/security/pen-lock.md` §8](./security/pen-lock.md#8-formal-verification-strategy-sha-pinned-quint--pure-go-conformance--fuzzing)) pins Quint by SHA-256 in CI, verifies the Byzantine-adversary model offline, regenerates and diff-checks conformance traces against `testdata/`, and replays them directly against the pure Go `penlock/verify` package alongside Go fuzzing. |

**Deliberately out of scope for formal methods:** HTTP/TLS framing, browser header policies, OS filesystem/symlink checks (`os.Root`), process scanning (`lsof`/`ss`), ACME client state, and resource pool scheduling — keep these verified by Go `-race` tests, Go fuzzers, and the adversarial `AllowedIPs`/IP-swap integration test in Section 4.
