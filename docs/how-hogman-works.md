# How Hogman Works: Every Step and Why It Happens

A step-by-step reference map of every moving part in a Hogman pen, what talks to what, and *why* each step exists.

---

## Quick Glossary (Every Abbreviation Spelled Out)

- **PAC (Proxy Auto-Configuration):** A tiny JavaScript rule file that tells your browser *which* websites should go through a local proxy (`*.<pen>.pens.hogman.network`) and which should go straight to the regular internet (`google.com`).
- **Control Plane (`hogman-control`):** Hogman's hosted multi-tenant Go server speaking the Tailscale WireGuard / `ts2021` protocol, hosting per-pen peer maps, ACLs, private mesh DNS, and each pen's `home.<pen>` portal. Free and Paid pens run on separate multi-tenant control-plane processes.
- **DERP (Designated Encrypted Relay for Packets):** Dedicated encrypted relay servers (separate for Free and Paid tiers) that forward already-encrypted WireGuard packets when strict routers or firewalls block direct UDP. Relays never see plaintext traffic.
- **IP (Internet Protocol) address:** The numeric address of a computer on a network (like `100.88.12.5`).
- **ISP (Internet Service Provider):** Your home/mobile internet company (Comcast, AT&T, Verizon, etc.), which assigns your router's public real-world IP address.
- **DNS (Domain Name System):** The phonebook that translates a human-readable domain name (`photos.bobo.pens.hogman.network`) into an IP address (`100.88.12.5`).
- **NAT (Network Address Translation):** What home and office Wi-Fi routers do to let many devices share one public ISP IP address (which normally blocks outsiders from connecting directly inward).
- **ACL (Access Control List):** Firewall rules specifying exactly which devices are allowed to talk to which other devices and ports.
- **UDP (User Datagram Protocol):** Lightweight internet packet protocol used by WireGuard tunnels and DNS queries (works well for punching through home routers).
- **TCP (Transmission Control Protocol):** Reliable connection protocol used underneath web browsing (`HTTPS`).
- **TLS (Transport Layer Security):** The encryption and certificate-verification layer that turns `HTTP` into `HTTPS` (the browser lock icon).
- **HTTPS (Hypertext Transfer Protocol Secure):** Standard encrypted web traffic (`HTTP` running over `TLS`).
- **ACME (Automatic Certificate Management Environment):** The automated protocol used by Let's Encrypt / Google Trust Services to prove a server owns a domain name and issue it a trusted HTTPS certificate.
- **VPN (Virtual Private Network):** Software that routes traffic over an encrypted private tunnel.
- **`tsnet` (Tailscale embedded networking library):** Tailscale's Go library embedded inside `hogman` so your device joins a WireGuard mesh directly inside the unprivileged app without installing a system-wide VPN driver.
- **SQLite:** Lightweight embedded database storing control-plane state (kept separate between Free and Paid tier instances).

---

## The 5 Moving Parts

| Component | Where It Runs | What It Knows / Owns | What It Does **NOT** Know |
|---|---|---|---|
| **Browser** | Your laptop | Websites you open; a tiny **PAC (Proxy Auto-Configuration)** rule (or the Hogman browser extension) | WireGuard keys, mesh IP addresses, control plane |
| **Local `hogman`** | Your laptop (`127.0.0.1:<port>`) | Your device's WireGuard private key; live map of servers in your pen; local proxy | Other members' personal laptops |
| **Control Plane (`hogman-control`)** | Hogman's hosted servers (separate Free & Paid multi-tenant instances) | Members, roles, invites & pen codes (HMAC-hashed on disk), device WireGuard public keys, private mesh IPs (`100.x`), real-world ISP endpoints, per-pen **ACL (Access Control List)** rules, private pen **DNS** (`:53`), and the `home.<pen>` portal (`:443`, plus `home.<pen>` portal cert keys and ACME account keys) | Never sees application traffic between you and Alice's shared server, and never holds Alice's shared app/site TLS private keys |
| **DERP Relays** | Dedicated Free & Paid relay hosts | WireGuard public keys and encrypted packet sizes/timing when NAT blocks direct UDP | Never sees plaintext traffic, your devices' WireGuard private keys, or your shared sites' TLS private keys |
| **Alice's Server (`hogman share`)** | Alice's machine (home/office/cloud) | Her shared app + its local **HTTPS / TLS (Transport Layer Security)** certificate and private key; WireGuard public keys of allowed pen members | Other servers (blocked by per-pen ACL rules) |

---

## Step 0: Starting `hogman` on Your Laptop (Once at Boot / Startup)

```mermaid
sequenceDiagram
    participant Laptop as "Local hogman (Your Laptop)"
    participant CP as "Hogman Control Plane"

    Laptop->>CP: "1. Reconnect with this device's own keys"
    Note over Laptop,CP: "Why: The one-time join code was used up at enrollment; this device authenticates with its own machine/WireGuard keys and keeps a live channel open"
    CP-->>Laptop: "2. Push live netmap (pen core + active servers ONLY)"
    Note over Laptop: "Contains for each server: WireGuard public key, mesh IP (100.x), public ISP IP"
    Note over Laptop: "Does NOT contain other members' laptops (privacy + zero lateral traffic)"
    CP-->>Laptop: "3. Real-time diffs whenever a server moves IP or someone is kicked"
```

**Why this happens:**
- Your laptop needs to know **where servers are on the internet** (their ISP endpoints) and **their WireGuard public keys** before it can build an encrypted tunnel.
- The control plane keeps this stream open so if Alice's home ISP IP changes, or the owner kicks someone, online devices receive the update (usually within seconds).

---

## Journey 1: Opening Alice's Shared Site (`https://photos.bobo.pens.hogman.network`)

```mermaid
sequenceDiagram
    participant Browser as "Your Browser"
    participant Local as "Local hogman (127.0.0.1)"
    participant CP as "Hogman Control Plane (Mesh DNS :53)"
    participant Alice as "Alice's Server (hogman share :443)"

    Browser->>Browser: "1. Check extension / PAC rule for photos.bobo.pens.hogman.network"
    Note over Browser: "Why: Only pen names go to Hogman; google.com goes straight to normal internet"
    Browser->>Local: "2. CONNECT photos.bobo.pens.hogman.network:443"
    Note over Browser,Local: "Why: Browser hands off the connection without needing a full-device VPN"

    Local->>CP: "3. DNS lookup over WireGuard: photos.bobo.pens.hogman.network?"
    Note over Local,CP: "Why: Public DNS has no record; the pen's private DNS owns the name table"
    CP-->>Local: "4. Answer: mesh IP 100.88.12.5 (mesh IP only, never ISP IP)"

    Local->>Local: "5. Look up 100.88.12.5 in the live netmap & verify WhoIs peer"
    Note over Local: "Finds Alice's WireGuard public key + her real-world ISP IP (blocks LAN/loopback DNS rebinding)"

    Local->>Alice: "6. Open direct encrypted WireGuard tunnel to Alice's ISP IP"
    Note over Local,Alice: "Why: Punches through Alice's home router (no open ports); Alice drops non-members before TCP"
    Note over Local,Alice: "Fallback: If strict firewalls block UDP, the tier's DERP relay forwards already-encrypted ciphertext"

    Browser<-->Alice: "7. End-to-end HTTPS (TLS) directly inside the WireGuard tunnel"
    Note over Browser,Alice: "Why: Browser security + TLS cert proves Alice's server owns photos.<pen>; Hogman never sees readable content or Alice's share TLS private key"
```

**Step-by-step "Why":**

| Step | What Happens | Why It's Needed |
|---|---|---|
| **1. Extension / PAC rule** | Browser routes `*.<pen>.pens.hogman.network` to `127.0.0.1:<port>` | Lets Hogman work side-by-side with normal internet and other VPNs without admin/root privileges. |
| **2. Local `CONNECT`** | Browser asks local `hogman` to open a tunnel to port `443` | Keeps TLS end-to-end between your browser and Alice's server; enforces HTTPS-only (`:443`). |
| **3. Private pen DNS lookup** | Local `hogman` queries pen DNS (`:53`) over WireGuard for `photos.<pen>` | Public internet DNS has no record for pen sites; the pen's private DNS owns the name table. |
| **4. Private pen DNS answer** | Pen DNS replies with Alice's private mesh IP (`100.88.12.5`) | Translates a human site name into a private mesh IP (mesh IP only, never an ISP IP). |
| **5. Netmap & `WhoIs` lookup** | Local `hogman` matches `100.88.12.5` against the live netmap and verifies an enrolled peer | Finds Alice's WireGuard public key and current ISP IP while preventing DNS rebinding to `127.0.0.1` or LAN routers. |
| **6. WireGuard tunnel** | Encrypted UDP tunnel directly to Alice's machine (or dedicated DERP relay ciphertext fallback) | Reaches behind home routers with no port forwarding; blocks the public internet and kicked members at packet level; keeps traffic unreadable by Hogman. |
| **7. HTTPS inside tunnel** | Standard TLS 1.3 handshake + HTTP requests to Alice's server | Browsers require HTTPS for secure web features, and the public ACME cert (private key held locally on Alice's machine) proves the server owns `photos.<pen>`. |

> [!TIP]
> Once step 7 is running, **Hogman never sees readable content.** On a direct connection, every click, file download, or API call goes straight from your laptop to Alice's machine; if strict firewalls force the DERP relay fallback, relays only forward packets that are already end-to-end encrypted.

---

## Journey 2: Opening the Pen Home Page (`https://home.bobo.pens.hogman.network`)

Unlike Alice's shared site, **Hogman hosts `home.<pen>` inside the control plane** (shared-app directory, invites, devices, people, activity log, and settings).

```mermaid
sequenceDiagram
    participant Browser as "Your Browser"
    participant Local as "Local hogman (Your Laptop)"
    participant Core as "Control Plane WireGuard Core (:443)"
    participant Auth as "Pen Portal & API"
    participant DB as "Control Plane SQLite"

    Browser->>Local: "1. CONNECT home.bobo.pens.hogman.network:443"
    Local->>Core: "2. WireGuard tunnel + HTTPS GET /api/me"
    Note over Core: "Why over WireGuard: Outsiders can't reach home.<pen>, AND your WireGuard key IS your login (no password!)"
    Core->>Core: "3. WireGuard decrypts packet & verifies peer key + pen membership"
    Core->>Auth: "4. Deliver request with verified peer identity"
    Auth->>DB: "5. Look up device & member in this pen -> active Owner/Admin/Member?"
    DB-->>Auth: "6. Verified role & status"
    Auth-->>Browser: "7. 200 OK (JSON for home.<pen>)"
```

> [!NOTE]
> **Direct WireGuard identity:** Caller authentication on `home.<pen>` runs directly from the authenticated WireGuard peer identity and the pen's ledger inside the control plane — never trusting client-supplied `X-Forwarded-For` headers or passwords.

---

## Journey 3: Kicking or Suspending Bob (Why Idle Connections to the Control Plane Exist)

```mermaid
sequenceDiagram
    participant Owner as "Owner (on home.<pen>)"
    participant CP as "Hogman Control Plane"
    participant DB as "Control Plane SQLite"
    participant Alice as "Alice's Server"
    participant Bob as "Bob's Laptop"

    Owner->>CP: "1. Click Suspend or Kick on Bob"
    CP->>DB: "2. Mark Bob suspended/removed immediately"
    Note over CP: "Bob is now blocked from home.<pen> on his very next API call (0ms lag)"
    CP->>CP: "3. Rebuild per-pen ACL & drop Bob's device keys (if Kick)"
    CP->>Alice: "4. Push netmap diff: remove Bob's WireGuard key"
    CP->>Bob: "5. Push netmap diff: remove all servers"
    Bob-xAlice: "6. Bob's next packet is silently dropped by Alice's WireGuard (usually within seconds)"
```

**Why this matters:** Kick and Suspend block `home.<pen>` immediately, and the control plane pushes the updated per-pen ACL and netmap diff to cut off the WireGuard mesh within seconds. Neither Bob nor Alice had a broken connection — the only way Alice's server learns promptly that Bob lost access is through the control plane's live background stream.

---

## The Big Mental Model (One Sentence Each)

- **Control Plane (`hogman-control`)** = the live **switchboard & club manager** (members, invites, roles, WireGuard keys, per-pen ACLs, private `100.x` DNS, and `home.<pen>`).
- **DERP Relays** = the **blind encrypted fallback courier** (forwards already-encrypted WireGuard packets only when strict firewalls block direct UDP).
- **Local `hogman`** = your **membership card + tunnel builder** (holds your WireGuard key, catches `*.<pen>.pens.hogman.network` from your browser, builds direct encrypted tunnels to servers).

---

## How Multi-Tenant Hosting & Tier Isolation Work

- **Multi-tenant per tier (no per-pen Docker containers):** Within a tier, pens share one multi-tenant Go control-plane process with logical per-pen isolation in the database, private mesh DNS, and ACL engine. Because normal browsing traffic flows directly peer-to-peer over WireGuard (never through the control plane), one control-plane process handles many pens efficiently with low memory overhead.
- **Strict Free vs. Paid tier isolation:** Free pens and Paid pens (Personal and Work) run on **completely separate control-plane processes** under separate unprivileged service accounts, with separate SQLite databases, cryptographic keys, dedicated DERP relays, memory/priority cgroups, mutual filesystem/socket isolation, and kernel-enforced egress rules per tier. Load or spikes on Free pens cannot starve or affect Paid pens.
- **Horizontal scaling across hosts:** Adding more host servers scales capacity cleanly across pens while keeping each pen's live control stream and ledger self-contained on its assigned tier instance.
