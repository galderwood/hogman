# Zero-Network Private Apps (systemd + Unix Socket)

Run an internal web app, ops dashboard, or admin panel on a Linux host with **no network access at all** (`PrivateNetwork=yes`) and **no open TCP ports**, reachable only by active members of a Hogman pen over mutually authenticated HTTPS (`ALPN_WEB`).

Unlike the [Docker 3-container sealed sidecar](sealed-server.md), this setup needs no Docker daemon or bridge container — systemd isolates the app process directly, and the app binds a Unix domain socket that `hogman-hostd` connects to.

## Why use this pattern

A normal internal dashboard listens on `127.0.0.1:8080`:

- Any process on the server can reach that loopback TCP port.
- The dashboard process still has network access, so a bug or compromised dependency can call out to the internet, LAN, or cloud metadata endpoint (`169.254.169.254`).

With systemd `PrivateNetwork=yes` and a Unix domain socket:

- The app runs inside a Linux network namespace with **zero network interfaces** (`AF_UNIX` only — no internet, no LAN, no loopback TCP).
- Communication happens through a single filesystem socket (`/run/my-dashboard/app.sock`, mode `0660`, parent dir `0750`) verified in both directions by the kernel via `SO_PEERCRED`.
- The app typically reads only a pre-generated, read-only JSON status file on disk instead of opening live databases or holding API keys.
- Only active, non-revoked members of your pen (for example an `ops` pen) can reach `https://fleet--ops.p.hogpen.network/`.

## Architecture

```text
[Pen Member Browser]
       |
       | QUIC + TLS 1.3 (ALPN_WEB, direct-first)
       v
[hogman-hostd]  (User=ops-hostd, UID 90021, SupplementaryGroups=ops-web)
       |        - Terminates single-SAN TLS 1.3
       |        - Verifies pen membership
       |        - Opens socket with O_NOFOLLOW, checks SO_PEERCRED == UID 90020
       v
/run/my-dashboard/app.sock  (dir 0750, sock 0660, owned by ops-web:ops-web)
       |
       | HTTP/1.1 over AF_UNIX (no TCP)
       v
[my-dashboard]  (User=ops-web, UID 90020, PrivateNetwork=yes, AF_UNIX only)
                - Checks SO_PEERCRED == UID 90021 before reading HTTP
                - Reads sanitized snapshot file (read-only)
```

## Example configuration

### 1. Create dedicated static accounts

Pick unused UIDs/GIDs on the host so the app and `hogman-hostd` run as separate users and share only the socket group:

```sh
# Read-only group for the sanitized snapshot file
groupadd --system --gid 90019 ops-ro

# Zero-network dashboard process
groupadd --system --gid 90020 ops-web
useradd  --system --uid 90020 --gid 90020 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ops-web

# hogman-hostd process (member of ops-web so it can open the 0660 socket)
groupadd --system --gid 90021 ops-hostd
useradd  --system --uid 90021 --gid 90021 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ops-hostd
usermod  --append --groups ops-web ops-hostd
```

### 2. Run the app with zero network (`my-dashboard.service`)

The app binds `/run/my-dashboard/app.sock` (`0660`), checks that every connecting peer has `SO_PEERCRED` UID `90021`, and serves read-only HTTP:

```ini
[Unit]
Description=Internal Ops Dashboard (Zero-Network Unix Socket)
After=local-fs.target

[Service]
Type=simple
User=ops-web
Group=ops-web
SupplementaryGroups=ops-ro
RuntimeDirectory=my-dashboard
RuntimeDirectoryMode=0750
ExecStart=/usr/local/bin/my-dashboard \
  --listen-unix /run/my-dashboard/app.sock \
  --snapshot-path /run/ops-snapshot/snapshot.json \
  --allowed-peer-uid 90021

# Zero network access (no internet, no LAN, no loopback TCP)
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX

# Hardening
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
DevicePolicy=closed
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
# Omit MemoryDenyWriteExecute for JIT runtimes (e.g., Node.js, Python/PyPy, JVM)
MemoryDenyWriteExecute=yes
MemoryMax=64M
UMask=0007
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
```

Use `RuntimeDirectoryMode=0750` (not `0755` or `0770`) so `hogman-hostd` accepts the parent directory under `shared_gid` mode.

### 3. Configure `hostd.json`

Enroll the host into your pen as a `SERVER` (`hogman open` on the owner device, `hogman knock <door-key> --server` on the host, and `hogman approve` on the owner device), then configure the `unix_socket` upstream in `hostd.json` (`0600`, owned by `ops-hostd`):

```json
{
  "group_id": "<64-hex-group-id>",
  "pen_apex": "p.hogpen.network",
  "host_secret_key_file": "/var/lib/ops-hostd/hostd.key",
  "allowed_relay_urls": ["https://relay.hogman.network"],
  "authority_log_path": "/var/lib/ops-hostd/authority.cbor",
  "acme_storage_dir": "/var/lib/ops-hostd/acme",
  "shares": [
    {
      "fqdn": "fleet--ops.p.hogpen.network",
      "scope": { "kind": "root_pen" },
      "target": {
        "kind": "unix_socket",
        "path": "/run/my-dashboard/app.sock",
        "upstream_host": "fleet--ops.p.hogpen.network",
        "access_mode": { "mode": "shared_gid", "gid": 90020 },
        "peer_cred_policy": { "expected_uid": 90020, "allowed_gid": null }
      }
    }
  ]
}
```

### 4. Run `hogman-hostd` (`hogman-hostd.service`)

```ini
[Unit]
Description=Hogman Host Daemon for Private Ops Dashboard
After=network-online.target my-dashboard.service
Wants=network-online.target my-dashboard.service

[Service]
Type=simple
User=ops-hostd
Group=ops-hostd
SupplementaryGroups=ops-web
ExecStart=/usr/local/bin/hogman-hostd serve \
  --config /var/lib/ops-hostd/hostd.json \
  --key-file /var/lib/ops-hostd/hostd.key
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/ops-hostd
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
MemoryMax=256M
UMask=0077
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

## Choosing between systemd and Docker sealed sidecar

| Option | Best for | Requires Docker? | App change needed? |
| --- | --- | --- | --- |
| **systemd `PrivateNetwork=yes` + Unix socket** (this guide) | Native Linux services, ops dashboards, and small Go/Rust/Python apps | No | Must listen on a Unix socket (and ideally check `SO_PEERCRED`) |
| **[Docker 3-container sealed sidecar](sealed-server.md)** | Off-the-shelf container images that only listen on `127.0.0.1:<port>` | Yes | None (`hogman-bridge` handles Unix-to-loopback TCP) |

## Security boundaries

- This isolates the app process from the network and from other unprivileged users on the host. It does **not** protect against a compromised host administrator (`root`).
- Keep any snapshot or input file strictly read-only (`0640 root:ops-ro`) and free of secrets or personal data.
- Serve static dashboards with a strict Content-Security-Policy (`default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, and HTML-escaped output so compromised snapshot data cannot execute scripts in an operator's browser.
- Authorized pen members viewing the page in a normal browser are outside the network seal.
- A `"scope": { "kind": "root_pen" }` share is reachable by every active device in the pen (including enrolled bots). Use separate pens to isolate devices (see [docs/architecture.md](architecture.md)).
