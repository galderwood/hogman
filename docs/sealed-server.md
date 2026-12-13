# Sealed Pen-Only Server (Docker Sidecar)

Run any Dockerized web app inside a container with **zero internet access** (`network_mode: none`), reachable only by active members of your Hogman pen over HTTPS (`:443`).

## What it guarantees (and what it does not)

- **Inside the app container:** The app shares a Linux `network_mode: none` network namespace (`lo` only). It has no `eth0`, no default route, no LAN access, no cloud metadata (`169.254.169.254` / `fd00:ec2::254`), and no external DNS. Even if the app has hidden telemetry, a compromised dependency, or a prompt-injected AI agent, direct outbound connections fail at the kernel level (`Network is unreachable`).
- **Inbound access:** Only active members of your Hogman pen can reach `https://<name>.<pen>` over mutual-WireGuard HTTPS (`:443`). Zero host ports are opened, and you do not have to modify the upstream app image.
- **What is outside the seal (honest boundaries):**
  - Anyone with root on the Docker host can change or remove container isolation; this protects a cooperative host operator's data from leaky or compromised apps, not against a hostile host admin.
  - Authorized pen members viewing a page in a normal internet-connected browser are outside the container (they can copy/screenshot data, and a compromised web app can still attempt browser-side redirects or links if opened in a normal browser).
  - Mount sensitive host folders read-only (`:ro`) into `app`; any writable host bind mount (especially synced cloud folders) is outside the network seal.
  - Real `network_mode: none` enforcement requires Linux network namespaces (Linux Docker/Podman, or Docker Desktop / OrbStack / Colima on macOS).

## Architecture (3 containers, 1 sidecar image)

1. **`hogman-sidecar`** (normal Docker egress network for Headscale/DERP/ACME, UID `65532`, `read_only`, `cap_drop: ALL`): joins the pen as `tag:server`, stores its WireGuard and ACME state privately in `hogman_state`, and mounts `hogman_ingress` **read-only** (`:ro`) to connect to `app.sock`.
2. **`hogman-bridge`** (same image, `network_mode: none`, UID `65532`, `read_only`, `cap_drop: ALL`): creates `/run/hogman-in/app.sock` (`0600`) and forwards incoming connections to `127.0.0.1:8080`.
3. **`app`** (your unmodified image — Jupyter, Open WebUI, Wiki.js, Flask, Node, etc.): runs with `network_mode: service:hogman-bridge` (`lo` only) and mounts **no** socket volumes.

## Quick Start

### 1. Choose the sidecar image

**Option A — Prebuilt attested multi-arch image from GHCR (recommended):**

Each [GitHub Release](https://github.com/galderwood/hogman/releases) publishes a multi-arch (`linux/amd64` + `linux/arm64`) scratch image built from the release's verified binaries and records its immutable digest (`ghcr.io/galderwood/hogman-sidecar:v<ver>@sha256:<digest>`). Verify its Sigstore build provenance and pin by version tag and digest:

```sh
gh attestation verify oci://ghcr.io/galderwood/hogman-sidecar@sha256:<digest> \
  --repo galderwood/hogman \
  --signer-workflow galderwood/hogman/.github/workflows/release.yml
export HOGMAN_SIDECAR_IMAGE="ghcr.io/galderwood/hogman-sidecar:v<ver>@sha256:<digest>"
```

*(For a quick throwaway evaluation only, `ghcr.io/galderwood/hogman-sidecar:latest` tracks the newest release; always pin `:v<ver>@sha256:<digest>` in real `docker-compose.yml` stacks.)*

**Option B — Build from source:**

```sh
docker build -f core/join/Dockerfile.sidecar -t hogman-sidecar core
```

### 2. Create `docker-compose.yml`

```yaml
services:
  hogman-sidecar:
    # Pin to the version + digest from GitHub Releases (recommended):
    #   HOGMAN_SIDECAR_IMAGE=ghcr.io/galderwood/hogman-sidecar:v<ver>@sha256:<digest>
    # Or build locally as `hogman-sidecar` (Option B above).
    image: ${HOGMAN_SIDECAR_IMAGE:-hogman-sidecar}
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 192m
    pids_limit: 128
    tmpfs:
      - /tmp:size=16m,noexec,nosuid,nodev
    volumes:
      - hogman_state:/var/lib/hogman
      - hogman_ingress:/run/hogman-in:ro
    command:
      - share
      - lab-notes
      - unix:///run/hogman-in/app.sock
      - --state-dir=/var/lib/hogman
      # Optional: override Host header sent to strict dev servers (default: <name>.<zone>)
      # - --upstream-host=localhost:8080
      # Optional: pass verified X-Hogman-* caller identity headers to a local upstream app (off by default)
      # - --identity-headers
    depends_on:
      hogman-bridge:
        condition: service_healthy
    restart: unless-stopped

  hogman-bridge:
    image: ${HOGMAN_SIDECAR_IMAGE:-hogman-sidecar}
    network_mode: none
    hostname: lab-notes
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 64m
    pids_limit: 64
    tmpfs:
      - /tmp:size=4m,noexec,nosuid,nodev
    volumes:
      - hogman_ingress:/run/hogman-in
    command:
      - bridge
      - --listen-unix=/run/hogman-in/app.sock
      - --forward-tcp=127.0.0.1:8080
    healthcheck:
      test: ["CMD", "/hogman", "bridge", "--check", "/run/hogman-in/app.sock"]
      interval: 5s
      timeout: 3s
      retries: 10
    restart: unless-stopped

  app:
    image: my-app:latest
    network_mode: service:hogman-bridge
    depends_on:
      hogman-bridge:
        condition: service_healthy
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 1g
    pids_limit: 256
    tmpfs:
      - /tmp:size=64m,noexec,nosuid,nodev
    volumes:
      - ./data:/data:ro
    restart: unless-stopped

volumes:
  hogman_state:
  hogman_ingress:
```

### 3. Enroll once via stdin (no secret file left on disk)

Get a one-time **server setup code or link** from your dashboard (*Servers → Connect a server*), then run:

```sh
docker compose run --rm -i hogman-sidecar \
  join --server --no-console --no-service --enroll-only \
  --state-dir=/var/lib/hogman --link-stdin
```

Paste the server setup code or link and press `Ctrl-D`. Hogman enrolls the server node into `/var/lib/hogman`, deletes the one-time key, and exits `0`. When you start the stack below, `hogman share` claims `lab-notes`, obtains its HTTPS certificate, and serves it in the foreground.

### 4. Start the stack

```sh
docker compose up -d
```

## Caller Identity Headers (`--identity-headers`)

Apps behind `hogman share` (or `hogman-sidecar`) can identify who in the pen is calling without building passwords or session cookies.

- **Off by default:** pass `--identity-headers` on `hogman share` to enable. Only allowed for local upstream targets (`unix://` socket, `localhost`, `127.0.0.1`, or `::1` — refused for static folders and LAN targets).
- **Always stripped on ingress:** `hogman share` strips every inbound `X-Hogman-*` header (regardless of casing, suffix, or hyphen/underscore spelling such as `X_Hogman_Handle`) before forwarding, **whether or not `--identity-headers` is enabled**, so a caller in the pen can never forge identity headers — including in CGI, PHP, WSGI, and Rack apps that fold `-` and `_` together.
- **Headers set on the local hop** (resolved from the authenticated WireGuard peer via `tsnet` `WhoIs`):
  - `X-Hogman-Handle` — the member's Hogman handle (personal devices only; omitted for tagged server nodes).
  - `X-Hogman-Node` — the peer's device name (display/audit only — **never** use `X-Hogman-Node` for access decisions).
  - `X-Hogman-IP` — the peer's mesh IP address.
  - `X-Hogman-Tags` — comma-separated ACL tags (e.g. `tag:server`), omitted for personal devices.
- **Fail closed in your app:** only accept traffic from the sealed bridge socket (never publish host `ports:`), read caller identity **only** from `X-Hogman-Handle`, and return `403 Forbidden` whenever `X-Hogman-Handle` is missing or not on your allowlist (and reject requests with `X-Hogman-Tags` if only personal devices should have access).

### Automatic sign-in safely

**Do not enable header-based automatic sign-in over a host loopback TCP port (`hogman share app 8080 --identity-headers`).** Hogman strips forged `X-Hogman-*` headers coming from the pen, **but the app listening on `127.0.0.1:8080` cannot tell Hogman's connection apart from any other connection to `127.0.0.1:8080`**:

- Any local process or OS user on the sharing computer can connect directly to `127.0.0.1:<port>` and send `X-Hogman-Handle: <any-member>`.
- A DNS-rebinding web page opened in a browser on the sharing machine may also be able to reach `127.0.0.1:<port>` (browser protections vary).
- For apps that auto-sign-in from a proxy header (such as Filebrowser `authMethod: proxy`, Forgejo reverse-proxy auth, or JupyterHub remote-user), that means forging any member's account — up to admin takeover or code execution. `hogman share` prints a one-time warning whenever `--identity-headers` targets loopback TCP.

**Supported pattern — sealed mode (`network_mode: none` + Unix-socket bridge):**

Run the app inside the 3-container sealed topology with **no host `ports:`** published. Because `app` shares `hogman-bridge`'s `network_mode: none` namespace (`lo` only), neither host processes, other Docker containers, nor browser DNS-rebinding pages can reach `127.0.0.1:8080`. The only ingress path is `/run/hogman-in/app.sock` (`0600`, inside a `0700` UID `65532` named volume), mounted `:ro` exclusively by `hogman-sidecar`.

1. Verify and pin the sidecar image digest from the [GitHub Release](https://github.com/galderwood/hogman/releases):

```sh
gh attestation verify oci://ghcr.io/galderwood/hogman-sidecar@sha256:<digest> \
  --repo galderwood/hogman \
  --signer-workflow galderwood/hogman/.github/workflows/release.yml
export HOGMAN_SIDECAR_IMAGE="ghcr.io/galderwood/hogman-sidecar:v<ver>@sha256:<digest>"
```

2. Use `docker-compose.yml` with `--identity-headers` on `hogman-sidecar` and your header-auth app in `network_mode: service:hogman-bridge` (binding only `127.0.0.1:8080`, zero `ports:`):

```yaml
services:
  hogman-sidecar:
    image: ${HOGMAN_SIDECAR_IMAGE:?pin ghcr.io/galderwood/hogman-sidecar:v<ver>@sha256:<digest>}
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 192m
    pids_limit: 128
    tmpfs:
      - /tmp:size=16m,noexec,nosuid,nodev
    volumes:
      - hogman_state:/var/lib/hogman
      - hogman_ingress:/run/hogman-in:ro
    command:
      - share
      - my-app
      - unix:///run/hogman-in/app.sock
      - --state-dir=/var/lib/hogman
      - --identity-headers
    depends_on:
      hogman-bridge:
        condition: service_healthy
    restart: unless-stopped

  hogman-bridge:
    image: ${HOGMAN_SIDECAR_IMAGE:?pin ghcr.io/galderwood/hogman-sidecar:v<ver>@sha256:<digest>}
    network_mode: none
    hostname: my-app
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 64m
    pids_limit: 64
    tmpfs:
      - /tmp:size=4m,noexec,nosuid,nodev
    volumes:
      - hogman_ingress:/run/hogman-in
    command:
      - bridge
      - --listen-unix=/run/hogman-in/app.sock
      - --forward-tcp=127.0.0.1:8080
    healthcheck:
      test: ["CMD", "/hogman", "bridge", "--check", "/run/hogman-in/app.sock"]
      interval: 5s
      timeout: 3s
      retries: 10
    restart: unless-stopped

  app:
    # Replace with your header-auth app image configured to trust X-Hogman-Handle
    # and listen on 127.0.0.1:8080 (never publish host ports:).
    image: my-header-auth-app:pinned
    network_mode: service:hogman-bridge
    depends_on:
      hogman-bridge:
        condition: service_healthy
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 1g
    pids_limit: 256
    tmpfs:
      - /tmp:size=64m,noexec,nosuid,nodev
    volumes:
      - ./data:/data:ro
    restart: unless-stopped

volumes:
  hogman_state:
  hogman_ingress:
```

3. Enroll once via stdin and start the stack:

```sh
docker compose run --rm -i hogman-sidecar \
  join --server --no-console --no-service --enroll-only \
  --state-dir=/var/lib/hogman --link-stdin
docker compose up -d
```

**Additional app-specific boundaries to keep in mind:**

- **Code-execution apps (e.g., JupyterHub):** any pen member signed into a notebook can execute arbitrary code inside the app container, and code in one member's notebook can call the hub on `127.0.0.1:8080` with any `X-Hogman-Handle` — so with header-based sign-in, members can impersonate each other (including admins). Sealed mode stops outsiders on the host or network, not insiders running code inside the same sealed namespace; treat pen membership as full trust inside that container.
- **Auto-registration / username matching (e.g., Forgejo):** header-based auto-registration binds to any existing account with the same username, including an existing admin account — verify username and admin role mappings before enabling it.
- **Direct `unix://` outside Docker sealed mode:** if you share a host Unix socket with `--identity-headers` without `network_mode: none`, place the socket in a `0700` directory accessible only to the sharing user and app user so other local OS users cannot connect and forge headers.

## Private Site Names (`--private-name`) & Headless Discovery

Every shared site gets its own publicly trusted TLS certificate, so its hostname (`<site>.<pen>.pens.hogman.network`) appears in public certificate logs. If you don't want descriptive names (`cameras`, `cooler-3`, `payroll`) in certificate logs, pass `--private-name` with `--note "Label"`:

- The registrar assigns a 12-character random hostname (e.g. `k7p3m9x2q4v8.<pen>.pens.hogman.network`), which is the only name in DNS and the TLS certificate. Once stopped, a private name is permanently retired and never recycled.
- Your friendly `--note` label stays inside the pen (shown as the primary link text on the pen's home page, with the random hostname in muted monospace below and the owner's handle alongside it).
- **What `--private-name` does not hide:** the random hostname itself, the pen name, the number of sites in the pen, and when each certificate is issued or renewed remain visible in public certificate logs. It does not change certificate limits (large fleets still need the Work plan's limits).

### Enrolling a sealed container with `--private-name`

First enroll the server node once via stdin:

```sh
docker compose run --rm -i hogman-sidecar \
  join --server --no-console --no-service --enroll-only \
  --state-dir=/var/lib/hogman --link-stdin
```

Then set the service command in `docker-compose.yml` to:

```yaml
command:
  - share
  - --private-name
  - unix:///run/hogman-in/app.sock
  - --note=Cooler 3 - North Bay
  - --state-dir=/var/lib/hogman
```

On first startup, `hogman-sidecar` claims a random hostname and saves it in `/var/lib/hogman/<zone>/pen.json`. On subsequent restarts, it reuses that saved hostname without minting a new name.

### Discovering private sites from a headless managing server (no browser)

A headless managing server on the pen can query `GET /api/directory` without a browser or extra credentials, map each `note` to its random `https://<name>` address, and call each controller over HTTPS:

- **With `hogman` (no Tailscale, local proxy):** join the managing host with a member invite or personal device link (`hogman join '<join link>' --no-open --no-system-proxy` — personal devices accept zero inbound connections while reaching every site on `:443`; server setup codes are for `hogman join --server`):

```sh
# 1. Read the local proxy port for the pen from `hogman status --json`
PORT="$(hogman status --json | jq -r '.pens[] | select(.zone == "acme.pens.hogman.network") | .port')"

# 2. Fetch the pen's site directory through the local proxy
curl -fsS --proxy "http://127.0.0.1:${PORT}" https://home.acme.pens.hogman.network/api/directory
```

- **From a `tag:server` node directly on the pen:** `GET /api/directory` is also open to `tag:server` devices (no browser, authenticated by WireGuard IP), so a managing server joined as `tag:server` can fetch `https://home.acme.pens.hogman.network/api/directory` directly over the pen mesh.

Example response:

```json
[
  {
    "name": "k7p3m9x2q4v8.acme.pens.hogman.network",
    "member": "ops",
    "note": "Cooler 3 - North Bay",
    "private": true,
    "online": true,
    "last_seen": "2026-11-24T16:30:00Z"
  }
]
```

The managing server can then call each controller directly over HTTPS through the same local proxy (`curl --proxy "http://127.0.0.1:${PORT}" https://k7p3m9x2q4v8.acme.pens.hogman.network/...`) or directly over the mesh from a `tag:server` node. Note that a sealed container using `network_mode: none` intentionally has no outbound network access; run the managing client on a normal pen-joined host or service.

## Operational Notes

- **Firewalled networks blocking `1.1.1.1:53` / `8.8.8.8:53`:** If your lab firewall blocks direct public DNS from containers, set `HOGMAN_ACME_RESOLVERS` on `hogman-sidecar` to your local recursive resolver (e.g., `10.0.0.53:53`) so DNS-01 propagation checks succeed on first enrollment.
- **Restarting `hogman-bridge`:** Because `app` shares `hogman-bridge`'s network namespace (`network_mode: service:hogman-bridge`), if `hogman-bridge` is recreated, recreate `app` as well (`docker compose up -d --force-recreate hogman-bridge app`). `hogman-sidecar` reconnects automatically to the new Unix socket on the next request.
- **Socket parent directory permissions (`hogman bridge`):** `--listen-unix` requires the socket's parent directory to be owned by the bridge user (UID `65532`) and not group- or world-writable (e.g., `0700`), with no group- or world-writable non-sticky ancestors. On platforms where a shared scratch volume mounts as `0777` or root-owned (such as Kubernetes `emptyDir`), set ownership/permissions to `0700` for UID `65532` in an init container (or use a sticky root-owned mount like `1777` with a `0700` UID-`65532` subdirectory) before starting `hogman-bridge`.
- **macOS Docker Desktop / Podman:** Always use Docker **named volumes** (`hogman_ingress:`) rather than host bind mounts (`./sock:/run/hogman-in`); Unix sockets live cleanly inside the Linux VM on named volumes, whereas VirtioFS host bind mounts do not support Unix sockets.
