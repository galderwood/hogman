# Sealed Pen-Only Server (Docker Sidecar)

Run any Dockerized web application inside a container with **zero internet or LAN access** (`network_mode: none`), reachable only by active members of your Hogman pen over mutually authenticated direct-first QUIC + TLS 1.3 (`ALPN_WEB`).

For native Linux services that can bind a Unix domain socket directly without Docker (such as an internal ops dashboard), see [docs/zero-network-systemd.md](zero-network-systemd.md).

## What it guarantees (and what it does not)

- **Inside the app container:** `app` runs with `network_mode: none` (`lo` only). It has no `eth0`, no default route, no LAN access, no cloud metadata access (`169.254.169.254` / `fd00:ec2::254`), and no external DNS. Even if the application has hidden telemetry, a compromised dependency, or a prompt-injected agent, direct outbound connections fail at the kernel level (`Network is unreachable`).
- **Inbound access:** Only active, non-revoked members of your pen (or designated Sub-Pen) can connect to `https://<share>--<pen>.<pen-apex>` (or `https://<share>--<subpen>--<pen>.<pen-apex>`). Zero host ports are opened, and you do not have to modify the upstream application image.
- **Honest security boundaries:**
  - Anyone with root on the Docker host can inspect or change container isolation. This protects a cooperative operator's data from leaky or compromised applications, not against a hostile host administrator.
  - Authorized pen members viewing the application in a normal internet-connected browser are outside the container (they can copy or screenshot data, and a compromised web app can still attempt browser-side redirects or links if opened outside a confined browser).
  - Mount sensitive host folders read-only (`:ro`) into `app`; any writable host bind mount (especially cloud-synced directories) is outside the network seal.
  - Real `network_mode: none` enforcement requires Linux network namespaces (Linux Docker/Podman, or Docker Desktop / OrbStack / Colima on macOS).

## Architecture (3 containers, 1 `FROM scratch` image)

The `hogman-sidecar` image (`deploy/sidecar/Dockerfile.sidecar`) is a `FROM scratch` multi-arch (`linux/amd64` + `linux/arm64`) static musl binary (`/hogman-hostd`) running as `65532:65532` with no shell (`/bin/sh` absent) and a baked Mozilla CA bundle at `/etc/ssl/certs/ca-certificates.crt`.

1. **`app`** (your unmodified image listening on `127.0.0.1:8080`):
   - Runs with `network_mode: none`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`.
   - Mounts **no** Hogman sockets or pen secrets.
2. **`hogman-bridge`** (same `hogman-sidecar` image, `network_mode: "service:app"`):
   - Shares `app`'s zero-internet network namespace (`lo` only).
   - Runs `hogman-hostd bridge --listen-unix /run/hogman-in/app.sock --forward-tcp 127.0.0.1:8080 --peer-uid 65532`.
   - Creates the shared socket directory with mode `0700` and the Unix socket with mode `0600` owned by UID `65532:65532`.
   - Verifies every connecting peer with `SO_PEERCRED` (`uid == 65532`) and forwards streams strictly to `127.0.0.1:8080`.
3. **`hogman-sidecar`** (same `hogman-sidecar` image, normal Docker egress network):
   - Runs `hogman-hostd sidecar --config /etc/hogman/hostd.json` as UID `65532:65532`.
   - Connects outward to allowed Hogman relays, `hogman-registry` watch streams, and ACME endpoints.
   - Connects to `/run/hogman-in/app.sock` using `O_NOFOLLOW` symlink checks and `SO_PEERCRED` verification (`uid == 65532`).
   - Terminates single-SAN TLS 1.3 (`ALPN_WEB`) with RFC 9113 Triple-Lock (`SNI == HTTP Host == Cert SAN`) and enforces Layer-0 pen/Sub-Pen membership on every request.

```
[Pen Client] --(QUIC + TLS 1.3 / ALPN_WEB)--> [hogman-sidecar (egress, UID 65532)]
                                                       |
                                      /run/hogman-in/app.sock (0700/0600, O_NOFOLLOW, SO_PEERCRED 65532)
                                                       v
[app (network_mode: none)] <--(127.0.0.1:8080)-- [hogman-bridge (service:app, UID 65532)]
```

## Quick Start

### 1. Choose and verify the sidecar image

**Option A — Prebuilt attested multi-arch image from GHCR (recommended):**

Each GitHub Release publishes a multi-arch (`linux/amd64` + `linux/arm64`) `FROM scratch` image and records its immutable digest (`ghcr.io/<owner>/hogman-sidecar:<tag>@sha256:<digest>`). Verify its Sigstore SLSA build provenance and pin by tag and digest:

```sh
gh attestation verify oci://ghcr.io/<owner>/hogman-sidecar@sha256:<digest> \
  --repo <owner>/hogman \
  --deny-self-hosted-runners \
  --signer-workflow <owner>/hogman/.github/workflows/release.yml
export HOGMAN_SIDECAR_IMAGE="ghcr.io/<owner>/hogman-sidecar:<tag>@sha256:<digest>"
```

Pin `:v<ver>@sha256:<digest>` in production `docker-compose.yml` stacks rather than floating tags.

**Option B — Build locally from source:**

```sh
docker build -f deploy/sidecar/Dockerfile.sidecar -t hogman-sidecar:v2 .
```

### 2. Provision the host secret key via Docker secrets

Keep the host's 32-byte per-pen secret key out of environment variables and out of version-controlled config files. Store it as a `0400` file owned by UID `65532:65532` and mount it into `hogman-sidecar` using Docker secrets at `/run/secrets/hostd_key`:

```sh
install -d -m 0700 -o 65532 -g 65532 ./secrets
# Write the 64-hex-character host key to ./secrets/hostd_key with mode 0400:
chmod 0400 ./secrets/hostd_key
chown 65532:65532 ./secrets/hostd_key
```

Never mount `/run/secrets/hostd_key` into `app` or `hogman-bridge`.

### 3. Create `hostd.json`

All upstream targets live strictly in local `hostd.json` and are never accepted from remote authority logs. Example for the 3-container topology:

```json
{
  "group_id": "<64-hex-group-id>",
  "pen_apex": "pens.example",
  "host_secret_key_file": "/run/secrets/hostd_key",
  "allowed_relay_urls": ["https://relay-1.example"],
  "authority_log_path": "/var/lib/hogman/authority.cbor",
  "acme_storage_dir": "/var/lib/hogman/acme",
  "sealed_sidecar": true,
  "shares": [
    {
      "fqdn": "notes--lab.pens.example",
      "scope": { "kind": "root_pen" },
      "target": {
        "kind": "unix_socket",
        "path": "/run/hogman-in/app.sock",
        "upstream_host": "127.0.0.1:8080",
        "access_mode": { "mode": "private_owner_only" },
        "peer_cred_policy": { "expected_uid": 65532, "allowed_gid": null }
      }
    }
  ]
}
```

### 4. Create `docker-compose.yml`

See also the reference stack in [compose.sealed.yml](../deploy/sidecar/compose.sealed.yml).

```yaml
services:
  app:
    # Replace with any unmodified web app listening on 127.0.0.1:8080.
    image: ghcr.io/example/internal-app:latest
    network_mode: none
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 1g
    pids_limit: 256
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=64m
    volumes:
      - ./data:/data:ro
    restart: unless-stopped

  hogman-bridge:
    image: ${HOGMAN_SIDECAR_IMAGE:-hogman-sidecar:v2}
    network_mode: "service:app"
    user: "65532:65532"
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 64m
    pids_limit: 64
    command:
      - bridge
      - --listen-unix
      - /run/hogman-in/app.sock
      - --forward-tcp
      - 127.0.0.1:8080
      - --peer-uid
      - "65532"
    volumes:
      - hogman_sock:/run/hogman-in
    healthcheck:
      test:
        - CMD
        - /hogman-hostd
        - bridge
        - --check-unix
        - /run/hogman-in/app.sock
        - --peer-uid
        - "65532"
      interval: 5s
      timeout: 3s
      retries: 10
      start_period: 2s
    restart: unless-stopped

  hogman-sidecar:
    image: ${HOGMAN_SIDECAR_IMAGE:-hogman-sidecar:v2}
    depends_on:
      hogman-bridge:
        condition: service_healthy
    user: "65532:65532"
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 192m
    pids_limit: 128
    command:
      - sidecar
      - --config
      - /etc/hogman/hostd.json
    secrets:
      - source: hostd_key
        target: hostd_key
        uid: "65532"
        gid: "65532"
        mode: 0400
    # Optional runtime CA bundle override (takes precedence over baked CAs):
    # environment:
    #   SSL_CERT_FILE: /etc/hogman/ca-certificates.crt
    volumes:
      - hogman_sock:/run/hogman-in
      - hogman_state:/var/lib/hogman
      - ./hostd.json:/etc/hogman/hostd.json:ro
      # - /etc/ssl/certs/ca-certificates.crt:/etc/hogman/ca-certificates.crt:ro
    restart: unless-stopped

secrets:
  hostd_key:
    file: ./secrets/hostd_key

volumes:
  # Private 0700 Unix-socket directory shared strictly between bridge and sidecar.
  hogman_sock:
  # Persistent state directory for single-SAN ACME certificates and authority log.
  hogman_state:
```

## Runtime CA Certificates (`SSL_CERT_FILE`)

Because the sidecar image is `FROM scratch`, it ships with a baked copy of Mozilla's CA roots at `/etc/ssl/certs/ca-certificates.crt` plus a build timestamp at `/etc/ssl/certs/ca-certificates.timestamp`.

- `hogman-hostd sidecar` always honors `SSL_CERT_FILE` at runtime ahead of the baked bundle. Mount the host's CA bundle read-only (for example `/etc/ssl/certs/ca-certificates.crt:/etc/hogman/ca-certificates.crt:ro`) and set `SSL_CERT_FILE=/etc/hogman/ca-certificates.crt` when you want automatic host CA updates or need to trust an internal corporate inspection CA.
- If `SSL_CERT_FILE` is not set and the baked bundle is older than 12 months, `hogman-hostd` logs a warning so you know to pull a refreshed sidecar image or mount a current host CA bundle.

## Optional 2-Container `SharedGid` Mode

If your sealed application natively speaks HTTP over a Unix domain socket and runs under a different non-root UID (for example UID `1000` instead of `65532`), you can omit `hogman-bridge` and connect `hogman-sidecar` directly to the application's Unix socket using a dedicated shared group (`SharedGid`):

1. Pick a dedicated numeric GID (for example `10655`), add `group_add: ["10655"]` to both `app` and `hogman-sidecar`, and set the shared socket directory permissions to `0750` and the socket permissions to `0660` (group `10655`).
2. Configure the share in `hostd.json` with `access_mode: { "mode": "shared_gid", "gid": 10655 }` and `peer_cred_policy: { "policy": "require_uid", "uid": 1000 }` (or `require_gid` for group-level peer verification via `SO_PEERCRED`).
3. If you use `hogman-bridge` with a shared group instead of private UID `65532`, pass `--shared-gid 10655` to `hogman-hostd bridge`.

In both 3-container (`0700`/`0600`, UID `65532`) and 2-container `SharedGid` (`0750`/`0660`) modes, `hogman-sidecar` refuses symlinks (`O_NOFOLLOW`), rejects world-accessible directories or sockets, and verifies peer credentials with `SO_PEERCRED` before forwarding traffic.
