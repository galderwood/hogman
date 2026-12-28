# Hogman Compute Recipes

Concrete setups for exposing and consuming private inference, distributed build, and tool
servers over Hogman V2 direct-first P2P `ALPN_STREAM` tunnels.

All recipes below keep `allow_relay = false` (direct P2P only) by default so heavy compute
traffic never touches `hogman-relay`, and keep application policy (route filtering, model
allowlists, load balancing) outside Hogman's Rust core.

---

## 1. Native macOS / Linux Ollama or `llama-server`

Expose a local Metal/CUDA inference server with verified peer identity headers and enough
headroom for concurrent router probes and cold 32B-70B model loads:

```bash
# On the GPU host (persistent across daemon restarts):
hogman listen --persist --pen lab ollama 127.0.0.1:11434 \
  --allow-peer @alice/laptop \
  --allow-peer @router/gateway \
  --http-identity \
  --allow-loopback-identity-headers \
  --response-header-timeout 300 \
  --max-streams-per-peer 64 \
  --max-concurrent-streams 64
```

Notes:
- `--response-header-timeout 300` raises the default `30 s` HTTP upstream response-header
  timeout (bounds: `1..=600`, must not exceed `idle_timeout`) so cold model loads do not
  fail with `504 Gateway Timeout`.
- `--max-streams-per-peer 64 --max-concurrent-streams 64` prevents a pool router or bursty
  IDE client from hitting the default `8` streams/peer cap (which returns uniform `denied`).
- Prefer a `0700` owner-only Unix socket target when your reverse proxy supports UDS so you
  do not need `--allow-loopback-identity-headers`.

On the client workstation:

```bash
hogman dial --persist --pen lab ollama \
  --peer @gpu-box/workstation \
  --bind 127.0.0.1:11434 \
  --http

curl http://127.0.0.1:11434/api/tags
```

### Fronting Ollama with a Reverse Proxy for Path / Model Policy

`hogman-hostd` intentionally does not implement an HTTP WAF. To restrict remote peers to
inference endpoints (`/v1/*`, `/api/chat`, `/api/generate`, `/api/embed*`, `/api/tags`,
`/api/show`) while blocking administrative endpoints (`/api/delete`, `/api/pull`,
`/api/create`, `/api/push`), put Caddy, Nginx, or a small local proxy between `hogman listen`
and Ollama and inspect the verified `X-Hogman-Peer-Id` header.

Example Caddyfile listening on a `0700` owner-only Unix socket:

```caddyfile
{
    auto_https off
}

http:// {
    bind unix//run/user/1000/ollama-gate/proxy.sock|0600

    @allowed_inference {
        path /v1/* /api/chat /api/generate /api/embed /api/embeddings /api/tags /api/show /api/ps
    }

    handle @allowed_inference {
        reverse_proxy 127.0.0.1:11434
    }

    handle {
        respond "forbidden" 403
    }
}
```

Then point `hogman listen` at the proxy's Unix socket:

```bash
install -d -m 0700 /run/user/$(id -u)/ollama-gate
hogman listen --persist --pen lab ollama /run/user/$(id -u)/ollama-gate/proxy.sock \
  --allow-peer @alice/laptop \
  --http-identity \
  --response-header-timeout 300 \
  --max-streams-per-peer 64 \
  --max-concurrent-streams 64
```

### Pausing or Draining a Gaming / Workstation GPU Host Without `--remove`

To temporarily take a GPU host out of rotation while preserving `streams.json` and
`allowed_peers`:
- Stop the local inference daemon (`systemctl --user stop ollama` or stop `llama-server`):
  `--http-identity` returns `502 Bad Gateway` immediately without changing Hogman config.
- Or return `503 Service Unavailable` from the fronting Caddy/Nginx proxy while existing
  requests finish draining.

---

## 2. `llama.cpp --rpc` Distributed Inference

`llama.cpp` RPC workers speak a raw binary protocol over TCP (no `--http` or
`--http-identity`):

```bash
# On the remote GPU node:
rpc-server -H 127.0.0.1 -p 50052

hogman listen --persist --pen lab llama-rpc 127.0.0.1:50052 \
  --allow-peer @main/workstation
```

```bash
# On the coordinator machine:
hogman dial --persist --pen lab llama-rpc \
  --peer @gpu-node/worker \
  --bind 127.0.0.1:50052

llama-server -m model.gguf --rpc 127.0.0.1:50052
```

Because `ALPN_STREAM` is direct-only by default (`16 MiB` direct flow-control windows),
activation transfers stay strictly on the LAN/direct P2P path and drop immediately if direct
connectivity is lost.

---

## 3. Remote Nix Builder / Binary Cache

### Nix Remote Builder (SSH over `ALPN_STREAM`)

```bash
# On the build server (requires --allow-sensitive-port for port 22):
hogman listen --persist --pen lab nix-ssh 127.0.0.1:22 \
  --allow-peer @alice/laptop \
  --allow-sensitive-port
```

```bash
# On the client laptop:
hogman dial --persist --pen lab nix-ssh \
  --peer @builder/linux \
  --bind 127.0.0.1:2222
```

Add to `~/.ssh/config`:

```sshconfig
Host nix-builder
  HostName 127.0.0.1
  Port 2222
  User nixbld
```

Then configure Nix with `--builders "ssh-ng://nix-builder x86_64-linux - 8 2"`.

### Private Nix HTTP Store (`nix-serve` / Attic / Harmonia)

```bash
# On the cache host:
hogman listen --persist --pen lab nix-cache 127.0.0.1:5000 \
  --allow-peer @alice/laptop \
  --http-identity \
  --allow-loopback-identity-headers \
  --response-header-timeout 120

# On the client:
hogman dial --persist --pen lab nix-cache \
  --peer @builder/linux \
  --bind 127.0.0.1:5000 \
  --http
```

---

## 4. Remote `docker buildx` Builder

Expose a remote BuildKit daemon (`buildkitd`) over a private `0700` Unix socket:

```bash
# On the Linux build host:
install -d -m 0700 /run/user/$(id -u)/buildkit
buildkitd --addr unix:///run/user/$(id -u)/buildkit/buildkitd.sock

hogman listen --persist --pen lab buildkit /run/user/$(id -u)/buildkit/buildkitd.sock \
  --allow-peer @alice/laptop
```

```bash
# On the client workstation:
install -d -m 0700 /run/user/$(id -u)/hogman-dials
hogman dial --persist --pen lab buildkit \
  --peer @builder/linux \
  --bind /run/user/$(id -u)/hogman-dials/buildkitd.sock

docker buildx create --name remote-p2p --driver remote \
  unix:///run/user/$(id -u)/hogman-dials/buildkitd.sock
docker buildx use remote-p2p
```

---

## 5. Remote MCP Servers (Streamable HTTP / SSE)

Expose an HTTP MCP server with verified peer identity headers and an elevated response-header
timeout for slow tool invocations:

```bash
# On the tool host:
hogman listen --persist --pen lab mcp-tools 127.0.0.1:8787 \
  --allow-peer @alice/laptop \
  --http-identity \
  --allow-loopback-identity-headers \
  --response-header-timeout 300 \
  --max-streams-per-peer 32 \
  --max-concurrent-streams 64
```

```bash
# On the client workstation:
hogman dial --persist --pen lab mcp-tools \
  --peer @tools/host \
  --bind 127.0.0.1:8787 \
  --http
```

The MCP server receives `X-Hogman-Peer-Id`, `X-Hogman-Group-Id`, `X-Hogman-Service`, and
`X-Hogman-Scope: root` on every request after `hogman-hostd` strips any client-supplied
`X-Hogman-*` headers.

---

## 6. Sealed Headless GPU Worker (Zero `GMK`)

Use [`deploy/sidecar/compose.sealed-worker.yml`](../deploy/sidecar/compose.sealed-worker.yml)
to run an inference worker with `network_mode: none` and a `GMK`-free `hogman-hostd sidecar`
(works on both Linux and macOS Docker Desktop / OrbStack / Colima):

1. Provision `hostd.json` (with `"sealed_sidecar": true`), `secrets/hostd_key` (`0400`, owned by
   `65532:65532`), and `streams.json` (`0600`, targeting `"/run/hogman-in/worker.sock"`).
2. Start the stack:
   ```bash
   docker compose -f deploy/sidecar/compose.sealed-worker.yml up -d
   ```
3. Publish (or re-publish after a `gmk_epoch` rotation) the sidecar's stream discovery catalog
   from your enrolled operator workstation without ever copying `GMK` onto the worker:
   ```bash
   hogman hostd publish-shares \
     --config ./hostd.json \
     --key-file ./secrets/hostd_key \
     --streams-file ./streams.json
   ```
4. To update `streams.json` live without restarting `hogman-sidecar`, update the file and send
   `SIGHUP` to the `hogman-sidecar` container (`docker compose ... kill -s HUP hogman-sidecar`).

---

## 7. Sealed No-Internet Coding Agent (Linux Only)

Use [`deploy/sidecar/compose.sealed-agent.yml`](../deploy/sidecar/compose.sealed-agent.yml)
to confine a prompt-injectable coding agent inside `network_mode: none` while giving it access
ONLY to explicitly bound `--http` Unix sockets (direct internet/LAN egress fails with
`ENETUNREACH`; the agent can still send data to the explicitly allowed worker service):

```bash
# 1. Create a per-agent 0700 host directory and bind a persistent --http Unix dial:
install -d -m 0700 /run/hogman-out/agent
hogman dial --persist --pen lab ollama \
  --peer <worker-peer-id> \
  --bind /run/hogman-out/agent/ollama.sock \
  --http

# 2. Launch the sealed agent + reverse hogman-bridge (put HOGMAN_UID/HOGMAN_GID in .env
#    or pass in the environment; avoid UID=..., which is read-only in bash/zsh):
HOGMAN_UID=$(id -u) HOGMAN_GID=$(id -g) \
  docker compose -f deploy/sidecar/compose.sealed-agent.yml up -d
```

Security boundaries:
- The host directory `/run/hogman-out/agent` is mounted strictly **`:ro`** into
  `hogman-bridge` (Linux permits `connect(2)` on read-only `S_IFSOCK` inodes), and `agent`
  never mounts the directory at all.
- **Never** mount `~/.hogman` or `<state_dir>/api/` into a sealed agent container.
- Inside `agent`, any attempt to reach the internet or LAN fails immediately with
  `ENETUNREACH`; only `http://127.0.0.1:11434` reaches the host's `--http` Unix dial.
- On every connection, `hogman-bridge` verifies the target socket atomically on Linux via
  `O_PATH | O_NOFOLLOW` + `fstat` + `/proc/self/fd/<fd>` + `SO_PEERCRED` exact UID matching
  (rejecting UIDs `0`, `65534`, and `4294967295` fail-closed).

---

## 8. OS Support & Threat-Model Boundaries

- **Linux:** Full support (workstation daemon, native inference, `compose.sealed-worker.yml`,
  `compose.sealed-agent.yml`, kernel-atomic `O_PATH | O_NOFOLLOW` `hogman-bridge`).
- **macOS:** Full workstation daemon, native Metal inference, and inbound
  `compose.sealed-worker.yml` (Docker Desktop / OrbStack / Colima). Outbound
  `compose.sealed-agent.yml` is Linux-only because Unix sockets and `SO_PEERCRED` do not cross
  the macOS host <-> Linux VM boundary.
- **Windows:** `hogman listen` / `dial` and `hogman-bridge` require Unix (`#[cfg(unix)]`). On
  Windows GPU hosts, run inside WSL2 Linux (full CUDA, Unix domain sockets, and Docker).
- **Plaintext on executing host:** Hogman protects transit against ISPs, relays, and
  non-members; the executing compute host always observes plaintext inputs and outputs.
