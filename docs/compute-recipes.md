# Hogman Compute Recipes

Concrete setups for exposing and consuming private inference, distributed build, and tool
servers over Hogman V2 direct-first P2P `ALPN_STREAM` tunnels.

All recipes below declare persistent listeners and connects in `hogman.toml` and reconcile
them with `hogman apply hogman.toml` (run `hogman export -o hogman.toml` on an existing
host to start from live state, and preview any manifest with `hogman apply hogman.toml --dry-run`).
Every recipe keeps `direct_only = true` (direct P2P only, the default) so heavy compute traffic
refuses relay fallback and stays off `hogman-relay`, and keeps application policy (route filtering, model allowlists,
load balancing) outside Hogman's Rust core.

---

## 1. Native macOS / Linux Ollama or `llama-server`

Expose a local Metal/CUDA inference server with verified peer identity headers:

```toml
# hogman.toml on the GPU host:
version = 1

[pens.lab.listeners.ollama]
target = "127.0.0.1:11434"
allow = ["@alice/laptop", "@router/gateway"]
direct_only = true
http_identity = true
```

```bash
hogman apply hogman.toml
```

Notes:
- Setting `http_identity = true` on a loopback TCP target triggers the `hogman apply`
  elevation gate (confirm interactively in a TTY, or pass `--yes --allow-unsafe`
  non-interactively). Prefer a `0600` owner-only Unix socket inside a `0700` directory
  (`target = "/abs/path.sock"`) when your reverse proxy supports UDS so no loopback
  elevation is needed.
- TCP listeners enforce fixed internal bounds (`32` max concurrent streams, `8` max streams
  per peer, `64 MiB` max HTTP request body, `30 s` upstream response-header timeout). If a
  model takes longer than `30 s` to warm up on first load, pre-load it or front it with a
  proxy that streams headers promptly.

On the client workstation (framing and `direct_only` are auto-detected from the host's
verified `SignedHostShares` — no `http` toggle is needed on connects):

```toml
# hogman.toml on the client workstation:
version = 1

[pens.lab.connects.ollama]
service = "ollama"
peer = "@gpu-box/workstation"
bind = "127.0.0.1:11434"
```

```bash
hogman apply hogman.toml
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

Then point `[pens.lab.listeners.ollama]` at the proxy's Unix socket (replace `1000` with
your UID; `hogman.toml` requires strictly absolute paths):

```bash
install -d -m 0700 /run/user/$(id -u)/ollama-gate
```

```toml
version = 1

[pens.lab.listeners.ollama]
target = "/run/user/1000/ollama-gate/proxy.sock"
allow = ["@alice/laptop"]
direct_only = true
http_identity = true
```

```bash
hogman apply hogman.toml
```

### Pausing or Draining a Gaming / Workstation GPU Host Without Pruning `hogman.toml`

To temporarily take a GPU host out of rotation while preserving `streams.json` and `allow`:
- Stop the local inference daemon (`systemctl --user stop ollama` or stop `llama-server`):
  `http_identity = true` returns `502 Bad Gateway` immediately without changing Hogman config.
- Or return `503 Service Unavailable` from the fronting Caddy/Nginx proxy while existing
  requests finish draining.

---

## 2. `llama.cpp --rpc` Distributed Inference

`llama.cpp` RPC workers speak a raw binary protocol over TCP (leave `http_identity` omitted):

```bash
# On the remote GPU node:
rpc-server -H 127.0.0.1 -p 50052
```

```toml
# hogman.toml on the remote GPU node:
version = 1

[pens.lab.listeners.llama-rpc]
target = "127.0.0.1:50052"
allow = ["@main/workstation"]
direct_only = true
```

```toml
# hogman.toml on the coordinator machine:
version = 1

[pens.lab.connects.llama-rpc]
service = "llama-rpc"
peer = "@gpu-node/worker"
bind = "127.0.0.1:50052"
```

```bash
# On both machines, apply hogman.toml, then start llama-server on the coordinator:
hogman apply hogman.toml
llama-server -m model.gguf --rpc 127.0.0.1:50052
```

Because `ALPN_STREAM` is direct-only by default (`16 MiB` direct flow-control windows),
activation transfers stay strictly on the LAN/direct P2P path and drop immediately if direct
connectivity is lost.

---

## 3. Remote Nix Builder / Binary Cache

### Nix Remote Builder (SSH over `ALPN_STREAM`)

Exposing a sensitive port such as `22` triggers the `hogman apply` `sensitive_port` elevation
gate (confirm interactively in a TTY, or pass `--yes --allow-unsafe` non-interactively) and
requires an explicit `allow` list (`allow = "all"` is forbidden):

```toml
# hogman.toml on the build server:
version = 1

[pens.lab.listeners.nix-ssh]
target = "127.0.0.1:22"
allow = ["@alice/laptop"]
direct_only = true
```

```toml
# hogman.toml on the client laptop:
version = 1

[pens.lab.connects.nix-ssh]
service = "nix-ssh"
peer = "@builder/linux"
bind = "127.0.0.1:2222"
```

Run `hogman apply hogman.toml` on each machine, then add to `~/.ssh/config`:

```sshconfig
Host nix-builder
  HostName 127.0.0.1
  Port 2222
  User nixbld
```

Then configure Nix with `--builders "ssh-ng://nix-builder x86_64-linux - 8 2"`.

### Private Nix HTTP Store (`nix-serve` / Attic / Harmonia)

```toml
# hogman.toml on the cache host:
version = 1

[pens.lab.listeners.nix-cache]
target = "127.0.0.1:5000"
allow = ["@alice/laptop"]
direct_only = true
http_identity = true
```

```toml
# hogman.toml on the client:
version = 1

[pens.lab.connects.nix-cache]
service = "nix-cache"
peer = "@builder/linux"
bind = "127.0.0.1:5000"
```

---

## 4. Remote `docker buildx` Builder

Expose a remote BuildKit daemon (`buildkitd`) over a private `0700` Unix socket (replace
`1000` with your UID):

```bash
# On the Linux build host:
install -d -m 0700 /run/user/$(id -u)/buildkit
buildkitd --addr unix:///run/user/$(id -u)/buildkit/buildkitd.sock
```

```toml
# hogman.toml on the Linux build host:
version = 1

[pens.lab.listeners.buildkit]
target = "/run/user/1000/buildkit/buildkitd.sock"
allow = ["@alice/laptop"]
direct_only = true
```

```bash
# On the client workstation:
install -d -m 0700 /run/user/$(id -u)/hogman-connects
```

```toml
# hogman.toml on the client workstation:
version = 1

[pens.lab.connects.buildkit]
service = "buildkit"
peer = "@builder/linux"
bind = "/run/user/1000/hogman-connects/buildkitd.sock"
```

```bash
hogman apply hogman.toml
docker buildx create --name remote-p2p --driver remote \
  unix:///run/user/$(id -u)/hogman-connects/buildkitd.sock
docker buildx use remote-p2p
```

---

## 5. Remote MCP Servers (Streamable HTTP / SSE)

Expose an HTTP MCP server with verified peer identity headers (confirm the loopback
`http_identity` elevation gate during `hogman apply`, or front it with a `0600` Unix socket):

```toml
# hogman.toml on the tool host:
version = 1

[pens.lab.listeners.mcp-tools]
target = "127.0.0.1:8787"
allow = ["@alice/laptop"]
direct_only = true
http_identity = true
```

```toml
# hogman.toml on the client workstation:
version = 1

[pens.lab.connects.mcp-tools]
service = "mcp-tools"
peer = "@tools/host"
bind = "127.0.0.1:8787"
```

Run `hogman apply hogman.toml` on each machine. The MCP server receives `X-Hogman-Peer-Id`,
`X-Hogman-Group-Id`, `X-Hogman-Service`, and `X-Hogman-Scope: root` on every request after
`hogman-hostd` strips any client-supplied `X-Hogman-*` headers.

---

## 6. OS Support & Threat-Model Boundaries

- **Linux:** Full support (workstation daemon, native inference, systemd zero-network Unix domain socket services).
- **macOS:** Full workstation daemon and native Metal inference.
- **Windows:** Full workstation daemon (`hogman listen` / `hogman connect` over TCP loopback and Named Pipes); Unix domain socket targets require Linux/macOS or WSL2.
- **Plaintext on executing host:** Hogman protects transit against ISPs, relays, and
  non-members; the executing compute host always observes plaintext inputs and outputs.
