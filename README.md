# Nautica-Custom

An edge-native network proxy that runs entirely on **Cloudflare Workers**. It exposes a
**VLESS-over-WebSocket** tunnel (TCP + DNS-over-UDP) with automatic **proxy-IP fallback**, and
transparently reverse-proxies ordinary HTTP/HTTPS traffic to a configurable origin.

The repository also ships a daily **proxy-IP scanner** (Bun/TypeScript) that validates public
TLS proxies and publishes curated lists used as connection fallbacks, plus CI workflows for
deployment, proxy scanning, and code obfuscation.

---

## Table of Contents

1. [High-Level Overview](#high-level-overview)
2. [Repository Layout](#repository-layout)
3. [System Architecture](#system-architecture)
   - [Request Routing Layer](#request-routing-layer)
   - [WebSocket / VLESS Tunnel Layer](#websocket--vless-tunnel-layer)
   - [Outbound Connection Manager](#outbound-connection-manager)
   - [Protocol Parsing](#protocol-parsing)
   - [Proxy-IP Scanner](#proxy-ip-scanner)
4. [Process Flows](#process-flows)
   - [HTTP Reverse Proxy Flow](#http-reverse-proxy-flow)
   - [WebSocket Tunnel Flow](#websocket-tunnel-flow)
   - [TCP Connection + Fallback Flow](#tcp-connection--fallback-flow)
   - [DNS-over-UDP Flow](#dns-over-udp-flow)
   - [Proxy Scanning Pipeline](#proxy-scanning-pipeline)
   - [CI/CD Pipelines](#cicd-pipelines)
5. [Configuration](#configuration)
6. [Data Files](#data-files)
7. [Design Best Practices & Patterns](#design-best-practices--patterns)
8. [Hardening Recommendations](#hardening-recommendations)
9. [Local Development](#local-development)

---

## High-Level Overview

```mermaid
flowchart LR
    C[Client] -->|HTTP/HTTPS| W[Cloudflare Worker _worker.js]
    C -->|WebSocket + VLESS| W

    W -->|non-WS request| R[reverseProxy]
    R --> O[REVERSE_PROXY_TARGET]

    W -->|WS Upgrade| H[websocketHandler]
    H --> S[protocolSniffer]
    S --> V[parseVlessHeader]
    V -->|TCP| T[handleTCPOutBound]
    V -->|UDP:53| D[handleUDPOutbound]

    T -->|direct connect| X[Target Host:Port]
    T -->|on failure| F[Fallback Proxy Target]
    X --> W
    F --> W

    SC[helper/proxyip.ts] -.scans.-> P[Public TLS Proxies]
    SC -->|writes| L[proxyList.txt / kvProxyList.json / rawProxyList.txt]
    L -.consumed by.-> W
```

**Core responsibilities**

| Concern | Mechanism |
| --- | --- |
| HTTP/HTTPS passthrough | `reverseProxy()` fetches `env.REVERSE_PROXY_TARGET` and returns response with CORS headers |
| Tunnelled traffic | WebSocket upgrade routed by URL path to a proxy target, then VLESS framing |
| Protocol support | VLESS over WebSocket; TCP commands (`cmd=1`) and UDP DNS (`cmd=2`, port `53`) |
| Resilience | Direct-connect first, then retry through a fallback proxy target on failure or empty read |
| Proxy discovery | Daily Bun script probes candidate proxies against an IP-resolution worker |

---

## Repository Layout

```text
Nautica-Custom/
├── _worker.js                 # Main Cloudflare Worker (bundled ESM, single-file entry)
├── wrangler.toml              # Wrangler config: worker name, entry, observability
├── package.json               # Bun tooling + javascript-obfuscator dependency
├── tsconfig.json              # Strict TypeScript config (bundler resolution, noEmit)
├── helper/
│   └── proxyip.ts             # Proxy scanner CLI (Bun + Node TLS)
├── kvProxyList.json           # Country → up to 10 working proxy endpoints
├── proxyList.txt              # Validated proxies: address,port,country,org
├── rawProxyList.txt           # Candidate proxy pool (input to scanner)
├── .github/workflows/
│   ├── cf.yml                 # Manual deploy to Cloudflare Workers (wrangler-action)
│   ├── scan.yaml              # Daily/manual proxy scan + auto-commit results
│   └── obfuscate.yaml         # On _worker.js change: obfuscate → worker.js → commit
└── .wrangler/                 # Local Wrangler state (ignored)
```

> **Note:** `_worker.js` is a bundled artifact (it carries a `sourceMappingURL` comment and
> helpers such as `__name`). Edit the source or the bundle carefully; the obfuscation workflow
> reads `_worker.js` and emits `worker.js`.

---

## System Architecture

### Request Routing Layer

`worker_default.fetch(request, env, ctx)` is the single entry point.

```
fetch(request)
 ├─ Upgrade header === "websocket" ?
 │    ├─ resolveProxyTarget(pathname) != null → websocketHandler(request, target)
 │    └─ otherwise falls through to reverseProxy
 └─ reverseProxy(request, env.REVERSE_PROXY_TARGET || "example.com")
```

**Path-based target resolution (`resolveProxyTarget`):**

| Path | Resolved target |
| --- | --- |
| `/`, `""`, `/default` | `DEFAULT_PROXY_TARGET` (`38.60.193.247:13300`) |
| `/<host>:<port>` or `/<host>-<port>` or `/<host>=<port>` | `host:port` from the path |
| Anything else | `null` → not handled as a tunnel |

**Error boundary:** the whole `fetch` is wrapped in `try/catch`; failures return HTTP `500`
with `CORS_HEADER_OPTIONS` and the error string.

### WebSocket / VLESS Tunnel Layer

`websocketHandler(request, proxyTarget)`:

1. Creates a `WebSocketPair`, accepts the server socket, returns `101` with the client socket.
2. Bridges the server WebSocket to a `ReadableStream` via `makeReadableWebSocketStream`
   (message events are enqueued; close/error propagate to the stream).
3. Pipes that stream into a `WritableStream` that owns the session state machine.
4. Tracks per-session remote state in a **`remoteSocketWrapper`** object:
   `{ value, writer, pendingChunks, isConnecting }` — this isolates one client connection
   from all others.

**Session state machine**

| State | Condition | Behaviour |
| --- | --- | --- |
| DNS forwarding | `isDNS === true` | Each chunk goes to `handleUDPOutbound(8.8.8.8:53)` |
| Streaming | `remoteSocketWrapper.writer` set | Chunks written directly to remote TCP socket |
| Connecting | `isConnecting === true` | Chunks buffered in `pendingChunks` |
| Handshake | First chunk, no connection yet | Sniff protocol → parse VLESS header → open TCP/UDP |

`resetRemoteState()` releases the writer lock, clears pending chunks and nulls the socket on
close/abort/error.

### Outbound Connection Manager

`handleTCPOutBound(...)` coordinates the remote side:

- **`connectWithRetry(targetHost, targetPort, retryCallback, closeOnExit)`**
  - Calls `connectAndWrite()` → `cloudflare:sockets.connect` → stores writer → writes the
    initial `rawClientData` (payload that arrived with the VLESS header) → flushes queued chunks.
  - Pipes the remote socket back to the WebSocket via `remoteSocketToWS()`.
  - If `closeOnExit` is set, closing the remote socket closes the WebSocket.
- **Fallback (`retry`)** — derived from `parseProxyAddress(proxyTarget)`. On a direct-connect
  throw, it retries through the fallback host/port (falling back to the original destination
  if the target is unparsable). Also triggered by `remoteSocketToWS` when the remote connection
  closes with **zero incoming bytes** (`hasIncomingData === false && retry`).
- **`remoteSocketToWS`** — prepends the VLESS response header to the first payload chunk,
  sends subsequent chunks as-is, and cleans up its writer lock on close/abort/error.

### Protocol Parsing

**`protocolSniffer(buffer)`** — currently a minimal check: non-empty bytes at offset `1..16`
classify the frame as `VLESS`; anything else is `"Unknown"` and throws `Unknown Protocol!`.

**`parseVlessHeader(buffer)`** reads the VLESS request header:

| Field | Offset | Notes |
| --- | --- | --- |
| Version | `0` (1 byte) | Returned as response header `[version, 0]` |
| (ID / UUID area) | `1..16` | Skipped by the parser in this implementation |
| Opt length | `17` | Used to skip optional fields |
| Command | `18 + optLength` | `1` = TCP, `2` = UDP, others rejected |
| Port | next 2 bytes (big-endian) | Target remote port |
| Address type | 1 byte | `1` IPv4, `2` domain, `3` IPv6 |
| Address value | variable | 4 bytes IPv4 / length-prefixed domain / 16 bytes IPv6 |
| Payload | remaining bytes | `rawClientData`, forwarded on connect |

Errors are returned as `{ hasError, message }` (unsupported command, invalid address type,
empty address) and thrown by the caller.

**UDP path** — only destination port `53` is supported; it becomes `isDNS = true` and that
session's subsequent chunks are forwarded to `8.8.8.8:53`.

### Proxy-IP Scanner

`helper/proxyip.ts` is a standalone Bun script (`bun run ./helper/proxyip.ts`) with a
worker-pool-style concurrency limiter:

- **Input:** `rawProxyList.txt` lines `address,port,country,org`.
- **Dedupe:** builds `uniqueRawProxies` keyed by `address:port`.
- **Probe (`checkProxy`)** — opens a raw TLS socket (`tls.connect`, 5 s timeout) to the
  candidate proxy with `servername` set to the IP-resolver domain, sends a minimal HTTP/1.1
  GET to `myip.ipeek.workers.dev/`, and compares the returned IP against the scanner's own
  IP (fetched once and cached in `myGeoIpString`). A working proxy answers with a different IP
  and geo metadata.
- **Concurrency:** `CONCURRENCY = 99`; a `CHECK_QUEUE` counter bounds in-flight probes, then
  the script drains the queue before writing output.
- **Outputs:**
  - `proxyList.txt` — active proxies `proxy,port,country,asOrganization`, sorted by country.
  - `kvProxyList.json` — map `country → up to 10 "ip:port"` entries.
  - `rawProxyList.txt` — deduplicated, country-sorted raw pool.

---

## Process Flows

### HTTP Reverse Proxy Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant W as Worker
    participant O as Origin
    C->>W: HTTP request (no WS upgrade)
    W->>W: new URL(request.url)
    W->>O: fetch(clone URL with origin host/port/path)
    Note over W,O: sets X-Forwarded-Host to incoming Host
    O-->>W: response
    W->>W: copy body + set CORS + X-Proxied-By
    W-->>C: response
```

- `reverseProxy()` rewrites only scheme/host/port/path from the configured target; query and
  method/method body are preserved through `new Request(targetUrl, request)`.
- All responses receive `Access-Control-Allow-Origin: *`, allowed methods, max-age, and
  `X-Proxied-By: Cloudflare Worker`.

### WebSocket Tunnel Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant W as Worker
    participant T as Target/Proxy
    C->>W: GET /host:port  (Upgrade: websocket)
    W->>W: resolveProxyTarget(pathname)
    W->>W: new WebSocketPair(); accept server
    W-->>C: 101 Switching Protocols + client socket
    C->>W: WS frame (VLESS header + payload)
    W->>W: makeReadableWebSocketStream → WritableStream
    W->>W: protocolSniffer → parseVlessHeader
    W->>T: connect + write(rawClientData)
    T-->>W: data
    W-->>C: send(header+chunk) then chunks
    C->>W: more chunks → writer.write
```

| Step | Detail |
| --- | --- |
| Early data | `sec-websocket-protocol` header is read into `earlyDataHeader` (passed to `makeReadableWebSocketStream`) |
| First-frame handshake | Sniff → parse → reject unsupported command/UDP (non-53) |
| Pipelining safety | Chunks arriving while connecting are queued and flushed once the writer exists |
| Backpressure/ordering | Single writer per session; flush loop serialises writes |

### TCP Connection + Fallback Flow

```mermaid
flowchart TD
    A[handleTCPOutBound] --> B[connectAndWrite direct target]
    B -->|ok| C[write rawClientData + flush queue]
    C --> D[remoteSocketToWS]
    B -->|throw| E{fallback target?}
    E -->|yes| F[connectWithRetry fallback, closeOnExit=true]
    F --> D
    E -->|no| G[safeCloseWebSocket]
    D -->|data| H[send header+chunk to client]
    D -->|closed with 0 bytes & retry| E
    D -->|pipe error| I[release writer + close WS]
```

- Direct connection is attempted to the **destination carried inside the VLESS header**.
- The proxy target from the URL path (or default) is used **only as a fallback** — either when
  the direct connect throws, or when the direct socket closes without delivering any data
  (common when the target blocks the Cloudflare egress IP).
- `resetRemoteState()` guarantees no leaked writer locks between retry attempts.

### DNS-over-UDP Flow

1. VLESS header with `cmd = 2` and `portRemote = 53` sets `isDNS = true`.
2. Every subsequent WebSocket chunk is sent through `handleUDPOutbound`:
   connect a TCP socket to `8.8.8.8:53`, write the chunk, pipe the response back to the
   WebSocket (prepending the VLESS header on the first response only).
3. Non-53 UDP is rejected with `UDP only support for DNS port 53`.

### Proxy Scanning Pipeline

```mermaid
flowchart LR
    R[rawProxyList.txt] --> D[Dedupe by ip:port]
    D --> Q[Concurrency queue limit 99]
    Q --> P[checkProxy via TLS]
    P -->|passes| A[active list + kvPair]
    P -->|fails| X[drop]
    A --> O1[proxyList.txt]
    A --> O2[kvProxyList.json]
    D --> O3[rawProxyList.txt rewritten sorted]
```

### CI/CD Pipelines

| Workflow | Trigger | Action |
| --- | --- | --- |
| `cf.yml` | Manual (`workflow_dispatch`: env `dev`/`prod`/`one`, ref) | Checkout ref → `npm i` → `cloudflare/wrangler-action` deploy with `CF_API_TOKEN` + `CF_ACCOUNT_ID` |
| `scan.yaml` | Daily cron `0 0 * * *` + manual | `bun install` → run `helper/proxyip.ts` → commit updated proxy data |
| `obfuscate.yaml` | Push touching `_worker.js` + manual | `javascript-obfuscator` with control-flow flattening, dead-code injection, RC4 string array, hex identifiers → `worker.js` → commit |

Both auto-commit workflows use `secrets.GIT_TOKEN || github.token` with `contents: write`
and a `concurrency` group on the scanner to avoid overlapping runs.

---

## Configuration

### Worker environment (`env`)

| Variable | Purpose | Default |
| --- | --- | --- |
| `REVERSE_PROXY_TARGET` | Origin (`host` or `host:port`) for non-WebSocket requests | `example.com` |

### Constants in `_worker.js`

| Constant | Value | Meaning |
| --- | --- | --- |
| `DEFAULT_PROXY_TARGET` | `38.60.193.247:13300` | Fallback proxy for `/` and `/default` |
| `DNS_SERVER_ADDRESS` / `DNS_SERVER_PORT` | `8.8.8.8` / `53` | Resolver used for UDP DNS tunnels |
| `WS_READY_STATE_OPEN` / `CLOSING` | `1` / `2` | WebSocket ready-state guards |
| `CORS_HEADER_OPTIONS` | `*`, `GET,HEAD,POST,OPTIONS`, `86400` | CORS policy on HTTP + error responses |

### `wrangler.toml`

- `name = "custom"`, `main = "_worker.js"`, `compatibility_date = "2023-08-23"`.
- Observability metadata and logs are explicitly **disabled**.

---

## Data Files

| File | Shape | Consumer |
| --- | --- | --- |
| `rawProxyList.txt` | `address,port,country,org` per line | Input to `helper/proxyip.ts` |
| `proxyList.txt` | `address,port,country,asOrganization` per line | Curated active proxy list |
| `kvProxyList.json` | `{ "CC": ["ip:port", ...] }`, max 10 per country | Edge/config lookup of fallbacks |

Formatting conventions: comma-separated, no header row, sorted by 3rd column (country code).

---

## Design Best Practices & Patterns

This repository is a compact example of several solid edge-networking patterns worth keeping
when extending it:

1. **Edge-first, stateless compute** — the Worker holds no durable state; all per-session state
   lives in closures scoped to one request. This is ideal for Cloudflare Workers' isolate model.
2. **Single entry point with explicit error boundary** — one `fetch` handler, one `try/catch`
   returning consistent CORS-enabled errors.
3. **Layered responsibilities** — routing (`fetch` / `resolveProxyTarget`), session management
   (`websocketHandler`), transport (`handleTCPOutBound` / `handleUDPOutbound`), and parsing
   (`protocolSniffer` / `parseVlessHeader`) are cleanly separated.
4. **Per-connection isolation** — the `remoteSocketWrapper` object is created per WebSocket, so
   one connection's writer/queue cannot bleed into another.
5. **Pipelining/early-data correctness** — bytes that arrive before the remote socket is ready
   are queued (`pendingChunks`) and flushed in order after connect; the first VLESS payload is
   written immediately. This avoids the classic race where early client data is dropped.
6. **Graceful fallback with liveness signal** — fallback triggers both on connection error and
   on "closed with zero bytes", a pragmatic signal that the egress path was blocked.
7. **Lock hygiene** — `releaseSocketWriter()` wraps `releaseLock()` in `try/catch` and nulls
   the writer; state reset runs on every close/abort path to prevent dangling locks.
8. **Resource timeouts** — the scanner enforces a 5-second socket timeout and explicit
   `clearTimeout` on completion, with bounded concurrency (`CONCURRENCY = 99`).
9. **Idempotent publishing** — the scanner deduplicates by `ip:port`, sorts deterministically,
   and writes stable formats, so daily CI commits are minimal and reviewable.
10. **Configuration over hard-coding** — origin target comes from `env`, deploy environment is a
    workflow input, and secrets live in GitHub Actions secrets rather than source.
11. **Defence in depth for distribution** — the obfuscation workflow provides a hardened build
    artifact (`worker.js`) separate from source, with a pinned set of transforms.
12. **Operational hygiene** — logs/observability can be toggled in `wrangler.toml`; CI jobs have
    explicit `permissions`, timeouts, and a concurrency group to avoid races.
13. **Minimal dependencies at the edge** — the Worker depends only on the built-in
    `cloudflare:sockets` module; no runtime npm dependencies are bundled.

---

## Hardening Recommendations

Observations from the current implementation that are worth addressing for production use:

- **VLESS authentication is not enforced.** `parseVlessHeader` skips bytes `1..16` (the UUID
  field) and `protocolSniffer` accepts any frame with bytes in that range. Add UUID validation
  against a secret before opening outbound sockets.
- **Protocol sniffing is permissive.** Any non-empty buffer at offset `1..16` is labelled VLESS;
  a stricter version/command check would reject garbage earlier.
- **Reverse proxy is open by default.** `REVERSE_PROXY_TARGET` defaults to `example.com`; bind
  the origin explicitly in `wrangler.toml` or handle a missing env var as an error.
- **Open CORS (`*`) on all responses** — acceptable for a public proxy, but tighten if the
  reverse-proxy origin is private.
- **DNS-over-UDP is hard-coded to a public resolver**; consider making it configurable and
  noting the privacy implications.
- **UDP support is limited to DNS** (`port 53`); document this clearly for clients.
- **`_worker.js` is a checked-in bundle.** Keep the original source under version control (or a
  build step) so the bundle can be regenerated reproducibly alongside the obfuscated output.

---

## Local Development

Requirements: [Bun](https://bun.sh/) and [Wrangler](https://developers.cloudflare.com/workers/wrangler/).

```bash
# Install tooling
bun install

# Type-check (no emit)
bunx tsc --noEmit

# Run the proxy scanner against the current rawProxyList.txt
bun run ./helper/proxyip.ts

# Optional: obfuscate the worker locally
bunx javascript-obfuscator _worker.js --output worker.js --compact true
```

Deployment is performed through the **⛅ CF Worker** GitHub Actions workflow
(`workflow_dispatch` with an environment choice), or via `wrangler deploy` with the
appropriate Cloudflare credentials.
