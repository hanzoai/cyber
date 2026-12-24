# Hanzo Cyber

**Autonomous security operations runtime, MCP server, Rust scanner, and operator console.**  
Runs locally: `cyber serve` hosts the API and console on `127.0.0.1:8787`.
Source at **[factory.hanzo.ai/hanzoai/cyber](https://factory.hanzo.ai/hanzoai/cyber)** (canonical Factory; mirrored to **[github.com/hanzoai/cyber](https://github.com/hanzoai/cyber)**).

> `cyber.hanzo.ai` does **not** serve this runtime yet. `deploy/hanzo-up/` declares the
> intended home — an IngressRoute for that host onto `cyber-control:8787` using
> `ghcr.io/hanzoai/cyber:1.0.0-beta.4` from Factory `hanzoai/cyber` — but it has not
> been reconciled in the cluster yet. Until reconciled via GitOps, that hostname answers
> from elsewhere and `/v1/cyber/health` returns 404 there.

> Use Hanzo Cyber only against systems you own or are explicitly authorized to test.
> Every network probe and tool action is fail-closed on explicit Rules of Engagement scope.

## Architecture

| Component | Stack | Purpose |
| --- | --- | --- |
| Control plane & MCP (`cmd/cyber`, `pkg/control`) | Go (`zap-proto/zip`, `hanzoai/sqlite`, `hanzoai/gen`) | Unified `/v1/cyber/*` REST API, OpenAPI 3.1, `/mcp` stdio/HTTP MCP server, ZAP transport, Enso/Zen operator engine, Hanzo microVM `/v1/sandbox` integration |
| High-speed scanner (`rust/cyber-probe`) | Pure Rust (zero external dependencies) | Concurrent TCP port & banner scanner with fail-closed `--allow-hosts`, secret scanner with strict redaction, deterministic SHA-256 tree verifier |
| Standalone console (`web/`) | Pure TypeScript (`@hanzo/gui`, `@hanzo/ui`, esbuild) | Monochrome operator console for Overview, Mission graph, Findings + verbatim proof verification, Kai approvals + intercept rules, Traffic inspector, Enso/Zen chat, ATT&CK + CoA, Hardening, and System/Doctor |

## Quick start

### 1. Install verified release binaries (macOS / Linux, arm64 / amd64)

```sh
curl -fsSL https://raw.githubusercontent.com/hanzoai/cyber/main/install.sh | bash
```

The installer downloads `SHA256SUMS` first and verifies SHA-256 digests before installing `cyber` and `cyber-probe`.

### 2. Run the control plane & diagnostics

```sh
cyber doctor
cyber serve --addr 127.0.0.1:8787
cyber audit verify --data-dir ~/.hanzo/cyber --org local --engagement <engagement-id>
```

When `./web/dist` (or `HANZO_CYBER_WEB_DIR` / `--web-dir`) is present, `cyber serve` hosts the standalone `@hanzo/gui` monochrome operator console directly at `http://127.0.0.1:8787/`.

Key endpoints exposed by `cyber serve`:

- `GET /` — standalone `@hanzo/gui` operator console (Overview, Mission Graph, Findings, Kai Approvals, Traffic, Chat, ATT&CK, CoA, Hardening, System & Doctor)
- `GET /v1/cyber/health` — runtime liveness, Rust `cyber-probe`, Hanzo Router & microVM sandbox readiness
- `GET /v1/cyber/dashboard` — engagement counts, severity breakdown, verbatim proof rate
- `GET /v1/cyber/tasks/:id/graph` — autonomous reasoning DAG (`goal → intent → finding → kai gate`)
- `POST /v1/cyber/findings/:id/verify` — verbatim substring proof verification against captured HTTP traffic
- `POST /v1/cyber/approvals/:id/decide` — Kai risk-gated human approval decisions
- `POST /v1/cyber/runs` — Kai + Rules-governed execution (native Rust `cyber-probe`, native HTTP/TLS/DNS tools, local `hanzo-gen`, or Hanzo Cloud `/v1/sandbox` microVM)
- `GET /v1/cyber/llm`, `PUT /v1/cyber/llm`, `GET /v1/cyber/models` — runtime switching & live model discovery between **Local Private LLM** (Ollama, MLX, llama.cpp, LM Studio, DGX `hanzo-engine`, local router — zero egress & zero API key) and **Hanzo Cloud AI** (`https://api.hanzo.ai/v1` Enso/Zen models)
- `/v1/cyber/cases`, `/cases/:case/{entries,verify,export}` (`cyber case`) — an append-only, hash-chained case ledger with CSV and JSON export. Keep the head it prints somewhere else: only that shows a ledger cut short or rebuilt
- `GET /v1/cyber/audit` & `POST /v1/cyber/audit/verify` — credential-redacted, SHA-256 hash-chained audit trail & tamper verification
- `POST /v1/cyber/chat` — multi-turn agentic tool-calling (`runRound: true`) & grounded operator chat via Local Private LLM or Hanzo Cloud AI
- `GET /.well-known/openapi.json` — live OpenAPI 3.1 specification (38 typed operations)
- `POST /mcp` — native Model Context Protocol surface (38 typed tools)

### 2a. Defensive monitoring: where everything came from, and what is new

`cyber scan`, `cyber watch` and `cyber case` read hosts and a cluster and change nothing.
Both scripts are sent over stdin and never printed: a command line can hold a secret.

```json
// ~/.hanzo/cyber/scan.json
{
  "hosts": [
    {"name": "this-machine", "ssh": ""},
    {"name": "web-01",       "ssh": "ops@web-01"},
    {"name": "iis-01",       "ssh": "ops@iis-01", "windows": true}
  ],
  "cluster": "web-01",
  "declared": {"universe": "~/work/hanzoai/universe"},
  "approved": "~/.hanzo/cyber/approved.json",
  "ledger":   "~/.hanzo/cyber/ledger",
  "timeout_s": 600
}
```

A host with `"windows": true` is read with PowerShell instead of `sh`; everything else is
the same. Every file, process, service, scheduled task, autorun entry, listener and image
gets exactly one origin, with the evidence for it:

| Origin | What it rests on |
| --- | --- |
| `os` | the host's own package record, an Apple signature, or a Microsoft Authenticode signature |
| `declared` | a digest pinned in a declaration repository that a registry also serves |
| `vendor` | an approval a person signed, by exact SHA-256, Apple team, or Windows publisher |
| `unexplained` | everything else — nothing is given the benefit of the doubt, and percentages round down |

```sh
cyber scan                      # full inventory; what is new, unexplained, exposed, unhealthy
cyber watch                     # seconds, not minutes: a new key, admin, service, listener or tunnel
cyber items --origin unexplained
cyber approve --item <id>       # signed with your own key, onto the hash-chained ledger
```

On Windows a service is defined in the registry rather than in a file, so the service
binary is hashed and judged and the configuration around it is not. The collector says so
with a `gap` line rather than implying it was checked.

### 2b. Local private agentic mode vs. Hanzo Cloud AI

Hanzo Cyber runs **100% locally with zero cloud egress** or connects to **Hanzo Cloud AI (`api.hanzo.ai`)** — switchable at startup via environment variables or at runtime in the console under **System & doctor → AI model & provider** (`PUT /v1/cyber/llm`):

```sh
# Option A: Local private LLM (Ollama, MLX, llama.cpp, LM Studio, or LAN hanzo-engine — zero API key, zero internet)
HANZO_LLM_PROVIDER=local_private \
HANZO_LLM_URL=http://127.0.0.1:11434/v1 \
HANZO_CYBER_MODEL=qwen2.5-coder:14b \
cyber serve --addr 127.0.0.1:8787

# Option B: Hanzo Cloud AI (Enso & Zen models via api.hanzo.ai + optional /v1/sandbox microVMs)
HANZO_LLM_PROVIDER=hanzo_cloud \
HANZO_API_KEY=<your-hanzo-api-key> \
HANZO_CYBER_MODEL=enso-auto \
cyber serve --addr 127.0.0.1:8787
```

In **agentic round** mode (`runRound: true`), the active model invokes real native tools (`cyber_probe_ports`, `cyber_http_probe`, `cyber_tls_audit`, `cyber_dns_enum`, `cyber_probe_hash`, `record_and_verify_finding`, `cyber_http_exploit`). Every tool call passes through fail-closed Rules of Engagement scope checks and Kai risk gating (high-risk calls pause for operator approval), wraps untrusted target output in `<<<UNTRUSTED-...>>>` boundaries, persists real captured HTTP traffic, verifies findings verbatim, and appends to the SHA-256 hash-chained audit trail.

### 3. Connect an MCP client (stdio)

```json
{
  "mcpServers": {
    "hanzo-cyber": {
      "command": "cyber",
      "args": ["mcp"]
    }
  }
}
```

### 4. Run `cyber-probe` directly

Every `cyber-probe` command emits a deterministic JSON envelope on stdout:

```sh
# Fail-closed TCP port & banner scan (--allow-hosts is mandatory)
cyber-probe ports --target 127.0.0.1 --allow-hosts 127.0.0.0/8 --ports 22,80,443,8787

# Secret & credential scan (strictly redacted previews; raw secrets are never printed)
cyber-probe secrets --path .

# Deterministic SHA-256 directory tree verification
cyber-probe hash --path ./web/dist
```

### 5. Run with Docker (`ghcr.io/hanzoai/cyber`)

```sh
docker run --rm -p 8787:8787 \
  --read-only --cap-drop=ALL --security-opt no-new-privileges \
  -v hanzo-cyber-data:/workspace \
  ghcr.io/hanzoai/cyber:latest
```

The container runs as non-root UID/GID `65532` and bundles `cyber`, `cyber-probe`, and the precompressed `@hanzo/gui` web console at `/opt/hanzo/cyber/web/dist`.

## Safety & governance model

1. **Fail-closed scope enforcement** — Out-of-scope hosts, IPs, and CIDRs are refused before any socket is opened.
2. **Verbatim proof verification** — Findings can be cryptographically bound to captured HTTP exchanges; exact quotes are verified against response headers/body.
3. **Kai risk-gated approvals** — High-risk tool invocations require explicit operator approval (`approved`, `always_allow`, or `denied`) governed by Rules of Engagement intercept guardrails.
4. **Untrusted target data** — Banners, responses, and scanner artifacts are marked untrusted data and strictly redacted for secrets.
5. **Hanzo IAM & microVM isolation** — Production deployments at `https://cyber.hanzo.ai` authenticate via Hanzo IAM (`https://hanzo.ai`), route inference through Enso (`https://api.hanzo.ai`) to Zen models, and isolate active tooling in Hanzo `/v1/sandbox` microVMs.

## Development

```sh
make test              # Run Go vet/tests, Rust cargo test, and TS typecheck + unit tests
make build             # Build bin/cyber, bin/cyber-probe, and web/dist
make release-binaries  # Cross-compile Go binaries + Rust cyber-probe + SHA256SUMS
```

Or run each stack independently:

```sh
GOWORK=off go test ./...
cargo test --manifest-path rust/cyber-probe/Cargo.toml
pnpm --dir web run typecheck && pnpm --dir web run test && pnpm --dir web run build
uv sync --extra dev && uv run pytest
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
