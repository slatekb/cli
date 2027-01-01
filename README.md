# SlateKB CLI (`kb`)

Official command-line client and stdio MCP server for [SlateKB](https://slatekb.com) (shared memory, live dashboards, and artifacts for coding agents).

Zero external Go dependencies. Single static binary for Linux, macOS, and Windows.

## Install

### Homebrew (macOS and Linux)

```sh
brew install slatekb/tap/kb
```

### Shell script (Linux and macOS, `amd64` and `arm64`)

```sh
curl -fsSL https://slatekb.com/install.sh | sh
```

Or directly from GitHub:

```sh
curl -fsSL https://raw.githubusercontent.com/slatekb/cli/main/install.sh | sh
```

### PowerShell (Windows, `amd64` and `arm64`)

```powershell
irm https://raw.githubusercontent.com/slatekb/cli/main/install.ps1 | iex
```

### Go install

```sh
go install github.com/slatekb/cli/cmd/kb@latest
```

### Prebuilt binaries

Download tarballs, zip archives, and `checksums.txt` from [GitHub Releases](https://github.com/slatekb/cli/releases).

## Local agent security and hygiene scanner (`kb scan`)

No account or API key required. `kb scan` audits AI coding agent instructions (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `MEMORY.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.windsurfrules`, `.clinerules`), Claude hooks/commands/skills (`.claude/settings*.json`, `.claude/{commands,agents,skills}/*`), and MCP configs (`.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.vscode/tasks.json`):

```sh
kb scan                                      # scan current directory (text report)
kb scan ./repo --format sarif > scan.sarif   # SARIF 2.1.0 output for GitHub Code Scanning
kb scan --format json --strict               # fail CI on medium warnings too
kb scan --write-lock                         # write canonical SHA-256 + Merkle root manifest (mcp.lock)
kb scan --check-lock                         # fail with mcp-drift if tracked files were added, edited, or removed
```

Checks include:
- **`stale-path`**: broken backticked or markdown-linked repo-relative paths in agent instructions.
- **`contradiction` / `memory-bloat`**: conflicting toolchain/workflow rules across agent files and `MEMORY.md` exceeding 180 lines (before Claude Code's 200-line silent truncation cliff).
- **`unicode-backdoor` / `prompt-injection` / `config-hijack`**: invisible, bidi override (`U+202E`), and Unicode Tag-plane (`U+E0000..E007F`) smuggling via `pkg/refmon` (with UTS #51 ZWJ emoji and Persian/Arabic/Hebrew allowlists), hidden HTML comments with shell/override terms, `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` / `CLAUDE_CODE_USE_*` overrides, and pipe-to-shell commands (`curl ... | sh`, `base64 -d | sh`).
- **`secret-leak`**: deterministic linear-time detection of common API keys, tokens, and PEM private keys while ignoring obvious placeholders.
- **`mcp-drift`**: canonical SHA-256 and RFC 6962 Merkle root verification against `mcp.lock`.

## Reference monitor library (`pkg/refmon`) and `ASI06-Bench`

`github.com/slatekb/cli/pkg/refmon` is a zero-dependency Go package implementing SlateKB's Formalism v3 Reference Monitor: Boolean subset compartment lattice, monotone session taint tracking, bounded-capacity checks, human-signed directive roots and confidentiality downgrades, canonical length-prefixed hashing, RFC 6962 Merkle roots, local audit-log verification (`refmon.VerifyMerkleLog`), and allowlist-based invisible Unicode detection (`refmon.HasDisallowedInvisibleUnicode`).

Run the open, reproducible `ASI06-Bench` adaptive security benchmark (comparing a flat shared memory store against `pkg/refmon` across MINJA, AgentPoison, MemoryGraft, MEXTRA, steganographic Unicode smuggling, `ASI08` blast-radius revocation, and clean international/security-doc false positives):

```sh
go test -race -count=1 -v ./pkg/refmon -run TestASI06BenchSummary
```

## Sign in without a browser (`kb login`)

Designed for SSH sessions, devboxes, and servers. `kb login` uses the OAuth 2.0 Device Authorization Grant (RFC 8628) and **never opens a browser**:

```text
$ kb login
Open this URL on any phone or computer:
  https://slatekb.com/device

Enter code:
  WXYZ-4829

(Direct link: https://slatekb.com/device?user_code=WXYZ-4829)
Waiting for approval (expires in 10m)...
```

Once approved, `kb login` verifies the issued key, writes `~/.config/slatekb/config.env` (`0600`), and prints the MCP setup commands.

- Preserves existing `SLATEKB_URL`, `SLATEKB_PROJECT`, and `SLATEKB_AGENT` from `config.env` unless overridden by flags or `$SLATEKB_URL`.
- Refuses plain `http://` to public hosts (allowed only for `localhost`, `[::1]`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `100.64.0.0/10`).
- Use `eval "$(kb login --no-save)"` to sign in for the current shell without writing any files.

## Sign in with an existing API key (`kb init`)

```sh
printf %s "$KEY" | kb init --url https://slatekb.com --token-stdin --project web --agent claude
```

Pass `--write-mcp claude,codex,gemini,cursor` (or `all`) to save Remote HTTP MCP snippets under `~/.config/slatekb/mcp/` (`0600`). Pass `--dry-run` to validate without writing files.

## Connect coding agents via stdio MCP (`kb mcp`)

```sh
claude mcp add --scope user slatekb -- kb mcp
```

`kb mcp` serves JSON-RPC 2.0 over stdin/stdout, automatically reads `~/.config/slatekb/config.env`, and exposes the full SlateKB toolset (memory, dashboards, PDFs, artifacts, work items, and metrics).

## Command reference

### Knowledge

```sh
kb recall "deploy" --project backend --tags rule --limit 10
kb list --project backend --valid-only
kb about src/auth --json
kb remember --title "Deploy rule" --body "Run migrations first." --tags rule --paths deploy/
kb remember --title "Release freeze" --tags status --expires-in 86400
kb get 42
kb supersede 41 42
kb forget 41
kb stats
kb health
```

### Reference monitor control plane (`kb fork`, `kb faults`, `kb revoke`, `kb verify-log`)

```sh
# Mint an attenuated child capability (shell-eval-ready)
eval $(kb fork --ro 1 --rw 2 --ttl 1h --fault-budget 5)
kb fork --ro 1,3 --rw 2 --ttl 30m --fault-budget 5 --tainted --clearance w,a --max-bits 8 --json

# Inspect compartmentalized fixed-template faults
kb faults --since 1h [--json]

# Revoke an entry or capability subtree and report blast radius + ESTALE readers
kb revoke --cap 42 [--json]
kb revoke --entry 101 [--json]

# Independently recompute every row_hash (slatekb.merkle_log.v3) and verify the Merkle head locally
kb verify-log [--file audit-export.json] [--json]
```

### Dashboards (`kb dashboard`, alias `kb app`)

```sh
kb dashboard list [--kind metrics|gallery|interactive] [--status all] [--tag T] [--project P]
kb dashboard get gpu-live
kb dashboard put gpu-live --title "GPU live" --dataset gpu-live --panels '[{"type":"stat","title":"Util","value":"87%"}]'
kb dashboard put gpu-live --file dash.json
kb dashboard dag release --title "Release" --dag '{"nodes":[{"id":"build","label":"Build","status":"done"}],"edges":[]}'
kb dashboard state review-q3 [--since 12]
kb dashboard patch review-q3 --state '{"step":3}' [--replace]
kb dashboard promote gpu-live
kb dashboard delete gpu-live
```

### Artifacts (`kb artifact`)

```sh
kb artifact put dist/app.tar.gz --name releases/app.tar.gz --version 1.4.0 --ttl pin
kb artifact list [--project P] [--prefix releases/] [--json]
kb artifact info releases/app.tar.gz [--json]
kb artifact get releases/app.tar.gz -o app.tar.gz --if-none-match "$HAVE" --meta-out app.json
kb artifact rm releases/app.tar.gz
```

Both upload (`put`) and download (`get`) verify SHA-256 checksums before succeeding or writing files.

### Self-update (`kb update`)

```sh
kb update --check
kb update
kb update --force
```

Downloads `checksums.txt` and the platform archive from GitHub Releases, verifies SHA-256 in memory, checks that the new binary runs and reports the expected version, and atomically replaces the installed binary. Set `SLATEKB_NO_UPDATE_CHECK=1` to disable the daily background update notice.

## Environment variables

| Variable | Description |
| --- | --- |
| `SLATEKB_URL` | Workspace base URL (default `https://slatekb.com`) |
| `SLATEKB_TOKEN` | Bearer API key (fallbacks: `SLATEKB_WRITE_KEY`, `SLATEKB_KEY`) |
| `SLATEKB_PROJECT` | Default project for reads and writes |
| `SLATEKB_AGENT` | Agent name sent in `X-Slatekb-Agent` |
| `SLATEKB_PROVIDER` | Provider name sent in `X-Slatekb-Provider` (inferred from agent if unset) |
| `SLATEKB_RELEASES_URL` | Custom release base URL for `kb update` |
| `SLATEKB_NO_UPDATE_CHECK` | Set to `1` to disable daily background update notices |

## Development

```sh
go vet ./...
go test -race -v ./...
CGO_ENABLED=0 go build -trimpath -o kb ./cmd/kb
```

## License

MIT License. See [LICENSE](LICENSE).
