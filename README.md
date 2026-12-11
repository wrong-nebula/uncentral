# Uncentral

Setup-free, anonymous-first peer-to-peer seeding and fetching for open-weight AI models and verified pure-data datasets.

Uncentral detects models and datasets already cached by Hugging Face Hub, Ollama, LM Studio, and MLX, verifies official SHA-256 and BEP-52 Merkle digests, enforces a 5-layer pure-data anti-malware guard on datasets, auto-seeds clearly permissive SPDX licenses (keeping restricted models manual-only), publishes and discovers listings over **Nostr (NIP-94)**, and transfers weights over **Pirate Face-compatible hybrid BitTorrent v2/v1** swarms (Mainline DHT, NAT-PMP/UPnP, PEX, `ut_metadata`, LAN LSD, and **Hugging Face BEP-19 web seeds** with automatic HF-offline P2P fallback).

![Uncentral live transfers and seeding overview](docs/screenshots/transfers-dark.png)

## Install

Download packaged apps from [GitHub Releases](https://github.com/wrong-nebula/uncentral/releases/latest):

| Platform | Package | Notes |
|---|---|---|
| **macOS** (Apple Silicon & Intel) | `Uncentral-*-macos-{arm64,x86_64}.dmg` | Native menu bar app + built-in desktop UI (`WKWebView`) + `uncentral-ctl` |
| **Windows** (x64) | `Uncentral-*-windows-x64.msi` · `*-portable.zip` | Native system tray app + built-in desktop UI (`WebView2`) + CLI |
| **Linux Desktop** (x86_64) | `Uncentral-*-linux-x86_64.AppImage` · `uncentral_*_amd64.deb` | System tray app + built-in desktop UI (`WebKitGTK`), `.desktop`, and systemd unit |
| **Linux Headless Server** (x86_64 & arm64) | `uncentral-headless-*-linux-{x86_64,arm64}.tar.gz` | `uncentral-ctl`, `uncentral-seeder`, native `uncentral-tui` (zero Node.js/GUI deps), systemd unit |

One-line SHA-256-verified headless Linux installer (`--systemd` also enables the user service):

```bash
curl -fsSL https://raw.githubusercontent.com/wrong-nebula/uncentral/main/scripts/install.sh | bash
```

## Interface

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/catalog-dark.png" alt="Decentralized Nostr NIP-94 model catalog" />
      <p align="center"><sub>Decentralized Nostr NIP-94 catalog &amp; SHA-256 verification</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/node-controls-light.png" alt="Adaptive node controls and Stealth mode (light theme)" />
      <p align="center"><sub>Adaptive controls, Stealth mode &amp; Emergency stop (light theme)</sub></p>
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <img src="docs/screenshots/agent-setup-dark.png" alt="Connect AI agents via MCP and CLI" />
      <p align="center"><sub>One-click AI agent setup (Pi, OMP, Hermes, OpenCode, OpenClaw, Grok Build, Codex, Claude Code, Cursor)</sub></p>
    </td>
  </tr>
</table>

## Quick Start (Headless Daemon, CLI & AI Agents)

Uncentral builds and runs completely headless with **zero GUI, WebKitGTK, X11/Wayland, Node.js, or D-Bus/keyring system dependencies**:

```bash
# Build headless daemon + CLI + isolated seeder worker (default workspace members)
cargo build --release

# Install binaries into ~/.local/bin (optional)
install -Dm755 target/release/uncentral-ctl target/release/uncentral-seeder ~/.local/bin/

# Run headless daemon in foreground (for systemd, Docker, tmux)
uncentral-ctl daemon --port 6881 --mirror-port 7869

# Or manage it detached in the background (optionally auto-rescuing verified OpenFace Tier-0 repos within a disk budget)
uncentral-ctl daemon start --port 6881 --mirror-port 7869 --rescue-budget-gb 50
uncentral-ctl daemon status
uncentral-ctl daemon logs --lines 50
uncentral-ctl daemon stop

# Live daemon inspection & controls (all support --json)
uncentral-ctl status                 # Live PID, uptime, seeder worker, peers, upload rate, points
uncentral-ctl watch                  # Launches native `uncentral-tui` if installed (or --plain ANSI loop)
uncentral-ctl openface --endangered  # Inspect pinned-Ed25519-verified OpenFace Tier-0 endangered repos
uncentral-ctl openface --rescue --max-gb 25 --dry-run  # Plan autonomous rescue of rare verified models
uncentral-ctl models                 # List detected & seeded models with peers, speeds, magnets
uncentral-ctl seed <model>           # Enable seeding for a model (ID, org/repo, or unique substring)
uncentral-ctl unseed <model>         # Disable seeding for a model
uncentral-ctl pause                  # Pause sharing live
uncentral-ctl resume                 # Resume sharing live
uncentral-ctl rescan                 # Trigger an immediate local cache rescan
uncentral-ctl config --strength helpful --stealth off   # Persists & applies live to running daemon
uncentral-ctl transfers              # Inspect active daemon downloads (or --queue org/repo)
uncentral-ctl panic --rotate-identity # Kill seeder immediately, wipe transient caches, rotate ID

# Scan & verify local models & pure-data datasets (read-only)
uncentral-ctl scan --verify --json

# Ensure a model or pure-data dataset exists in ~/.cache/huggingface/hub (auto P2P fallback if HF is down)
uncentral-ctl ensure Qwen/Qwen2.5-Coder-7B-Instruct --verify --json
uncentral-ctl ensure open/clean-corpus --dataset --verify --json

# Direct zero-HF P2P install from a BitTorrent magnet URI (BEP-5 DHT + LAN LSD + BEP-9 ut_metadata + BEP-52)
uncentral-ctl download-magnet "magnet:?xt=urn:btih:..." --repo-id org/model

# Self-contained IPFS (zero Kubo needed; auto uses 1 MiB chunks for >10 GiB weights, 256 KiB otherwise)
uncentral-ctl daemon start --ipfs --ipfs-p2p-port 4001 --ipfs-gateway-bind 127.0.0.1:8089
uncentral-ctl ipfs status
uncentral-ctl ipfs cid ./my-model
uncentral-ctl ipfs serve --bind 0.0.0.0:8089                    # Standalone zero-copy Trustless HTTP Gateway
uncentral-ctl ipfs download bafy... --repo-id org/model         # Verified IPIP-402 Trustless Gateway install
uncentral-ctl ipfs provider add pinata --endpoint https://api.pinata.cloud/psa --token "$TOKEN"
uncentral-ctl ipfs provider pin my-model --provider pinata

# Standalone local transparent HF_ENDPOINT mirror (zero code changes in transformers, vLLM, MLX, datasets)
uncentral-ctl mirror --port 7869
HF_ENDPOINT=http://127.0.0.1:7869 python -c "from transformers import AutoModel; ..."

# Publish a local model or pure-data dataset to BitTorrent + anonymous Nostr NIP-94 (no HF account needed)
uncentral-ctl publish ./my-dataset --repo-id org/my-dataset --dataset --broadcast

# Optional verifiable Ed25519 + Nostr NIP-78 leaderboard (anonymous by default, optional GitHub Device Flow)
uncentral-ctl leaderboard
uncentral-ctl leaderboard --publish --link-github --client-id <github_oauth_client_id>

# Verify 2-of-3 Ed25519 signed release updates (GitHub Releases or IPFS/IPNS mirror)
uncentral-ctl check-update --pubkey <key1_hex> --pubkey <key2_hex>

# Wire SKILL.md + MCP (`uncentral-ctl mcp`) into Pi, OMP, Hermes, OpenCode, OpenClaw, Grok Build, Codex, Claude Code, Cursor
uncentral-ctl agent install
```

### Linux `systemd` User Service (Headless Server)

```bash
install -Dm755 target/release/uncentral-ctl target/release/uncentral-seeder ~/.local/bin/
install -Dm644 packaging/linux/uncentral.service ~/.config/systemd/user/uncentral.service
systemctl --user daemon-reload
systemctl --user enable --now uncentral.service
```

State paths can also be relocated for containers or multi-instance setups via `UNCENTRAL_HOME` (or `UNCENTRAL_DATA_DIR`, `UNCENTRAL_CACHE_DIR`, `UNCENTRAL_RUNTIME_DIR`).

## Build & Package From Source

```bash
# Headless CLI + daemon + seeder only (no Node/GTK/WebKit/D-Bus needed)
cargo build --release

# Headless build with opt-in embedded pure-Rust libp2p IPFS Bitswap + Amino DHT node
cargo build --release -p uncentral-cli
cargo build --release -p uncentral-seeder --features ipfs-p2p

# Optional interactive TUI powered by tui-sdk.dev (compiles to a ~2 MB native binary with scriptc)
(cd tui && npm ci && npm run dev -- --demo)
# Or compile native binary and install beside uncentral-ctl:
(cd tui && npx scriptc build src/main.ts -o dist/uncentral-tui)

# Optional desktop GUI + embedded Svelte UI (requires Node.js + platform WebView/GTK/keyring dev libs)
(cd web && npm ci && npm run build)
cargo build --workspace --release

# macOS Menu Bar + Desktop app (.app + drag-to-Applications .dmg)
packaging/macos/build-dmg.sh 0.1.0 target/release

# Linux (.deb + .AppImage + .tar.gz)
packaging/linux/build-deb.sh 0.1.0 target/release
packaging/linux/build-appimage.sh 0.1.0 target/release

# Windows (.msi + portable .zip, in PowerShell)
.\packaging\windows\package.ps1 -Version 0.1.0 -BinDir target\release

# Static IPFS / IPNS web catalog (supports --ipns-key and --car export)
scripts/publish-ipfs.sh
```

## Contributing & Security

- **How to contribute:** see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Reporting vulnerabilities:** see [SECURITY.md](SECURITY.md).
- **License:** dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
