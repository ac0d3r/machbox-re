# machbox-re

A [machbox](https://github.com/ac0d3r/machbox) plugin for reverse engineering binaries (Mach-O, ELF, PE...) with an AI agent (Claude Code, radare2 MCP).

## Install

```bash
machbox plugin install https://github.com/ac0d3r/machbox-re
```

## Use

```bash
export LLM_API_KEY=sk-...                # your DeepSeek key; stays on the host
machbox run re re-chat ./sample
machbox run re re-chat ./Some.app --arch x86_64 --model deepseek-flash
machbox run re app-hunt ./Some.app --goal "Can an unprivileged process drive its helper?"   # macOS apps
machbox run re app-hunt ./Some.app --goal "Dig deeper along the last run's leads" --prior ./jobs/<id>/report.md
```

`app-hunt` also takes `--goal` (required; its answer goes to `report.md`) and an optional `--prior`: an earlier run's `report.md`, which the agent is told to read first, confirm or correct, and build on — each run is a fresh VM, so pass it to carry findings across runs.

| Input | |
|-------|-|
| `sample` | a binary (Mach-O, ELF, PE...), or a `.app` bundle (its main executable) |
| `arch` | slice of a universal Mach-O; `auto`: arm64, else arm64e, else the first |
| `model` | the agent's model; empty: its default |

The VM has no internet, only machbox's proxy `machbox.internal`, which adds the key and forwards to DeepSeek's Anthropic-compatible API. For another provider, change the proxy's `upstream` in the installed `plugin.yml` and put its key in `LLM_API_KEY`; for Anthropic's API: `upstream: https://api.anthropic.com`, `auth: { type: anthropic, env: LLM_API_KEY }`.

To watch app-hunt's agent work, run `machbox run --show-output re app-hunt ...`: what it says, its tool calls and their errors, which `logs/goal.log` in the job directory keeps either way.

The job directory keeps `session.jsonl` (the conversation) and, for app-hunt, `report.md` (its answer); the VM is discarded. The agent's rules are `RE_PROMPT` in `plugin.yml`.

## Baseline

The plugin installs nothing. Install, as the auto-login user, during `machbox vm setup`:

| | Install |
|-|---------|
| Claude Code | [claude.ai/install.sh](https://docs.anthropic.com/claude-code), or Homebrew |
| radare2 (optional, MCP `r2`) | `brew install radare2`, then `r2pm -Uci r2mcp` |
| r2frida (optional, `app-hunt` runs the app) | `r2pm -ci r2frida` |

The baseline also needs the Command Line Tools (`clt`).

For r2frida to attach without a prompt, as an admin:

```bash
sudo DevToolsSecurity -enable
sudo dseditgroup -o edit -a "$(whoami)" -t user _developer
sudo security authorizationdb write system.privilege.taskport allow
```

r2frida injects only into arm64 programs, not arm64e (Apple's) or x86_64 under Rosetta; with SIP on, not into those with the hardened runtime either (`csrutil disable` in recovery mode).

## Develop

`tools/retool` runs every step; Python 3.9, standard library only (the Command Line Tools' `/usr/bin/python3`). `prep` writes the session files and `target.json`, `chat` and `goal` start the agent from it. `target.py` picks and slices the target, `recon.py` is `retool recon`, `claude.py` sets up and starts Claude Code, and each MCP server has a module, like `radare2.py`, listed in `SERVERS`.

```bash
make test     # tests
make lint     # ruff, and plugin.yml against machbox's schema (needs uv)
make dist     # release tarball
machbox run ../machbox-re re-chat ./sample   # from a checkout
```
