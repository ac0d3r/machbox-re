# machbox-re

A [machbox](https://github.com/ac0d3r/machbox) plugin for reverse engineering binaries (Mach-O, ELF, PE...) with an AI agent: Claude Code with radare2's MCP server.

| Workflow | Guest | |
|----------|-------|-|
| `re-chat` | Linux | chat with the agent about a binary; static analysis only |
| `app-hunt` | macOS | the agent works alone on a macOS app until `report.md` is written, and may run the app |

## Use

```bash
curl -fL https://github.com/ac0d3r/machbox-re/releases/latest/download/machbox-re.tar.gz | tar xz
export LLM_API_KEY=sk-...                # your DeepSeek key; stays on the host

machbox run ./machbox-re re-chat ./sample
machbox run ./machbox-re re-chat ./Some.app --arch x86_64 --model deepseek-flash
machbox run --show-output ./machbox-re app-hunt ./Some.app --goal "Can an unprivileged process drive its helper?"
machbox run ./machbox-re app-hunt ./Some.app --goal "Dig deeper" --prior ./jobs/<id>/report.md
```

| Input | |
|-------|-|
| `sample` | a binary, or a `.app` bundle (its main executable) |
| `arch` | slice of a universal Mach-O; `auto`: arm64, else arm64e, else the first |
| `model` | the agent's model; empty: its default |
| `goal` | `app-hunt`: what to find out |
| `prior` | `app-hunt`, optional: an earlier run's `report.md` to build on |

The job directory keeps `session.jsonl` (the conversation) and `app-hunt`'s `report.md`; the VM is discarded.

The VM reaches only DeepSeek's Anthropic-compatible API, through machbox's proxy. For another provider, change `upstream` in `plugin.yml`; for Anthropic: `upstream: https://api.anthropic.com`, `auth: { type: anthropic, env: LLM_API_KEY }`.

## Baseline

Install the tools during `machbox vm setup`. radare2 is optional, but the agent has no disassembler without it.

### Linux (`re-chat`)

In an [Ubuntu baseline](https://github.com/ac0d3r/machbox/blob/main/docs/environment-setup.md#linux). Ubuntu's own radare2 is too old for r2mcp:

```bash
curl -fsSL https://claude.ai/install.sh | bash

V=$(curl -fsSLo /dev/null -w '%{url_effective}' https://github.com/radareorg/radare2/releases/latest); V=${V##*/}; cd /tmp
for p in radare2 radare2-dev; do curl -fLO https://github.com/radareorg/radare2/releases/download/$V/${p}_${V}_arm64.deb; done
sudo apt update && sudo apt install -y ./radare2*_${V}_arm64.deb build-essential pkg-config git
r2pm -Uci r2mcp
ls "$(r2pm -H R2PM_BINDIR)/r2mcp"    # r2pm does not report a failed build
```

### macOS (`app-hunt`)

With the Command Line Tools (`clt`), as the auto-login user:

```bash
curl -fsSL https://claude.ai/install.sh | bash
brew install radare2 && r2pm -Uci r2mcp
r2pm -ci r2frida                     # optional: to instrument the running app
```

For r2frida to attach without a prompt, as an admin:

```bash
sudo DevToolsSecurity -enable
sudo dseditgroup -o edit -a "$(whoami)" -t user _developer
sudo security authorizationdb write system.privilege.taskport allow
```

It injects only into arm64 programs, not arm64e or x86_64; with SIP on, not into those with the hardened runtime either.

## Develop

`tools/retool` runs every step: Python 3.9, standard library only. The agent's rules are `RE_PROMPT` in `plugin.yml`; an MCP server is a module like `radare2.py`, listed in `SERVERS`.

```bash
make check                                   # tests, ruff, plugin.yml's schema (needs uv)
make dist                                    # release tarball
machbox run ../machbox-re re-chat ./sample   # from a checkout
```
