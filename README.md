# machbox-re

A [machbox](https://github.com/ac0d3r/machbox) plugin (v0.4.0 or later) for reverse engineering with an AI agent: Claude Code with radare2's MCP server.

| Workflow | Guest | |
|----------|-------|-|
| `re-chat` | Linux | chat about a binary for any system (Mach-O, ELF, PE...), mostly by static analysis |
| `re-chat-macos` | macOS | chat about a macOS app, which the agent can run and watch with lldb or Frida |
| `app-hunt` | macOS | the agent works alone on a macOS app towards a goal, and writes `report.md` |

## Use

```bash
curl -fL https://github.com/ac0d3r/machbox-re/releases/latest/download/machbox-re.tar.gz | tar xz
export LLM_API_KEY=sk-...                # your DeepSeek key; stays on the host

machbox run ./machbox-re re-chat ./sample
machbox run ./machbox-re re-chat-macos ./Some.app --arch x86_64 --model deepseek-flash
machbox run --show-output ./machbox-re app-hunt ./Some.app --goal "Can an unprivileged process drive its helper?"
```

`machbox run ./machbox-re <workflow> --help` lists the inputs. To build on an earlier `app-hunt`, pass its report with `--prior`.

The VM is discarded; the job directory's `outputs/` keeps `session.jsonl` (the conversation) and `report.md`.

The VM reaches only DeepSeek's Anthropic-compatible API, through machbox's proxy. For another provider, change `upstream` in `plugin.yml`; for Anthropic: `upstream: https://api.anthropic.com`, `auth: { type: anthropic, env: LLM_API_KEY }`.

## Baseline

Install the tools during `machbox vm setup`, as the user who logs in. Claude Code needs no login or configuration.

### Linux

In an [Ubuntu baseline](https://github.com/ac0d3r/machbox/blob/main/docs/environment-setup.md#linux), with radare2 from its releases, as Ubuntu's is too old for r2mcp:

```bash
curl -fsSL https://claude.ai/install.sh | bash

V=$(curl -fsSLo /dev/null -w '%{url_effective}' https://github.com/radareorg/radare2/releases/latest); V=${V##*/}; cd /tmp
for p in radare2 radare2-dev; do curl -fLO https://github.com/radareorg/radare2/releases/download/$V/${p}_${V}_arm64.deb; done
sudo apt update && sudo apt install -y ./radare2*_${V}_arm64.deb build-essential pkg-config git upx-ucl
r2pm -Uci r2mcp
ls "$(r2pm -H R2PM_BINDIR)/r2mcp"    # r2pm does not report a failed build
```

### macOS

With Homebrew and the Command Line Tools:

```bash
curl -fsSL https://claude.ai/install.sh | bash
brew install radare2 pipx && r2pm -Uci r2mcp
pipx install frida-tools

# let lldb and Frida attach without a prompt
sudo DevToolsSecurity -enable
sudo dseditgroup -o edit -a "$(whoami)" -t user _developer
sudo security authorizationdb write system.privilege.taskport allow
```

With SIP on, neither can attach to most programs with the hardened runtime.

## Develop

`tools/retool` runs every step: Python 3.9, standard library only. The agent's rules are `RE_PROMPT` in `plugin.yml`; an MCP server is a module like `radare2.py`, listed in `SERVERS`.

```bash
make check    # tests, ruff, plugin.yml's schema (needs uv)
make dist     # release tarball
```
