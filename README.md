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
```

| Input | |
|-------|-|
| `sample` | a binary (Mach-O, ELF, PE...), or a `.app` bundle (its main executable) |
| `arch` | slice of a universal Mach-O; `auto`: arm64, else arm64e, else the first |
| `model` | the agent's model; empty: its default |

The VM has no internet: it reaches only machbox's proxy at `machbox.internal`, which adds the key. The proxy goes to DeepSeek's Anthropic-compatible API (`https://api.deepseek.com/anthropic`); for another provider, change the proxy's `upstream` in the installed `plugin.yml` and put that provider's key in `LLM_API_KEY`. For Anthropic's own API, which takes API keys in `x-api-key`, set `upstream: https://api.anthropic.com` and `auth: { type: anthropic, env: LLM_API_KEY }`.

When you exit, the agent summarizes its findings into `notes.md`. It and the conversation, `session.jsonl`, are kept in the job directory; the rest of the VM is discarded. The agent's rules are `RE_PROMPT` in `plugin.yml`.

## Baseline

The plugin installs nothing; it uses what it finds in the baseline. Install, as the user that logs in automatically, during `machbox vm setup`:

| | Install |
|-|---------|
| Claude Code | [claude.ai/install.sh](https://docs.anthropic.com/claude-code), or Homebrew |
| radare2 (optional, MCP `r2`) | `brew install radare2`, then `r2pm -Uci r2mcp` |

The baseline also needs the Command Line Tools (`clt`).

## Develop

`tools/retool` is Python 3.9, standard library only (the Command Line Tools' `/usr/bin/python3`); `tools/re-chat` is sh. `retool prep` writes the session's files, `target.json` among them; `tools/re-chat`, the session, starts the agent from it. Agents are in `tools/agents.py`; each MCP server has its own file, like `tools/radare2.py`, listed in `SERVERS` in `tools/retool`.

```bash
make test     # tests
make lint     # ruff, and plugin.yml against machbox's schema (needs uv)
make dist     # release tarball
machbox run ../machbox-re re-chat ./sample   # from a checkout
```
