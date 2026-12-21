# agent-guard-suite

English | [简体中文](README.zh-CN.md)

**What did you actually install? One command inventories your skills, MCP
servers, GGUF models, and local AI services — and scans the lot.**

![agent-guard-suite — terminal](assets/demo.svg)

```bash
PYTHONPATH=src python -m agent_guard            # known locations on this machine
PYTHONPATH=src python -m agent_guard ~/some-folder --lang zh
PYTHONPATH=src python -m agent_guard --json     # for agents / CI
# Windows: py -m agent_guard   macOS/Linux: python3 -m agent_guard
```

Zero dependencies, Python 3.10+, Windows / macOS / Linux. Read-only and
static: nothing is executed, fetched, or changed. Secrets are never
printed — env key names only.

## What you get

- **Skills** found in the usual spots (`~/.claude/skills`, `~/.codex/skills`,
  `~/.cursor/skills`, `~/.agents/skills`): name, file/script/binary counts,
  `.env` shipped or not, plus the install-guard scan (pipe-to-shell, hidden
  instructions, auto-approve phrasing, credential paths, bundled binaries,
  invisible unicode…).
- **MCP configs** (Claude Desktop, Cursor, VS Code, Windsurf, `~/.mcp.json`,
  OS-correct paths on all three systems): every server listed with inferred
  permissions — shell / network / filesystem / secrets — then scanned for
  shell wrappers, remote servers, plaintext secrets, `npx -y` remote runs.
- **GGUF models** (Ollama / LM Studio / Hugging Face caches): gguf-guard
  header scan — chat-template injection and payload bytes after the last
  tensor. Weights are never loaded.
- **Local AI services** (local-ai-audit): Ollama, ComfyUI, llama.cpp and
  friends listening beyond localhost get flagged, severity by what
  exposure buys an attacker. `/proc` on Linux, read-only `netstat`/`ss`
  on macOS and Windows.

One verdict for the machine: `CLEAN/OK` 0 · `SUSPICIOUS/WARNING` 1 ·
`MALICIOUS/EXPOSED` 2 · `INCOMPLETE` 3 · usage 64. The worst finding wins;
a malicious skill never hides behind an incomplete check. Found nothing at
all? That reports `INCOMPLETE`, not clean — it means it looked nowhere.

Extra folders: pass paths. `--no-discover` scans only those.
`--no-services` skips the port check. `--home` inventories another home.

## Honest limits

Static scan only. **Clean is not proof of safety.** Security docs that
*describe* attacks flag too — this very suite scans MALICIOUS
for exactly that reason (its docs and test fixtures describe attacks); read the evidence lines, context decides. Known
locations are not exhaustive; anything installed elsewhere needs a path
argument. Permission labels are inferred from config, not observed at
runtime. 6 suite tests plus the three engines' own suites (install-guard,
gguf-guard, local-ai-audit), all passing on the build machine; Windows and
macOS paths are unit-tested with fake homes, not yet run on real hardware
of those systems — first reports welcome.

By PixelDonkeyStudio. Measured, not estimated. MIT licensed.
