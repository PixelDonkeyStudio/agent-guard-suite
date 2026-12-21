---
name: agent-asset-inventory
description: Inventory and scan everything an agent can run on this machine — installed skills, MCP servers and their permissions, GGUF models, and local AI services listening beyond localhost. Use when the user asks what is installed, whether their agent setup is safe, or before granting an agent broader access. Windows, macOS, Linux.
license: MIT
---

# Agent asset inventory / Agent 资产清单

You cannot secure what you cannot list. Skills and MCP servers run with
the user's permissions; models carry templates; local services often have
no login. List first, then judge.

## Do this

1. Run: `PYTHONPATH=src python -m agent_guard --json`
   (Windows `py`, macOS/Linux `python3`. Extra folders as path arguments;
   `--no-services` if ports are out of scope.)
2. Report counts first: skills, MCP servers, models, flagged.
3. For each MCP server, state its permissions plainly: shell / network /
   filesystem / secrets. Whole-home filesystem or unexpected remote
   servers need the user's explicit OK.
4. For SUSPICIOUS or worse, read the evidence lines with the user.
   Security docs describing attacks will flag — context decides, do not
   auto-delete anything.
5. EXPOSED services: recommend binding 127.0.0.1. Never change config
   yourself without the user saying so.
6. Say the limits out loud: static and read-only, clean is not proof of
   safety, known locations are not exhaustive.

## Stop signs

- Pipe-to-shell, hidden instructions, auto-approve phrasing in a skill
- MCP shell wrapper, plaintext API keys, remote server nobody remembers
- GGUF trailing payload or template download commands
- ComfyUI/Jupyter/Ollama listening on 0.0.0.0
