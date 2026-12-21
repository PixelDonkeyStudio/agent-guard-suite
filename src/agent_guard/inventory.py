"""Agent asset inventory: what is installed, who can do what, is it clean?

Combines three PixelDonkeyStudio engines, vendored under ``_vendor``:
install-guard (skills / MCP configs), gguf-guard (GGUF header + trailing
bytes, via install-guard's parser), and local-ai-audit (listening local-AI
services). Read-only and static: nothing is executed, fetched, or changed.
Secrets are never printed -- env values stay out of the report, only key
names are listed. Pure stdlib; Windows, macOS, and Linux.
"""
from __future__ import annotations

import json
import os
import platform
import re
from dataclasses import dataclass, field
from pathlib import Path

from ._vendor.install_guard.scanner import scan_path
from ._vendor.local_ai_audit.audit import run_audit

MAX_GGUF = 200
MAX_WALK_DEPTH = 6
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
MCP_FILENAMES = {"mcp.json", ".mcp.json", "mcp_config.json",
                 "claude_desktop_config.json", "mcp-servers.json"}
SCRIPT_SUFFIXES = {".py", ".js", ".ts", ".sh", ".ps1", ".bat", ".cmd"}
BINARY_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".msi", ".scr", ".com"}
SECRET_KEY = re.compile(r"(?i)key|token|secret|password|passwd|credential|auth")
SHELL_CMDS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell",
              "powershell.exe", "pwsh", "pwsh.exe"}
REMOTE_RUNNERS = {"npx", "npx.cmd", "uvx", "bunx", "pnpm", "yarn"}
# Verdict unification across engines. MALICIOUS/EXPOSED never hides.
PRIORITY = {"MALICIOUS": 4, "EXPOSED": 4, "SUSPICIOUS": 3, "WARNING": 3,
            "INCOMPLETE": 2, "CLEAN": 1, "OK": 1}
EXIT = {"CLEAN": 0, "OK": 0, "SUSPICIOUS": 1, "WARNING": 1,
        "MALICIOUS": 2, "EXPOSED": 2, "INCOMPLETE": 3}


def system_name(system: str | None = None) -> str:
    s = (system or platform.system()).lower()
    if s.startswith("win"):
        return "windows"
    if s == "darwin":
        return "macos"
    return "linux"


def known_locations(home: Path, system: str | None = None,
                    environ: dict | None = None) -> dict:
    """Well-known install spots per OS. Not exhaustive -- say so in reports."""
    env = os.environ if environ is None else environ
    sysname = system_name(system)
    if sysname == "windows":
        appdata = Path(env.get("APPDATA") or home / "AppData" / "Roaming")
        local = Path(env.get("LOCALAPPDATA") or home / "AppData" / "Local")
        config_dirs = [appdata, local]
    elif sysname == "macos":
        config_dirs = [home / "Library" / "Application Support"]
    else:
        xdg = Path(env.get("XDG_CONFIG_HOME") or home / ".config")
        config_dirs = [xdg]

    skills_roots = [home / ".claude" / "skills", home / ".codex" / "skills",
                    home / ".cursor" / "skills", home / ".agents" / "skills",
                    home / ".config" / "agent" / "skills"]
    mcp_configs = [home / ".cursor" / "mcp.json",
                   home / ".codeium" / "windsurf" / "mcp_config.json",
                   home / ".claude.json", home / ".mcp.json"]
    for cfg in config_dirs:
        mcp_configs += [cfg / "Claude" / "claude_desktop_config.json",
                        cfg / "Code" / "User" / "mcp.json",
                        cfg / "Cursor" / "User" / "mcp.json"]
    model_roots = [home / ".ollama" / "models",
                   home / ".cache" / "lm-studio" / "models",
                   home / ".lmstudio" / "models",
                   home / ".cache" / "huggingface" / "hub"]
    if sysname == "macos":
        model_roots.append(home / "Library" / "Application Support"
                           / "LM Studio" / "models")
    return {"system": sysname, "skills_roots": skills_roots,
            "mcp_configs": mcp_configs, "model_roots": model_roots}


def _walk(root: Path, max_depth: int = MAX_WALK_DEPTH):
    """Yield files under root, depth-limited, skipping junk dirs/symlinks."""
    if root.is_file():
        yield root
        return
    if not root.is_dir():
        return
    stack = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            entries = sorted(cur.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.is_symlink():
                continue
            if e.is_dir():
                if e.name not in SKIP_DIRS and depth < max_depth:
                    stack.append((e, depth + 1))
            elif e.is_file():
                yield e


def discover(home: Path, system: str | None = None,
             extra_roots: list[Path] | None = None,
             environ: dict | None = None,
             discover_known: bool = True) -> dict:
    loc = known_locations(home, system, environ)
    skills: dict[str, Path] = {}
    mcp: dict[str, Path] = {}
    gguf: dict[str, Path] = {}

    def add_skill(p: Path):
        skills.setdefault(str(p.resolve()), p)

    def consider_file(f: Path):
        name = f.name.lower()
        if name == "skill.md":
            add_skill(f.parent)
        elif name in MCP_FILENAMES:
            mcp.setdefault(str(f.resolve()), f)
        elif f.suffix.lower() == ".gguf" and len(gguf) < MAX_GGUF:
            gguf.setdefault(str(f.resolve()), f)

    if discover_known:
        for root in loc["skills_roots"]:
            if (root / "SKILL.md").is_file():
                add_skill(root)
            if root.is_dir():
                for child in sorted(root.iterdir()):
                    if child.is_dir() and (child / "SKILL.md").is_file():
                        add_skill(child)
        for cfg in loc["mcp_configs"]:
            if cfg.is_file():
                mcp.setdefault(str(cfg.resolve()), cfg)
        for root in loc["model_roots"]:
            for f in _walk(root):
                if f.suffix.lower() == ".gguf":
                    consider_file(f)
    for root in extra_roots or []:
        if root.is_file():
            consider_file(root)
        elif (root / "SKILL.md").is_file():
            add_skill(root)
            for f in _walk(root):
                if f.suffix.lower() == ".gguf" or f.name.lower() in MCP_FILENAMES:
                    consider_file(f)
        else:
            for f in _walk(root):
                consider_file(f)
    return {"system": loc["system"],
            "skills": sorted(skills.values(), key=str),
            "mcp_configs": sorted(mcp.values(), key=str),
            "gguf": sorted(gguf.values(), key=str)}


def _strip_jsonc(text: str) -> str:
    text = re.sub(r"(?m)^\s*//.*$", "", text)
    text = re.sub(r",\s*([}\]])", r"\1", text)
    return text


def _redact_arg(arg: str) -> str:
    if SECRET_KEY.search(arg) and ("=" in arg or len(arg) >= 24):
        return arg.split("=", 1)[0] + "=<redacted>" if "=" in arg else "<redacted>"
    if re.fullmatch(r"[A-Za-z0-9_\-]{32,}", arg):
        return "<redacted>"
    return arg


def parse_mcp_servers(path: Path) -> list[dict]:
    """Inventory one MCP config: servers + inferred permissions, no secrets."""
    try:
        data = json.loads(_strip_jsonc(path.read_text(errors="replace")))
    except (OSError, ValueError):
        return []
    servers = {}
    if isinstance(data, dict):
        for key in ("mcpServers", "servers", "mcp_servers"):
            if isinstance(data.get(key), dict):
                servers = data[key]
                break
    out = []
    for name, cfg in sorted(servers.items()):
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", ""))
        cmd_base = Path(cmd.replace("\\", "/")).name.lower() if cmd else ""
        args = [str(a) for a in cfg.get("args", [])] \
            if isinstance(cfg.get("args"), list) else []
        url = cfg.get("url") or cfg.get("serverUrl") or ""
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        perms = []
        if cmd_base in SHELL_CMDS or any(a in ("-c", "/c", "-Command")
                                         for a in args):
            perms.append("shell")
        if url or cmd_base in REMOTE_RUNNERS:
            perms.append("network")
        fs_args = [a for a in args if a.startswith(("/", "~"))
                   or re.match(r"^[A-Za-z]:[\\/]", a)]
        if fs_args or "filesystem" in (name + cmd).lower():
            perms.append("filesystem")
        secret_keys = sorted(k for k in env if SECRET_KEY.search(k))
        if secret_keys:
            perms.append("secrets")
        out.append({
            "name": name,
            "transport": "remote" if url else "local",
            "command": cmd_base or None,
            "args": [_redact_arg(a) for a in args][:12],
            "url_host": re.sub(r"^https?://([^/]+).*$", r"\1", str(url))
                        if url else None,
            "env_keys": sorted(env.keys()),
            "secret_env_keys": secret_keys,
            "filesystem_args": fs_args[:6],
            "permissions": perms,
        })
    return out


def skill_summary(path: Path) -> dict:
    files = list(_walk(path))
    name = path.name
    skill_md = path / "SKILL.md"
    if skill_md.is_file():
        m = re.search(r"(?m)^name\s*:\s*(.+)$",
                      skill_md.read_text(errors="replace")[:4000])
        if m:
            name = m.group(1).strip().strip("\"'")
    return {"name": name, "path": str(path), "files": len(files),
            "scripts": sum(f.suffix.lower() in SCRIPT_SUFFIXES for f in files),
            "binaries": sum(f.suffix.lower() in BINARY_SUFFIXES for f in files),
            "has_env": any(f.name == ".env" for f in files)}


@dataclass
class SuiteResult:
    system: str
    verdict: str
    skills: list = field(default_factory=list)
    mcp_configs: list = field(default_factory=list)
    models: list = field(default_factory=list)
    services: dict | None = None
    counts: dict = field(default_factory=dict)

    def exit_code(self) -> int:
        return EXIT[self.verdict]

    def to_dict(self) -> dict:
        return {"system": self.system, "verdict": self.verdict,
                "counts": self.counts, "skills": self.skills,
                "mcp_configs": self.mcp_configs, "models": self.models,
                "services": self.services}


def _scan_entry(path: Path, extra: dict) -> dict:
    r = scan_path(path)
    d = r.to_dict()
    # Evidence can echo MCP args; redact secret-looking tokens defensively.
    for f in d["findings"]:
        if f.get("evidence"):
            f["evidence"] = re.sub(
                r"(?i)((?:key|token|secret|password)\S*\s*[=:]\s*)\S+",
                r"\1<redacted>", f["evidence"])
    return {**extra, "path": str(path), "verdict": d["verdict"],
            "score": d["score"], "findings": d["findings"]}


def run_inventory(home: Path | None = None, system: str | None = None,
                  extra_roots: list[Path] | None = None,
                  environ: dict | None = None,
                  discover_known: bool = True,
                  include_services: bool = True,
                  listeners=None, env: dict | None = None) -> SuiteResult:
    home = home or Path.home()
    found = discover(home, system, extra_roots, environ, discover_known)
    skills = [_scan_entry(p, skill_summary(p)) for p in found["skills"]]
    mcp = [_scan_entry(p, {"servers": parse_mcp_servers(p)})
           for p in found["mcp_configs"]]
    models = [_scan_entry(p, {"name": p.name,
                              "size_bytes": p.stat().st_size
                              if p.exists() else 0})
              for p in found["gguf"]]
    services = None
    verdicts = [e["verdict"] for e in skills + mcp + models]
    if include_services:
        audit = run_audit(check_env=True, check_sockets=listeners is None,
                          listeners=listeners, env=env)
        services = audit.to_dict()
        verdicts.append(audit.verdict)
    if not verdicts:
        verdict = "INCOMPLETE"
    else:
        verdict = max(verdicts, key=lambda v: PRIORITY[v])
        # Nothing found at all is not "clean", it is "did not look anywhere".
        if not (skills or mcp or models) and verdict in ("OK", "CLEAN"):
            verdict = "INCOMPLETE"
    counts = {"skills": len(skills),
              "mcp_configs": len(mcp),
              "mcp_servers": sum(len(e["servers"]) for e in mcp),
              "models": len(models),
              "flagged": sum(e["verdict"] not in ("CLEAN", "OK")
                             for e in skills + mcp + models)}
    return SuiteResult(system=found["system"], verdict=verdict, skills=skills,
                       mcp_configs=mcp, models=models, services=services,
                       counts=counts)
