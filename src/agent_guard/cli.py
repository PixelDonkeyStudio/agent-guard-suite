"""agent-guard CLI. Exit: clean 0, suspicious/warning 1, malicious/exposed 2,
incomplete 3, usage 64."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .inventory import run_inventory

ZH = {"CLEAN": "干净", "OK": "没事", "SUSPICIOUS": "可疑", "WARNING": "警告",
      "MALICIOUS": "恶意", "EXPOSED": "裸奔", "INCOMPLETE": "没查全"}
PERM_ZH = {"shell": "能跑命令", "network": "联网", "filesystem": "读文件",
           "secrets": "带密钥"}


def _print(result, lang: str) -> None:
    zh = lang == "zh"
    label = ZH[result.verdict] if zh else result.verdict
    print(f"agent-guard — {result.system}")
    print(f"  verdict: {result.verdict} ({label})  "
          + (f"skill {result.counts['skills']} · MCP 配置 "
             f"{result.counts['mcp_configs']}（服务器 "
             f"{result.counts['mcp_servers']}）· 模型 "
             f"{result.counts['models']} · 被标 {result.counts['flagged']}"
             if zh else
             f"skills {result.counts['skills']} · mcp configs "
             f"{result.counts['mcp_configs']} (servers "
             f"{result.counts['mcp_servers']}) · models "
             f"{result.counts['models']} · flagged {result.counts['flagged']}"))
    for e in result.skills:
        print(f"\n[skill] {e['name']}  {e['verdict']}  {e['path']}")
        print(f"  files {e['files']} scripts {e['scripts']} "
              f"binaries {e['binaries']}" + (" .env!" if e["has_env"] else ""))
        for f in e["findings"]:
            if f["severity"] != "info":
                print(f"  [{f['severity']}] {f['rule']}: {f['message']}")
    for e in result.mcp_configs:
        print(f"\n[mcp] {e['verdict']}  {e['path']}")
        for s in e["servers"]:
            perms = ", ".join(PERM_ZH.get(p, p) if zh else p
                              for p in s["permissions"]) or "-"
            print(f"  {s['name']}: {s['transport']} "
                  f"{s['command'] or s['url_host'] or ''}  [{perms}]"
                  + (f"  env: {', '.join(s['env_keys'])}"
                     if s["env_keys"] else ""))
        for f in e["findings"]:
            if f["severity"] != "info":
                print(f"  [{f['severity']}] {f['rule']}: {f['message']}")
    for e in result.models:
        print(f"\n[gguf] {e['name']}  {e['verdict']}  "
              f"{e['size_bytes'] / 1e9:.2f} GB  {e['path']}")
        for f in e["findings"]:
            if f["severity"] != "info":
                print(f"  [{f['severity']}] {f['rule']}: {f['message']}")
    if result.services is not None:
        s = result.services
        print(f"\n[services] {s['verdict']}  "
              + ("本地 AI 服务监听检查" if zh else "local AI listeners"))
        for lst in s["listeners"]:
            print(f"  {lst['address']}:{lst['port']}  {lst['service']}  "
                  f"[{lst['scope']}]")
        for f in s["findings"]:
            if f["severity"] != "info":
                print(f"  [{f['severity']}] {f['rule']}: {f['message']}")
    print("\n" + ("只是静态+只读检查。干净不等于保证安全；已知位置不是全部，"
                  "别处装的用路径参数指给我。"
                  if zh else
                  "Static + read-only only. Clean is not proof of safety; "
                  "known locations are not exhaustive -- point me at other "
                  "folders with path arguments."))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="agent-guard",
        description="Inventory your agent assets and scan them: skills, MCP "
                    "servers, GGUF models, local AI services. "
                    "清点并扫描：skill、MCP、GGUF、本地 AI 服务。"
                    "Windows / macOS / Linux, read-only.")
    ap.add_argument("paths", nargs="*",
                    help="extra folders/files to include (skill dir, "
                         "mcp.json, .gguf, or a folder containing them)")
    ap.add_argument("--home", help="home directory to inventory "
                                   "(default: yours; for tests/other users)")
    ap.add_argument("--no-discover", action="store_true",
                    help="only scan the paths given, skip known locations")
    ap.add_argument("--no-services", action="store_true",
                    help="skip the local-AI listening-port check")
    ap.add_argument("--json", action="store_true",
                    help="JSON output for agents/CI")
    ap.add_argument("--lang", choices=("en", "zh"), default="en")
    args = ap.parse_args(argv)
    roots = []
    for raw in args.paths:
        p = Path(raw).expanduser()
        if not p.exists():
            print(f"agent-guard: no such path: {raw}", file=sys.stderr)
            return 64
        roots.append(p)
    result = run_inventory(
        home=Path(args.home).expanduser() if args.home else None,
        extra_roots=roots, discover_known=not args.no_discover,
        include_services=not args.no_services)
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        _print(result, args.lang)
    return result.exit_code()


if __name__ == "__main__":
    raise SystemExit(main())
