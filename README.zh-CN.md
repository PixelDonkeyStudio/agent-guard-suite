# agent-guard-suite

[English](README.md) | 简体中文

**你到底装了啥？一条命令清点 skill、MCP 服务器、GGUF 模型、本地 AI
服务——顺手全扫一遍。**

![agent-guard-suite — terminal](assets/demo.svg)

```bash
PYTHONPATH=src python -m agent_guard            # 扫本机已知位置
PYTHONPATH=src python -m agent_guard ~/some-folder --lang zh
PYTHONPATH=src python -m agent_guard --json     # 给 Agent / CI
# Windows: py -m agent_guard   macOS/Linux: python3 -m agent_guard
```

零依赖，Python 3.10+，Windows / macOS / Linux 都能跑。只读、静态：
不执行、不联网、不改任何东西。密钥永不打印——只列 env 键名。

## 查什么

- **Skill**（`~/.claude/skills`、`~/.codex/skills`、`~/.cursor/skills`、
  `~/.agents/skills` 等常见位置）：名字、文件/脚本/二进制数量、带没带
  `.env`，再跑 install-guard 扫描（管道进 shell、藏指令、自动批准
  话术、凭据路径、夹带二进制、不可见 unicode……）。
- **MCP 配置**（Claude Desktop、Cursor、VS Code、Windsurf、`~/.mcp.json`，
  三个系统的路径都对）：每个服务器列清推断权限——能跑命令 / 联网 /
  读文件 / 带密钥——再扫 shell 包裹、远程服务器、明文密钥、
  `npx -y` 现拉远程包。
- **GGUF 模型**（Ollama / LM Studio / Hugging Face 缓存）：gguf-guard
  头部扫描——chat template 注入、最后一个张量后藏载荷。权重不加载。
- **本地 AI 服务**（local-ai-audit）：Ollama、ComfyUI、llama.cpp 等
  超出 localhost 监听的全标，按危害分级。Linux 读 `/proc`，
  macOS/Windows 只读 `netstat`/`ss`。

整机一个判定：`CLEAN/OK` 0 · `SUSPICIOUS/WARNING` 1 ·
`MALICIOUS/EXPOSED` 2 · `INCOMPLETE` 3 · 用法错 64。最差的说了算，
恶意 skill 不会被没查全盖住。啥都没找到？报 `INCOMPLETE` 不报干净——
那是没地方可查，不是安全。

别处装的把路径传进来。`--no-discover` 只扫给的路径，
`--no-services` 跳过端口检查，`--home` 查别人的 home。

## 丑话

只是静态扫描。**干净不等于保证安全。**描述攻击手法的安防文档也会被
标——这套件自己就因此扫出 MALICIOUS（文档和测试夹具都在描述攻击）；看证据行，
上下文说了算。已知位置不是全部，别处装的要给路径。权限标签是从配置
推断的，不是运行时实测。套件 6 个测试加三个引擎自家测试全过；
Windows/macOS 路径用假 home 测过，还没在真机上跑——欢迎报问题。

出品 PixelDonkeyStudio。实测，不是估算。MIT 许可证。
