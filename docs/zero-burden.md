# v0.4.0 · 零包袱发布（Zero-Burden Release）

> 用户指令：兼容包袱没必要，允许破坏性升级（当前无外部用户）。
> 本批深挖仓库定位（agent 上下文中间件赛道，调研见 analysis.md），目标是：
> **无论用哪家 AI 厂商、桌面/CLI/agent 管理平台，采用 ctxtrim 都零改造、零学习、零风险。**

## 赛道洞察 → 本批决策

| 赛道观察（1089 仓库调研） | 用户负担来源 | 本批对策 |
|---|---|---|
| rtk/headroom 等都要求"换掉你的工作流"（代理进程/运行时） | 换工具 = 改习惯 | ctxtrim 是**旁路管道**：`cmd \| ctxtrim shrink` 即用，厂商/桌面/平台全都不动 |
| skills 生态爆发（anthropics/skills 202k、mattpocock 335k） | 教 agent 用新工具费劲 | `ctxtrim init` 一条命令生成 hooks/MCP/AGENTS.md 粘贴块；SKILL.md 现成 |
| 用户心智是 **token** 不是字符 | 还要换算 | `--budget-tokens` + 内置零依赖估算器，所有报告带 token 数 |
| 新用户环境五花八门（无 pip/锁死环境） | 装不上 = 弃用 | **单文件发行** `ctxtrim.py`，下载即用，零依赖零安装 |
| "聪明默认值"是高星 CLI 共性（ripgrep/fd） | 旗标学不完 | **破坏性**：默认 profile 改为 `auto`——零旗标即最优行为 |

## 破坏性变更（v0.4.0，明示）

1. **默认 profile：balanced → auto**。`compress()` 与 CLI 默认值同步；
   `auto` = JSON 走 safe、其他走 balanced、带预算升级 tight。
   显式传 profile 的调用不受影响；auto 本身是 0.2.0 引入的确定性嗅探。
2. **移除"行为冻结"承诺**（v0.3.0 的黄金输出基线测试）。 replaced by
   不变量测试：确定性、JSON 有效性、无崩溃——这些才是长期承诺；
   "输出字节永不变化"不是。版本内仍有字节级确定性测试。
3. `--json` 报告新增 token 字段（附加，不破坏）。

## 本批清单（10 项）

| # | 项 | 包袱消除点 | 状态 |
|---|---|---|---|
| 1 | 默认 `auto`（库+CLI+MCP schema 同步） | 零旗标即聪明行为 | ✅ |
| 2 | 移除 golden 冻结 → `test_invariants.py`（确定性/JSON 有效性/不崩溃） | 不再背"永不改行为"的债 | ✅ |
| 3 | `estimate_tokens()`（CJK 感知、零依赖）+ `CompressResult.est_tokens_in/out` | 说人话（token）不说字符 | ✅ |
| 4 | `--budget-tokens N`（确定性降级循环：自动加压 profile/字符预算直到达标） | 预算按真实心智单位 | ✅ |
| 5 | `ctxtrim init [--for claude-code/mcp/agents-md/all] [--write-config]` | 一条命令拿走全部粘贴块 | ✅ |
| 6 | 单文件发行 `tools/build_single.py` → `ctxtrim.py`（~60KB，纯拼接无 exec） | 无 pip/无 venv 也能用 | ✅ |
| 7 | [adapters.md](adapters.md)：CLI 管道 / Claude Code / Codex / Cursor / Gemini CLI / LangChain / LlamaIndex / n8n / OpenWebUI / MCP 桌面端 | 每种形态一个"零改造"配方 | ✅ |
| 8 | README hero 重写：`任何厂商、任何形态、一条管道` 定位 | 三秒看懂跟自己无关的部分不存在 | ✅ |
| 9 | 版本 0.4.0 + CHANGELOG | — | ✅ |
| 10 | 单文件构建进测试（构建产物跑 shrink/serve 冒烟 + 与包输出字节一致） | 单文件永不腐烂 | ✅ |
