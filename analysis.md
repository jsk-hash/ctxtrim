# 高星开源项目特点分析 与 赛道选择(ctxtrim)

> 依据:[github-stars-survey/report.md](https://github.com/jsk-hash/github-stars-survey/blob/main/report.md) 与 [repos_classified.csv](https://github.com/jsk-hash/github-stars-survey/blob/main/data/repos_classified.csv)(本地工作区路径:`D:\2026-Zcode\iLearn\github-survey`)
> (GitHub Search API,采集日 2026-11-29,star>30k 且近 6 个月有推送,共 1089 个仓库,三维度全量人工复核)

## 一、数据里的高星规律

### 1. AI 是绝对主场,agent 生态是 AI 里的主场
- 1089 个高星活跃仓库中 **AI 相关 392 个(36.0%)**;最近 3 年的新仓库 **83% 是 AI 项目**(236/283)。
- AI 仓库高频 topics:`ai-agents`(70)、`claude-code`(68)、`mcp`(64)、`codex`(41)、`agent-skills`(33)、`cursor`(23)
  —— **编码 agent 生态是 2026 年 GitHub 增长的第一引擎**。

### 2. "上下文 / token 成本管理"是当下爆发最猛的细分赛道
以下仓库全部来自本次采集(同一口径),清一色"最近3年"、多数 2026 年内创建:

| 仓库 | Stars | 创建 | 定位 |
|---|---:|---|---|
| DietrichGebert/ponytail | 201,100 | 2026-06 | agent harness 行为优化 |
| JuliusBrussee/caveman | 123,615 | 2026-04 | "few token do trick" 省 token |
| thedotmack/claude-mem | 120,544 | 2025-08 | agent 跨会话上下文 |
| rtk-ai/rtk | 88,173 | 2026-01 | CLI 代理,压缩 LLM token 消耗 60–90% |
| headroomlabs-ai/headroom | 81,111 | 2026-01 | 压缩工具输出/日志/RAG 块再喂给 agent |
| upstash/context7 | 65,623 | 2025-03 | 给 agent 提供新鲜文档 |
| rohitg00/agentmemory | 30,667 | 2026-02 | 编码 agent 持久记忆 |
| mksglu/context-mode | 34,583 | 2026-02 | 工具输出不进 agent 上下文 |
| affaan-m/ECC | 312,725 | 2026-01 | agent harness 性能优化系统 |

**结论:痛点真实(长上下文=慢+贵+劣化)、增速极快、且尚无"事实标准库"。**

### 3. 高星项目共性(可复制的操作特征)
对 1089 个仓库的通读审计归纳:
- **一句话定位**:README 首行即说清"给谁解决什么"(如 rtk:"reduces LLM token consumption by 60-90%")。
- **低门槛接入**:一条命令安装、与现有工作流(Claude Code/Codex/MCP)即插即用;`cli` 在全体 topics 中 46 次。
- **self-hosted / local-first / privacy-first** 是高频卖点(大量仓库 topics 明示)。
- **双语/中文文档**显著常见(ruanyf/weekly、hello-algo、自-llm、 socially 类项目在中文圈增长快)。
- **可验证的可信度**:基准数字、demo GIF、清晰架构图;"正规、无后门"在 agent 工具供应链语境下本身就是差异点
  (数据里 `x1xhlol/system_prompts_leaks`、`elder-plinius/CL4R1T4S` 等泄露/安全类仓库 5 万+ star,说明安全焦虑真实存在)。
- **协议宽松**:MIT/Apache-2.0 占绝对主流。

## 二、赛道选择:Agent 上下文中间件(压缩 + 审计)

### 选它的三个理由
1. **需求已被验证**:上表 9 个同向项目合计 ~78 万 star,且 2026 年半年内全部破 3 万——赛道热而不挤(没有单一霸主库)。
2. **我能做出真差异**(见下),且**纯标准库、确定性、无网络**——从架构上排除后门/供应链风险,直接回应"内容正规、无漏洞后门"的要求。
3. **天然可演示、可基准化**:同样一段工具输出,压缩率、保留率可以用数字说话,README 有硬证据。

### 与"百家之长"的关系
| 借鉴 | 优点 | 我们的差异 |
|---|---|---|
| rtk | CLI 体验、省 token 的量化表述 | 不做代理进程,做成**可嵌入的库 + 独立 CLI**,任何 agent/MCP server 直接 import |
| headroom | "压缩后再进上下文"的管线思想 | **确定性规则管线**(无 LLM 改写),输出可复现、逐条策略可追溯(strategy trail) |
| context-mode | 工具输出挡在上下文外 | 提供**预算分配器**(多工具输出共享 token 预算的公平分配) |
| caveman | meme 级传播力 | 教学级 README + 基准表,严肃工具照常能传播 |
| claude-mem / mem0 | 上下文持久化 | 不做存储不做记忆,专注"单次进出"的瘦身与安全,互补而非竞争 |
| 系统提示泄露类仓库 | 安全焦虑 | 内置**提示注入/可疑内容启发式审计** + **SHA-256 哈希链审计日志**(防篡改) |

### 差异化定位(一句话)
> **ctxtrim:zero-dependency, deterministic context middleware for coding agents — shrink tool outputs before they hit the context, audit them for injection, prove it with a tamper-evident log.**

竞品是"运行时/代理",我们是"标准库级中间件 + 审计工具";竞品不承诺可复现,我们**同输入必同输出**并给每步策略留痕。

### 协议:MIT
MIT 无专利条款复杂度、生态接受度最高、唯一限制是保留版权声明,是事实上的"最宽松常用协议"(更激进的 Unlicense/CC0 在部分司法辖区有法律不确定性,反而不"正规")。仓库将附 `LICENSE`(MIT)与 `SECURITY.md`。

## 三、关于"一个月 star 过 1000"的诚实说明
star 由社区决定,任何人都**无法保证**。能保证的是:产品真的可用、测试全绿、零依赖零网络、文档一流、
发布节奏与渠道打法到位(见 `docs/launch-playbook.md`)。该赛道 2026 年的新仓从 0 到 3 万+ star 仅用 2~4 个月,
先例支持"1 个月 1000+"可达,但需要执行发布打法并配合一定的社区运气。
