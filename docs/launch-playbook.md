# ctxtrim 一个月冲 1000 star:发布打法(诚实版)

> 前提说清楚:star 由社区决定,**没人能保证**。本文件是最大化概率的执行清单,
> 依据来自同一批数据的规律:2026 年同赛道新仓(rtk、headroom、caveman、context-mode)
> 从建仓到 3 万+ star 只用了 2~4 个月,它们的共同动作都列在下面。

## 第 0 周(发布前,全部就绪才算完)

- [x] **公开仓库已创建并推送**:https://github.com/jsk-hash/ctxtrim(main + v0.1.0 tag)
- [x] MIT 协议、SECURITY.md、CONTRIBUTING.md、CI(3 系统 × 5 Python 版本)
- [x] 零依赖 + 源码安全自检测试(供应链安全是本项目的卖点,不能破)
- [x] README 双语 + 基准表(数字必须能被 `tools/benchmark.py` 复现)
- [x] **15 秒 GIF**:docs/demo.gif 已生成并嵌入 README(真实 CLI 输出录制)
- [x] 仓库 topics 按调查数据高频词设置(ai-agents/mcp/claude-code/codex/token-usage 等 13 个)
- [x] MCP server 集成:`ctxtrim serve`(tools: shrink/audit/split)+ 7 个端到端测试
- [x] **PyPI 0.1.0 已发布并验证**(2026-11-29):`pip install ctxtrim` 可用;
      元数据核对 MIT/Python≥3.9/零依赖;PyPI 安装包跑通 CLI+audit+MCP+67 测试全绿
- [ ] 一个真实场景集成示例:接到 MCP server 或 Claude Code hook 的 10 行教程(MCP 已就绪,hook 教程待写)
- [ ] CHANGELOG.md + v0.1.0 release notes

### PyPI 发布步骤(需要你操作,约 5 分钟)

1. 注册/登录 pypi.org → Settings → API tokens → 新建 token(勾选 upload 范围)
2. 本地执行:`python -m twine upload dist/ctxtrim-0.1.0* -u __token__ -p <你的token>`
   (或把 token 存入 `~/.pypirc` 后直接 `twine upload dist/*`)
3. 发完回 GitHub 建 v0.1.0 Release,附 CHANGELOG
> 注意:公开发布不可撤销,上传前请先人工过一遍 `dist/` 内的包内容。

## 第 1 周:冷启动(目标 150~300 star)

1. **Show HN**(周二/周四 上午 8-10 点 ET):标题模式
   "Show HN: Ctxtrim – deterministic context middleware for coding agents (zero deps)"。
   同赛道 rtk/headroom 都在 HN 起量。评论区诚实回答"和 rtk/headroom 差异"。
2. 同日发 **r/LocalLLaMA** + **r/ClaudeAI**:突出 local-first、无遥测、基准数字。
3. **中文渠道**:V2EX(分享创造节点)、掘金、知乎(把 analysis.md 改写成
   "我分析了 1089 个高星仓库后选了这条赛道"——数据帖天然带传播力)。
4. GitHub 侧:打全 topics(`llm/ai-agents/mcp/claude-code/token/context-window/
   developer-tools/prompt-injection`——按调查数据,这些是 AI 仓库高频 topics)。

## 第 2 周:生态嵌入(目标 300~600)

- 提 PR 进 2~3 个 **awesome 列表**(awesome-claude-code、awesome-mcp-servers、
  awesome-llm-apps——调查里这类列表 8 万~54 万 star,带流量的)。
- 给 **MCP/Claude Code 生态**做原生对接:发布 `ctxtrim serve`(MCP server 包装),
  在 MCP 相关 Discord/社区演示。调查数据显示 `mcp` topic 64 个高星仓库,是必争入口。
- 写两篇技术短文:(1) 基准方法论(为什么确定性比 ML 压缩更适合工具输出);
  (2) "工具输出是不可信输入"的注入审计设计(借安全焦虑的势能,
  数据里系统提示泄露类仓库 5 万+ star 证明受众存在)。

## 第 3 周:证明价值(目标 600~900)

- 发布 0.2.0:采纳第一波 issue;增加 `ctxtrim serve` MCP 包装。
- 找 3~5 个 agent harness / 框架项目提轻量集成 PR(它们省 token,我们得曝光)。
- Hacker Newsletter / Console.dev / Python Weekly 投稿;重复一次 HN(Show HN 二次
  发"one month later"数据帖,若第一帖已有水花)。

## 第 4 周:冲刺与复盘(目标 900~1200)

- 发布基准对比更新(和 naive 截断、和其他工具的真实对照)。
- 复盘:哪一步转化最高,把资源压上去;若破 1000,发感谢帖 + v0.3 路线图投票。

## 每日动作(全程)

- 4 小时内回复全部 issue/PR(第一月的响应速度直接决定口碑)。
- star 曲线每日记录;转化渠道用 UTM/短链区分。

## 风险与止损

- 若第 2 周末 < 100 star:说明定位或渠道错位——优先做一次标题/首图 A/B 重写,
  把 README 第一行从"middleware"改成用户语言("cut your agent's bill 40-90%")。
- 若 PyPI 名字被占:用 `ctx-trim` 发包,README 加说明。
- 永远不做的事:刷 star、买推广号、贬低竞品——数据里活得久的仓库都赢在可信度。
