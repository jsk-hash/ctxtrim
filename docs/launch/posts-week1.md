# 第 1 周发布文案(全部可直接粘贴)

> 生成日 2026-11-29。发布前唯一要做的:确认 PyPI 已上线(404 → 200),
> 否则把文中 "pip install ctxtrim" 暂时替换为
> `pip install git+https://github.com/jsk-hash/ctxtrim`。
> 发布链接按 playbook 顺序:Show HN → r/LocalLLaMA → V2EX → 知乎/掘金 → awesome PR。

---

## 1. Show HN

**标题**(一行,无修饰词):
```
Show HN: Ctxtrim – deterministic context middleware for coding agents (zero deps)
```

**首评**(贴在评论区,格式惯例是作者补充背景):

```
Hi HN! I built ctxtrim after watching coding agents burn their context
windows on redundant tool output: 50 repeated build lines, 3,000-line
unchanged diffs, base64 blobs, pretty-printed JSON.

Existing fixes (rtk, headroom, context-mode) are proxies/runtimes tied to
a specific workflow. ctxtrim is the missing library layer: pure functions
your tool, MCP server, or hook calls before handing text to an LLM.

What I think makes it different:

- Deterministic: same input -> same output, byte-for-byte. No model
  rewriting your content, so output is diffable and reproducible.
- Auditable: every elision is an explicit [ctxtrim ...] marker with a
  SHA-256 digest and exact counts; a per-strategy trail reports what ran.
- It audits untrusted input too: prompt-injection phrasing, hidden/bidi
  Unicode, curl|sh pipes, credential-shaped strings — heuristics, clearly
  labeled as such, not a security guarantee.
- Zero runtime dependencies. A test in CI fails if src/ ever imports
  subprocess/socket/urllib/eval/pickle. Supply chain is one Python file
  family you can read in ~15 minutes.

Benchmarks (bundled workloads, budget=2000):
  build log          1,759 ->   372  (78.9% saved)
  tool output JSON   3,696 -> 1,911  (48.3%, still valid JSON)
  diff w/ 400 ctx       13k ->   323  (97.5%)

Repo: https://github.com/jsk-hash/ctxtrim (MIT)
MCP server included: `ctxtrim serve` exposes shrink/audit/split as MCP tools.

Happy to answer design questions — especially skeptical ones about the
compression heuristics and what they must never do (drop errors, break
JSON, or silently omit anything).
```

---

## 2. r/LocalLLaMA

**标题**:
```
I built a zero-dependency context middleware for coding agents: deterministic compression + prompt-injection audit + tamper-evident log (benchmarks inside)
```

**正文**:

```
Local model users know the pain: long tool outputs eat the context window,
agents get slower and dumber, and self-hosted runs have no margin to waste.

ctxtrim (MIT, pure Python stdlib, no deps) sits between your tools and the
model:

1. shrinks tool output deterministically — dedupe repeated log lines,
   collapse unchanged diff context, compact JSON while keeping it valid
   JSON, replace base64 blobs with sha256 markers. Same input always gives
   the same output; nothing is dropped silently.
2. audits untrusted text before it enters the context — prompt injection
   phrasing, hidden Unicode, curl|bash pipes, API-key-shaped strings.
   Heuristics, honestly labeled as not-a-guarantee.
3. keeps a hash-chained JSONL journal so you can prove later exactly what
   entered the context (and that nobody edited the record).

Benchmarks on bundled workloads: build log -78.9%, JSON -48.3% (still
parses), 400-line diff -97.5%. Details and reproducible script in the repo.

Runs as a library, a CLI, or an MCP server (`ctxtrim serve`).

Repo: https://github.com/jsk-hash/ctxtrim

Honest limitations: no semantic compression (it's rules, not an LLM
rewriting), and the audit is regex heuristics — it reduces risk of silent
junk entering the prompt, it doesn't certify safety. Feedback welcome,
especially on which strategies matter most for local setups.
```

---

## 3. V2EX(分享创造节点)

**标题**:
```
[开源] ctxtrim:给编码 Agent 的工具输出做"瘦身+安检"的零依赖中间件(纯标准库,MIT)
```

**正文**:

```
背景:我之前统计了 GitHub 上 30k+ star 且近半年活跃的 1089 个开源项目,发现
2026 年增长最猛的 AI 细分是"上下文/token 成本管理"(caveman 12 万、ponytail
20 万、rtk 8.8 万、headroom 8.1 万 star,全是年内新建仓)。痛点很真实:agent
的上下文窗口被重复日志、超长 diff、base64 大块、格式化 JSON 吃掉,又慢又贵
还降智。

现有方案(rtk、headroom)都是绑定特定工作流的代理/运行时,于是我做了缺失的
"库"这一层——ctxtrim:

· 确定性压缩:6 条规则管线(日志去重、diff 上下文折叠、JSON 紧凑化并保持
  合法、大块 base64 换 sha256 标记等),同样输入永远同样输出,每条规则省了
  多少字符逐条留痕
· 不可信输入审计:提示注入话术、隐藏 Unicode、curl|bash 外传、API key 形态
  字符串的启发式扫描(明确标注"启发式,非安全保证")
· 防篡改日志:SHA-256 哈希链 JSONL,事后可证明"进上下文的到底是什么、没人
  改过记录"
· 三种形态:Python 库 / CLI / MCP server(ctxtrim serve)
· 零依赖:纯标准库,CI 里有专门测试禁止 src/ 出现网络、进程、动态执行原语
  ——从架构上排除后门,源码十几分钟能读完

基准(仓库自带可复现脚本):构建日志省 78.9%,工具输出 JSON 省 48.3% 且压缩
后仍是合法 JSON,400 行 diff 省 97.5%。

GitHub(求 star,更求 issue):https://github.com/jsk-hash/ctxtrim
协议 MIT;PyPI: pip install ctxtrim

欢迎拍砖,尤其欢迎"这些压缩规则什么时候会帮倒忙"的尖锐问题。
```

---

## 4. 知乎/掘金(数据故事角度)

**标题**:
```
我分析了 GitHub 1089 个 30k+ star 活跃仓库,然后选了这条赛道做了一个开源工具
```

**正文提纲**(数据图可直接用 github-survey/report.md 的表):
1. 方法:Search API,star>30k + 近 6 个月活跃,排除 fork/归档 → 1089 个;三维度人工复核分类
2. 发现一:近 3 年新仓库 83% 是 AI;发现二:AI 仓库高频 topics 是 ai-agents(70)/claude-code(68)/mcp(64)
3. 发现三:"上下文/token 管理"细分全是年内爆发仓(表格引用)
4. 归纳高星共性:一句话定位 / 低门槛接入 / local-first / 双语文档 / 可验证的数字 / MIT
5. 我做了什么:ctxtrim 的差异化(库层、确定性、审计、零依赖)+ 基准表
6. 附录:完整分类数据与分析方法(链到 analysis.md)

---

## 5. Awesome 列表 PR 文案

**awesome-claude-code**(工具类目):
```
- [ctxtrim](https://github.com/jsk-hash/ctxtrim) - Zero-dependency, deterministic context middleware: shrink Bash/tool outputs before they hit the context, audit them for prompt injection, tamper-evident journal. Works as a CLI, library, or MCP server.
```

**awesome-mcp-servers**(开发者工具类目):
```
- [ctxtrim](https://github.com/jsk-hash/ctxtrim) - Context middleware as MCP tools: deterministic shrinking of tool outputs, prompt-injection audit, budget splitting. Stdlib-only, MIT.
```

**awesome-llm-apps / awesome-ai-agents**(基础设施类目):
```
- [ctxtrim](https://github.com/jsk-hash/ctxtrim) - Deterministic context-window middleware for AI agents: compress tool outputs (78-97% on logs/diffs), audit for injection, prove with a hash-chained log. Zero dependencies.
```

> PR 礼仪:先读各列表的贡献规范,严格按字母序与分类插入;一个 PR 只加一行。
