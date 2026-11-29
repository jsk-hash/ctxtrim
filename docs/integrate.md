# 把 ctxtrim 接进你的 agent 工作流 / Integrating ctxtrim

四种接入方式,按侵入度从低到高。/ Four ways to plug ctxtrim in, cheapest first.

## 1. MCP server(零改动,推荐)

任何支持 MCP 的客户端(Claude Code、Cursor、Codex、自研 harness)加一段配置:

```json
{ "mcpServers": { "ctxtrim": { "command": "ctxtrim", "args": ["serve"] } } }
```

然后 agent 就能调用 `ctxtrim_shrink`(压工具输出)、`ctxtrim_audit`(审不可信
文本)、`ctxtrim_split`(分预算)、`ctxtrim_verify`(验日志链)、`ctxtrim_redact`
(脱敏凭据)。服务器支持协议版本协商(2024-11-05 / 2025-03-26 / 2025-06-18),
工具执行错误按 MCP 规范返回 `isError`。验证:

```bash
$ ctxtrim serve <<< '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
{"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05", ...}}
```

## 2. Claude Code hook(对 Bash 工具输出统一瘦身)

在项目 `.claude/settings.json` 里加一个 PostToolUse hook,把命令输出先过一遍
ctxtrim 再进入上下文——`--in-place` 一行搞定"落盘 → 覆盖 → agent 读压缩版":

```json
{ "hooks": { "PostToolUse": [ {
    "matcher": "Bash",
    "hooks": [ { "type": "command",
      "command": "ctxtrim shrink --quiet --in-place \"$CLAUDE_TOOL_OUTPUT_FILE\" >/dev/null 2>&1 || true" } ] } ] } }
```

(以你所用版本的 hook 字段为准;这一行与 `ctxtrim init --for claude-code` 的输出
一致。默认 profile 就是 `auto`,按内容嗅探选档,不需要旗标;`--in-place` 直接覆盖
原文件,而且**仍会把结果打印到 stdout**,所以有 `>/dev/null`;`--quiet` 保证 hook
日志干净;`|| true` 让 ctxtrim 的非零退出不会连带让工具调用失败。)

同样的思路适用于任何带 hook/包装器的 harness(Codex、OpenClaw、自研 runner):
找到"工具输出进入模型之前"的那一行代码或配置,插一句 ctxtrim 即可。

## 3. 技能包 / Agent Skill

把 [skills/ctxtrim/SKILL.md](../skills/ctxtrim/SKILL.md) 拷进你的 agent 技能
目录(`.claude/skills/`、`.agents/skills/` 等),agent 会学会在"工具输出很大 /
要读不可信内容 / 要贴日志"三个时机主动调用 ctxtrim。这是对
anthropics/skills、mattpocock/skills 等技能包生态的标准格式。

## 4. 代码内嵌(库调用,完全可控)

```python
import hashlib
from ctxtrim import compress, audit, redact, Journal

def tool_result_into_context(raw, budget=2000):
    if any(f.severity == "high" for f in audit(raw)):
        raise UnsafeToolOutput("high-severity audit findings")
    clean, _ = redact(raw)            # secrets -> sha256 markers
    res = compress(clean, budget=budget, profile="auto")
    Journal("ctxtrim.journal").append(
        kind="into_context",
        input_sha256=hashlib.sha256(raw.encode()).hexdigest(),
        output_sha256=hashlib.sha256(res.text.encode()).hexdigest(),
        params={"budget": budget})
    return res.text
```

大日志(上百 MB)用流式模式,常数内存:

```python
from ctxtrim import compress_stream

for chunk in compress_stream(open("huge.log", newline="")):
    feed_to_model(chunk.text)   # 仅行级策略;见 API 文档的限制说明
```

v0.5.0 新增的几个库入口,CLI 的新命令都建在它们上面:

- `compress(text, skip=("log_dedupe",))`:把指定策略移出管线,对应 `shrink --skip`;
- `explain_strategies(text, ...)`:逐策略解释,对应 `ctxtrim why`;
- `sanitize_text(text)`:去 ANSI 转义、去控制字符、把隐形 Unicode 显形为 `\uXXXX`,
  摘要卡片、`audit --explain` 和 SARIF 消息共用它来显示不可信文本;
- `redact_detailed(text, allow=("password",))`:带放行名单的脱敏,对应 `redact --allow`。

完整的函数级参考见 [api.md](api.md),由源码生成。
```

## 原则 / Principles

- 压缩发生在**你的代码**里,不是黑盒代理 —— 输出永远可复现、可 diff。
- 高危审计结果宁可牺牲自动化(raise),不要静默放行;`--max-risk` 给 CLI
  用户同样的闸门。
- 日志只增不改;`ctxtrim verify --stats` 随时可证明没人动过。
- 贴日志/issue 前先 `ctxtrim redact`,密钥永不落地。
- 把不可信文本交给别的模型时,用 `shrink --wrap -o FILE` 加上 untrusted
  begin/end 标记(带正文哈希前缀和行数);它是给读者的标签,不是安全边界——
  挡不住正文里伪造的 end 标记。
