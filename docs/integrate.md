# 把 ctxtrim 接进你的 agent 工作流 / Integrating ctxtrim

三种接入方式,按侵入度从低到高。/ Three ways to plug ctxtrim in, cheapest first.

## 1. MCP server(零改动,推荐)

任何支持 MCP 的客户端(Claude Code、Cursor、自研 harness)加一段配置:

```json
{ "mcpServers": { "ctxtrim": { "command": "ctxtrim", "args": ["serve"] } } }
```

然后 agent 就能调用 `ctxtrim_shrink`(压工具输出)、`ctxtrim_audit`(审不可信文本)、
`ctxtrim_split`(分预算)。验证:

```bash
$ ctxtrim serve <<< '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
{"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05", ...}}
```

## 2. Claude Code hook(对 Bash 工具输出统一瘦身)

在项目 `.claude/settings.json` 里加一个 PostToolUse hook,把命令输出先过一遍
ctxtrim 再进入上下文(压完写回临时文件):

```json
{ "hooks": { "PostToolUse": [ {
    "matcher": "Bash",
    "hooks": [ { "type": "command",
      "command": "ctxtrim shrink --profile balanced --budget 2000 \"$CLAUDE_TOOL_OUTPUT_FILE\" >/dev/null 2>&1 || true" } ] } ] } }
```

(以你所用版本的 hook 字段为准;思路是"输出落盘 → shrink 覆盖 → agent 读压缩版"。)

## 3. 代码内嵌(库调用,完全可控)

```python
import hashlib
from ctxtrim import compress, audit, Journal

def tool_result_into_context(raw, budget=2000):
    if any(f.severity == "high" for f in audit(raw)):
        raise UnsafeToolOutput("high-severity audit findings")
    res = compress(raw, budget=budget)
    Journal("ctxtrim.journal").append(
        kind="into_context",
        input_sha256=hashlib.sha256(raw.encode()).hexdigest(),
        output_sha256=hashlib.sha256(res.text.encode()).hexdigest(),
        params={"budget": budget})
    return res.text
```

## 原则 / Principles

- 压缩发生在**你的代码**里,不是黑盒代理 —— 输出永远可复现、可 diff。
- 高危审计结果宁可牺牲自动化(raise),不要静默放行。
- 日志只增不改;`ctxtrim verify` 随时可证明没人动过。
