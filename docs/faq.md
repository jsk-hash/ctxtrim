# FAQ / 常见问题

## 隐私与安全

**Q: 我的数据会被上传到任何地方吗？**
不会。ctxtrim 没有任何网络代码（`urllib`/`socket` 等在 `src/` 里被测试禁止），
没有遥测，没有"匿名统计"。所有处理都发生在你的进程/终端里。
[SECURITY.md](../SECURITY.md) 里有完整的威胁模型与规则表。

**Q: `audit` 说没问题，就真的安全吗？**
不。audit 是确定性正则启发式，用来"引起注意"，不是安全保证。
高危 finding 应当作人工复查信号（`--fail-on` 可让 CI 强制拦截）。想看某条
发现具体命中了哪些行、规则是什么：`ctxtrim audit FILE --explain N`；全部规则
一眼看全：`ctxtrim rules`。

**Q: redact 之后密钥去哪了？**
被替换成 `[ctxtrim redacted sha256=<12 hex>]`。摘要让你能区分"删掉的是哪个
密钥"、识别重复出现，但反推不出原值。`redact --allow KEY` 可以按 key 放行
`key: value` 形状（`api_key`/`api-key`/`apikey` 算同一个 key）；`sk-`、`ghp_`、
`AKIA` 这类 token 形状永远不能放行，没匹配上任何内容的 key 会被警告。

## 行为与正确性

**Q: 输出是可复现的吗？**
是。"同输入必同输出"是硬性承诺：测试套件包含字节级确定性检查和不变量测试
（[test_invariants.py](../tests/test_invariants.py)——确定性、JSON 有效性、
无崩溃）。压缩结果里每一条省略都带 `[ctxtrim …]` 标记（SHA-256 +
精确计数），没有静默丢内容。

**Q: 压缩 JSON 会把 JSON 弄坏吗？**
不会。`safe`/`balanced` 档的 JSON 输出始终可解析（数组截断用占位元素、
字符串截断留在字符串值内部）。`tight` 档给了 `--budget` 时，先做**结构感知**
的逐级收缩（尽量保持可解析），实在塞不下才做诚实的字节截断。

**Q: 会不会改动我日志的语义？**
所有无损-ish 策略都有明确边界：颜色码剥离（ presentation-only）、重复行折叠
（带计数）、时间戳前缀剥离（原前缀记录在标记里）、堆栈保留首尾各 3 帧、
失败/错误行永不折叠。唯一的有损截断是 `tight` + `--budget` 下的最后手段，
且总是带标记。

**Q: 为什么我的时间戳日志没有变短？**
`prefix_trim` 要求相同前缀出现在 ≥80% 的非空行上才触发（保守防误伤）。
混合内容（每类行都不到 80%）不会触发——这是刻意的：宁可少省，不可错删。

## 使用

**Q: 和 rtk / headroom / context-mode 是什么关系？**
它们是绑定单一 agent 的代理/运行时；ctxtrim 是**库 + CLI 中间件**，可以
嵌进任何 harness。互补不竞争：你可以在 rtk 之类的东西内部用 ctxtrim。

**Q: `--stream` 和普通模式有什么区别？**
`--stream` 按行批处理、常数内存，只适用行级策略（颜色/去重/空白）。
JSON 解析、前缀/堆栈/测试折叠、预算截断需要全文——那些场景用普通模式。
`--stream` 与 `--budget`/`--journal` 组合会明确警告，不会静默忽略。

**Q: 目录模式会动我的文件吗？**
默认**只读报告**。只有显式给 `--in-place`（原地覆盖）或 `--out-dir DIR`
（写压缩副本）才会写盘；`.ctxtrimignore`、点文件、`--max-mb` 上限都可以
控制范围。写盘统一 UTF-8、保留原有换行风格。

**Q: 支持 Windows / 中文 / CRLF 吗？**
支持。0.6.0 起 stdout 走字节层：管道与重定向一律 UTF-8 加 LF（控制台直接
输出也不崩）；CRLF 输入还原为一致的 CRLF（标记行也是），LF 输入保持 LF，
不追加尾换行；任意 Unicode 内容按 UTF-8 处理，非法字节用替换字符解码，
不会抛异常。PowerShell 用法与坑另有专页：
[docs/powershell.md](powershell.md)。

**Q: 不想每次都敲 `--profile`，能配默认值吗？**
能，三个层级：环境变量 `CTXTRIM_PROFILE` / `CTXTRIM_BUDGET_TOKENS`，
`~/.ctxtrim.json` / `./.ctxtrim.json` 配置文件，以及 CLI 旗标。优先级
默认 < 环境变量 < home 配置 < 项目配置 < CLI。环境变量非法时警告并忽略，
`ctxtrim why` 读同一层——它的解释始终与 `shrink` 的实际行为一致。

**Q: 最低 Python 版本？**
3.9–3.14，任意 OS，零依赖。安装即用：`pip install ctxtrim`。

**Q: 输出为什么没变短？到底哪一步省了多少？**
`ctxtrim why FILE` 逐策略重放真实管线，数字与 `shrink --json` 的 `steps`
完全一致；`--all` 则让每个策略各自独立判定原文（输出里会标明这不是管线数字）。
想看具体改了什么用 `shrink --diff`；只想知道"是什么、多大、错在哪"用
`--digest-only`。

**Q: `-o` 已经写了文件，为什么 stdout 还打印了一遍？**
设计如此：`-o` 和 `--in-place` 在写文件之外仍输出结果，`ctxtrim init`
生成的 hook 片段因此带着 `>/dev/null`。只想要文件就加 `--quiet >/dev/null`，
或者用 `--stats-only -o FILE`（stdout 只留一行摘要）。字节精确性方面，
0.6.0 起 stdout 也是逐字节的（LF 进 LF 出、CRLF 进 CRLF 出、不追加尾换行），
bash/cmd 的 `>` 重定向拿到与 `-o` 相同的字节；但 PowerShell 自己的 `>` 和
`Out-File` 会先解码再重新编码（默认 UTF-16），要落盘请用 `-o` 或
[docs/powershell.md](powershell.md) 里的原生写法。

**Q: 日志不是 UTF-8（比如 GBK）怎么办？**
默认按 UTF-8 读，解不出的字节会变成替换字符（不会崩溃，但中文会变乱码）。
显式加 `--encoding gbk`（或对应编码），`shrink`、`audit`、`redact`、`why`
都支持，文件和 stdin 都生效。只接受文本编码，`base64` 这类字节变换会退出 3。
用 `-o`/`--in-place` 写回的文件一律是 UTF-8，stderr 会说明。

**Q: `--json` 报告的形状稳定吗？能校验吗？**
能。`shrink`（单文件和目录批处理）与 `audit` 的报告各有 JSON Schema：
`docs/schema/shrink-report.schema.json`、`docs/schema/audit-report.schema.json`；
`python tools/schema_check.py <schema> <report>` 纯标准库校验，不合规矩退出 1。
`--json --compact` 输出单行，数据相同。

**Q: audit 的结果能进 GitHub code scanning 吗？**
`ctxtrim audit FILE --sarif > audit.sarif` 输出 SARIF 2.1.0（规则 id 为
`ctxtrim/<rule>`，每个命中行一个 location，退出码不变），用
`github/codeql-action/upload-sarif` 上传。注意有发现时 `audit` 退出 2，
别用 `&&` 串上传步骤。

**Q: `--wrap` 能防止提示注入吗？**
不能。它只是在输出首尾加 `[ctxtrim untrusted begin/end …]` 标记（带正文哈希
前缀和行数），提醒模型这段是不可信的；正文里仍可能藏着伪造的 end 标记。
审计同样是启发式，不是保证。

## 工程

**Q: 怎么证明"没后门"？**
整个 `src/` 约 3700 行可一次读完；CI 里有源码自检测试，禁止网络、进程派生、
动态执行原语出现；`pyproject.toml` 使用原版 setuptools，无构建期代码。

**Q: journal 能防止别人改日志吗？**
能发现、不能阻止：SHA-256 哈希链让 `verify` 精确指出第一条被编辑、被打乱
顺序、或前一条被删掉的记录（退出 2）。两条如实的边界：拥有写权限的人可以
追加新的合法记录；只保留前面记录、截掉末尾的 journal 仍然验证通过——
0.6.0 起可以把最新的 `seq` 和 `hash` 记在别处（CI 变量、签名 tag 或另一份
镜像），再用 `verify --expect-head SEQ/HASH` 钉住链头：journal 不再以被钉
的链头结尾就退出 2。链头哪里拿？`verify --stats`、`verify --json` 的
`head` 字段、每次 `shrink --journal` 的 stderr 都会打印。
