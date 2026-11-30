# ctxtrim 升级日志（Upgrade Log）

> 每批 20 点（或该批实际规模），由 multica「ctxtrim 升级特种小组」执行。
> 协议见 [upgrade-program.md](upgrade-program.md)。

## Batch 4 · v0.5.0 机器可读·可解释·可审计（2026-11-30，20 点，完成率 100%）

主题：被 harness、CI、MCP、IDE 一行接入。选点依据 report.md：≤3 年高星仓库 83% 为
AI 相关，Top 30 被 agent harness / skills / MCP 类项目占据。池 14（单次全策略统计）
并入 #2 的 `why --all`，不单独计数。#16 的入口缺陷在复核中修掉，见「如实记录」。
提交：4131751（本批 20 点），随后一个提交把此提交号补记进本行。

### 执行人与签核

策略工程师（Claude 运行时，`401 API key is disabled`）与安全工程师（Kimi 运行时，
`OAuthUnauthorizedError`）在派发时即失败，未能开工，没有做任何改动。#1–13 由测试官
实现；原派给安全工程师的对抗自查，以及每一趟的复核，都由组长完成。

| 状态 | 点 | 实际执行人 |
|---|---|---|
| 完成 | #1–#13 | 测试官（替策略工程师、安全工程师） |
| 完成 | #14–#16 | 测试官 |
| 完成 | #17、#20 | 文档官 |
| 完成 | #18、#19 | 文档官 |

### 清单（20 点）

| # | 池 | 优化点 | 状态 | 备注 |
|---|---|---|---|---|
| 1 | 30 | `--json --compact` 单行输出 | ✅ | shrink / audit / redact / why / 目录批处理；`--compact` 无 `--json` 退出 2 |
| 2 | 40 | `ctxtrim why [--all]` | ✅ | 默认复现真实管线，与 `shrink --json` 的 steps 逐项相等；支持 `--profile`、`--budget`、`--skip` |
| 3 | 11 | `shrink --digest-only` 卡片 | ✅ | 卡片经共享清洗函数 |
| 4 | 41 | `shrink --diff` | ✅ | >2 MB 或 >5 万行退出 3；CRLF 归一后再 diff |
| 5 | 45 | `shrink --skip NAME[,NAME]` | ✅ | `compress()`、`compress_stream()` 新增 `skip=()` |
| 6 | 29 | JSON Schema | ✅ | `docs/schema/{shrink,audit}-report.schema.json` + `tools/schema_check.py` |
| 7 | 10 | `--encoding CODEC` | ✅ | 只接受文本编码；写回为 UTF-8 并在 stderr 说明 |
| 8 | 35 | `ctxtrim rules [--json]` | ✅ | `audit.rules_table()` |
| 9 | 24 | `audit --explain N` | ✅ | 列出全部命中行；±2 行上下文过清洗函数；240 字符处可见截断 |
| 10 | 27 | `audit --sarif` | ✅ | 每个命中行一个 location；URI 百分号编码；可配 `--compact` |
| 11 | 28 | `shrink --wrap[=LABEL]` | ✅ | 默认标签取路径；journal 记录带框文本的哈希 |
| 12 | 25 | `redact --allow KEY[,KEY…]` | ✅ | key 族归一；token 形状永不可放行；未匹配的键会警告 |
| 13 | 23 | 注入检测回归语料 | ✅ | 26 个样本 + 手写 `expected.json`，覆盖全部 12 条规则 |
| 14 | 52 | 公共 API 注解完整性自检 | ✅ | `tests/test_api_annotations.py`，已扩到公共类与 `__init__` |
| 15 | 51 | 宽松性能预算测试 | ✅ | `CTXTRIM_SKIP_PERF=1` 整模块跳过（开关一度失效，已修） |
| 16 | 47 | trace 行覆盖率脚本 | ✅ | `tools/coverage.py`，`--pattern` 可限定范围；按文档写法启动的退出码在复核中修正 |
| 17 | 60 | `docs/cookbook/` 十个场景 | ✅ | 十页 + 索引；161 条命令实跑，输出与退出码逐行核对 |
| 18 | 58 | pre-commit 官方配置示例 | ✅ | `.pre-commit-hooks.yaml` + `examples/pre-commit-config.yaml` |
| 19 | 56 | 可复用 GitHub Action `ctxtrim-check` | ✅ | composite，默认钉已发布的 0.1.0 |
| 20 | 50 | API 参考自动生成 | ✅ | `tools/gen_api_docs.py` → `docs/api.md`（622 行），`--check` 过期退出 1 |

### 20 点之外顺带完成

- Python 3.9 语法门禁（`tests/test_py39_syntax.py`）。
- 三处裸 `open().read()` 的 `ResourceWarning` 清理。
- CI 自检 job：`.github/workflows/ci.yml` 的 `action-selftest`（三平台，`continue-on-error`）。
- action 的 `-I` 加固：以 `python -I -m ctxtrim` 启动，仓库里的 `ctxtrim.py` 或 `ctxtrim/`
  顶替不了钉住的版本。
- 共享清洗函数 `strategies.sanitize_text()`：digest 卡片、`--explain`、SARIF 消息共用。
- 压缩管线与 `why` 共用同一实现（`_run_pipeline()`）。
- 组长复核中修掉的问题：ANSI 剥离回归、`--wrap` 的 journal 哈希、SARIF URI、`--explain`
  的截断与全部命中行、`--allow` 键族、隐藏 Unicode 显形、目录模式守卫、`why` 的档案
  如实报告、`--wrap` 标签的命名空间。
- 帮助文本三处更正：`--help` 示例里不存在的 `--auto`、`redact --help` 里永远匹配不上的
  `--allow` 示例、`-o` 的 "instead of stdout" 说明。

### 行为变化（非破坏性）

`ansi_strip` 在畸形转义序列上更严格：三条正则循环到不动点。良构输入逐字节不变；
畸形或嵌套序列上不留完整转义序列，也不比旧算法长。差分测试保留旧算法，断言这三条
性质。已写进 CHANGELOG 的 Changed。

### 质量门（组长独立重跑，本机实测；测试官是本批主要实现者，不由它执门）

| 项 | 结果 |
|---|---|
| `python -W error::ResourceWarning -m unittest discover -s tests` | 386 tests OK，无跳过（测试官报 388，组长两次复测均为 386，以实测为准） |
| `python tools/benchmark.py --check` | 7/7 OK |
| `python tools/build_single.py --check` | OK，`dist-single/ctxtrim.py` 148992 chars，同步测试绿 |
| `python tools/gen_api_docs.py --check` | OK，`docs/api.md` 622 行 |
| `python tools/coverage.py --fail-under 40` | 退出 0，68.0%（2223 行可覆盖，1511 覆盖）；`--fail-under 99` 退出 1 并给出提示 |
| wheel | `ctxtrim-0.5.0-py3-none-any.whl` 构建成功 |

### 如实记录

- **action 没有在真实 GitHub runner 上跑过**（协议禁止 push）。本机做过替代验证，
  CI 自检 job 已补上，结果要等首次 push 之后看 `action-selftest`。
- **`tools/coverage.py` 的入口缺陷在复核中修掉。** 文档官实跑发现，按脚本自己文档写的
  `python tools/coverage.py` 启动恒退出 1：以脚本路径启动时 `sys.path[0]` 是 `tools/`
  而不是仓库根，`test_v5_features.py` 里 4 条 `from tools.schema_check import …` 的测试
  报 `ModuleNotFoundError`。覆盖率数字本身一直是对的。组长此前签核 #16 时只看了表格、
  没看退出码，签核撤回后由测试官修复（`run_suite()` 把仓库根放进 `sys.path`，另加
  `--pattern` 和一条走真实入口的回归测试）。教训：门禁类脚本要按文档写法验退出码。
- **默认钉版是 0.1.0**：PyPI 上只有 0.1.0，而 `audit --fail-on` 和 `redact` 子命令是
  0.2.0 才有的。所以 pre-commit hook 和 action 在默认调用下不传 `--fail-on`（0.1.0
  本来就是有高危即退出 2），装到的版本 ≥0.2.0 才传；`fail-on` 取 medium/low 或
  `mode: redact` 配 0.1.0 时明确拒绝。
- **README 的 `@v1` 保留**；pre-commit 的远程仓库用法要求标签里带 `.pre-commit-hooks.yaml`，
  所以示例只给了 `repo: local` 形式。
- **写文档时实跑发现的既有问题**（都早于本批，在已提交的 0.4.0 上同样复现；本批没有修，
  文档里已如实写明，组长复核时逐条复现后入储备池 61–64，下批优先）：
  - journal 从末尾截断后 `verify` 仍然通过，这是哈希链的固有边界。README、FAQ、
    SECURITY.md 原先「任何编辑或删除都会暴露」的说法已经改成如实表述。四条里最要紧。
  - stdout 不是逐字节精确：Windows 上文本模式的 stdout 把 `\n` 写成 `\r\n`，CRLF 输入
    会变成 `\r\r\n`；另外 `print` 在已经以换行结尾的文本后多输出一个空行。`-o` 和
    `--in-place` 写出的字节与压缩结果完全一致。连带影响：`--wrap` 标记里的 sha256 只能
    对 `-o` 写出的文件核对，不能对 Windows 上的管道输出核对。需要跨平台 CI 验证。
  - CRLF 输入的节省率有偏：`original_chars` 按 CRLF→LF 归一后的长度计，`final_chars`
    按补回 CRLF 之后的长度计，内容未改的 CRLF 文件会报负节省（例如
    `40 -> 43 chars`，-7.5%）。
  - `split` 的 `--names` 多于 `--need` 时，多出来的名字被静默丢弃（退出 0）。
- **发布期待办**：push；发布到 PyPI；把两处 0.1.0 钉版（`action/ctxtrim-check/action.yml`
  的 `version` 默认值、`examples/pre-commit-config.yaml` 的 `additional_dependencies`）
  改成已发布版本；打 `v1` 标签。
- **运行时凭据**：Claude 和 Kimi 两个运行时的凭据仍不可用。不恢复的话，下一批策略工程师
  和安全工程师仍无法开工，组长只能继续改派。

### 复盘

- 完成率 100%（20/20）。实现集中在测试官一人身上：它替了两个未能开工的角色，所以质量门
  由组长独立执行，而不是按协议交给测试官。
- 最大收获是「按文档写法实跑」这种核对。cookbook 的 161 条命令逐条重放、文档官照着
  脚本自己的文档去启动，才暴露出覆盖率脚本的退出码问题和四个既有缺陷；光看测试全绿
  发现不了。
- 下批先修储备池 61–64（journal 截断检测排第一），并请用户处理两个运行时的凭据。

## Batch 3 · v0.4.0 零包袱发布（2026-11-30，10 点，完成率 100%）

主题：零包袱采用。1 默认 auto ✅ · 2 移除行为冻结→不变量 ✅ · 3 token 估算器 ✅ ·
4 --budget-tokens ✅ · 5 ctxtrim init ✅ · 6 单文件发行 ✅ · 7 adapters.md ✅ ·
8 README hero 重写 ✅ · 9 CHANGELOG/版本 ✅ · 10 单文件进测试 ✅
提交：45bc168, cd42169, cd86162

## Batch 2 · v0.3.0 打磨发布（2026-11-30，20 点，完成率 100%）

主题：好用、人人爱用、零破坏。清单见 [polish-20.md](polish-20.md)。
提交：ae013c5（其中黄金基线已于 Batch 3 按用户指示移除）

## Batch 1 · v0.2.0 优化发布（2026-11-29，30 点，完成率 100%）

主题：调研驱动 30 点。清单见 [optimization-30.md](optimization-30.md)。
提交：12d99d0（用户侧合并快照）, 134784a

## 跳过记录

- 2026-11-30 03:53 · AI-4：加锁时 `.upgrade-lock` 已被 AI-5 持有（Batch 4，03:49:30 加锁）→ 本批跳过，Batch 4 由 AI-5 执行。
- 2026-12-01 03:00 · AI-8：加锁时 `.upgrade-lock` 仍被 AI-7 持有（Batch 5，2026-11-30T01:07Z 加锁）且 b5 工作未收口 → 本批跳过（不开 Batch 6），Batch 5 段 4 起在 AI-7 续跑。
