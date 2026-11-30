# ctxtrim 升级日志（Upgrade Log）

> 每批 20 点（或该批实际规模），由 multica「ctxtrim 升级特种小组」执行。
> 协议见 [upgrade-program.md](upgrade-program.md)。

## Batch 5 · v0.6.0 修既有缺陷·结构化收缩·审计可扩展（2026-11-30，20 点，完成率 100%）

主题：先清 Batch 4 复核留下的四个既有缺陷（池 61–64，下批优先项全部落地），再上
结构化收缩（XML/HTML、CSV/TSV、SQL/trace、hexdump、路径前缀、data-URI）与审计
扩展（自定义规则文件、熵增强 secret 检测、journal 防截断锚）。测试 386 → 635
（+249）。提交：37db5dc（本批 20 点，含打回修复与残余修复；段 1–2 的部分改动被用户
当日穿插提交 `e21aea0`/`0abd054`/`88cc76f`/`56d4bd3` 收走，本提交携带其余全部），
随后一个提交把此提交号补记进本行。

### 执行人与签核

全程 zcode 运行时。同一工作树，五段串行，组长逐段点名：段 1 安全工程师（#1–6）、
段 2 策略工程师（#7–16）、段 3 安全工程师（盲区修复 + 段 2 对抗自查）、段 4 测试官
（#17–19 + 首次终门）、段 5 文档官（#20 + 全量文档 + 版本 0.6.0）。两次追加小修：
`why` 接入 env 层（组长裁决，策略工程师）、json_compact marker 回读（#17 门禁查出
批内修复，策略工程师）；一次审核员打回（P1，策略工程师修复）。质量门由测试官执行
（协议第 5 步），组长每段独立复跑，终门后在打回修复树上再复跑一遍，数字一致。
独立复审由审核员执行（本批新增角色，用户 2026-11-30 协议修订：质量门全绿 + 审核员
签字后授权 push；对外发帖/建 PR/发 PyPI 仍禁止）。

### 清单（20 点）

| # | 池 | 优化点 | 状态 | 备注 |
|---|---|---|---|---|
| 1 | 61 | journal 末尾截断检测 | ✅ | `verify --expect-head SEQ/HASH`：不符退出 2；JSON 报告带链头；`shrink --journal` stderr 打印新链头 |
| 2 | 62 | stdout 逐字节精确 | ✅ | LF 进 LF 出、CRLF 进 CRLF 出、不追加换行；`--wrap` 的 sha256 可对 Windows 管道输出核对 |
| 3 | 63 | CRLF 节省率口径 | ✅ | original/final/token/trail 统一按返回字节计；未触发的 CRLF 输入节省率恰 0.0 |
| 4 | 64 | `split --names` 多余名字 | ✅ | 多于 `--need` 退出 3 并指名多余项；不足时行为不变 |
| 5 | 21 | 自定义规则 `.ctxtrim-rules.json` | ✅ | 只增不减、撞内置 id 整文件拒；ReDoS 静态预算（82 敌意全拒、47 常规全收、40 万字符敌意长行实测线性）；只自动发现 `~`，被审计目录不隐式加载 |
| 6 | 22 | 熵增强 secret 检测 | ✅ | `private-key-block` + `high-entropy-secret`（整数精确算术）；合成语料召回 93.3%→95.8%、良性 262 行零误报；`tools/secret_eval.py` 可复现 |
| 7 | 34 | 环境变量配置层 | ✅ | `CTXTRIM_PROFILE`/`CTXTRIM_BUDGET_TOKENS`；默认 < env < 配置文件 < CLI；`why` 同层接入（追加修复） |
| 8 | 9 | 长路径公共前缀折叠 | ✅ | `path_fold`：gcc/tsc/`-->`/Windows 带空格四形态；前缀+所示=原路径可还原 |
| 9 | 7 | data-URI 图片元摘要 | ✅ | `image_meta`：png/jpeg/gif/webp magic-byte 嗅探（声明的 MIME 不可信）；只解码头部窗口，源码自检不破 |
| 10 | 31 | MCP resources | ✅ | `ctxtrim://rules` + `ctxtrim://journal`（仅回 verify 摘要不回原文）；未知 URI -32602 |
| 11 | 19 | `--progress` | ✅ | 仅 stderr 为 TTY；确定性单行刷新；管道/`--json`/`--quiet` 零输出 |
| 12 | 44 | `--keep-empty` | ✅ | 保留 JSON 空字段；默认行为不变；与 `--stream` 同给退出 3 |
| 13 | 8 | hexdump 重复行归并 | ✅ | `hexdump_fold`：同字节行 + 偏移恒定步进才折叠；xd/od 版式均测 |
| 14 | 5 | XML/HTML 收缩 | ✅ | `xml_compact`：区间切除不重序列化；返回前重解析核对账目，可疑即原样返回；嵌套兄弟折叠见「如实记录」P1 |
| 15 | 4 | CSV/TSV 列裁剪 | ✅ | `csv_trim`：删全空列、裁对齐 padding；csv 模块往返逐值核对 |
| 16 | 6 | SQL/trace 同构去重 | ✅ | `shape_dedupe`：字面量归一；行折叠带门控，块折叠要求最小周期；静默丢行缺陷见「如实记录」 |
| 17 | 18 | 幂等性保证 | ✅ | 先 ❌（json_compact marker 两类真实违例，xfail 钉住）→ 批内修复 → xfail 翻正硬断言，见「如实记录」 |
| 18 | 48 | fuzz 语料库 | ✅ | `tools/fuzz.py` 固定种子确定性变异 + 崩溃自动落盘；冒烟首跑即抓到 sniff 路径 RecursionError 真崩溃并修复 |
| 19 | 54 | 多版本 Python 自检 | ✅ | `tools/py_compat.py`：`py -0p` 发现解释器逐个语法/冒烟，缺失 informational，退出码语义 0/1/2 |
| 20 | 32 | PowerShell 用法 + 退出码对照 | ✅ | `docs/powershell.md` 新页；每条命令在 PowerShell 5.1 实跑，输出与 `$LASTEXITCODE` 来自真实运行 |

### 质量门（测试官终门 + 组长在打回修复树上复跑，数字一致）

| 项 | 结果 |
|---|---|
| `python -m unittest discover -s tests` | **635 项 OK**，零失败零 xfail（386 → 635，+249） |
| `python tools/benchmark.py --check` | 7/7；ndjson_log 18.4%→**99.0%**（shape_dedupe/hexdump_fold 主贡献） |
| `python tools/build_single.py --check` | 279185 chars，与新鲜构建一致 |
| wheel | `ctxtrim-0.6.0-py3-none-any.whl` 构建成功 |
| `python tools/secret_eval.py` | 召回 95.8%（112→115/120），良性 262 行零误报，5 条漏报逐条归因 |
| `python tools/py_compat.py` | 本机 3.11 语法/冒烟过；3.9/3.10/3.12/3.13 未装（informational） |
| journal 快检 | `verify` 0 → `--expect-head` 正确链头 0 → 篡改值 2 |
| `python tools/gen_api_docs.py --check` | 0（742 行） |

### 批外提交（用户 2026-11-30 穿插在 `main`，审核员评审基线据此定为 025d96e → 工作树全量）

- `e21aea0`：修 CI 空 stdin（自动探测空管道退出 3）——整文件提交顺带带走了段 1
  未提交的 #1/#2/#4 的 CLI 改动而未带 `journal.py`，HEAD 一度不自洽，`0abd054`
  收走 journal 半边后恢复。
- `0abd054`：journal verify 链头 + 重建单文件；`3292b0f`：action composite 显式 shell。
- `88cc76f`：**协议修订**（新增审核员角色；质量门全绿 + 审核员签字后授权
  `pull --rebase --autostash` + push，禁 force；对外发帖/建 PR/发 PyPI 仍禁止）
  并收走段 2 中期代码；`cd674b9`：同步生成物；`363e3de`：AI-8 批次按协议第 1 步
  跳过（锁被本批持有，见跳过记录）。
- 停等事故（两次）：段 2 首个 run（连同组长）死在 11-30 12:18 的用量上限，限额
  14:00 重置；测试官首个 run（连同组长）死在 17:13，限额 19:00 重置。均由重触发
  run 收口，工作无损失。

### 如实记录

- **#17 幂等性先 ❌ 后 ✅**：门禁查出 json_compact 不认自己上一遍留下的 marker——
  G1 elision 计数被二次折叠改写（省略数不可还原）、G2 截断 sha 每遍重算永不收敛
  （第二遍起不再指向被截原文）。先以 3 个 `expectedFailure` 钉住理想性质（断言即
  理想，不放宽），批内修复（回读识别自身 marker 形状：完整形状 + 摘要可解析 +
  锚定末尾；长得像的用户内容原样保留，宁可少压绝不说谎）后翻正为
  `TestMarkerRoundTrip` 硬断言。
- **审核员打回 P1（已修，定点复审后签核）**：`xml_compact` 子树大小按文档序累加，
  父拿到的是未含孙元素的半成品——被折叠兄弟嵌套 ≥4 层时 elided 少算，重解析账目
  失败，整篇静默放弃（折叠、注释删除、空白删除连带失效）。fail-closed 兜底把
  「损坏」降级成了「静默不动」，但静默不动同样是缺陷；唯一测试用 JUnit 形态
  （深度 3）没钉到。修复 = 后序遍历（`reversed(elements)`）；三形状恢复折叠
  （713→611、738→628、HTML 665→571）且幂等，注释删除同步恢复。教训：**测试形状
  等于实现者的心理模型，回归要覆盖实现没想过的深度与形态**。
- **审核员探针发现两级嵌套残余（批内已修）**：P1 修复恢复折叠后，「外层 >20 同名
  兄弟、其内又有 >20 同名兄弟」的两级嵌套仍整篇不动——内层被外层切走的折叠仍计入
  elided，账目失败连坐整篇（现实对应 `<testsuites>`×N 的 CI 测试报告，不算罕见）。
  修复：账目按最终生效 edits——落在已登记切除区间内的内层运行与间隙不再登记，内层
  marker 与其切除同生共死，`runs` 只计最终输出真实存活的 marker。25×25 实测折叠
  生效、账目逐位相符。
- **该修复引入二次扫描，复审打回后改 bisect（批内已修）**：第一版 `_in_cut` 对
  `cuts` 线性扫描，「每层 ≤20 兄弟、叶层 21 项长运行、带缩进」形状上 O(N×C)——
  486 KB 文档 7.7s（组长复现 7.58s）。改 `bisect`（cuts 两两不相交是既有性质）后
  同形状 0.53–0.63s，近 30 万元素上限 2.05s，倍增实测线性；新增性能回归（宽松
  上界 + 结构化计数 + `CTXTRIM_SKIP_PERF` 跳过）。教训：**同族缺陷的两轮修复间隔
  里，性能探针要按最坏构造专项建形——三方 25×25 的小夹具都对它免疫**。
- **抽查陷阱备忘**：XML 省略 marker 本身是注释——抽查断言要按内容（如 `drop me`）
  而不是按标记形状（`<!--`）。组长与测试官在打回复核当天各踩一次同款，均靠复查
  夹具澄清，未造成误派返工。
- **空 stdin 口径纠偏**：退出 3 仅限「无路径 + 自动探测 + 空」；显式 `--stdin`/`-`
  接受空输入退出 0。文档官写文实测纠偏（此前 CHANGELOG 拟稿口径有误），组长三向
  复测确认。
- **段 3 对抗自查修掉的三个真 bug**（安全工程师，均有回归）：`shape_dedupe` 收益
  不足时整段静默丢弃（违反不变量 4）；`xml_compact` inline 空白误删（渲染含义
  改变）；`xml_compact` 注释终止边界与 HTML5 不一致导致注释内文本走私可见。
- **未验证项**：Windows 真实控制台（TTY）的 LF 渲染与 `--progress` 单行刷新——
  本地只能验证管道/重定向，待用户有便时抽看一眼。
- **池外顺带修复**：MCP stdio 在 GBK 代码页下的乱码（两处入口走字节层 UTF-8）；
  `ctxtrim_shrink` 缺 `compress_to_token_budget` import；提前关闭管道不再退出 3
  跳过写盘（安静完成，退出 0）；journal 三类崩溃样本（非对象行、多字节截断、
  缺换行粘连）；`--explain` 打印自定义正则前消毒；build_single 多行导入残留；
  单文件命名空间冲突（`PROFILE_NAMES` 改名）；schema 枚举同步 6 个新策略；
  `why --quiet` 文档缺陷（该旗标从未存在）；CHANGELOG `split` 措辞（丢弃而非错配）。
- **入池备忘（Batch 6）**：hex/UUID/base32 与 `glpat-` 短 token 专用前缀规则；熵
  阈值调参（明确误报预算）；显式 `--rules FILE` 文件缺失改退出 3；`--stream` 下
  budget 静默忽略改警告；`--preview` 对 CRLF 无尾换行输入的标记行换行符；XML
  收集器每元素成本（池 70，低优先级）。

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
