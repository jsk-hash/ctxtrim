# ctxtrim 自动升级计划（Upgrade Program）

> 本仓库的持续优化由 **multica「ctxtrim 升级特种小组」** 自主运营：每批 20 个高价值
> 优化点，定时派工、按协议执行、质量门全绿后提交。用户（贞皓桐）无需参与日常迭代。
> 赛道依据：[github-survey/report.md](../../iLearn/github-survey/report.md)（1089 个高星活跃仓库）。

## 一、编制（multica 工作区：AI 变迁）

| 角色 | multica agent id | runtime | model | 职责 |
|---|---|---|---|---|
| 调研参谋（组长） | 8e37d856-a753-4c64-98b4-787b05d3534e | zcode | glm-5.3-flash | 挑点/拆解/分派/守门/复盘 |
| 策略工程师 | efde8ecc-29fc-4bfc-aa5c-c61193b058b1 | zcode | glm-5.3-flash | 压缩策略与新功能实现 |
| 安全工程师 | 77043e36-93ec-4c03-9382-7e5b777ce3d0 | zcode | glm-5.3-flash | 审计规则/redact/对抗自查 |
| 测试官 | 0411b56e-2bce-4fe3-9ec5-0da1d7caafef | zcode | glm-5.3-flash | 测试补齐与质量门执行 |
| 文档官 | a61feb95-d466-4b32-b60e-ea2286383128 | zcode | glm-5.3-flash | README/CHANGELOG/日志/版本 |
| 审核员 | 85b9ff17-346d-469c-8b6a-990c53fecdd2 | zcode | glm-5.3-flash | 独立复审（不参与实现）；签字后批次才进「审核中」 |

> 2026-11-30 起全部 runtime 统一为 zcode + glm-5.3-flash（用户指示）。此前 claude/kimi
> runtime 在 Batch 4 中出现过凭据被拒，统一后不再依赖异构凭据。

- Squad: `4a27ce9a-8477-4cbe-ae38-3b9926a144ff`（ctxtrim 升级特种小组）
- Project: `819d790c-7eb2-42a6-a434-3d180b97fa52`（ctxtrim 自动升级）
- 驱动: multica autopilot「ctxtrim 升级批次驱动」（create_issue 模式，每日 09:00
  Asia/Shanghai 触发，issue 派给小组，daemon 在本机执行）

## 二、批次协议（每批 20 点，组长对结果负责）

1. **加锁**：确认仓库无 `.upgrade-lock` 且 `git status` 干净；创建 `.upgrade-lock`
   （内容 = 批次号+开始时间）。不满足则本批跳过（写一行原因到 upgrade-log）。
2. **选点**：从「储备池」按价值/成本挑 20 条；储备池不足 20 时，组长依据
   report.md 的赛道洞察自行补充新点（先入池再入批）。禁止挑取标 ⛔ 的条目。
3. **分派**：每条点子按性质落到组员；组内 issue/评论留痕（multica issue 评论）。
4. **实现**：铁律——纯标准库、零网络、确定性（同输入必同输出）、每个功能带测试。
5. **质量门（测试官执行，全绿才算完成）**：
   - `python -m unittest discover -s tests` 全绿
   - `python tools/benchmark.py --check` 全过
   - `python tools/build_single.py --check` 通过且 `dist-single/ctxtrim.py` 同步
   - `python -m pip wheel --no-deps --no-build-isolation -w dist .` 可构建
   - 新增/修改行为有测试覆盖；CHANGELOG 有条目
6. **文档**：文档官更新 README/CHANGELOG/docs + 在 `docs/upgrade-log.md` 追加批次
   记录（20 点清单 + 每条状态：✅完成/❌放弃（原因））。
7. **提交并推送**：每批 1-2 个提交，信息格式 `chore(upgrade): batch N - 20 points`；
   提交前删 `.upgrade-lock`。**授权 push**（2026-11-30 用户批准）：质量门全绿
   且审核员签字后，即可 `git pull --rebase --autostash origin main` 后
   `git push origin main`（远端可能有别的会话推过——禁止 force-push，冲突时
   rebase 解决）。对外发帖/awesome 提交/建 PR/发 PyPI 仍然 ⛔（等用户明确批准，
   素材只准备不执行）。
8. **独立复审（审核员执行，不参与实现的角色）**：逐提交读 diff（找逻辑错误/
   违反铁律/夸大描述）、核对协议符合性（质量门真实跑过、日志如实）、随机抽
   3 条完成点亲自复验。结论写进批次 issue：**通过**（按第 7 步推送，issue 移入
   「审核中」供用户知情抽查）或**打回**（列问题清单，回到第 4 步）。
9. **用户知情的终审**：用户可随时在 kanban 抽查批次 issue；改「已完成」= 知情
   确认，改回 Todo/In Progress 并评论 = 打回返工。改状态不影响已推送的代码，
   也不会触发任何额外的远端操作；PyPI 发布仍由用户手动执行。
10. **复盘**：组长在批次 issue 里写 3 行总结（完成率/最大收获/下批建议）。

## 三、质量红线（任何批次不得违反）

- 不得引入运行时依赖（`dependencies = []` 不变）；
- 不得引入网络/进程派生/动态执行（tests 里的源码自检会拦）；
- 不得破坏确定性承诺与 [test_invariants.py](../tests/test_invariants.py) 的不变量；
- 不得删除或弱化安全自检测试；破坏性变更必须写进 CHANGELOG 的 Breaking 小节。

## 四、储备池（70 条；⛔ = 需用户批准后才可执行）

> 已入批，勿重复挑取：Batch 4 = 10、11、14（并入 40）、23、24、25、27、28、29、30、35、
> 40、41、45、47、51、52、56、58、60。其中 10 落地为 `--encoding CODEC`，14 并入
> `why --all`，45 落地为 `--skip`。H 组是 Batch 4 复核中发现的既有缺陷，下批优先。
> Batch 5 = 61、62、63、64（H 组全清）、21、22、34、9、7、31、19、44、8、5、4、6、
> 18、48、54、32。I 组是 Batch 5 复审与执行中发现的备忘，下批候选。

### A. 压缩策略/创意
1. 溯源模式 `shrink --annotate`：标记行携带原文字节偏移，可反查
2. 结构感知分块：按 hunk/函数边界折叠而非固定行数
3. 跨段重复块折叠（最长公共块，不止连续行）
4. CSV/TSV 列裁剪策略（空列删除、单元格 padding 修剪，保持可解析）
5. XML/HTML 收缩（去注释、重复兄弟节点折叠，输出仍可解析）
6. SQL/trace 同构语句去重（参数化归一后折叠）
7. data-URI 图片元摘要（magic-byte 嗅探 png/jpeg → 尺寸+哈希标记）
8. hexdump/转储重复行归并
9. 长路径公共前缀折叠（file:line 聚合形态）
10. `--transcode` 可选编码转换（GBK/Shift-JIS 日志 → UTF-8，显式 opt-in）
11. `--digest-only` 卡片模式：输出"是什么/多大/错误在哪"极简卡片
12. 乱序日志 `--sort-by-time` 稳定排序（确定性 tie-break）

### B. 性能
13. mmap 读取路径（stdlib mmap，超大文件低拷贝）
14. 单次扫描收集全策略触发统计（`--profile-report`，一次判定全部策略）
15. 可选磁盘 LRU 结果缓存（`--cache`，键=input sha+版本+profile）
16. 流式 JSON 收缩（手写状态机，避免整树驻留内存）
17. `bench --baseline FILE / --compare`：与历史基准对比而非只判 floor
18. 幂等性保证与专项测试（对已压缩输出再跑一次的变化界定）
19. `--progress`（stderr，仅 TTY；大文件分块进度）
20. Windows 单次写优化（避免碎片化小 I/O）

### C. 安全
21. 本地自定义规则文件 `.ctxtrim-rules.json`（确定性加载，带自检）
22. 熵增强 secret 检测（Shannon 熵阈值 + 前缀白名单降误报）
23. 注入检测回归语料（固化公开样本，规则改动必跑）
24. `audit --explain N`：第 N 条 finding 的上下文与规则解释
25. `redact --allow KEY1,KEY2` 白名单（留痕不静默）
26. journal 可选 HMAC 签名（passphrase 派生，防本地篡改升级）
27. `audit --sarif`（GitHub code scanning 兼容输出）
28. `--wrap`：为压缩结果加 untrusted begin/end 包裹标记

### D. 兼容/互操作
29. 发布 JSON Schema（工具输出报告可被 IDE/平台校验）
30. `--json --compact` 单行输出（管道友好）
31. MCP resources：journal/规则表作为可读资源暴露
32. PowerShell 原生用法文档 + 退出码对照表
33. `ctxtrimsh` 超短别名入口（高频敲击）
34. 环境变量配置层（CTXTRIM_PROFILE/BUDGET_TOKENS，config 优先级插入 env）
35. `ctxtrim rules` 子命令（列出全部审计规则，供平台/人查阅）
36. `--binary` 模式（跳过解码替换，只跑 blob/log 策略）

### E. UX/易用
37. `shrink --watch`：目录监听，新文件自动压缩（stdlib 轮询）
38. `ctxtrim pick`：候选文件按可省字节数排序的极简交互选择
39. TTY 着色 stderr（遵守 NO_COLOR；默认关闭于管道）
40. `ctxtrim why FILE`：逐策略解释"为什么没压/压了多少"
41. `shrink --diff`：before/after unified diff 审阅视图
42. `ctxtrim help recipes`：常用配方即查
43. 错误消息中英双语（按 locale）
44. `--keep-empty`：保留空字段开关（下游 schema 依赖时）
45. 策略级开关（`--no-ansi/--no-url/...`）
46. 版本自检提示（dist-single 与 src 漂移时提醒 rebuild）

### F. 质量/工程
47. trace-based 行覆盖率脚本（stdlib，CI 报告百分比）
48. fuzz 语料库 + 夜间模糊（崩溃样本自动固化为回归）
49. 基准负载扩充真实形状语料（许可证合规的开源项目日志样本）
50. API 参考文档自动生成（stdlib inspect + docstring）
51. 宽松性能预算测试（防性能悬崖，上限放宽避免抖动）
52. 公共 API 注解完整性自检（ast 扫描）
53. `tools/release.py` 一键发布（版本/CHANGELOG 校验/wheel+single-file）
54. 本机多版本 Python 兼容自检（检测已装解释器并提示）

### G. 生态/传播
55. ⛔ awesome 列表/发帖素材包（只备素材，发布等用户批准）
56. reusable GitHub Action `ctxtrim-check`（他人 CI 一行接入）
57. VS Code 扩展骨架（task provider 调 ctxtrim）
58. pre-commit 官方配置示例（对日志类文件 audit）
59. 仓库门面：social preview 图 + shields 徽章体系
60. docs/cookbook/ 十个真实场景 step-by-step

### H. Batch 4 复核中发现的既有缺陷（下批优先）
61. journal 末尾截断检测：删掉末尾若干条记录后 `verify` 仍通过，这是哈希链的固有边界。
    需要固定链头，例如 `verify --expect-head SEQ/HASH`，或把封存记录存到别处
62. stdout 逐字节精确：Windows 文本模式把 `\n` 写成 `\r\n`，CRLF 输入变成 `\r\r\n`，
    `print` 还会多出一个空行；`--wrap` 的 sha256 因此无法对 Windows 管道输出核对。
    改动输出路径，需跨平台 CI 验证
63. CRLF 输入的节省率：`original_chars` 按 LF 归一后计，`final_chars` 按补回 CRLF 后计，
    未改动的文件会报负节省。需统一口径
64. `split --names` 多于 `--need` 时静默丢弃多余的名字，应退出 3 并说明

### I. Batch 5 复审与执行中发现的备忘（2026-11-30，下批候选）

65. hex / UUID / base32 形态与 `glpat-` 等 20 字符短 token 的专用前缀规则：熵规则
    数学上不可达（阈值 4.4 bits/char、16 符号封顶 4.0、下限 23 字符），只能走精确
    格式规则
66. 熵阈值调参：降阈值/放宽下限可再提召回，需先明确误报预算（合成语料 + 蒙特卡洛
    两岸数字）
67. 显式 `--rules FILE` 文件缺失改退出 3：现只警告、审计照跑——符合「坏文件不致命」，
    但 CI 里拼错路径会让门禁静默变弱
68. `--stream` 下 `CTXTRIM_BUDGET_TOKENS` / `--budget-tokens` 静默忽略改警告：
    原有行为，env 层（Batch 5 #7）扩大了暴露面，`_stream_preflight` 应拦
69. `--preview` 对「CRLF 正文且末行无换行」的输入，标记行以 LF 结尾（`_print_preview`
    只看末行）：纯外观
70. XML 收集器每元素成本（expat + 每元素 Python 处理器）：xml_compact 在百万字节级
    文档上收集约 0.9–1.2s，线性但有量；低优先级性能项

## 五、暂停条件（满足即暂停派工，写入 upgrade-log）

- 连续两批完成率 < 60%（储备池可能枯竭，需用户重新定向）；
- 质量门连续两批因同一非新引入原因失败；
- 用户在 multica issue/kanban 里喊停。
