# ctxtrim 语言选型评估(2026-11-29,基于 1089 仓库语言统计)

> 数据源:[github-stars-survey/report.md 第四节「语言维度」](https://github.com/jsk-hash/github-stars-survey/blob/main/report.md)(star>30k、近 6 个月活跃的 1089 个仓库,语言维度为升级新增)(star>30k、近 6 个月活跃的 1089 个仓库,语言维度为本次升级新增)。
> 结论先行:**不调整,维持 Python 为主线**;TypeScript 移植作为远期独立包选项;不做 Rust/Go 重写。

## 一、数据

| 口径 | top 语言占比 |
|---|---|
| 全体 1089 仓库 | Python 21.9% · TypeScript 19.7% · JavaScript 9.6% · Go 8.5% · Rust 8.4% |
| AI 相关仓库(n=392) | **Python 42.3%** · TypeScript 20.2% · Rust 7.4% · Go 5.4% |
| 最近 3 年且 AI(n=236) | **Python 39.4%** · TypeScript 24.6% · Rust 8.5% · Go 5.1% |
| 通用服务域(n=683,ctxtrim 所在域) | TypeScript 23.6% · **Python 21.7%** · Go 11.6% · Rust 10.4% |
| 各语言的 AI 含量(AI 占比) | **Python 69.7%** · TypeScript 36.9% · Rust 31.9% · Go 22.6% · Java 14.6% |

## 二、判断

1. **Python 是 AI/agent 生态的母语。** AI 仓库里 Python 占 42.3%,且 Python 仓库本身 69.7% 与 AI 相关(全体最高,Java 仅 14.6%)。ctxtrim 的目标用户——agent harness、MCP server、自动化脚本——以 Python 为主,他们要的是 `pip install` 后一行 import。
2. **"零依赖库"是核心形态,语言即产品。** 换成 Rust/Go 意味着交付单二进制 CLI,失去"嵌进别人 Python 代码"的能力——这与我们对比 rtk/headroom 的差异化定位(可嵌入库,而非代理进程)直接冲突。
3. **性能不是瓶颈。** 实测基准:1.7k~58k 字符的压缩耗时 0.1~3.5ms。规则文本处理远未触及 Python 性能边界;若未来出现热点,优先做算法优化而非换语言。
4. **一个月窗口期,迭代速度即竞争力。** Python 让 issue 修复、新策略上线最快。

## 三、要不要调整?分路径回答

| 选项 | 决定 | 理由 |
|---|---|---|
| 主线改 Rust | ❌ 不做 | 失去库形态与 Python 生态;无性能痛点支撑;违背零摩擦安装的定位 |
| 主线改 Go | ❌ 不做 | 同上;Go 在通用服务域占 11.6%,但 ctxtrim 的消费方主要是 Python/TS agent |
| 增加 **TypeScript 移植**(独立包 `ctxtrim-js`) | ⏸️ 观察 | TS 占通用服务域 23.6%(第一名),JS+TS 合计 32%——Node/前端 agent 场景确有需求;但先看 Python 版的 issue/请求是否出现 npm 呼声,有真实需求再启动,避免双倍维护成本 |
| Python 热点函数局部优化(如 C 扩展/Rust 扩展) | ❌ 暂不做 | 会破坏"零依赖、纯标准库"的安全卖点;当前性能余量巨大 |

## 四、触发条件(写下来,防止凭感觉改)

出现以下任一情况,重新评估:
- Python 主线 issue 中 npm/Node 集成请求 ≥ 10 个 → 启动 `ctxtrim-js` 评估
- 基准测试显示策略管线在真实负载下 > 50ms → 先做纯 Python 算法优化,无效再议扩展
- MCP/agent 官方 SDK 出现明确的性能要求变化 → 重新审视

## 五、一句话

> 语言选型的证据链:数据说 Python 是 AI 生态母语(42.3%/39.4%),产品定位说"库优先于单二进制",基准说性能不是问题——**维持 Python,不动。**
