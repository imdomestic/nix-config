# Pi 模型费用估算

基线核对日期：2026-10-18；GPT 6.2 于 2026-11-18 单独核对。配置在 `home/hank/modules/pi/pricing.nix`，单位均为
**美元 / 百万 token**，采用公开 API 的 Standard 付费价。
CLIProxy 的订阅额度和实际账单与这个估算金额并不等价。

| Pi 模型 ID | 输入 | 缓存读取 | 缓存写入 | 输出 |
| --- | ---: | ---: | ---: | ---: |
| gpt-6.2-sol | 2.00 | 0.10 | 2.50 | 10.00 |
| gpt-6.2-astra | 8.00 | 0.40 | 10.00 | 40.00 |
| gpt-6.1-sol | 2.00 | 0.10 | 2.50 | 10.00 |
| gpt-6-astra | 10.00 | 1.00 | 12.50 | 50.00 |
| gpt-6-sol | 2.00 | 0.20 | 2.50 | 10.00 |
| gpt-6-luna | 0.10 | 0.01 | 0.125 | 0.50 |
| gpt-5.6-sol | 4.00 | 0.40 | 5.00 | 20.00 |
| gpt-5.6-terra | 2.00 | 0.20 | 2.50 | 12.00 |
| gpt-5.6-luna | 0.20 | 0.02 | 0.25 | 1.20 |
| gpt-5.5 | 5.00 | 0.50 | 0 | 30.00 |
| opencode/kimi-k3.1-pro | 2.00 | 0.20 | 2.00 | 10.00 |

GPT 价格来源：[OpenAI 官方价目](https://developers.openai.com/api/docs/pricing)、
[GPT-6.2 Sol](https://developers.openai.com/api/docs/models/gpt-6.2-sol.md)、
[GPT-6.2 Astra](https://developers.openai.com/api/docs/models/gpt-6.2-astra.md)、
[GPT-6 Sol](https://developers.openai.com/api/docs/models/gpt-6-sol)、
[GPT-5.6 Sol](https://developers.openai.com/api/docs/models/gpt-5.6-sol)、
[Terra](https://developers.openai.com/api/docs/models/gpt-5.6-terra)、
[Luna](https://developers.openai.com/api/docs/models/gpt-5.6-luna)、
[GPT-5.5](https://developers.openai.com/api/docs/models/gpt-5.5)。
Kimi K3.1 Pro 按 OpenCode Go 的标价，2026-12-23 与 pi 1.11.0 内置的 `opencode-go` 目录核对过。
pi 里没有 Gemini（`docs/decisions.md#pi-no-gemini`）。

GPT 输入总量超过 272,000 token 时，输入、缓存读取和缓存写入单价乘 2，
输出乘 1.5。通过 Pi 原生 `cost.tiers` 配置；阈值包括输入、缓存读取和
缓存写入 token，按整个请求选择单价。Pi 按请求记录费用，不能追溯重算
GPT-5.5 官方描述的整段会话计费差异。

GPT-5.6 及之后模型的缓存写入是输入单价的 1.25 倍；GPT-5.5 没有额外
缓存写入费，首次输入通过普通输入计价，因此 `cacheWrite` 为 0。
见 [OpenAI Prompt caching](https://developers.openai.com/api/docs/guides/prompt-caching)。
未额外估算搜索、工具、区域溢价或 Fast/Ultrafast 等费用。

Rewind 插件的七个具名 GPT 别名
（`docs/rewind.md`）按去掉 `rewind/` 前缀后的同名公开型号估价；
别名实际解析到哪个模型由 Rewind 决定，2026-10-29 tank 日志里
`rewind/gpt-6-astra` 响应的 `model` 都是 `gpt-6.1-sol-1`。
`rewind/gpt-chat-latest` 没有固定的底层型号或已核实价格，Pi 标注「费用未估算」，
费用字段暂为零，**不代表 Rewind 免费**。

GPT-5.6 Sol 的当前优惠价至少持续到 **2026-11-21**，之后也应重新核对。

NInfer 的三个 Qwen 3.8 27B 变体为自托管推理，保持零 API token 费用，
不把硬件或电费换算为单价。Pi 会话文件已经记录的旧费用不会因修改
模型单价自动重算；重新加载模型后，后续响应按新单价计算。

