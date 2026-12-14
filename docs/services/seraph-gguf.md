# seraph GGUF 模型（llama.cpp + llama-swap）

seraph 的 RTX 5070（12 GiB）除了 NInfer 的两个 Bonsai 2 27B 模型外，还通过
`system/modules/seraph-gguf.nix` 挂载了 4 个带视觉投影器（`mmproj`）的 GGUF
模型，加入 `llama-swap` 的 `bonsai` 互斥组（`swap = true; exclusive = true`），
与两个 Bonsai 模型共同竞争同一张 GPU，按请求自动换出旧模型并启动目标模型。

- 模型定义与校验：`lib/seraph-gguf-models.nix`
- 系统模块：`system/modules/seraph-gguf.nix`
- Qwen3.5 / Qwen3.8-9B 模板：`system/modules/qwen35-chat-template.jinja`
- 模型文件目录：`/var/lib/seraph-llm/models/`

## 模型列表

全部通过现有 `http://127.0.0.1:8080/v1`（及 `bonsai-tailnet-gateway` 的
`http://seraph.inner.imdomestic.com:8080/v1`、`127.0.0.1:8002/bonsai/v1`）访问：

| 模型 ID | 本地端口 | 上下文 | 量化 / 规格 | 额外组件 |
| --- | ---: | ---: | --- | --- |
| `blitz-fp4` | 8102 | 65536 | 9B 原生 Blackwell NVFP4 混合精度（5.91 GiB） | BF16 `mmproj`（0.86 GiB）、内置 MTP |
| `prose-f451` | 8103 | 49152 | 9B F451 文风融合 Q6_K（6.85 GiB） | F16 `mmproj`（0.86 GiB） |
| `sage-12b` | 8104 | 49152 | 12B QAT 均衡识图 Q4_K_M（6.87 GiB） | BF16 `mmproj`（0.16 GiB）、MTP draft（0.24 GiB） |
| `qwen4-uncensored-q4` | 8105 | 32768 | 35B-A3B MoE Q4_K_M（33.5 GiB，含 n-gram 表） | BF16 `mmproj`（0.84 GiB）；专家在内存，GPU 上 6000 MiB 缓存 |

共同运行参数：`-np 1 -fa on -ctk q8_0 -ctv q8_0 -ngl 99 --jinja`，使用
`pkgs-unstable.llama-cpp.override { cudaSupport = true; }`（v1.1.1，CUDA 13.5，
支持 Qwen4、Blackwell `NVFP4`、`gemma4uv` 视觉投影和 `gemma4-assistant` 投机草稿头）。

## Qwen4（只给 Lumiverse）

`qwen4-uncensored-q4` 是 `OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF` @ `81a0b3d8` 的 Q4_K_M。

- `unlisted = true`，不出现在 `/v1/models`，SillyTavern 和 OpenCode 也没有它的条目。这不是访问控制：
  有 Bonsai key 的客户端写对模型名仍能调用。
- 关思考：`--reasoning off`，llama-swap 再把请求里的 `reasoning_effort` 和
  `chat_template_kwargs` 强制成关闭。Qwen4 模板遇到 `enable_thinking=false` 配其他强度会报错。
  GGUF 自带模板接受任意位置的 `system`，不用换模板。
- 参数的实测与取舍：`docs/incidents.md#seraph-qwen4-gguf`。

## 模板与互斥说明

- 两个 9B 模型自带的 GGUF 元数据模板只允许 `messages[0]` 为 `system`，后续再出现
  `system` 会抛 `System message must be at the beginning.`。`qwen35-chat-template.jinja`
  把各位置的 `system` / `developer` 消息按顺序合并到开头 `system` 块中，其余渲染
  逻辑保持一致。
- 4 个 `llama-cpp-<id>.service` 均配置了针对 `podman-bonsai-*` 与彼此之间的
  systemd `conflicts`，与 `llama-swap` 的 `groups.bonsai` 配合确保单卡绝不并发驻留两个模型。

## 运维命令

```sh
sudo systemctl status llama-swap bonsai-tailnet-gateway
sudo journalctl -u llama-cpp-blitz-fp4 -u llama-cpp-prose-f451 -u llama-cpp-sage-12b -u llama-cpp-qwen4-uncensored-q4 -f
```
