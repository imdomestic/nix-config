# seraph 多模态 GGUF 模型（llama.cpp + llama-swap）

seraph 的 RTX 5070（12 GiB）除了 NInfer 的两个 Bonsai 2 27B 模型外，还通过
`system/modules/seraph-gguf.nix` 挂载了 3 个带视觉投影器（`mmproj`）的 GGUF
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
| `qwen35-9b-nvfp4` | 8102 | 65536 | Qwen3.5-9B NVFP4 混合精度（5.91 GiB） | BF16 `mmproj`（0.86 GiB）、内置 MTP |
| `qwen38-9b-slerp` | 8103 | 49152 | Qwen3.8-9B-Distill SLERP Q6_K（6.85 GiB） | F16 `mmproj`（0.86 GiB） |
| `gemma4-12b` | 8104 | 49152 | Gemma 4 12B QAT Q4_K_M（6.87 GiB） | BF16 `mmproj`（0.16 GiB）、MTP draft（0.24 GiB） |

共同运行参数：`-np 1 -fa on -ctk q8_0 -ctv q8_0 -ngl 99 --jinja`，使用
`pkgs-unstable.llama-cpp.override { cudaSupport = true; }`（v1.0.0，CUDA 13.5，
支持 Blackwell `NVFP4`、`gemma4uv` 视觉投影和 `gemma4-assistant` 投机草稿头）。

## 模板与互斥说明

- `qwen35` 系列自带的 GGUF 元数据模板只允许 `messages[0]` 为 `system`，后续再出现
  `system` 会抛 `System message must be at the beginning.`。`qwen35-chat-template.jinja`
  把各位置的 `system` / `developer` 消息按顺序合并到开头 `system` 块中，其余渲染
  逻辑保持一致。
- 3 个 `llama-cpp-<id>.service` 均配置了针对 `podman-bonsai-*` 与彼此之间的
  systemd `conflicts`，与 `llama-swap` 的 `groups.bonsai` 配合确保单卡绝不并发驻留两个模型。

## 运维命令

```sh
sudo systemctl status llama-swap bonsai-tailnet-gateway
sudo journalctl -u llama-cpp-qwen35-9b-nvfp4 -u llama-cpp-qwen38-9b-slerp -u llama-cpp-gemma4-12b -f
```
