# CLIProxyAPI on gizmo

CLIProxyAPI 在出口点 gizmo 上（为什么不在 tank：`docs/decisions.md#cliproxy-on-gizmo`），
模块 `system/modules/cliproxy`，主机配置 `hosts/gizmo/system.nix`。客户端用的模型表在
`lib/cliproxy-models.nix`。Rewind 插件另见 [Rewind](../rewind.md)。

## 两个入口 {#entrypoints}

两个入口用同一份调用密钥、模型和 OAuth 凭据，都只在 tailnet 内可达：

| 入口 | 地址 | 用途 |
| --- | --- | --- |
| HTTP | `http://gizmo.inner.imdomestic.com:8317/v1` | pi、OpenCode 和服务端客户端 |
| HTTPS | `https://gizmo.inner.imdomestic.com/v1` | fx 等要求非 loopback 地址必须用 TLS 的客户端 |

HTTP 不重定向到 HTTPS。HTTPS 的 nginx 只代理 `/v1/`，不转发 `/v0/management/` 等管理路径。
调用用 `cliproxy/api_key`，不是 `cliproxy/management_key`。

HTTPS 由 `hosts/gizmo/cliproxy-https.nix` 提供：

- 复用本机 nginx，在自己的 MagicDNS 地址监听 443；上游是 CLIProxy 的 Tailscale HTTP 地址。
  `my.tailscale.bindServices` 在启动前确认 DNS 答案属于本机 `tailscale0`，不退回 wildcard；
  443 只在 `tailscale0` 放行。
- 证书走原生 `security.acme` 的 Cloudflare DNS-01，复用 `ddns/cloudflare_token`（SOPS template
  提供 `CF_DNS_API_TOKEN`）。查询用 `1.1.1.1:53` 绕开 MagicDNS 的 SOA 限制
  （`docs/incidents.md#gaoji-acme-inner-soa`）。不加公网记录，但证书透明度日志会记下这个域名。
- nginx 等证书签发后、启动前验证证书链和域名；ACME 的临时自签证书不算上线
  （启动顺序的坑：`docs/incidents.md#cliproxy-https-dns01-ordering`）。
- 关闭请求和响应缓冲，读写超时一小时，支持 SSE 和 WebSocket；请求体上限沿用 50 MiB。

fx 的自定义 provider 用 `openai-chat-completions`，`base_url` 填 HTTPS 地址，Bearer 从
`CLIPROXY_API_KEY` 取：

```sh
export CLIPROXY_API_KEY="$(cat ~/.config/sops-nix/secrets/cliproxy/api_key)"
fx ask --no-save "只回复 OK"
```

检查：

```sh
just check-sops gizmo
ssh hank@gizmo 'systemctl status nginx acme-order-renew-gizmo.inner.imdomestic.com --no-pager'
ssh hank@gizmo 'systemctl list-timers acme-renew-gizmo.inner.imdomestic.com.timer --no-pager'
```

端到端检查要用正常的 TLS 校验，不能用 `curl -k` 或 ACME 单元成功代替：HTTP / HTTPS
`/v1/models`、无密钥被拒、管理路径 404、Chat / Responses 流式输出，以及 LAN / 公网地址上没有监听。
gizmo 的系统在 r6s 上构建；网络或防火墙改动先 `test` 激活。

## 模型目录 {#catalog}

`services.cliproxy.settings.models.catalog` 加载 `lib/cliproxy-catalog.nix` 生成的完整目录：
以 `router-for-me/models` 的固定提交为基线（URL 和 SHA-256 在这个文件里），在指定 provider
分组里按 ID 合并补充定义——已有 ID 的未覆盖字段保留，重复 ID 先删后写。仓库里不放原始 JSON，
目录里也没有任何密钥。用完整官方快照而不是软件包内嵌的表，是因为官方目录多出的型号会在内嵌表里丢掉。

自定义目录是**整体替换**，不是增量补丁；指定本地目录后 CLIProxy 也不再回退到官方 URL，
周期刷新只重读同一个文件。所以：

- 不能拿一个只含新增型号的 JSON 当完整目录。
- 升级 CLIProxy 软件包不会更新这份快照；升级快照时同时改 helper 的提交和 SHA-256，并检查其他
  provider 没丢。

### Codex GPT 6.2 {#codex-6-2}

`lib/codex-6.2.nix`：`gpt-6.2-sol`、`gpt-6.2-astra` 只合并进 codex-plus / pro / team 分组
（Free 账号的原生目录里没有这两个），不建指向旧型号的别名。

| 型号 | Codex 默认上下文 | 原生目录 max_context_window | 输出 |
| --- | --- | --- | --- |
| gpt-6.2-sol | 500000 | 872000 | 128000 |
| gpt-6.2-astra | 272000 | 872000 | 128000 |

公开 API 写的是 1.05M，但这里走 Codex 账号链路，客户端先用 Codex 自己的默认预算，不悄悄开
extended-context。原生目录里的 ultra（自动任务委派）不标成 max；Sol 原生目录有 audio，
但公开 API 只声明 text / image，客户端也只声明这两种。`bash scripts/check-pi-codex62.sh`
检查 Pi 的模型定义和完整目录的分组、上下文、输出、档位与价格。

### Gemini 不在这里

Gemini（Antigravity 订阅）全部走 agy-proxy（`docs/agy-proxy.md`），型号数据在 `lib/agy-gemini.nix` 和
`lib/antigravity-hydrogen.nix`。gizmo 的 cliproxy 启动前把 `auths/` 里的 `antigravity-*.json` 挪进
`retired-antigravity/`，和 Vertex 一样，恢复旧的运行时文件也不会让路由回来。

### 生效

只改文件不生效：gizmo 要部署系统来加载新目录，Pi 要激活 home，Max 要重载配置。
不需要重新编译 CLIProxy。上线后检查公开 `/v1/models` 里有新 ID，再对每个 ID 发一个短请求，
确认 `response.model` 是对应的原始 ID 而不是被路由到旧型号。

## 用量 {#usage}

CLIProxy 自己不留请求日志。用量从两处来，都在 gizmo 上导出给 node_exporter
（`hosts/gizmo/llm-usage.nix`）：

- **每个请求的 token：** 开了 `usage-statistics-enabled` 之后，CLIProxy 把每个请求的用量放进一个队列，
  管理接口 `GET /v0/management/usage-queue` 取一条少一条，最多留一小时。`cliproxy-usage-metrics`
  每分钟取空一次，累加进 `/var/lib/cliproxy-usage/state.json`，导出
  `cliproxy_tokens_total{account,model,client,kind}`（kind 是 input、cached、output、reasoning；
  OpenAI 的 input 含 cached）和 `cliproxy_requests_total{account,model,client,failed}`。
  `account` 是 auths/ 里的文件名，`client` 是调用方的 tailnet 地址。只留这几项，不留内容、key 或 UA。
- **Codex 号的额度：** `codex-quota-metrics` 每 10 分钟用每个 Codex 凭据自己的 token 问一次
  `chatgpt.com/backend-api/wham/usage`（Codex CLI 显示额度用的同一个接口），导出
  `codex_quota_used_ratio{account,plan,window}`、`codex_quota_reset_timestamp_seconds` 和
  `codex_quota_up`（token 被吊销时是 0）。ChatGPT 只给百分比，不给 token 数。

一个号一周到底有多少 token，拿两者对照：一周窗口里的 `increase(cliproxy_tokens_total{account=…}[…])`
除以 `codex_quota_used_ratio` 的变化。h610 上的 `CodexQuotaHigh` 在比 5 小时长的窗口用过 80% 时告警。
