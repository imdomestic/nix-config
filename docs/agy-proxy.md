# agy-proxy：gizmo 上的 Gemini / OpenAI 兼容网关

程序、通用 NixOS 模块与协议文档已拆到公开仓库
[imdomestic/agy-proxy](https://github.com/imdomestic/agy-proxy)。本页只记录 fleet 的部署、凭据、
监控和客户端；接口行为、限制、CLI 与测试以[上游协议文档](https://github.com/imdomestic/agy-proxy/blob/main/docs/agy-proxy.md)为准。

`flake.nix` 的 `agy-proxy` input 跟随本仓库的 nixpkgs；`hosts/gizmo/system.nix` 直接加载
`inputs.agy-proxy.nixosModules.agy-proxy`，主机配置仍在 `hosts/gizmo/agy-proxy.nix`。
`packages.<system>.agy-proxy` 保留 aarch64-linux、x86_64-linux、aarch64-darwin 三个平台的
构建/缓存入口，使用各宿主的 pkgs。更新程序时只运行
`nix flake update agy-proxy`，不要顺便移动其他 inputs；系统部署仍是另一次明确授权的操作。

当前 pin 的 0.8.2 保留 CLI 1.5.22 的完整 UA/build，修复 0.8.1 错加
`X-Goog-User-Project` 导致的 `USER_PROJECT_DENIED`：Google 的内部 Code Assist 项目不是用户的
quota/billing project，consumer 适配请求不发该 header。原因和只读对照见
`docs/incidents.md#agy-consumer-quota-project`；[上游研究记录](https://github.com/imdomestic/agy-proxy/blob/main/docs/protocol-1.5.22.md)
已纠正探针的错误假设，并保留复现方式。这不恢复已停用的账号，也不改变“不自动重放生成、
不把 403 当 429”的边界。

后端只监听 `127.0.0.1:8319`（独立 `agy-proxy` 用户，私有 state 目录，内存上限 512 MiB），
经 gizmo 已有的 Tailscale HTTPS 暴露，不开放其他端口，也不暴露 native / 控制面 / 登录接口：

| 协议 | base URL |
| --- | --- |
| Gemini | `https://gizmo.inner.imdomestic.com/agy/v1beta` |
| OpenAI 兼容（`services.agy-proxy.openaiCompat = true`，默认关，gizmo 开着） | `https://gizmo.inner.imdomestic.com/agy/v1` |

调用用代理自己的 key：`Authorization: Bearer <key>` 或 `X-Goog-Api-Key: <key>`，两者同时出现必须
相同；拒绝 URL 里的 `?key=`，也不会把客户端 key 转发给 Google。Google OAuth 只在 gizmo 上。
这是订阅接口上的适配层，不是完整的 Google Developer API、Vertex 或 OpenAI 服务。
非官方客户端可能违反服务条款；账号停用风险见 `docs/incidents.md#agy-account-tos-ban`。

## 多个账号 {#accounts}

账号池、模型分配、session 粘性与 429 冷却策略见[上游说明](https://github.com/imdomestic/agy-proxy/blob/main/docs/agy-proxy.md#accounts)。
本机账号目录是 `/var/lib/agy-proxy/accounts/`，每个 `<名字>.json` 一个账号，目录 0700，文件 0600，
由服务用户持有。加账号或移走文件不用重启；不能把其他程序正在刷新的 auth 文件直接共享进来。

Google 以 `TOS_VIOLATION` 停用的账号仍会被分配请求，需要手动将其文件移到旁边同样私有的
`/var/lib/agy-proxy/retired/`；申诉恢复后再移回。不要把 403 当成 429，也不要自动重放生成请求。

## 单独的账号 {#dedicated}

`hosts/gizmo/agy-proxy.nix` 的 `dedicated` 把个别账号移出号池，交给只服务一个客户端的独立实例：
`agy-proxy-<名字>.service`，同一个服务用户、同样的沙盒和 client key，账号目录是
`/var/lib/agy-proxy-<名字>/accounts/`，各占一个 loopback 端口。nginx 只转发
`/agy-<名字>/v1/chat/completions` 这一个路径，原生 Gemini、Responses、模型列表和媒体接口都不对外。

| 账号 | 端口 | 客户端 |
| --- | --- | --- |
| `3208`（2026-12-18 的 `/quota`：Gemini 组含 Neon、Carbon、Helium、Hydrogen，另有 Claude 组） | 8320 | Max 的 `agy-3208` provider |

`agy-proxy-login` 只往号池目录写。要把账号放进独立实例，先照常登录，再把 `<名字>.json` 移到
实例自己的目录下（属主和权限不变）。号池在下一次分配时就不再用它，实例也不用重启。
文件同时在两个目录里会让两个进程各自刷新同一个 token，所以只能放一处。

## 额度 {#quota}

`GET /quota` 只在 loopback 上，nginx 不转发，要 proxy key；行为见[上游说明](https://github.com/imdomestic/agy-proxy/blob/main/docs/agy-proxy.md#quota)。
调用方要带 `Authorization: Bearer <proxy key>`（gizmo 上 `/run/secrets/agy-proxy/api_key`）。没有任何东西
定时调它，也没有 `agy_quota_*` 指标和告警（`docs/decisions.md#agy-no-quota-polling`）。每次调用在访问日志里
留一行 `action=retrieveUserQuotaSummary`。被停用的号在这里照样返回 200，403 只出现在生成请求上。

## 访问日志 {#access-log}

[日志字段和隐私边界](https://github.com/imdomestic/agy-proxy/blob/main/docs/agy-proxy.md#access-log)由上游维护。
`client` 是 nginx 给的 `X-Real-IP`（只在对端是 loopback 时采信），即 tailnet 来源；结合客户端
User-Agent 可以分辨 Max、gaoji、SillyTavern 等共用一个 proxy key 的客户端。
不记录 prompt、输出、proxy key 或 OAuth token；session 只记截短哈希。

成功的行是 notice（`<5>`），失败和传输错误是 warning（`<4>`）：gizmo 的 journal 只存 notice 以上，
`SystemMaxUse=100M`，一行约 400 字节。查：`journalctl -u agy-proxy --grep upstream_call`。
传输失败的 `diagnostic_id` 对应日志里的同一请求；排障记录见
`docs/incidents.md#agy-transport-generic-502`。

## gizmo 的凭据与登录 {#gizmo-login}

- 客户端 key：SOPS `secrets/clients/agy-proxy.yaml` 的 `agy-proxy/api_key`（当前读者由
  `flake/secrets.nix` 生成），运行时 `/run/secrets/agy-proxy/api_key`，经 systemd LoadCredential 传入。
  与 CLIProxy 的 key 不同。
- Google OAuth：`/var/lib/agy-proxy/accounts/<名字>.json`，一个账号一个，只由服务用户写；单账号时代的
  `/var/lib/agy-proxy/oauth.json` 在服务启动时（目录还空的话）挪成 `main.json`。client ID / secret 来自 SOPS
  `agy-proxy/oauth_client`，不进源码或 store。快到期（不足一分钟）时服务自己刷新并原子写回 0600 文件。
  ACL 与 unit 优先级的坑：`docs/incidents.md#agy-gizmo-systemd-credentials`。

加一个账号（或首次登录），在有浏览器的 Mac 上保持这个连接，`--account` 是它在目录里的名字：

```sh
ssh -t -o ExitOnForwardFailure=yes \
  -L 51121:127.0.0.1:51121 hank@gizmo.inner.imdomestic.com \
  'sudo /nix/var/nix/profiles/system/sw/bin/agy-proxy-login --account work'
```

终端打印 Google OAuth URL；用隐私窗口打开、选对账号并确认 consent，浏览器回到
`localhost:51121/oauth-callback` 经隧道到 gizmo。看到成功提示和预期 email 就可以退出，服务下一个
请求就读新文件，不用重启。同名账号已有文件时默认拒绝覆盖，重登要加 `--force`；不要了就删掉
`/var/lib/agy-proxy/accounts/<名字>.json`。登录辅助以 transient service（`agy-proxy-login`）运行，
十分钟超时；要取消就 `sudo systemctl stop agy-proxy-login`。本地端口被占时，`-L` 和 `--callback-port` 一起改。
不要把 callback URL、authorization code、refresh token 或 OAuth JSON 贴进聊天。
账号还得满足 Google / Antigravity 的地区、年龄、验证和资格要求；没有 project 时先去官方客户端开通。

取客户端 key（不要下载 OAuth 文件）并列出账号模型：

```sh
umask 077; mkdir -p ~/.local/state/agy-proxy
ssh hank@gizmo.inner.imdomestic.com 'sudo cat /run/secrets/agy-proxy/api_key' \
  > ~/.local/state/agy-proxy/client-key
curl -s -H "X-Goog-Api-Key: $(cat ~/.local/state/agy-proxy/client-key)" \
  https://gizmo.inner.imdomestic.com/agy/v1beta/models | jq -r '.models[].name'
```

401 是 key 错；未登录、凭据或 project 不可用是 503；Google 的 403 / 429 按它给的原因处理。
客户端的 base URL 要带它期望的版本前缀；如 Pi 1.5.2 要设到 `/agy/v1beta` 而非 `/agy`。

## 客户端

- pi、fx：不接 agy-proxy，没有 Gemini（`docs/decisions.md#pi-no-gemini`）。
- opencode（linwhite）：`home/linwhite/modules/opencode/` 的 `agy` provider 用 `@ai-sdk/google` 接原生
  `/agy/v1beta`，型号是 `lib/agy-gemini.nix` 的 Flash 系列；Chat 入口它不回传 `extra_content`。
- gaoji（tank）：`lib/gaoji-model-profiles.nix` 的 Gemini profile 全走 Chat 入口（`AGY_API_KEY`），
  默认、路由和看图的 profile 都是 Flash。
- SillyTavern：本机模型代理的 `/agy/v1/` 代为加上 client key（宿主机因此读
  `secrets/clients/agy-proxy.yaml`），连接 `agy · Gemini` 默认 `gemini-3.8-flash-tiered`。
- Max（maxx，tank）：provider `agy-completions`，`protocol = "chat"`，key 在
  `/run/secrets/maxx/agy-completions-api-key`，retries=0（避免把 429 自动重放）。Max 的 Chat 解析保留
  message / tool_call 上的未知字段，签名回放可用；没有 Gemini 原生协议。前台默认
  `agy-completions/gemini-3.8-flash-tiered`、effort `medium`；后台 agent 默认
  `taipan/qwen4-35b-a3b`、effort `high`，不走 agy。另有 provider `agy-3208`，只走 3208 那个号
  （[独立实例](#dedicated)），型号是 Flash、Hydrogen、Neon 和 Helium；`agy-completions` 另有 Carbon。号池的
  `/v1/models` 只列出 `gemini-4-neon-disabled`，但 `gemini-4-neon-{low,medium,high,xhigh}` 照样可用
  （2026-12-18 实测）。Helium 的 ID 是 `gemini-helium-{low,medium,high,xhigh}`，没有 `4`：
  `gemini-4-helium-*` 上游回 404（2026-12-19 实测）；另有 `-tiered-high` / `-tiered-xhigh`，没接。型号在 `hosts/tank/maxx.nix`，
  回归：`bash scripts/check-max-agy.sh`。

Home 客户端改声明后要激活对应 home 并重开，系统 switch 不会激活它们。Max 则是系统配置，
需要部署 tank 并重启 `maxx.service`，不支持热重载；已有会话的 `/model`、`/effort` 覆盖仍优先。

## 测试

Go 单元测试、race / vet、Nix flake 构建现在在[独立仓库](https://github.com/imdomestic/agy-proxy#development)里运行。
本仓库保留 `packages.<system>.agy-proxy` 构建入口、`scripts/check-max-agy.sh` 的客户端配置回归，
以及 `EVAL_JOBS=2 ./scripts/eval.sh` 的系统/home 求值。真实 live 测试必须显式传入 URL 和 key 文件，
会消耗账号额度；不要为验证一次源码移动而访问 live 服务或激活 gizmo。
