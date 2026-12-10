# 代理链路

境外出口的拓扑、试过的方案和还没做的事。

拓扑速记：gizmo（日本，主出口）作为 bridge 主动拨向各 portal 的 `interconn2`；
客户端连 portal 的 `client-in2`，流量经反向隧道从 gizmo 出去。2026-09-01 起 rpi4
（悉尼）也是 bridge，只接 h610 和 tokyo，作冗余出口，见
`docs/decisions.md#rpi4-portal-to-bridge`。gizmo 的管理面仍走 Tailscale；公网
IPv6 另配置了 [Hysteria2 UDP 443](#gizmo-hysteria2) 入口。

---

## 1. xmc finalmask（观望） {#xmc}

Xray 的 [PR #6210](https://github.com/XTLS/Xray-core/pull/6210) 加了一个叫 xmc 的
finalmask 传输层，用真实 Minecraft 协议做伪装。作者写它的动机基本就是这套部署：
国内中转机、HTTP/TLS 有备案问题、不想暴露第三方 SNI。它不需要 dest 拨号、不需要
证书、不需要备案——对"江苏家宽 IP 上跑着 www.aliyun.com"这种本就不合理的伪装来说，
换成"家宽上开了个 MC 服"确实更自然。

**当前不采用，三个理由叠加：**

- **要跑 prerelease。** xmc 在 v26.7.11 合入，而 XTLS 从 2026-03 起发布的全是
  prerelease，最后一个正式版是 v26.3.27。nixpkgs 的所有分支（含 master）都停在
  26.3.27——不是落后，是它跟正式版。用 xmc 就得自己 override 这个包（改 `version`
  / `hash` / `vendorHash`）并长期自己维护。
- **已知的认证前 DoS 没修。** [#6505](https://github.com/XTLS/Xray-core/pull/6505)
  是 VarInt 遇负值死循环，认证之前就能触发；[#6497](https://github.com/XTLS/Xray-core/pull/6497)
  是叠在 REALITY 下面时 panic——而那正是会用到的组合。两个 PR 都是 closed 但
  **merged=False**，且 `transport/internet/finalmask/xmc/` 至今只有两个提交
  （`35387572` 初始加入、`6ab123bf` 加 padding/keep-alive），修复没有以任何形式进代码。
- **客户端支持面未确认。** 如果只有 Xray-core 实现，那它只能用在 gizmo↔portal
  这条服务器对服务器的链路上；手机/电脑客户端（Egern、mihomo）用不了。这一点没查完。

**重新评估的触发条件：** #6505 那类问题真的修掉，且进了 XTLS 的正式版（不是
prerelease），且 nixpkgs 跟上。届时先只在 `interconn2`（唯一跨境的那段）上试，
`client-in2` 是境内到境内，按
[A Wall Behind A Wall](https://gfw.report/publications/sp25/en/)（IEEE S&P 2025）
GFW 不检查境内互通流量，那一段换不换伪装意义不大。

## 2. v6 节点从高端口搬到 443 {#v6-443}

已实测**电信不封 IPv6 入站 443**（从外部直连 `r5s.imdomestic.com:443` 成功）。
r5s / r6s / r2s 三台 portal 都只有 v6（rpi4 已不是 portal），可以把它们的
`interconn2` 从 2444 搬到 443，同时消掉 xray 那条
`REALITY: Listening on non-443 ports` 告警。

优先搬 `interconn2` 而不是 `client-in2`——gizmo 拨进来这一跳是跨境的，才是 GFW
看得到的那段。h610 是 IPv4 且 443 入站被电信劫持（TCP 能 SYN-ACK 但不回数据），
搬不了。

需要 portal 的监听端口和 gizmo 的拨号端口同步改，没有只加不改的路径。

## 3. sing-box 的 auto_redirect 与 CGNAT（2026-07-31，已放弃） {#singbox-cgnat}

2026-07-31 在 r6s 上试过 dae -> sing-box，回滚后 sing-box 模块已删除。留下的教训：
`auto_redirect = true` 把本机 TCP 在 nat output 链 `redirect` 到 lo，源地址仍是 WAN
地址；电信 PPPoE 给 r6s 的是 CGNAT 地址（`100.84.115.12`），撞上 tailscale 在 filter
INPUT 挂的

    ip saddr 100.64.0.0/10 iifname != "tailscale0" drop

于是只有路由器自己的 IPv4 全挂，LAN 和 IPv6 正常。nftables 里 `accept` 不终结，
在更早的链里放行没用；那条规则是 tailscale 自己管的链，改了会被覆盖。
`auto_redirect = false` 时 TCP 根本不进 tun，机制没查清。mihomo 为什么没有这个问题
见 [auto-redirect](#auto-redirect)。

## 4. 隧道抽风的根因（2026-07-31 实测） {#tunnel-root-cause}

症状：浏览器开网页"秒死"，过一阵自己好。

### 结论：是 h610 单独那一条跨境链路差，不是整体

从 gizmo 用 iperf3 打每个 portal（TCP 基线 + UDP 丢包）：

    portal      运营商    TCP 吞吐          UDP@30M 丢包
    shanghai    阿里云    220 / 211 Mbit/s  0.31%
    rpi4        移动      191 / 180 Mbit/s  0%
    r5s                   131 / 112 Mbit/s  6%
    r6s                    69 /  54 Mbit/s  4.8%
    h610        电信      4.82 / 3.64 Mbit/s  13%     <- 唯一的异类

**h610 比最好的慢 40 倍。** 而它的 RTT 是 89ms——在任何延迟检查里都健康，
这正是它能骗过所有按延迟选路的策略的原因。

> 早先这一节写的是「根因是 gizmo 那条路的丢包」，依据是 gizmo 上 5.5% 的累计
> TCP 重传率。那个结论**已被上面的对比推翻**：5.5% 是所有对端混在一起的数字，
> 而 h610 流量第二大、路最差，那个统计基本是它一家撑起来的。教训是聚合指标
> 不能用来给单条链路定罪。

### 用户可见的影响

从 h610 同时测直连和走隧道，各 160 次、间隔 2 秒：

    直连 www.baidu.com     失败   0/160  ( 0.0%)
    走隧道 1.1.1.1         失败  32/160  (20.0%)
    两者同时失败                0        <- 上行没问题
    只有隧道失败               32

失败成段出现（抓到 25 秒和 70 秒两个窗口）。20% 这个数字值得注意：dae 在五个
节点间分摊，**正好 1/5**——如果 h610 是唯一的坏路，数字完全对得上。这个假设
没有单独验证过。

### 已排除

h610 自身上行（直连 0/160 失败）、gizmo 的 CPU/内存（load 0.00）、gizmo 出网
（直连 60/60 全通）、网卡（errors/dropped 全 0）、检查目标本身、以及"流量压在
单个节点上"（实测五个 bridge 分布均匀，但注意那个计数里绝大部分是 dae 自己的
健康检查，不是用户流量，所以这条排除得不彻底）。

### UDP 在这条路上远好于 TCP

同一条 h610 链路：

    TCP        3.64 Mbit/s（10 秒内 431 次重传）
    UDP@10M    8.99 Mbit/s（9.2% 丢包）
    UDP@30M   25.8 Mbit/s（13% 丢包）

**UDP 送达是 TCP 的 7 倍。** TCP 把丢包当拥塞信号疯狂退避，而这里的丢包不是
拥塞造成的。这说明 hysteria2 那种带 FEC、拒绝退避的 UDP 传输在这条路上会有
数量级的改善。

**但 hysteria2 建不起来**：它是严格的 client→server，没有 xray `reverse` 那种
反向拨号，而 gizmo 的 IPv4 在 NAT 后（10.1.2.107）、IPv6 入站被 linwhite 家的
路由器挡着（实测发 UDP 到它两个公网 v6 地址都收不到）。要用得先请他开一个
UDP 端口。开了之后 gizmo 当 server、各 portal 当 client，反向隧道那套可以整个
拆掉。

### 结构性问题

**五个节点共用一个出口，冗余是假的。** 任何 gizmo 侧或跨境段的整体问题都会让
五个同时失效，没有健康节点可切。选路策略再聪明也救不了这一类。

## 5. 选路：延迟指标看不见这个问题 {#quality-routing}

h610 RTT 89ms、吞吐 4.8 Mbit/s、丢包 13%，而按延迟选路的策略认为它健康。
调研过的客户端里只有三个把质量纳入实时评分：

    vernesong/mihomo smart   延迟 + 丢包(TCP重传) + 吞吐
    Surge Smart Group        延迟 + 抖动 + 丢包（明确排除吞吐）
    Egern smart              延迟 + 抖动 + 成功率

upstream mihomo / sing-box / dae / Shadowrocket / Clash Verge / Karing /
Hiddify / NekoBox / Loon / v2rayA 全是纯延迟。dae 的五个策略
（random/fixed/min/min_avg10/min_moving_avg）没有任何丢包或带宽维度，
**指望调 dae 的 policy 解决这个问题是不可能的**。

上游 mihomo 明确不做：Clash Verge Rev 的 issue #7646 提了同样需求，维护者回复
「Mihomo Core 印象中没有直接提供测量带宽的 API…我对此 Issue 持否决态度」。

注意网上有博客声称 Hiddify「实时权衡丢包、RTT 和抖动」——**那是假的**，它的
`URLTestHistory` 结构体里只有 `Delay`，没有 loss 和 jitter 字段。

删节点不是解法：实测同一天内 rpi4 的延迟从 66ms 涨到 4.4 秒，而它的吞吐是
五条里最好的之一。链路质量随运营商、时段、v4/v6 大幅波动，要的是能感知质量的
选路，不是更短的节点列表。

## 6. r6s: dae -> mihomo(smart) 迁移记（2026-07-31 完成） {#r6s-mihomo}

三次踩坑，都不是配置解析问题——**三次 `-t` 校验全过，服务全起不来或不通**：

1. **geodata。** mihomo 启动时找不到 GeoSite.dat 就联网下载，而这时 dae 已被
   替换掉、没有可用代理，下载卡死、全家断网。dae 模块本来就有
   `assets = [v2ray-geoip v2ray-domain-list-community]`，写 mihomo 模块时漏了。
   修法：`geo-auto-update: false` + ExecStartPre 把 store 里的 .dat 软链进
   `/var/lib/private/mihomo`（要带 `+` 以 root 跑，服务是 DynamicUser，
   普通 tmpfiles 在 StateDirectory 建好前就跑了）。
2. **DNS 根本没流经 mihomo。** `dns-hijack` 只劫持**进入 tun** 的流量，而本机查
   127.0.0.53 走回环、LAN 客户端查网关 IP 是本机目的地址，两者都不进 tun，
   于是查询直接落到 resolved 配的国内上游拿回投毒结果。dae 没这问题是因为它在
   eBPF 层连本机查询一起拦。修法：把 resolved 的上游指向 `127.0.0.1:1053`。
3. **换 DNS 模式后必须 `resolvectl flush-caches`。** 两次"还是坏的"都是缓存
   残留（旧的投毒记录 / 旧的 fake-ip），不是配置没生效。

### auto-redirect：mihomo 和 sing-box 的关键差异 {#auto-redirect}

sing-box 那次断网是因为 `auto_redirect` 把本机 TCP 重定向到 lo，源地址仍是
CGNAT 的 100.84.115.12，撞上 tailscale 的
`ip saddr 100.64.0.0/10 iifname != "tailscale0" drop`。

mihomo 用 metacubex/sing-tun v0.4.21，选项名一样，但那条 lo 重定向
（redirect_nftables.go:63 的 `nftablesCreateRedirect`）被 `if AutoRedirectMarkMode`
包着，而 mihomo **只在用了 `route-address-set` / `route-exclude-address-set`
（rule-set 形式）时才开 mark mode**（listener/sing_tun/server.go:468），
sing-box 1.13 则是在 Linux 上无条件开启。

所以：用普通的 `route-exclude-address` 前缀列表排除 tailscale 段是安全的，
**绝不要**换成 `-set` 形式。已实测确认本机 IPv4 正常。

### 为什么用 redir-host 而不是 fake-ip

三个诉求指向同一个选择：

- **mihomo 停掉后还能上网**：fake-ip 的 198.18.x.x 被 resolved 缓存后，
  mihomo 一停全成死地址，连国内站点也不通。
- **不留指纹**：198.18.0.0/15 是 RFC 2544 保留段，正常网络里不该出现。
- **LAN 设备自己开代理不打架**：tun 的 dns-hijack 会截下 LAN 里某台机器自己的
  clash 发给 223.5.5.5 的查询。fake-ip 下它拿回 r6s 的假 IP 当成"真实 IP"，
  要是它也用默认的 198.18.0.0/15，它的 tun 还会把这些当成自己的假 IP 反查，
  查出毫不相干的域名。

代价（机制决定，配置绕不过）：IP->域名 的还原表是 4096 条 LRU
（dns/enhancer.go:188），淘汰后退化成按 IP 匹配；CDN 上几十个域名共用一个 IP
时 last-writer-wins，反查可能串。fake-ip 每域名一个独占假 IP 没这两个问题。

redir-host 必须把域名解析对（拿到毒 IP 就会去连毒 IP），所以配套的分流 DNS
不是可选项。一比一照搬 dae：

    dae qname(geosite:cn,...) -> alidns          ->  nameserver-policy
    dae fallback: alidns                          ->  nameserver
    dae response{ip(geoip:private)&&!qname(cn)}   ->  fallback + fallback-filter
    dae 国外 DNS 经代理                            ->  respect-rules: true

`respect-rules` 开了之后 `proxy-server-nameserver` 必须非空否则启动报错
（config.go:1426）——这个约束正好防住"要连代理得先问代理"的死循环。

### 迁移后实测

    google.com    200  0.86s     解析 142.251.23.113（真实，之前是投毒的 157.240.7.20）
    youtube.com   200  2.42s     AAAA 2404:6800:...（真实，之前是 2001::1）
    github.com    200  0.84s
    baidu.com     200  0.05s     直连

走代理失败率 4/160 (2.5%)。**但这不能和之前的 20% 直接比**——那是在 h610 上用
dae 测的，主机和软件两个变量都变了。要干净归因得在同一台上做 dae/mihomo 对比。

## 7. h610 试 mihomo 失败并回滚（2026-07-31） {#h610-mihomo-rollback}

r6s 迁移成功之后把 h610 也切过去，**cliproxy 随即不可用**，回滚到 dae。
r6s 保持 mihomo 不变。

症状：`POST /v1/chat/completions` 先是 500（超时 1m21s），随后大量 3ms 的 503。
cliproxy 报的是

    Post "https://chatgpt.com/backend-api/codex/responses": EOF

### 排除掉的（下次不用重查）

- **不是 DNS。** 一开始确实是 DNS：chatgpt.com 被解析到 `157.240.8.50` 和
  `2a03:2880:...face:b00c:...`（Facebook 的段，典型投毒）。根因是 fallback 用了
  DoT（`tls://8.8.8.8:853`）经代理出去，而这条链路丢包 13%，TLS 握手那次多余的
  往返经常超时，fallback 一失败就退回国内 DNS 的投毒结果。改成 `tcp://` 之后
  解析恢复正常（真实 Cloudflare 地址），**但 EOF 依旧**。
- **不是路由。** mihomo 日志明确记录
  `cli-proxy-api → chatgpt.com:443 match Match using im[...]`，流量确实经代理。
- **不是容器网络。** 容器 `--network=host` 出网正常，cliproxy 自己刷新 GitHub 上
  的模型目录成功。
- **不是凭据。** `1 clients (1 auth entries)` 正常加载。
- **不是节点。** 一度以为是：钉到 sh 成功、钉到 rpi4/h610 失败。但十分钟后同样
  钉 sh 也失败了 —— **那次成功是偶然，单次采样不足以下结论**。

### 没定论的

EOF 只发生在 `POST /backend-api/codex/responses` 这个长请求上，普通 GET 正常
（403 是 Cloudflare 对裸 curl 的正常防护响应）。dae 时代这个请求也要 6~16 秒
才回来，本来就在超时边缘。**怀疑**是 mihomo 与 dae 在长连接超时/缓冲行为上的
差异把它推过了线，但没有证据。

### 两个让调试变难的因素

- **cliproxy 的冷却机制**：一次失败后接下来几分钟全返回
  `auth_unavailable`，任何间歇性失败都被放大成持续不可用，每轮只有第一发是
  有效样本。
- **smart 组在节点间轮转**（实测 10 分钟内 sh 3 次 / rpi4 2 次 / r5s 1 次 /
  r6s 1 次），不收敛到最优。对普通浏览无所谓，对"一次失败就冷却"的服务是致命的。

### 下次怎么查

**别再拿 h610 当试验场** —— 它远程、无人、跑着 airport/matrix/livekit/headscale
一堆服务，不适合迭代式调试。正确做法是在 r6s 上部署一份 cliproxy，或者用 curl
构造等价的长 POST 反复打，在 dae 和 mihomo 之间做真正的 A/B（每次测之前重启
cliproxy 清冷却，或者直接绕开 cliproxy 用 curl）。

`hosts/h610/system.nix` 里 `my.mihomo.*` 那几行是注释掉的现成配置，
重新试的时候连同 import 一起放开即可。

---

## 8. mihomo 每隔几小时崩一次（2026-08-01，已修） {#mihomo-panic}

症状是「r6s 上 mihomo 过一段时间就退出」。7-31 20:27 部署，8-1 06:25 和 10:18
各崩一次，两次都是人发现断网手动重启才恢复的。

不是 OOM 也不是被 kill，是 panic：

```
panic: should never be called
main.main.func1                      main.go:87
net.(*Resolver).dial                 net/lookup.go:696
```

`main()` 给 `net.DefaultResolver.Dial` 装了个守卫，任何走 Go 标准库解析器的调用
都会打印全部 goroutine 栈然后 `os.Exit(2)`——mihomo 的 DNS 必须走它自己的解析
器，走到标准库就说明有 bug。触发它的链是 smart 组的「异常状态码检测」：

```
Smart.recordConnectionStats   smart.go:1536
→ Smart.checkNodeQuality      smart.go:1686
→ Smart.StatusTest            smart.go:1783
→ Proxy.StatusTest            adapter.go:399   client.Do()
```

某条走代理的 443 连接下行不足 0.03MB 时，它会拿这条连接的 Host 现场发一个
`https://<host>/?z=<random>` 探测。探测用的 `http.Client` 允许跟 3 次跳转，而它的
Transport **只设了 `DialTLSContext`，没设 `DialContext`**。一旦某次跳转落到明文
`http://` 上，net/http 就走 `DialContext`——nil——退回 Go 的零值 Dialer 和标准库
解析器，撞守卫。

坐实这一步的是崩溃现场的 goroutine 124318：`Transport.dialConn` 的 `targetScheme`
长度是 4（`"http"`，不是 5 的 `"https"`），`targetAddr` 10 字节 = 7 字符主机 +
`:80`。而整个函数里唯一的请求是从 `"https://"` 拼出来的，只能是跳转过来的。

**教训：要同时满足「走代理」「443」「下行 < 0.03MB」「跳转到 http://」才会中。**
这类依赖具体流量的崩溃，配置校验（`mihomo -t`、`just check-*`）一个都测不出来，
只能靠读崩溃栈。别看到「服务退出」就先怀疑 OOM/看门狗——`journalctl | grep panic`
是第一步。

`StatusTest` 是 vernesong fork 独有的，上游 MetaCubeX 没有这个函数；fork 里最后
一次改 `adapter/adapter.go` 是 2026-07-24，早于我们钉的 commit，所以上游没修。
当时用本地补丁 `pkgs/mihomo-smart/statustest-dialcontext.patch` 让跳转那一跳也走代理。

**2026-11-18 更新：** fork 在 2026-08-02 用 vernesong/mihomo#12（`a866d768`）修了
同一处，并且每一跳都按目标重新取拨号地址和 SNI。`rev` 已 bump 到这个 commit，
本地补丁删除。以后 bump 不能早于它。

同时补上了 `Restart=always` / `RestartSec=5s` / `startLimitIntervalSec=0`。nixpkgs
的 mihomo 单元默认 `Restart=no`，崩了就一直躺着；router 模式下 resolved 指向
`127.0.0.1:1053`，mihomo 没了 DNS 全瞎，等于整个局域网断网。**真正的痛点不是崩，
是崩了不回来**——关掉次数限制是故意的，对一台没人在旁边的路由器，「一直重试」
严格优于「试几次就放弃然后永久断网」。

---

## 9. gizmo Hysteria2 与 r6s / r5s 透明代理 {#gizmo-hysteria2}

- `gizmo.imdomestic.com` 由 DDNS 更新 AAAA，服务端仅在 `br-lan` 放行公网侧
  IPv6 UDP 443，不改 TCP 443。证书由现有 Cloudflare DNS-01 签发，客户端按域名验证。
  两端共享的认证密钥由 `secrets/clients/hysteria-gizmo.yaml` 提供，不复用临时测试密钥。
- r6s 移除 mihomo/TUN 和 9090 控制面，仍由 dae 做 LAN 透明代理和分流 DNS。
  日本组优先使用回环 SOCKS5 上的 Hysteria2，旧 portal 保留作健康检查回退，也不改其他客户端的 Xray 入口。
  Hysteria 客户端每次启动选公网 AAAA，QUIC 套接字绑定 `ppp0`，dae 对 `pname(hysteria)`
  强制直连；不要只靠域名规则识别纯 UDP 流量。
- r5s 自 2026-12-05 起同样使用(`system/modules/hysteria-client.nix`)。切换前在 r5s 本机实测：
  Hysteria2 约 12 MB/s、首字节 0.16–0.26 s;同时段 dae 原 im 组 0.3–3.3 MB/s、0.8–2.2 s,
  一次 40 s 超时。
- 2026-12-06 起客户端在 UDP 20000–29999 上跳端口(默认 30 s 一跳),gizmo 用 nft 把这段
  重定向到 443(`lib/hysteria-gizmo.nix`),443 本身仍可直连。linwhite 家的路由器对 gizmo 的
  入站 v6 UDP 不分端口一律放行，能挡住其他端口的只有 gizmo 自己的防火墙。
- 不带认证的 HTTP/3 请求会被反代到 `www.yahoo.co.jp`。伪装站点要选大陆直连能打开的：同日从
  r5s(移动)和 r6s(电信)直连实测,yahoo.co.jp、nhk.or.jp、jma.go.jp、japan.go.jp、
  sony.co.jp、global.toyota 都是 200;rakuten.co.jp、amazon.co.jp、nikkei.com 超时，
  uniqlo.com、tabelog.com 返回 403。实测方法：把 curl 复制成名为 `hysteria` 的文件，
  借 dae 的 `pname(hysteria)` 规则绕过代理，再用 `--doh-url https://223.5.5.5/dns-query` 解析。
- **IPv4 只能靠 Hysteria Realms 打洞(2026-12-08 起)。** gizmo 的 IPv4 在 linwhite 家
  NURO 标配的 NSD-G1000T 后面：没有端口转发可设，也不支持 UPnP/NAT-PMP/PCP。好在这层 NAT 的映射与目的地址无关
  (endpoint-independent),打洞容易。所以 gizmo 另跑 `hysteria-realm-*` 服务：同一套认证、证书和
  限速，每个 rendezvous 一个，本地端口各自固定(防火墙两个协议族都放行，450 Mbps 的总限速也覆盖它们)。
  realm 名字放在 sops 的 `hysteria/realm`:谁知道这个名字，谁就能查到 gizmo 的地址。
  - **两个 rendezvous(2026-12-09 起),列表在 `lib/hysteria-gizmo.nix`。** 公共的 `realm.hy2.io`
    (UDP 30443),和我们自己在 h610 上跑的 `realm.imdomestic.com:8443`(UDP 30444,token 在
    `hysteria/realm_token`)。后者是备份，防国内封掉一看就是 Hysteria 的 realm.hy2.io;它和 headscale
    一起挂在 nginx 的 8443 上，按 SNI 分流。rendezvous 只交换地址，不转发流量，所以换哪个都不影响速度：
    当天下午从 r6s 只走 IPv4 测，两边首次连上都要 4–9 s,吞吐都在 16–92 Mbps 之间。差别只在查地址这一步：
    从国内访问 realm.hy2.io(在 Cloudflare 后面)一次要 0.9–2.2 s,访问 h610 不到 1 s。
    剩下的时间耗在 STUN(三台服务器都在国外，丢一个包就要等 4 s 重传)和中日之间的 IPv4 线路上。
  - **只给 Clash,只进手动组。** Egern 文档里没有 realm 支持。实测(都只走 IPv4):
    - 悉尼(Superloop):这台 Mac 1.7–2 s 连上，Google 0.48 s,吞吐 86–105 Mbps。
    - 国内晚高峰(22:15):r5s/r6s 都在运营商级 NAT 后面，3–10 s 也能打通，但吞吐只有 0–8 Mbps;
      同时段绕过代理直连东京 Vultr 的 IPv4 也只有 0–1 Mbps,而同时段 IPv6 的 hy2 有 212–297 Mbps。
      所以在国内只有 IPv4 的网络上，还是走 VLESS 的 portal。
  - **realm 节点两个方向都用 Brutal(上行 100、下行 150 Mbps,2026-12-09 起)。** 当天 17:45–18:07
    从 r6s 只走 IPv4、数据在 gizmo 本机生成，每次测 10 s(单位 Mbps):
    - 下行：BBR 从 95 掉到 47;声明 100 稳定在 74–88,声明 200 是 79–106。声明 100 跑不满 100,说明非高峰时
      丢包就已经超过 20%:Brutal 最多只按声明值的 1.25 倍补发。
    - 上行：BBR 依次是 27、99、13、9;声明 50 稳定在 44–47,声明 100 是 65–94,声明 150 是 74–103。
    - Brutal 只按声明的速率发，不管客户端自己的线路有多宽，所以上行声明得比较保守。
    - 没有 fast open 的开关：sing-quic 的 hysteria2 客户端本来就把请求和第一段数据一起发出，
      应用第一次读数据时才去读服务端的应答，mihomo 也就没有提供 `fast-open` 选项。
- **打不了洞的 IPv4 客户端走 h610 中转(2026-12-10 起)。** 对称型 NAT 换一个目的地址就换一个出口端口，
  realm 打洞基本不可能。fendada 的 7945hx 在学校宿舍网和手机热点上都是这样:Tailscale 报
  `MappingVariesByDestIP: true`,也没有能用的 IPv6。于是 h610 在 UDP 30445 上只收 IPv4,
  转给 gizmo 的 IPv6 443(`hosts/h610/hysteria-relay.nix`)。订阅节点是 `imdomestic-gizmo-hy2-via-h610`。
  - 最初(当天上午)是 nginx 把数据报原样转发，TLS、认证和拥塞控制都是端到端的，SNI 写 gizmo 的域名，
    h610 的 dae 靠嗅探到这个名字直连。当天傍晚改成两段，见下面。
  - 瓶颈是 h610 的上行。当天 08:40 从 r6s 直接用 TCP 下载 h610 上的文件，单连接 44–51 Mbps、
    4 连接合计 45 Mbps。经 nginx 中转下载(08:44–08:46,各 3 次):BBR 42–45,声明 40 是 38,声明 150 是 45–46。
    当时据此让下行用 BBR:跑得一样满，而且 headscale 和 DERP 也走这条上行，BBR 会让，Brutal 不让。
    上传走的是 h610 的下行，节点按 100 声明 Brutal(没有单独测过)。
  - **当天下午改成下行也用 Brutal,声明 50 Mbps。** fendada 在宿舍网上测：下行 0.15 Mbps、上行 43 Mbps、
    ping 778 ms。同一时段 h610 的上行几乎空闲(0.3–4 Mbps),从 h610 经 Tailscale 直连 ping 他，3 组丢包
    45%、0%、41%,RTT 33 ms 到 1.1 s。丢包出在 h610 到他宿舍这一段，BBR 在这种丢包下会一路降到接近 0。
    r6s 测不出来，是因为电信到电信这段不丢包。
  - 先声明的是 100。fendada 再测：下行 36.75、上行 51.7 Mbps,ping 669–825 ms。下行已经顶到 h610 约 45 Mbps 的
    上行，声明得更高只会在那里排队、丢包，还会挤占同在这条线上的 headscale 和 DERP,所以改成 50。
  - 用 socat 临时转发时，10 次新连接里有 5 次握手超时;换成 nginx(`reuseport`,同一个客户端始终落在同一个
    worker、同一个上游套接字)后 9 次全部成功。
  - **当天傍晚改成两段 hy2。** h610 上跑一个 hysteria 服务端(`hysteria-relay-in`,自己的证书、
    `bandwidth.up` 封顶 50 Mbps,UDP 31000–31999 跳端口重定向到 30445),出站交给本机连 gizmo 的
    hysteria 客户端(`hysteria-relay-out`,IPv6 直连 443,Brutal 下行 100)。两段的 hysteria 进程都由 dae 的
    `directProcesses` 按进程名直连，不再靠嗅探：跳端口和长时间空闲后的新流，dae 看不到 SNI。
    - 为什么：客户端那段丢的包由 h610 在几十毫秒内补发，不再由 gizmo 隔着国际段重传。16:36–16:38 在 h610
      上用 netem 给发往 r6s 的这两个端口加 30% 丢包和 30 ms 延迟，各测 3 次 15 s 下载(都声明下行 50):
      两段 40.6–40.7 Mbps、Google 204 用时 0.6–1.0 s;端到端(临时 nginx 转发)24.2–26.1 Mbps、0.85–2.4 s。
      不加丢包时两者一样，都是 43–45 Mbps,顶在 h610 的上行。
    - **服务端要关 GSO(`QUIC_GO_DISABLE_GSO`)。** 开着的时候，只要包经过 nft 的 redirect,不管跳不跳端口，
      下行都只有 0.9–1.0 Mbps;直连 30445 不受影响，关掉 GSO 后两种都是 45 Mbps。gizmo 上同样做 redirect
      却没事，区别可能在 h610 出口是 ppp0。没有再往下查。
  - **mihomo 的两个坑。**
    - 它没有默认 STUN 服务器，不写 `stun-servers` 会直接报 `no STUN servers resolved`。
    - sing-quic 会同时开 v4 和 v6 两个套接字，并等两边的 STUN 都结束。在没有 IPv6 的网络上，
      只要列表里有带 AAAA 记录的服务器(例如 stun.nextcloud.com),v6 那边就要等 0.5+2+4 s 的重试超时，
      连接要 8 s。mihomo 1.19.34 也没有暴露 sing-quic 的 `IPVersion`,写 `ip-version: ipv4` 不管用。
    - 所以 STUN 列表只用没有 AAAA 记录的服务器(`lib/hysteria-gizmo.nix`),并设 `handshake-timeout: 30`,
      免得打洞慢的时候撞上 mihomo 5 s 的拨号超时。

切换先做 gizmo：确认关闭临时 `temp-hysteria.service` 后 UDP 443 能被正式服务接管，
并确认 `nixos-fw` 的 `temp-ports` 无 `udp . 443`、`/tmp/hy2` 已移除。继续前先确认
ACME 签发成功。如启动内核变化，按仓库规则用 `boot` 加授权重启，不做在线 `switch`。

r6s 切换后执行 `resolvectl flush-caches`，测路由器自身和 LAN 的 DNS、国内直连、国外代理，
并用 `curl --proxy socks5h://127.0.0.1:10808 https://example.com/` 考察 Hysteria2 本身
（避免把 dae 的旧节点回退误判成 Hysteria2 正常）。测速时同时在 r6s `ppp0` 与 gizmo `br-lan`
按实际公网 AAAA 抓取双向 UDP 443，并确认 `tailscale0` 没承载这条会话。

## 10. ARM 盒子的网络调优与 Hysteria2 的上限（2026-12-05） {#arm-net-tuning}

`system/modules/net-tuning.nix` 管 r5s、r6s、gizmo、rpi4:每个网卡的硬中断各占一核
(r6s 只用 A76 的 4–7),RPS/RFS 用其余核,`rmem/wmem_max` 16 MiB、`netdev_budget`
600,关 irqbalance;作为 Tailscale 出口转发 UDP 的 gizmo、rpi4 上行口开
`rx-udp-gro-forwarding`。r2s 当天连不上，仍是自己的脚本。

此前各台的手写脚本都没完全生效：r5s 没管 wan0,cpu0 的 `time_squeeze` 3772 次而其他核个位数；
gizmo 的脚本排在 `network.target` 后、网卡还没起来，RPS 全是 0;r6s 只设了 end0 两个队列之一。

几个坑：

- stmmac(RK 的 GMAC)执行 `ethtool -G` 会重置链路：PPPoE 会断，IRQ 会重新申请、亲和性丢失。
  ring 大小写在 `.link` 的 `RxBufferSize=`(r5s 的 wan0),不在启动脚本里改。
- rpi4 的 USB 网卡中断是 xhci 的，挂在 BCM2711 PCIe MSI 解复用之后，写 `smp_affinity`
  返回 EPERM,只能留在 CPU0。
- PPPoE 下 `rx-udp-gro-forwarding` 无效(GRO 不解 PPPoE),RPS 在 wan 物理口上按内层流分散即可，
  ppp0 不再设。

实测(R5S = RK3568 4×A55,gizmo 同款):

| | 调优前 | 调优后 |
|---|---|---|
| LAN 上 hy2 单连接，R5S 收(= r5s 作 client 下载) | 342–418 Mbps,一核 100% | ~396 Mbps,最高核 84% |
| LAN 上 hy2 单连接，R5S 发(= gizmo 作 server) | 358 Mbps | 349–370 Mbps |
| r5s 经 gizmo 真实下载 ~100 Mbps 时总 CPU(/400%) | 110–140%,cpu0 最高 | 97–146%,四核均匀 |

单连接上限约 350–400 Mbps,卡在 hysteria 进程本身(~2 核);`GOGC=400` 无差别。

真正的瓶颈是跨境段，不是 CPU 也不是宽带。12-06 早上 8 点半用 Ookla 直连实测(二进制改名成
`hysteria`,绕过 dae):r5s 移动 ~1 Gbps / 104 Mbps,下行受 wan0 的千兆口限制;r6s 电信
2.26 Gbps / 114 Mbps。同一时间经 hy2 测东京、千叶的节点，下行正好被 Brutal 声明值封顶
(r5s 188/200,r6s 147/150),上行(BBR)105–122 Mbps,等于国内宽带的上行。
gizmo 所在的 linwhite 家是 NURO 光 2G(So-net,AS2527;gizmo 经家里路由器 NAT,2.5G 口),
Ookla 多连接到东京/千叶 4 个节点：下行 2.07–2.08 Gbps(套餐上限)、上行 ~595 Mbps,v4/v6 一样，
gizmo CPU 有余(2026-12-06 早上测;单连接 curl 只有 ~830 / ~400)。

跨境段随时段变化很大。12-05 下午到晚上,hy2 下载 r5s ~100 Mbps(移动 v6)、r6s 45–55 Mbps
(电信 v6,到 gizmo RTT 144 ms),Brutal 声明翻倍也不涨。12-06 早上 7–8 点(北京时间)
从 gizmo 本机的 HTTP 源 4 路并发下载 15 s,同时按秒记 gizmo 的 br-lan tx:

| | 下载 | gizmo 实际发出 |
|---|---|---|
| r5s BBR | 260–280 Mbps | 405–435 Mbps(1/3 是重传) |
| r5s Brutal 100 / 150 / 200 / 250 | 92 / 146 / 195 / 243 | 104 / 157 / 210 / 275 |
| r5s Brutal 300 | 275 | 373 |
| r6s BBR | 380–405 Mbps | 420–445 Mbps |
| r6s Brutal 60–250 | 声明值的 96% | 声明值的 105% |

- Brutal 在路径容量以下几乎不丢包，超过后按 loss 补偿最多发到声明值的 1.25 倍
  (`minAckRate = 0.8`)。固定一个值，早上会偏低，晚高峰又会对着拥塞路径持续灌包。
  12-07 晚上起两台都用 Brutal 300(`my.hysteriaClient.downMbps`),能多拿一点是一点。
  gizmo 上有两道上限:server 的 `bandwidth.up = 400 mbps` 封顶每个 client 的声明值;
  `hysteria-shaper.service` 在 br-lan 出口用 HTB 把 hy2 发给 client 的流量合计限在 450 Mbps,
  按源端口 443 和 20000–29999 匹配(跳端口的回包到 tc 时源端口已还原)。
- 12-07 20:15(北京时间)晚高峰，同样的方法(gizmo 背景流量 ~1 Mbps):

  | | 下载 | gizmo 实际发出 |
  |---|---|---|
  | r5s BBR(跳端口 / 固定 443) | 13、189 / 244 | 22、269 / 357 |
  | r5s Brutal 80 / 120 / 160 / 200 / 250 | 76 / 116 / 155 / 180–191 / 237 | 107 / 166 / 202 / 254 / 316 |
  | r6s BBR(跳端口 / 固定 443) | 176–181 / 160 | 237–245 / 216 |
  | r6s Brutal 50 / 80 / 120 / 150 / 200 / 250 | 47 / 70 / 96 / 109–119 / 132 / 165 | 62 / 93 / 128 / 148 / 175 / 217 |

  晚高峰丢包 25–30%(早上约 8%),但容量没有掉：r5s 仍能跑到 ~240。12-05 下午到晚上的
  ~100 / ~55 是单连接、以 Cloudflare 为源测的，偏低可能来自测法，也可能是那天的线路。r6s 上 Brutal 实际发出的量不超过
  声明值，下载只有声明值的 66–75%,不如 BBR。跳端口和固定 443 没有可见差别。
- 12-07 21:00–21:11 晚高峰，把 gizmo 的封顶临时提到 400,临时 client 连正式 server(跳端口和固定 443):

  | 声明 | r5s 下载 / gizmo 发出 | r6s 默认窗口 | r6s 64 MB 窗口 |
  |---|---|---|---|
  | 250 | 227–237 / 305–320 | 139 | — |
  | 300 | 245–278 / 353–388 | 151–174 | 180–200 |
  | 350 | 242–246 / 369–382 | 168 | — |
  | 400 | 256 / 416 | 163 | 210–214 |
  | BBR | 241–252 / 355–365 | 117–189 | 169–208 |

  r5s 的路径在 250–280 封顶，再加声明值只多丢包。r6s 的 Brutal 发不到声明值，gizmo 发出量停在
  ~230,瓶颈是 quic-go 的流控窗口(默认单流 8 MiB、连接 20 MiB,负载下 RTT 被拉长后跑不满):
  窗口提到 24 / 64 MiB 后 Brutal、BBR 都快了 ~30%,再提到 48 / 128 MiB 没有变化。r5s 不受窗口影响。
- server 端的 `bandwidth.up` 只封顶声明了带宽的 client(`core/server/server.go`),
  不声明的 BBR client 不受限。两台同时用 BBR 跑满时，合计 ~850 Mbps,超过 gizmo 的上行。
- server `congestion.bbrProfile: conservative` 会崩到 3–47 Mbps。已在 8443 端口上用
  standard 对照过，和 443 一样，所以不是端口造成的。
- 测速源别用 `speed.cloudflare.com`:连续下载几 GB 后，gizmo 的出口 IP 会被 429,
  只返回 1 字节。早先"大文件只回 1–2 字节"也是这个原因。

## 改代理配置前先跑这几个

```
just check-sops      声明的密钥在 sops 文件里真的存在吗
just check-tunnels   bridge/portal 两端的 reverse-* 域名对得上吗
just check-xray      生成的配置 xray 真的能启动吗
```

这三条各自对应一次真实事故：shanghai 自 `e55593c` 起就因为 psk 键名不对而不可
部署却没人发现；shanghai 的 portal 域名被写成了目录名（`reverse-shanghai` vs
`reverse-sh`），两端对不上、隧道静默不通而 `nix eval` 照过；批量改写把三台的
`realitySettings` 变成空块，一样通过求值，直到 xray 启动时报 `empty "password"`
才暴露，r6s 因此宕了半小时。

但要清楚它们的边界：**只能证明配置能被解析和初始化，不能证明流量真的通。**
