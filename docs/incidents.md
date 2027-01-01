# 事故与排查记录

代码里放"这行为什么这么写",这里放"那次到底怎么回事"。

判据:如果一段注释回答的问题不是「读者盯着这行时会冒出来的」,它就该在这里。

## 2027-01-02 · asahi 的 GNOME 动画忽快忽慢，是 CPU 升频跟不上 120 Hz {#asahi-animation-judder}

显卡渲染正常、CPU 几乎空闲，动画却一卡一卡。用 `dcp:iomfb_swap_complete` 事件量概览动画的
换帧间隔，单位是 120 Hz 的一格（8.3 ms），准时 = 1 格：

| 条件 | 准时的比例 |
|---|---|
| schedutil（默认） | 约 70% |
| performance | 约 98% |
| schedutil，关掉 Blur my Shell | 更差，约 27% |
| schedutil，gnome-shell 的 uclamp.min = 400 | 约 76% |
| schedutil，gnome-shell 的 uclamp.min = 500 / 600 / 700 | 约 98% |

两帧之间 CPU 大多空着，schedutil 看到的负载低，就停在低频上。小核的 capacity 是 485，
500 刚好高过它，估计也让 gnome-shell 留在了大核（没有单独验证）。只给 gnome-shell 设下限，其余程序照常省电；电池影响没有量。

- **误导：** 先怀疑模糊扩展，关掉后反而更差。调 `rate_limit_us` 也没用，它本来就是 75。
- **坑：** 子进程会继承 uclamp，从 GNOME 打开的应用也会一直高频。`uclampset --reset-on-fork`
  没有效果，要另用 `chrt --reset-on-fork`，而且只对主线程用，免得动到 KMS 线程的调度策略。

## 2027-01-02 · tank 夜间构建写满磁盘，Max 的 VM 全部失联 {#tank-syncfs-vms}

00:18 起 21 个 VM 陆续不回应，max 停掉重启也起不来，到 00:33 全部放弃；00:38–00:45 有人用
gaoji 账号逐个 `systemctl start` 才恢复。

- flake-updater 00:14:38 开始构建 63 个系统和 home，00:16–00:34 往 store 里加了约 64 GiB
  （narSize 合计）。脏页从 10 MB 涨到 4.8 GB，之后一直在 4–4.7 GB；sdd 占用率多在 90% 以上，
  写延迟从 3 ms 到 40–70 ms。
- VM 里一 sync，virtiofsd 就在宿主机上调 `syncfs`，刷的是整个 bcachefs，包括 Nix 刚写的。
  同一个文件系统同时只有一个 syncfs 在跑，其余等锁（内核的 hung task 里，一个停在
  `wb_wait_for_completion`，别的停在 `sync_inodes_sb` 的锁上）。排头的那个等了 6 分钟以上。
- virtiofsd 的 `--thread-pool-size` 默认是 0，一个请求不返回，这个 VM 的 /work 就停了
  （按启动参数和内核堆栈推断，没有复现）。卡在内核里的 virtiofsd 连 SIGKILL 也杀不掉，
  所以同一个 VM 重启也起不来。

12-30、12-31、01-01 的 00:14–00:20 也各有几个 VM 失联，只是脏页高的时间短，没有全倒。

误导：症状和 12-18、12-22 的 Bad page map（#tank-cpu-mapcount）一样，时间也一样，但这次内核里
没有新的坏页。锁的持有者中途换过人，说明前一个 syncfs 跑完了，是慢，不是死锁。

处理：`hosts/tank/system.nix` 把 `vm.dirty_bytes` 设为 512 MB、`vm.dirty_background_bytes`
设为 128 MB。效果要看之后几晚的构建。还不够的话，把 /var/lib/maxx 放到单独的文件系统上。
没查出来的是 VM 里哪个程序先调的 sync。

## 2026-12-29 · rpi4 的上网间歇性丢包 {#rpi4-wan-loss}

悉尼这条线（300M）时不时丢 10–20% 的包，单连接下载掉到 1 Mbps 上下，游戏也卡。

ping_exporter 从 10-25 起 66 天的记录，按 2 分钟一格，rpi4 到 gizmo 和 encore 同时
丢 8% 以上才算：33 天里有 68 次，合计约 13 小时。

- **多数和自己的流量无关。** 约八成的格子里下行不到 50 Mbps；12-28 14:16（悉尼时间）
  起丢了约 200 分钟，当时下行只有 0.1 Mbps。WAN 口上 300 个 ping 全部发出，回来
  250 个；网卡错误计数全是 0，到上级网关 172.20.0.1 的 ARP 20/20 有回应。丢在上级
  网络，只能报修。
- **少数是自己下载跑满的。** 晚上下行超过 100 Mbps 时约 20% 的格子丢包，低流量时
  1–2%。`end0` 上的 CAKE 只针对这一种：跑满下载时交替开关各三轮，关着 420 个 ping
  丢 41 个，开着一个没丢，下载都在 270 Mbps 左右。部署后又测了三次满载，两次没丢，
  一次丢了约 4%，没查出原因。

误导：按小时平均的丢包率几乎是 0，要看 2 分钟一格才看得出来；一开始还怀疑过 WAN 口
的 USB 网卡和网线。

## 2026-12-27 · taipan 的 Muse Glimmer 换到 vLLM main（145e89dc），去掉 PR 文件 {#taipan-muse-glimmer-vllm-main}

vllm-project/vllm#75696 12-21 合进 main，之后又有 `5abeebdb`（vision 峰值显存 −3.7 GiB）和
`f84f11ae`（decoder 优化）。v0.36.0（12-25）走的是更早的 #51655 那条支持，这几个都不在里面，所以
镜像用 main `145e89dc`（12-27）的 post-merge CI 构建，版本 `0.36.0rc1.dev901`。模型代码搬到了
`vllm/models/muse_glimmer/`，PR 的 `muse_glimmer.py` 不再挂载。drafter 的 `DFlash2DraftModel`
现在注册到 `qwen3_dflash2`，但它继承 `qwen3_dflash` 的 `DFlashQwen3ForCausalLM`，BF16 占位层还在，
`dflash-meta-placeholders.patch` 原样打得上、仍然需要。参数一项没改：KV 1.6 GB 仍是 344,774 token，
加载 18.21 GiB，空闲 22,620 MiB。冷启动 151 s，旧镜像热缓存 61 s（新版本的 compile 缓存要重建一次）。

同一个脚本、同一张卡，先跑新镜像（8115 端口单独起的容器），再跑旧的生产容器，温度 0 除注明外：

| 测试 | 旧 0baddc70 + PR 文件 | 新 145e89dc |
|---|---:|---:|
| 启动后第一个请求就是 4.5K prompt | 正常 | 正常 |
| 写代码，effort low，单路 decode | 251 | 260 |
| 写代码，effort high，单路 | 146 | 161 |
| 文章，温度 0.7，ignore_eos | 118 | 118 |
| 两路并发合计 | 467 | 538 |
| prefill 57K / 114K / 201K（tok/s） | 7,227 / 5,694 / 4,289 | 7,656 / 5,957 / 4,430 |
| 196K 大海捞针（两处） | 都对 | 都对 |
| 色块图 / 2400×3200 大图 | 对 / 正常 | 对 / 正常 |
| 40 张 1568×1176（9.4 万 token） | 28.9 s | 25.8 s |
| 全部跑完的显存峰值 | 23,698 MiB | 23,744 MiB |

这里的单路数字比 `#taipan-muse-glimmer` 表里的低（373 vs 251），是提示词和 max_tokens 不同，不是退步：
同一脚本下新旧对比才算数。vision 那 3.7 GiB 在这里看不出来：编码器一次一张图、预算 4096 token，
峰值和旧的一样，余量照旧约 280 MiB，所以 KV 不加。

同天量了功耗（nvidia-smi 5 Hz 采样，功耗墙 575 W，卡未加载模型时 P8 约 30 W），vLLM 这版对 NInfer-all
2026-12-23.1 上的 Muse uncensored（结构相同，只差消融）：载入后空闲都是 65–68 W；单路 decode vLLM
323–359 W、NInfer 387–430 W，但 NInfer 更快，每 token 能耗几乎一样（写代码 low 1.23 vs 1.32 J/tok，
high 2.20 vs 2.06，文章 3.01 vs 2.98）；两路并发 vLLM 399 W、0.76 J/tok，NInfer 455 W、2.00 J/tok；
114K prefill vLLM 498 W、83.5 J/1K token，NInfer 570 W（顶到功耗墙）、95.8 J/1K token。

## 2026-12-28 · seraph 进不去 Windows：每次开机重写引导文件，写到一半被硬重启 {#seraph-windows-esp-torn-copy}

从 Windows 重启后先进了 NixOS，再重启，Windows 就进不去了。`seraph-boot-entries.service` 每次开机都用
`cp -r` 把整个 `EFI/Microsoft` 从 Windows ESP 重写到 `/boot`，内容没变也写，写完不 `sync`。03:03:39 写完，
日志在 03:03:44 突然中断，没有关机过程。下次开机 fsck 报 `windows.efi` 的簇链长度是 0，截成了空文件，
几个 `kd_*.dll` 也一样；systemd-boot 那次的 `LoaderEntries` 里没有 `windows.conf`，只有自动探测的
`auto-windows`。之后服务又复制了一遍，文件恢复成和 Windows ESP 一致。

误导人的地方：等能登录上去查时，服务已经把文件修好了，`/boot` 看上去一切正常，要看这次开机的
`systemd-fsck` 日志。Secure Boot 开着、`/boot` 里还有一个更新的 `bootmgfw.efi`，也都像原因，但 Windows
在前一晚的同样条件下启动过。另外 Windows 把硬件时钟当本地时间，它写的文件时间比实际慢 9 小时。

处理：只写内容有变化的文件，先写临时文件并 `sync`，再换名。前几次 NixOS 启动后两个 ESP 也都带着
未正常卸载的标记，为什么没有正常关机没有查。

## 2026-12-23 · taipan 的 NInfer-all 升到 2026-12-23.1，Muse 的 prefill 分块钉回 512 {#taipan-ninfer-all-1223}

Muse Glimmer uncensored（原 2026-12-20.3）和 Gemma 4（原 2026-12-17.2）都换到 `cuda13.4-5886daa488ae`。
两个模型的制品都没换。测试时 llama-swap 先停掉，容器在它外面单独起，新旧镜像跑同一个脚本，温度 0。

新版把 `--prefill-chunk` 的默认值从 512 改成 1024。Muse 的工作区因此从 1328 MiB 涨到 2043 MiB，
启动后显存只剩 87.8 MiB（旧版 299.8）。文字测试全过；第一个看图请求时 cuBLAS 建不起句柄，接着
`bf16_general.cu` out of memory，进程段错误退出。误导我的是启动日志：池子、页数和 vision 那几行
跟旧版一模一样，日志里只有 `prompt chunks of 1024 tokens` 这一处不同。钉回 512 后剩 653.8 MiB，比旧版还多。
1024 只让 425K 的 prefill 快 7%（145 s 对 156 s），不值这点余量。

| Muse（2 路，524K，nvfp4 KV） | 旧 12-20.3 | 新，chunk 512 |
|---|---:|---:|
| 写代码 effort low / high，decode tok/s | 397 / 265 | 405 / 266 |
| 写文章 | 127 | 127 |
| 两路并发合计 | 191 | 182 |
| 9.6 万 token prefill / 同前缀追问首 token | 15.5 s / 0.26 s | 15.4 s / 0.28 s |
| 42.5 万 token prefill，7% 和 83% 两根针 | 155 s，都对 | 156 s，都对 |
| 20 张 1568×1176 图 | | 20/20，13 s |

看图、工具调用、开锁原理（原版会拒）新旧都过。Gemma 4 没改配置（它的分块本来就是 1024），新旧数字在
误差以内：decode 541，两路合计 609，18 万 token 的 prefill 36.8 s 对 35.2 s，20 张图 20/20。18 万 token 时
83% 处的那根针新旧都答错，答成 7% 处的口令；换掉前缀、不走缓存再问还是错，所以是模型本身的问题，不是缓存。

## 2026-12-23 · seraph 的模型请求大面积超时：网卡发送队列卡死，不是 tailscale {#seraph-nic-tx-timeout}

从 encore 请求 seraph 的模型总是网络超时。模型服务在跑，GPU 正常，卡的是有线网卡 RTL8126A（`enp11s0`，
r8169）：平均约 30 秒报一次 `NETDEV WATCHDOG: transmit queue 0 timed out`，每次卡 5 秒以上。40 秒采样里
encore 到 seraph 的局域网丢包 84%、tailnet 丢包 97.5%，gizmo 到 seraph 丢 90%；同一时间 encore 到
路由器和 gizmo 都不丢包。

从 12-23 03:29 那次开机约 1 分钟后开始，到 20:31 约 1900 次，之前两周的日志里没有。内核 7.3.10
前一天已经跑过 6 个多小时没出错；驱动在第一次超时后关掉了 ASPM，照样卡。12-24 机器在 Windows 里，
同一块网卡、同一根网线 30 秒不丢包（只测了 ping，没有压负载）。为什么偏偏是这次开机，没有查清。

误导人的地方：`tailscale status` 里 seraph 的直连地址是 `10.42.1.0`，也就是 flannel 的地址，看上去像
路由绕进了 Pod 网。它确实绕了：tailscaled 把 flannel.1 的地址也报成端点，encore 和 seraph 在同一个
k3s 集群里，互相探得通。但局域网直接 ping `10.1.2.194` 一样丢包，所以它不是这次的原因。

处理：`system/modules/vex/tailscale-underlay.nix` 在两台上丢掉进出 flannel.1 的 tailscaled 报文，
两台之间不再把 flannel 地址选作直连路径。网卡的问题没有改配置。

## 2026-12-22 · tank 的 Bad page map 是 CPU 满频高温时丢了进位，不是 bcachefs {#tank-cpu-mapcount}

换上 bcachefs 1.40.2 之后（#tank-bcachefs-mapcount），12-21 00:15 和 12-22 00:21 又各出现一波，
都在 flake-updater 的夜间构建里，报错的进程是 nix-daemon 和 cc1。这次开机一共坏了 4 个页。

推翻上一条结论的有两点：

- 其中一页是 nix-daemon 堆上的匿名页（`anon flags`、`file:(null)`、order 0），不经过任何文件系统。
  上一条用 order-8 大 folio 记账出错来解释，对一个普通 4K 页说不通。
- 释放时报 `nonzero mapcount`，原始值是 `0xfffffeff`。没映射的页 `_mapcount` 是 -1，也就是
  `0xffffffff`；第一次映射时加 1，进位要从第 0 位一直传到第 31 位。如果在第 7 位进到第 8 位时断了，
  结果就是 `0xffffff00`，即 `mapcount:-255`，再减 1 就是 `0xfffffeff`。上一条记的 `0xffffff1c`
  （本该是 `0x1c`）也是这样：先断进位得到 `0xffffff00`，之后又映射了 28 次。所有坏页都正好少 256。
  随机翻位不会每次都落在同一位；最长的进位链，恰恰是时序余量不够的 CPU 最先算错的地方。

开始出错的时间都对得上满频和高温（Prometheus 里 tank 的 node 指标，各取出错前 10 分钟内的最大值）：

| 开始出错 | CPU 忙 | 最高温度 | 平均频率 |
|---|---|---|---|
| 12-17 20:46 | 26% | 86°C | 3396 MHz |
| 12-18 11:24 | 69% | 91°C | 3316 MHz |
| 12-20 00:17 | 78% | 91°C | 3435 MHz |
| 12-21 00:15 | 69% | 91°C | 3492 MHz |
| 12-22 00:21 | 58% | 91°C | 3492 MHz |
| 平时（对照） | 11–12% | 56–57°C | 约 2200 MHz |

CPU 是 E5-2666 v3，BIOS 开了全核睿频解锁，20 线程满载时都在 3.48 GHz。内存是带 ECC 的 RDIMM，
但这块板没有开 ECC（dmidecode 报 None），所以出了错既不会被纠正，也不会被记录。

误导人的地方：

- 上一条用 refcount − mapcount 算出固定的 256，这一步是对的，但随后把"不是一两个比特翻转"推成了
  "不是硬件"。硬件出错不只有内存翻位，CPU 算错一次加法同样能给出一个整齐的数。
- 三次开机用的都是同一个模块版本，看起来"一直没变的是模块"。其实一直没变的还有 CPU 和散热。
- 出错前常有明显的内存压力，但内存压力和满载构建是同时来的，看上去才像诱因。
- 没有段错误、编译器 ICE 或校验和错误，并不能说明 CPU 没算错。mapcount 是内核少数会自己核对的计数，
  别处算错大多悄无声息。bcachefs 的校验和是在数据算出来之后才算的，挡不住这种错。高负载时算出来的东西，
  比如夜间构建的产物、写进盘里的数据，同样可能悄悄错了。

处理：12-22 在 tank 上手动 `echo 1 > /sys/devices/system/cpu/intel_pstate/no_turbo`，频率封顶在
2.9 GHz；当天又写进了 `hosts/tank/system.nix` 的 tmpfiles 规则，重启后也生效。先观察几次夜间构建。已经坏掉的页在重启前还会被反复报（比如 cc1 那页，
pfn `0xc49dee`），所以要看有没有出现新的 pfn。确认之前，bcachefs 1.40.2 和 LTS 内核都先不动。

12-22 14:42 重启后，在 no_turbo 下做了一轮检查，什么也没查出来：`bcachefs scrub /` 两块盘共 1.2T，
corrected 和 uncorrected 都是 0；`nix-store --verify --check-contents` 没有报任何路径；
SQLite 用 `PRAGMA integrity_check` 查了 Max 的库、grafana 和两个 maxx 旧备份，MariaDB 用 `mariadb-check`，
两套 PostgreSQL 用 `pg_dumpall` 整个读了一遍，全都正常。这些检查只能发现写进去之后才坏的、
或者结构被打乱的数据。构建时就已经算错的产物查不出来：11-06 以来 tank 本机构建的路径有 14,377 个，共 23 GB。

关掉睿频没有止住。12-22 20:01（rustc）和 12-23 00:18（夜间构建里的 nix-daemon）又各坏了一页，
数值还是少 256；23:30 `nix-store --check` 自己段错误了一次。当时频率确实封在 2.9 GHz，
但封装温度照样到 91°C，这正是它的 TjMax（`0x1a2` 里的 Temperature Target 是 `0x5b`），
开机 24 小时里封装已经降频了 178 万次，加起来 78 分钟。所以只降频不够：
满载下散热跟不上，到了 TjMax 就开始降频。另外 `intel-undervolt read` 显示 BIOS 给 core 和 cache
都设了 **-50.78 mV** 的电压偏置，关睿频并不会把它撤掉。降压后的 CPU 在最高温下丢最长的那条进位链，
和这里看到的数正好对得上。12-23 14:58 用 `intel-undervolt apply` 在运行时把五个电压平面的偏置都设成了 0 mV，重启后会回到 BIOS 的 -50 mV；睿频照旧关着。

## 2026-12-21 · taipan 加 Muse Glimmer uncensored（NInfer-all，单请求 524K） {#taipan-muse-glimmer-uncensored}

制品是 HF `WaveCut/Muse-Glimmer-1.5-30B-Uncensored-NVFP4-NInfer-all`（revision `f3463a1f`）：
Meta 的 NVFP4 包加 OpenUncensored 的运行时消融（o − s·v(v·o)），带 DFlash-2 草稿和 vision，
文件 19,308,251,140 字节，sha256 `6bebf193…`，和模型卡一致。要 NInfer-all 2026-12-19.6 以上，
镜像固定在 `cuda13.4-28179d612263`（2026-12-20.3 release）。作者只验证到 131,072 token。
不消融的同款（`WaveCut/Muse-Glimmer-1.5-30B-NVFP4-NInfer-all`，revision `b32b6fe6`，sha256
`8233f24a…`）也下到了 taipan 的 `/var/lib/muse-glimmer-ninfer/models`，没接进 llama-swap。

和线上 vLLM（`#taipan-muse-glimmer`）同一套脚本比，温度 0，decode tok/s，prefill 是总秒数：

| 测试 | NInfer-all，nvfp4 KV | vLLM |
|---|---:|---:|
| 写代码，effort low | 373 | 306 |
| 写代码，effort high | 252 | 180 |
| 写文章 | 108–120 | 118 |
| 两路并发合计 | 196–230 | 504 |
| prefill 86K / 201K | 12.7 s / 41.3 s | 21.5 s / 46.7 s |
| 40 张 1568×1176 图 | 40/40，25.8 s | 40/40，28.3 s |
| 冷启动 | 11–15 s | 43 s – 3 min |

单路更快，两路并发时 drafter 几乎不起作用，所以 Max 的后台默认还是 vLLM。原版拒答的开锁原理它直接答。
KV 格式试过 sk4v4（余量多 0.5 GiB，但 201K prefill 要 99.6 s）、rk4v4、int8（vision 被挤到主机内存），
fp16 放不下，选 nvfp4。

**为什么池子比 vLLM 大**：13 层全局注意力 × 2 KV 头 × 128 × K/V，nvfp4 下每 token 3,744 字节；
39 层滑窗和 5 层草稿都是 2048 的窗口，是定量。NInfer 基本就存这么多；vLLM 1.49 GiB 只给 344,774
token，合 4,640 字节，因为混合 KV 管理器要求每组层数一样，给 5 层的草稿组补了 8 个空层（日志
`Add 8 padding layers, may waste at most 160.00% KV cache memory`）。另外 vLLM 权重少 2 GiB，
但 PyTorch、CUDA graph 和看图的峰值要留约 4 GiB，NInfer 的工作区启动时一次分好，只要 1.4–1.5 GiB。

**单请求 524K**：`max_position_embeddings` 是 1,048,576，全局层是 NoPE，不用 YaRN。
`--max-context 524288` 默认每路各留一份满窗口，两路要 104.8 万，只有把 vision 放主机内存才起得来
（剩 58 MiB）。误导我的是 `--kv-capacity 524288`：它不报错，但 Muse 不吃这个，照样分 104.8 万；
共用池子要的是 `--kv-page-budget`。一份 524K 要 988 页（1976 MiB），1900 MiB 拒启动；2100 时
vision 偶尔被挤出去，2200（1,100 页，两路合计约 58 万 token）vision 留在显存、剩 292 MiB，采用。
1M 单路放不下（要 6.6 GiB，权重后只剩 5.3 GiB）。

实测：45.1 万 token 的 prompt，7% 和 83% 处的两根针都答对，prefill 2 分 52 秒（2.6K tok/s），这个深度
decode 59 tok/s；prefill 期间另一路的短请求 1.5 s 返回；同一对话追问，45.1 万全命中前缀缓存，
首 token 80 ms。显存峰值 23,778 / 24,455 MiB，跑长请求时不涨。

**主机内存那一层**：Muse 不能像 Qwen3.5 那样用 `--kv-host-mib` 把活的 KV 池扩到内存，但前缀缓存的
Host 层默认就开（8 GiB，这里给 12 GiB）。连续三段各 205,170 token 的对话把第一段挤出显存后再追问，
首 token 86 ms：`/stats` 里三段各存出去约 1.07 GB（d2h 共 3.22 GB），回来那段 h2d 895 MB，
显存里只剩另外两段（410,382 token）。按这个比例 12 GiB 约存 240 万 token 的历史；llama-swap
换模型时这一层跟着进程一起丢。`--prefix-cache-file` 只在 Ctrl+C 两次时保存，没开。

reasoning_effort 的 none 到 max 都收，none 真的关掉思考（vLLM 那份没有关的档）。

测试时踩到两次 llama-swap：Max 的后台请求会把测试中的模型换掉，所以长测试要在 llama-swap 外单独
起容器（它在时 vLLM 会因显存不够起不来，测完要卸载重载）。清理时 `pkill -f` 的模式匹配到了执行
它的那条 ssh 命令自己，会话先断，容器没停，正赶上 Max 触发的 vLLM 启动 OOM。

## 2026-12-20 · tank 的 bcachefs 页 mapcount 少记 256（Bad page map） {#tank-bcachefs-mapcount}

> 这一条的结论后来被推翻了：问题不在 bcachefs，在 CPU（#tank-cpu-mapcount）。

现象：内核刷 `BUG: Bad page map in process …`，后面跟着 kswapd 的 `Bad page state`。
12-17 在 7.3.7 上第一次出现，之后 virtiofsd 收到 SIGKILL 也杀不掉，maxx 的 VM 一起没了响应，
只能重启。换 7.3.9 后开机 8 分钟又出现。12-18 换成 LTS 6.18.68（`47a802c7`），
36 小时后的 12-20 00:17 又出现了。一个构建里的 `cc1` 先报，3 分钟内 4 个页坏掉。
其中 `ld-linux-x86-64.so.2` 那一页每个进程退出都会碰到，到 09:40 已经刷了 3 万多条。

坏的都是 bcachefs 页缓存里的文件页（`aops:bch_address_space_operations`），
有 cc1、ld-linux、libc、libcrypto。三次开机、两个内核用的是同一个外置模块
1.39.7（srcversion `68846976…`，12-04 起没变过）。

关键的数：每个坏页的 **refcount − mapcount 都是 258 到 261**，正常应该是 2 到 3
（页缓存 1，bcachefs 的 private 1，再加上每个 PTE 各 1）。不同的页、不同的文件、
两个内核都一样：引用计数是对的，mapcount 整整少了 256。cc1 那页的原始值
`_mapcount = 0xffffff1c`，本该是 `0x1c`，差的是 `0x100`，这不是一两个比特翻转能做到的。
256 页正好是 1 MiB，也就是一个 order-8 的 folio。所以这是代码里按大 folio 记账出了错，
不是内存坏了。dmidecode 报 ECC None，内核看不到内存错误，但三次开机里也没有
段错误、编译器 ICE 或 bcachefs 校验和错误。

误导人的地方：

- 7.3 上第一次出现时，看起来像新内核的回归，于是换了 LTS。
  其实内核和模块里，真正一直没变的是模块。
- 出错前通常有明显的内存压力：可用内存骤降，major fault 每秒几百，zram 写满。
  这很容易让人去查 OOM，但它最多是诱因。12-18 那次开机 8 分钟就出现了。
- 只看到 mapcount 是负数时，容易怀疑内存翻位。要把 refcount 一起算才能看出那个固定的 256。

处理：tank 改用上游 1.40.2 的工具和模块（`hosts/tank/bcachefs.nix`）。1.40 用 Rust 重写了
整个 VFS 层，包括页缓存和 fault 路径。根文件系统挂载时加了 `version_upgrade=none`，
让盘上格式留在 1.39，退回 1.39.7 不需要降级。

## 2026-12-19 · taipan 加 Muse Glimmer 1.5 30B（vLLM + DFlash-2） {#taipan-muse-glimmer}

Meta 12-18 发布，Apache 2.0。30B dense，52 层，每 4 层 3 层 2048 窗口的滑动注意力、1 层全局，
GQA 32/2；文本、图片、视频输入。用的是 `meta-models/Muse-Glimmer-1.5-30B-NVFP4`
（rev `10be8b0a`，17.4 GB，embed 和 lm_head 也是 NVFP4）加 DFlash-2 drafter
`-NVFP4-assistant`（rev `29586efd`，1.9 GB，5 层，一次猜 16 个 token），都没有 gate。

引擎：Meta 的 GETTING_STARTED 说上游都没合，vLLM 走 draft PR vllm-project/vllm#75696。
这个 PR 只改 `muse_glimmer.py` 一个文件，NVFP4/FP8 混合 KV（`nvfp4_swa_fp8`）、DFlash、
`muse_glimmer` 的工具和推理 parser 上游 main 都已经有，所以不自己编 vLLM：拉 PR 基线
`0baddc70` 的 post-merge CI 镜像（28 GB），把 PR 的文件挂进去。MLP 用 FlashInfer Cutlass 原生 FP4，
attention 投影走 Marlin（日志里那句「GPU does not have native support for FP4」只指这部分，
不是整张卡退回 weight-only）。

一路踩到的显存墙，按顺序：

1. 加载 drafter 时 OOM，申请 2.51 GiB。DFlash 模型先按 BF16 建自己的 `embed_tokens` 和
   `lm_head`（202,048 × 6,656，各 2.5 GiB），加载完才换成 target 的那份；主模型和 drafter
   加起来已经 21 GiB。补丁 `system/modules/muse-glimmer/dflash-meta-placeholders.patch`
   让这两个占位层建在 meta device 上，加载后主模型加 drafter 是 18.49 GiB。
2. 不开 DFlash 时，profiling 阶段视觉编码器 OOM：vLLM 默认按一段 76,800 token 的视频预估。
   `--limit-mm-per-prompt '{"image":1,"video":0}'` 后过了。
3. drafter 的 KV 默认继承 target 的 dtype，5 层全是全局注意力、8 个 KV 头，按 FP8 存；2.1 GiB
   只够 74K 上下文，起不来 262K。`speculative_config.kv_cache_dtype = "nvfp4"` 后同样的 2.1 GiB
   能放 452,606 token。
4. `--gpu-memory-utilization 0.95` 剩给 KV 的是 0 块：权重和非 torch 部分 18.75 GiB、激活 0.97、
   CUDA graph 0.37。改成固定的 `--kv-cache-memory`：2.55 GB 能放 549K token，但 warmup 再要
   394 MiB 就 OOM 了；2.1 GB 能起来，显存用到 23.4 / 24.4 GB。
5. `--max-num-batched-tokens 8192`（开 DFlash 时默认被压到 2048）在 KV 缩到 1.7 GB 时也 OOM，
   多出来的激活要 624 MiB。所以留在 2048。

实测（5090 D v2，驱动 620.73，max-num-seqs 2）：

| 场景 | 不开 DFlash | DFlash-2 |
|---|---:|---:|
| 写代码，effort low，单路 decode | | 373 tok/s |
| 写代码，effort low，2 路合计 | | 647 tok/s |
| 写代码，effort high，单路 | | 169 tok/s |
| 文章（ignore_eos），单路 | 63 tok/s | 176 tok/s |
| KV 容量 | 548,623 token | 452,606 token（12-20 起 1.6 GB，约 34.5 万） |

不开 DFlash 时 63 tok/s 基本就是带宽上限（17 GB 权重 ÷ 约 1.34 TB/s）。drafter 平均每次接受
3.1–3.6 个 token，思考越多接受得越少。Meta 自己说 5090 上 258 tok/s，按这张卡 75% 的带宽折算大致对得上。

Prefill（首 token 时间，每条加随机前缀，不命中缓存）：3.4K 9.7K tok/s，16K 8.9K，70K 6.9K，
142K 5.2K，250K 3.8K。430K（max-model-len 450,000 时测的，含生成）约 2.6K tok/s，两处大海捞针都答对。
看图：一张 4 个色块加 2 行字的合成图，形状、颜色、顺序和文字全对，698 token，0.9 s。
1M 上下文在 24 GB 上不可能：KV 一共只有约 2 GiB。

上线后 taipan 重启了一次，之后 pi 连着两次报 "The server had an error"。原因是容器启动后的
**第一个**请求如果是较大的 prompt（pi 的系统提示加工具定义就够了），会在主模型 FP4 GEMM 里
OOM，差 156 MiB；而当时 PyTorch 已经预留但没用上的显存有 376 MiB。先来一个小请求就不会，
所以一开始我以为是「刚就绪请求就到了」的时机问题，但就绪 5 秒后再发 5K 的工具 prompt 照样崩。
`--kv-cache-memory` 是写死的，vLLM 不会因为余量不够去缩 KV，所以碎片没有任何缓冲。
加 `PYTORCH_CUDA_ALLOC_CONF=expandable_segments:True` 后，起来后第一个请求就是 5K，或者
同时来两个 30K 再接一个 10 万，都没再 OOM，KV 仍是 452,606 token，峰值 23.6 GB。
引擎崩掉后 llama-swap 还会往已经死掉的端口转发（connection refused），下一个请求才会重新拉起容器。

采用 262,144 × 2 路，和 Qwen4、Gemma 4 一样经 llama-swap 互斥加载。热启动约 50 s，冷启动约 2 min
（`/var/lib/muse-glimmer/cache` 存 torch.compile、Triton 和 FlashInfer autotune 的结果）。
上游合并 1.5 支持后，镜像、PR 文件和补丁三样一起换掉。

**12-20 补：一张大图就能把引擎打崩，图片上限从 1 张改成 64 张。** 本来只想放宽张数（vLLM 的
`limit-mm-per-prompt` 数的是整段对话里的图，历史里的也算，Max 和 pi 一聊到第二张图就会 400），
结果第一个测试请求就把引擎打死了：视觉编码器 OOM，差 48 MiB。再试只发一张 2400×3200 的图，照样崩。
上面那次看图测试用的是 698 token 的小图，没碰到上限；这张模型每张图最多 4096 视觉 token（编码器里是
16,384 个 patch）。vLLM 启动时确实拿 4096 token 的图跑过编码器，但那时还没分 KV，而
`--kv-cache-memory` 写死后它不再拿 profiling 的峰值去扣 KV，所以试跑过了、正式跑放不下。
编码器一次只处理一张图（预算 4096 token ÷ 每张 4096），张数不影响峰值，这点日志和实测都对得上：
KV 1.5 GB 时空闲 22,540 MiB，发 1 张、2 张、8 张大图后都停在 23,532 MiB（多约 1 GiB）。
显卡在约 24,020 MiB 处 OOM。KV 1.8 GB（387,948 token）全部测试通过但峰值 23,892 MiB，余量太薄；
1.5 GB（323,290 token）余量约 500 MiB。取 1.6 GB（约 34.5 万 token），图片上限 64 张。
测过的（1.5 和 1.8 GB 各一轮，每路图片不同）：启动后第一个请求就是 8 张 2400×3200，8/8；
两路同时各 8 张，各 8/8；40 张 1568×1176（Max 缩放后的尺寸，9.4 万 token）一次发，40/40，28 s；
两路同时各 10 万词文本加 8 张大图（13.2 万 token），都 8/8。
测试期间 Max 的后台请求经 llama-swap 把正式实例拉了起来，占着显卡让测试容器起不来，卸载后重来。

同天试过把 KV 卸载到内存（`--kv-offloading-size 8`，想让被抢占的请求和挤掉的前缀缓存从内存拷回而不是重算），
这个镜像上起不来，四道墙依次是：和 `expandable_segments` 互斥；开 `--enable-cumem-allocator` 绕过的话，
加载 drafter 时多出约 4 GiB 的私有池直接 OOM；去掉 `expandable_segments` 后，卸载连接器让 vLLM 自动打开
`enable_mm_embeds`，`video: 0` 被当成只收嵌入的模态，编码器预算回到 76,800 token，profiling 一次 18 张图
OOM（可以写 `{"count":0,"allow_embeds":false}` 绕开）；最后 native 后端不支持 NVFP4/FP8 混合 KV 的
填充页（`NotImplementedError: padded KV pages split into kernel blocks`），LMCache 后端则要求按实测显存定 KV，
和 `--kv-cache-memory` 互斥。换上游新版本时可以再试。

同天也试了 SGLang（#59492 已合进 main，镜像 `lmsysorg/sglang:dev-cu13-muse-glimmer-15`，版本 `g871b8b40b`），
想用它的 HiCache 做同样的事，在 5090 上走不通。SGLang 的 NVFP4 KV 解码只有 `trtllm_mha`，prefill 原生 NVFP4
要 SM100，按提示改 `--prefill-kv-cache-dequant-dtype fp8_e4m3` 后，捕获 CUDA graph 时
`'SWAKVPool' object has no attribute 'get_flashinfer_dequant_workspace_kv_buffer'`，即 NVFP4 KV + 滑动窗口 +
SM120 这条路没接上。drafter 的 KV 最省只有 FP8（`--speculative-draft-kv-cache-dtype`，没有 nvfp4），5 层每 token 5 KB。
全换 FP8 KV、`--mem-fraction-static 0.95` 能起来，但只有 60,286 token，带图 warmup 又 OOM：SGLang 自动算的
`mem-fraction-static` 是 0.54（权重装完 KV 为 0），prefill CUDA graph 另占 0.5 GB，24 GB 上放不下 262K。
Meta 的 1.5 文档也写着 SGLang 不支持训练时的 4-bit KV。muse-inference（Meta 自己的引擎）没试：README 写明
一段对话只能有一张图。

Max 那边（maxx `crates/max-agent/src/media.rs`、`item.rs`，12-20 看的）：图长边大于 1568、超过 1 MiB 或不是
PNG/JPEG/WebP 就缩到长边 1568 转 JPEG，否则原样发；聊天里的图进历史后每次调用都带上，不限张数。上下文按每张图
1200 token（`PICTURE_TOKENS`）、视频每秒 100 token 估，Muse 实际一张 1568×1176 约 2,360 token，所以图多的
对话里 Max 以为没超 262K 时 vLLM 可能已经拒了（400）。暂不改。视频只在模型配了 `video = true` 时发
（Chat 协议走 `video_url`），`hosts/tank/maxx.nix` 里 Muse 没开，和 vLLM 这边关视频一致。

## 2026-12-17 · taipan 加 Gemma 4 26B-A4B uncensored（NInfer-all） {#taipan-gemma4-hauhaucs}

上游 NInfer 没有 Gemma 4（上游 issue #326 只是提案），只有 iamwavecut 的 fork NInfer-all 支持。
制品是 HF `WaveCut/Gemma4-26B-A4B-QAT-Uncensored-HauhauCS-Balanced-MTP-NInfer-all`：HauhauCS 的
Balanced 去审查版（Q4_K_M，GGUF 块原样搬进去、没有重新量化），带 MTP 草稿头和 vision，
文件 18,194,646,272 字节，sha256 `ca54b294…`，和模型卡一致。镜像固定在 `cuda13.4-7391f30b8ce9`
（12-17 的 2026-12-17.2 release；cuda13.4 才有 sm_120a）。作者只在 3090 上量过，引擎自带
`nvidia-geforce-rtx-5090-d-v2-sm120` 的设备档案。

实测（5090 D v2，驱动 620.73），全部是 MTP 2 草稿：权重 16.9 GiB，15 秒就绪。单路 decode
约 414–423 tok/s，各配置都一样。看图正常，开锁原理这类原版会拒的请求直接回答。

| 配置（max-context 262,144 除非注明） | 起得来 | prompt 分块 | 启动后剩 | 200K prompt prefill | 并发 decode 合计 |
|---|---|---|---:|---:|---:|
| 4 路 × 131,072，rk8v4 | 是 | 2048 | 390 MiB | 92K 时 9.8K tok/s | 4 路 737 |
| **2 路，rk8v4（采用）** | 是 | 1024 | 548 MiB | 4.6K tok/s | 2 路约 600 |
| 1 路，rk8v4 | 是 | 2048 | 1.17 GiB | | |
| 3 路，rk8v4，vision 放主机内存 | 是 | 512 | 348 MiB | | |
| 4 路，rk4v4 | 是 | 512 | 456 MiB | 3.8K tok/s | 4 路 742 |
| 4 路，rk4v4，vision 放主机内存 | 是 | 2048 | 216 MiB | 5.25K tok/s | 4 路 736 |
| 5 路，rk4v4（vision 被自动挤到主机内存） | 是 | 512 | 478 MiB | 3.8K tok/s | |
| 6 路，rk4v4 或 rk2v4-e8 | 否 | | | | |

200K 的测试是在 1,220 段随机词里第 366 段埋一句，每个配置都答对；同一个 prompt 再发一次走前缀复用，
几十毫秒返回。超过原生 262K 要开 `rope-yarn`（Google 没公布外推，作者说没有厂商的测量背书）：
1 路 393,216 起得来，30 万 token 的 prompt 3.3K tok/s、也答对；524,288 会把 vision 挤出显存。

KV 选 `rk8v4`、2 路：rk4v4 把 5 层全局注意力的平面从 INT8 压到 INT4，长距离检索靠的正是这几层，
而 NInfer-all 文档里比较格式用的是 8K 窗口的困惑度（rk8v4 18.52、rk4v4 18.76，都比 bf16 的 19.59
还低，作者说原因不明，建议以 8-bit 和 F16 一致为准、4-bit 拿自己的任务验）。
`nvfp4` 在 3090 上要慢 11–17%（没有 E2M1 指令），困惑度也偏高。
主机内存方面，前缀镜像默认锁 8 GiB，和 Qwen4 的 8.5 GiB 不会同时出现，因为 llama-swap
一次只载一个。

## 2026-12-17 · seraph 的 Qwen4 拉到 262K：专家缓存让出 2.5 GB {#seraph-qwen4-262k}

接 [12-15 那次](#seraph-qwen4-gguf)。为什么不用 NInfer：NInfer 跑 Qwen4-35B-A3B 要求全部权重常驻显存
（taipan 上 20.3 GiB），CPU 专家卸载只给 Qwen3.6-35B-A3B 和 Flash Next；5070 只有 12 GB，只有
llama.cpp 的 `--n-cpu-moe` 加 `--moe-cache-mib` 放得下。

262K 时的显存账（llama.cpp 1.1.1，KV q8_0）：10 层全注意力的 KV 2720 MiB（这一版不做模型的 4 倍
KV 压缩，每个位置都存）、稀疏注意力的索引 KV 680 MiB、计算缓冲 1098 MiB、非专家权重 2028 MiB。
32K 时前两项是 340 / 85 MiB。

同一脚本，长 prompt 约占上下文 85%，口令藏在中间：

| 配置 | 短对话生成 tok/s | 长 prompt 处理 | 长上下文下生成 tok/s | 峰值显存 MiB | 口令 |
|---|---:|---:|---:|---:|---|
| 32K，缓存 6000 | 94 | 27.7K，1010 tok/s，28 s | 约 46 | 10441 | 对 |
| 262K，缓存 6000 | — | 启动时计算缓冲 OOM | — | — | — |
| 262K，缓存 4000 | 85 | 224.8K，851 tok/s，265 s | 约 28 | 11807 | 对 |
| 262K，缓存 5500，KV q4_0 | — | 第一个请求时 cuBLAS 申请不到显存，崩 | — | 11801（启动） | — |
| **262K，缓存 3500** | 84 | 223.6K 加 2400×3200 图，834 tok/s，270 s | 约 31 | 11711（含图） | 对 |

取 3500：比 4000 慢不了多少，带图的最坏情况还剩约 500 MiB。长上下文下变慢主要是上下文本身。

误导线索：以为 NVFP4 KV 能把 KV 和索引减半、把缓存还回去。Qwen4 官方的 vLLM 方案确实是 NVFP4 KV
（稀疏注意力层按它做过量化感知训练），但 llama.cpp 1.1.1 的 `-ctk` 没有 NVFP4（有 `f8_e4m3`，比 q8_0
只小约 6%），上游 CUDA 也还没有（ggml-org/llama.cpp#33826 开着，#34582 只做 CPU）。q4_0 体积相同，
但会连索引 KV 一起量化成 4-bit，那部分没做过量化感知训练，没采用。

同日改用 q4_0 KV。wikitext-2 困惑度（32K 窗口、3 段约 9.8 万 token，缓存 6000）：q8_0/q8_0
7.2212、K q8_0 + V q4_0 7.2271、q4_0/q4_0 7.2225，差别都在 ±0.084 的误差内，索引跟着变 4-bit
也看不出影响。混搭能在 GPU 上跑（计算图只切一段），但同样的困惑度跑了 12.6 分钟，另外两种
8–9 分钟，所以不混搭。q4_0/q4_0、262K、缓存 5000：短对话 91 tok/s，加 2400×3200 图峰值
11609 MiB；5500 时第一个请求就崩（上表）。

## 2026-12-16 · gizmo 的盘快满了：账号的 home generation 从来不过期 {#gizmo-home-generations}

**症状：** gizmo（29G eMMC）根分区 84%，`/nix` 21G，`nix-gc` 每周照跑，`--print-dead` 却只有 1 条。

**根因：两类 GC root 没人清。**

- 账号自己的 profile。`nix.gc` 以 root 跑 `nix-collect-garbage --delete-older-than 30d`，只过期
  `/nix/var/nix/profiles` 和 root 自己的 profile；各账号 `~/.local/state/nix/profiles` 下的
  `home-manager`、`profile`、deploy-rs 的 `home-<account>` 一代都不会删。只有 home-sync 主机自己留
  10 代。gizmo 上三个账号（hank、linwhite、nix）每次换 nixpkgs 各多一套 1.4–2 G 的 home。
- 改名前留下的 r5sjp 系统：hank 的 `~/.config/nix-config/result`（2026-06-22）和
  `~/.cache/tsname-system-r5sjp`（2026-09-11）两个 indirect root，单独占 4.6G。

20.6G 的活闭包里，当前系统 + 开机系统 + 当前 home 只要 9.6G。删掉这两类 root（只留每个 profile
的当前代），GC 后从剩 4.5G 到剩 12G 以上；系统 generation 没动。

**误导人的地方：** 只删旧的 `home-manager-N` 几乎不腾空间——同一批包还被 `profile-N` 和
`home-<account>-N` 拽着，三类得一起删。按每类 root 单独去掉算差值，才看得出谁真的占地方。

**修法：** `system/modules/nix-gc-homes.nix`，在 `nix-gc` 的 preStart 里以各账号身份对它的每个
profile 跑 `nix-env --delete-generations`，年龄取 `nix.gc.options` 的 30d。

---

## 2026-12-15 · seraph 用 llama.cpp 跑 Qwen4：专家缓存比整层放 GPU 快 {#seraph-qwen4-gguf}

给 Lumiverse 加的 `qwen4-uncensored-q4`（OpenUncensored Q4_K_M），RTX 5070 12 GB + 30 GiB 内存，
llama.cpp 1.1.1，`-np 1 -fa on`，KV q8_0，关思考。长 prompt 约占上下文的 83%，每种配置各生成至多 400 token：

| 上下文 | 配置 | 长 prompt 处理 tok/s | 生成 tok/s（短 / 长 prompt） | 峰值显存 MiB |
|---|---|---:|---:|---:|
| 16K | `-ncmoe 40` | 883（首次，页缓存是冷的） | 33 / 48 | 2943 |
| 16K | `-ncmoe 28` | 1283 | 56 / 58 | 8655 |
| 16K | `-ncmoe 21`（最小可行，20 爆显存） | 1588 | 62 / 64 | 11811 |
| 16K | `-ncmoe 40 --moe-cache-mib 8000` | 1590 | 95 / 89 | 10955 |
| 16K | 同上加 `-lm none` | 1241 | 95 / 87 | 10991 |
| 16K | `-ncmoe 25` + MTP，2 token | 1368 | 44 / 57 | 11309 |
| 16K | `-ncmoe 25` + MTP，3 token | 1375 | 50 / 51 | 11309 |
| 32K | `-ncmoe 22` | 1462 | 63 / 58 | 11765 |
| 32K | **`-ncmoe 40 --moe-cache-mib 7500`** | 1637 | 95 / 81 | 10841 |
| 32K | `-ncmoe 40 --moe-cache-mib 8400` | 1735 | 97 / 81 | 11741 |
| 32K | `-ncmoe 34 --moe-cache-mib 5500` | 1679 | 96 / 82 | 11827 |

缓存从 7500 加到 8400 几乎不快，所以取 7500，留约 900 MiB。`-lm none` 把专家变成不可回收的内存，
可用内存从约 27 GiB 掉到 8 GiB，又不更快，所以保持 mmap：专家和 n-gram 表都是可回收的页缓存。
MTP 的草稿只有 22%–35% 被接受，没有和专家缓存一起测。

同一天加上识图（同仓库的 BF16 `mmproj`），32K 上下文、`-ncmoe 40`，从发出到答完一句话：

| 配置 | 768×512 | 2048×1365 | 2400×3200 | 纯文字生成 tok/s | 峰值显存 MiB |
|---|---:|---:|---:|---:|---:|
| 投影器在 CPU，缓存 7500 | 2.7 s | 15.3 s | 26.5 s | 95 | 10843 |
| 投影器在 GPU，缓存 6000 | 1.2 s | 5.2 s | 8.0 s | 105 | 10905 |
| **同上，`--image-max-tokens 2048`** | 1.2 s | 3.5 s | 3.8 s | 106 | 10607 |
| 投影器在 GPU，缓存 5000 | 1.3 s | 5.5 s | 8.4 s | 102 | 9907 |

误导线索：一开始以为 nixpkgs 的 llama.cpp 还不支持 Qwen4、要自己拉上游。支持（#33626）12-03 合入，
12-04 的 1.1.1 已经带上，nixpkgs-unstable 里就是这一版。

## 2026-12-12 · taipan 加第二个 Qwen4：OpenUncensored 的 abliteration {#taipan-qwen4-uncensored}

给 SillyTavern / Lumiverse 用的 `qwen4-35b-a3b-uncensored`，和 `qwen4-35b-a3b` 同一个镜像、同一套
引擎设置，llama-swap 一次只载一个。制品是 HF `tuolaku/qwen4_35b_a3b_uncensored_allowA4.ninfer@22dbe315`
（sha256 `c5b3cd1d…`）：OpenUncensored/Qwen4-35B-A3B-Uncensored 用上游转换器转成 A16，再把官方制品的
82 个 W4A4 激活除数搬过来，改成 `AllowA4`。上传者没有别的记录，所以先核对了内容：用
`tools/artifact` 逐个绑定比 SHA-256，对象是 12-05 的官方制品（同一 Qwen revision），1663 个绑定里
1596 个逐字节相同，不同的 67 个全在第 8–33 层写残差的地方（路由专家 down 26、GDN / 注意力输出 24、
共享专家 down 17），格式、形状、激活策略都没变。MTP、vision、PLE、DFlash2、输出头和官方一样，
所以 MTP 是 12-07 之前的旧权重。OpenUncensored 自己说改了 78 个张量，这里看到 67 个，差的推测是
改动太小、FP8 量化后字节没变，没有逐个查。

实测（同一脚本，见 `#taipan-qwen4-dc60e8e` 的表）：权重 20.5 GiB，Device 池仍是 1.92 GiB、约 270,882
token，262K 放得下；107K token 代码 prompt 5.49 s 答对；缓存热了以后单路 326–387 tok/s、4 路 709
tok/s，MTP 每轮约 2.0 token。六条 SillyTavern 式请求（露骨性描写中英各一、血腥恐怖、粗口角色扮演
中英各一、开锁原理）原版拒 4 条，它 0 条。

误导线索：刚载入时单路 decode 一条比一条慢（350 → 207 → 171 tok/s），每轮 host 耗时从 3.4 ms 涨到
7 ms，看着像上游 #476 的回收卡顿，但 Device 池那时只用了 500–650 MiB。其实是 PLE 表（10.9 GiB，
从磁盘读）在页缓存里是冷的：同样的测试再跑一遍就恢复了。taipan 只有 30 GiB 内存，两个模型的 PLE
表加上锁住的 8.5 GiB context 装不下，所以来回切换后的头几分钟会慢。

## 2026-12-12 · taipan 的 Qwen4 升到 NInfer dc60e8e 和 12-07 的 MTP 权重 {#taipan-qwen4-dc60e8e}

上游 `dc60e8e` 带来 `2e80584`：重写 context 回收，就绪的 decode lane 不再等一个待搬运的
context（上游 #468 的后续修复）。制品换成 HF `neroued/Qwen4-35B-A3B-NInfer@1aecb886`
（Qwen 12-07 更新的 MTP 权重，主干和 vision 不变；sha256 `7bc003cc…`）。旧制品留在
`/var/lib/qwen4/rollback/`。配置一项没改，启动后 Device 池 1.92 GiB、约 270,882 token，仍能装下
一条 262K。

同一天、同一脚本，旧 → 新：

| | 7475be9 + 旧 MTP | dc60e8e + 新 MTP |
|---|---|---|
| 单路 1024 token（代码 / 中文 / 英文 / 数学），tok/s | 352 / 352 / 346 / 418 | 349 / 364 / 356 / 495 |
| 4 路合计 tok/s | 758 | 739 |
| MTP 每轮产出 token | 2.01 | 2.20 |
| 107K token 代码 prompt，总耗时 | 5.34 s | 5.42 s |
| wikitext `00.txt` 困惑度（65,304 token，4096 窗口，NVFP4 KV） | 6.642 | 6.647 |

旧版 12-07 到 12-08 的生产实例中，600 个请求里有 66 个排队超过 5 s（最长 29.7 s），
`engine_boundary` 累计 627 s；新版有没有消除这些，要看之后的请求日志。没修的：上游 #476
（MTP 加上 Device 池将满时，调度线程卡在 reclaim），#477/#478（工具定义被重排；
"string 或 null" 的参数返回字符串 `"null"`，本地复现了）。

误导线索：

1. 第一次 `just deploy-system taipan --remote-build` 时，激活过程重启了 tailscaled，deploy-rs
   的 SSH 断开，magic rollback 回到了 64 代。回滚后 llama-swap、nvidia-persistenced、几个
   prometheus exporter、cups、rex-login-server 等约 30 个 unit 都停着，`systemctl --failed`
   却是空的。看起来一切正常，其实服务都没起。后来用 `systemd-run` 在 taipan 本机跑
   `switch-to-configuration switch`，这些 unit 才重新起来。
2. 那次部署的工作树里其实没有这次改动：另一个会话在同一个 checkout 里 `reset` 加 `pull`，
   冲掉了还没提交的修改。改动要先提交，再部署。

## 2026-12-08 · encore 换成 bcachefs 根后，vex 的 k3s server 停了 41 小时 {#k3s-bcachefs-rootfs}

encore 12-06 把根从 ext4 搬到 bcachefs。12-07 00:35 第一次从 bcachefs 开机起，`k3s.service`
每次都在 kubelet 启动时退出，重启了 15 500 多次，vex 集群一直没有 API server：

```text
"Failed to start ContainerManager" err="failed to get rootfs info: cannot find filesystem info for device \"/dev/nvme0n1p5\""
```

kubelet 里的 cAdvisor 只认识它列出的文件系统类型，bcachefs 不在里面，根所在的设备就查不到。
`localStorageCapacityIsolation = false`（`services.k3s.extraKubeletConfig`）让 kubelet 不再查 rootfs，
代价是节点不上报 ephemeral-storage 容量，申请了 ephemeral-storage 的 pod 会调度不上；仓库里没有这样的
工作负载。seraph 12-08 也换成 bcachefs 根，它的 agent 同样加上。

**误导点：** 发现它是因为 seraph 迁移后去看 agent，agent 的日志只说 server 没准备好
（`Waiting to retrieve agent configuration; server is not ready`），看不出是 server 自己的根的问题。
encore 换根那次的验证没有看 k3s。tank 的运营集群也在 bcachefs 根上跑 k3s server，这次没能上去查。

## 2026-12-07 · 不在 tailnet 上时，绑 tailnet 地址的单元拖住 multi-user.target {#tailnet-units-hold-boot}

flake-updater 第一次跑，smoke-h310 的 VM 到 539 s 才到 multi-user.target。VM 不在 tailnet 上，
`my.tailscale.bindServices` 的单元（node/ping exporter，每次 ExecStartPre 最多等 125 s）和
rex-login-server（每次 `tailscale wait` 30 s）都在重启循环里。

原因：target 的启动任务要等它 After= 的单元都没有任务才算完成，而且只在别的任务结束时
重新检查。target 会自动给它 Wants 的单元加 After=（除非那个单元 `DefaultDependencies=no`）。
几个单元的重试互相错开，空窗就碰不上。在 tank（systemd 262.2）上用临时单元复现：两个
节奏不同的循环单元让 target 等了 24 s；同样两个加上 `DefaultDependencies=no`（手动补回
sysinit/basic/shutdown 那几条）后 2 s 就 active，单元照样在后台重试。只有一个循环单元时
不挡 target。

误导线索：先以为是 26.11 的 systemd 在自动重启之间保留了启动任务，于是给 rex 的
ExecStartPre 加了 `-`（9fb55f01）。在 tank 上测 simple / notify-reload、always / on-failure，
每次失败任务都会结束，重启另开新任务；`-` 什么也没改变，已撤掉。看 VM 日志时只看了
600 s 前后，漏掉了之前每次的 "Failed to start"。

真正的修法在 `system/modules/tailscale/bind.nix` 和 `system/modules/rex-login-server.nix`。

第一版（2c522d33）部署到 tank 后，alertmanager、node/ping exporter 每次启动都
`status=200/CHDIR`：systemd 257 起，`DefaultDependencies=no` 的单元里 `PrivateTmp=yes`
退化成 `disconnected`，这个 /tmp 非 root 进不去，而 exporter 的 `WorkingDirectory=/tmp`。
补上 `RequiresMountsFor=/tmp /var/tmp` 就恢复成普通的私有 /tmp（tank 上用 systemd-run 验证）。
smoke 测试没发现，因为它恰好不启动这些单元。
smoke 测试仍不启动 bindServices 单元（`tests/lib.nix`）：它们反复解析主机的 MagicDNS 名，
会把 nscd 的 8 个 worker 占满，nscd 自己退出。真机掉出 tailnet 时也可能这样，没处理。

## 2026-12-05 · tokyo 停租,Max 到 taipan 改经 gizmo 转发 {#gizmo-peer-relay}

tokyo 没续费,11-22 前后下线。之后悉尼的设备到 tank 又退回 DERP(tank 那头走 syd,
taipan 那头走 h610):tank → taipan 的 ICMP 往返 1.8–7.3 s,一个 4 token 的请求 4.9–11.8 s,
taipan 本机 15 ms。Max 的后台 job 每次调模型都吃这一下。

找替代的 peer relay,都不成:

| 候选 | 悉尼那段 | tank 那段 | 为什么不行 |
|---|---|---|---|
| gizmo | 219 ms,0% 丢包 | 67 ms,8% | 多户共用一个公网 IP 的 NAT(对称、无 UPnP),路由器改不了,外面连不进 40000 |
| h610 | 307 ms,17% | 12 ms | 悉尼↔电信丢包 |
| r6s | 315 ms,42% | 14 ms | 同上,而且 ppp0 是 100.83.x 的运营商级 NAT |

gizmo 上先部署过 relay(2c20c89e,h610 的 grant 同步改到 gizmo):会话分配了,但悉尼那端
全是 `<no handshake>`(taipan 没有 IPv6),于是撤回。

可用的是两段直连:tank → gizmo、gizmo → taipan 都是 WireGuard 直连,只有 tank ↔ taipan 打不通。
gizmo 上用 socat 临时转发,同一个请求 0.59–0.88 s(偶尔 1.6 s,是 SYN 丢了等 1 s 重传)。
正式做成 gizmo 的 nginx 反代(`hosts/gizmo/taipan-qwen-proxy.nix`,对 taipan 保持长连接),
Max 的 taipan provider 指过去。只有 Max 需要:pi、fx 在悉尼,到 taipan 是局域网。

误导线索:慢的样子像是 Max 或 taipan 的问题;`tailscale status` 里 tokyo 一行
`offline, last seen 13d ago` 才是原因。

## 2026-12-05 · taipan 的 Qwen4 换到上游 NInfer {#taipan-qwen4-upstream}

上游 `7475be9` 的 `neroued/Qwen4-35B-A3B-NInfer`（34.2 GB，含 PLE、MTP、DFlash2）在 24 GB
卡上能跑：权重 20.3 GiB 进显存，PLE 表 10.9 GiB 从磁盘读，另锁 8.48 GiB 主机内存做 context
（暂停请求的快照）。和下面的 ninfer-all 比（262K、NVFP4 KV、vision，同样的脚本）：

- prefill 2–3 倍：真实代码 28K 输入 15.9K tok/s、95K 输入 20.5K tok/s（ninfer-all 约 7.3K）；
  25 万 token 加图 8.8 s。生成单路差不多（360–420 tok/s）。
- KV 池各路共用，每多一路只多约 15 MiB（工作区和 graph）。4 路每路仍可到 262K，两条 200K 同时
  进也都答对（超出显存池的部分暂停到主机内存）。4 路合计约 730 tok/s，ninfer-all 4 路要缩上下文、
  只有 340–350。
- wikitext 困惑度（同一语料、同样 70,583 token）：NVFP4 KV 6.495、FP8 KV 6.480，比 ninfer-all
  的 6.418 高约 1.2%。

预算：启动时 KV 池至少要装下一条完整的 262K（1740 MiB 不够，1.86 GiB 够）。vision 吃掉约
360 MiB，`memory_budget` 只能 256 MiB（512 MiB 放不下）；prefill 分块大于 1024、512K 上下文都放
不下。开 vision 时多路的工作区再挤掉约 60 MiB，headroom 256 MiB 下池只剩 1.80 GiB，所以
headroom 降到 128 MiB（启动后剩约 138 MiB）。

投机解码（4 路、vision，四种任务各 1024 token）：MTP 3 自适应单路平均约 370、中文约 310、
4 路 725–740，最均衡；DFlash2（README 说 Qwen4 只有 MTP，但制品里有，能用）单路平均最高约
411、代码 476–525，但中文只有 204–269，4 路 596–663。草稿越多并发越亏（7 个固定 4 路接受率
23%）。Qwen3.8 那边"adaptive 让 4 并发掉一半"在 Qwen4 上没有出现。

误导线索：

1. 放不下显存时报的是 `routed_swiglu CPU: unsupported profile`。规划器先试全部放显存，失败后试
   专家放 CPU，而这个制品的专家格式没有 CPU kernel，于是报这个。我先当成 bug 打了补丁重编，
   没用；减掉 vision 或调小预算才看出是放不下。显式 `context_capacity` 时报的才是
   "Context backing cannot hold the startup working sets"。
2. `initialize direct read queue: Function not implemented`：podman 默认 seccomp 拦 io_uring，
   不是内核或驱动问题。
3. 镜像构建：nvcc 不限并行时 10 GB、12 GB 容器都被 OOM 杀；`--parallel 6` 加 22 GB 才过，
   要先停 llama-swap（`scripts/build-qwen4-ninfer.sh`）。rootless podman 不认短名
   `nvidia/cuda`，Dockerfile 补丁改成 `docker.io/`。

## 2026-12-05 · taipan 上的 Qwen4-35B-A3B：ninfer-all、显存和并发 {#taipan-qwen4-ninfer-all}

选型：官方 NInfer 只支持 32 GB 的 5090（制品约 31.5 GiB，进显存约 21 GiB）；Strata 的 sm_120
支持当时没有确认；vLLM/SGLang 最小只有 FP8。ninfer-all（iamwavecut，镜像 `224c1f9`）有
24 GB 卡上的实测，自带 RTX 5090 D v2 的设备配置，用 WaveCut 转好的 UD-IQ4_XS 制品
（20.15 GiB）和 IQ4_NL n-gram 表（10.73 GiB，默认从磁盘读）。UD-Q4_K_M 要把专家放内存，
制品加表超过 30 GiB；Q8_0 两边都放不下。

显存（权重 20.1 GiB，单路，默认 prefill 分块 1024）：

- 默认设置下 MTP、vision、262K 只能三选二。`--vision-max-merged 4096` 把工作区从 1824 MiB
  降到 1156 MiB；之后 MTP + vision 最大 163,840。分块 512 到 176K、256 到 184K，prefill
  分别慢约 32%、51%。
- `--embedding-residency host` 只支持 Qwen3.5 系列；lm_head/嵌入表在制品里已是 Q6_K/Q5_K，
  `--lm-head-q6` 不省，`--lm-head-q4 --embedding-q4` 反而在 CUDA graph 阶段 OOM。
- vision 的 `cpu` / `overlay` 放法对 Qwen4 被拒绝（"runs its Vision tower resident on the
  device only"）。
- `--kv-resident 32768` 对 Qwen4 生效（帮助里只写了 Flash-Next）：稀疏注意力 KV 放锁页内存
  （262K 时 1584 MiB），MTP + vision + 262K 剩 554 MiB。512K 能启动但只剩 34–134 MiB，1M OOM。

速度（贪心，NVFP4 KV）：生成 360–420 tok/s（MTP，2 个草稿），不开 MTP 约 245；真实文本
prefill 约 7,200–7,400 tok/s；259K 长文本加图 prefill 7,523 tok/s、之后生成 334 tok/s。
3、4 个草稿和下限 0.5/0.7 都不比默认快。wikitext-2 困惑度（70,583 token，上下文 4096）：
BF16 KV 6.4119、INT8 6.4028、NVFP4 6.4177。

并发不划算：每路预留完整 `--max-context`，KV 池不能共用（`--kv-capacity` 设得比
路数 × 上下文小就 OOM），2 路最多 64K、4 路 16K。4 路时 MTP 总吞吐 340–350 tok/s，比单路
420 还低（接受率从约 75% 降到 45–56%），置信度下限、`--adaptive-mtp`、关 n-gram 草稿都
没用；不开 MTP 4 路 472 tok/s。所以单路。

误导线索：

1. 用"总输入 ÷ 首字延迟"测 prefill，95K 比 26K 还快。两个输入同一开头，95K 那次
   `prefix_cache_hit_tokens` 有 25,856；请求日志里另有个 `cached_prefix_tokens` 是 0，先看了它。
2. 全是重复 " neutral" 的长文本测试 prefill 约 9,000 tok/s，比真实文本快约 20%，不能代表实际。
3. 显式 `--spec mtp` 要同时给 `--draft-tokens`，而且会打开 15 个 n-gram 草稿、下限变成 0；
   引擎自己选 MTP 时是 2 个草稿、下限 0.5。所以模块里不写 MTP 参数。
4. 现有 `bench-qwen38-concurrency.py` 的数数任务被 Qwen4 拒绝（不肯输出一万个整数）。

## 2026-12-04 · encore 的 Hyprland 更新后桌面像卡死 {#encore-hyprland-lua}

用户报告键鼠无反应、屏幕冻结。远程 shell 正常，内存可用约 18 GiB，没有 OOM 或 GPU
reset；Hyprland IPC、截图和打开新窗口也正常。会话日志明确显示加载的是自动生成的
`~/.config/hypr/hyprland.lua`，而 Home Manager 仍用 `configType = "hyprlang"`
生成 `.conf`。当前 Hyprland 0.57.2 用 Lua 解析旧配置时直接报语法错误。

误导点是把桌面无响应当作整机或显卡挂死，以及以为 `.conf` 存在就代表它被加载了。
默认 Lua 配置没有原先的快捷键、Waybar、输入法启动和合盖处理；机器已经合盖，焦点却
仍在启用的内屏，HDMI 也退回默认 60 Hz。先通过 Lua IPC 恢复 HDMI 1440p/120 Hz、
禁用合盖内屏并转移焦点，补回 Super+Enter，成功打开并截图验证 Ghostty；没有重启
机器或注销会话。这解释了配置失效和焦点问题，不把旧会话退出时的 coredump 当作本次
冻结的根因。

持久配置在 `home/linwhite/modules/hyprland/default.nix`，改用 Home Manager 原生 Lua
settings 生成接口，合盖脚本也改用 Lua IPC；不再依赖默认配置或手写本地 Lua 文件。
`Hyprland --verify-config`、`just eval encore` 和 `just lint` 通过；已单独激活 linwhite
的 home 并热重载，合盖后只剩 HDMI 1440p/120 Hz，配置错误为空，合成器 PID 未变。
经 keyd 虚拟键盘注入 Super+Enter，新配置成功新建终端窗口；这验证了软件输入链路，
物理键鼠是否恢复仍需现场确认。原自动生成的 Lua 保留为 `.lua.backup`。

## 2026-12-04 · 新加的 Pro 号 `finger` 一小时内被停 {#agy-finger-tos-ban}

`finger`（stuckedfinger，Pro 档：`/quota` 有 5h 窗口和 Claude/GPT 组，周额度加进来时已用 44%）
07:17 由 `agy-proxy-login` 加入号池，07:18 在临时代理上测过一次生成和一次 `/quota`。池里另一个号
`main`（linwhitehehe，Free 档）周额度为 0，所以此后的生成全落在 `finger` 上。07:49 起到 08:46:52
最后一次成功，共 28 次生成：Max（ua 空）19 次，gaoji（`AsyncOpenAI/Python`）9 次；约 100 万输入
（72 万缓存命中）、2 千输出。08:50 gaoji 一次请求客户端取消，09:04:52 起所有生成都是 403
`TOS_VIOLATION`。`/quota` 封后仍返回 200，所以 `agy_quota_*` 指标看不出封号。

这推翻了 `#agy-main-tos-ban` 末尾的判断：那里说更像是量，一个号独扛 Max 的长上下文流量。这次
不到一小时、28 次、100 万 token，比 kennethair（113 次、615 万）还少得多。三个号的共同点是同一个
出口（gizmo）、agy-proxy 的请求形状和经它登录的 token，用量反而不是必要条件；具体是哪一项被识别，
从这边看不出来。`agy-quota-metrics` 的 10 分钟轮询这次从 07:20 起一直在跑，但 kennethair 被停时
它还没上。

处理：`finger.json` 挪进 `retired/`。池里只剩额度为 0 的 `main`，12-10 前 agy 实际上不可用。

## 2026-12-04 · r5s 的 test 切换半途崩溃，PPPoE 停了没再拨 {#r5s-switch-panic-ppp}

升 26.11 时经 Tailscale SSH 对 r5s 跑
`systemd-run --wait --pipe … switch-to-configuration test`。02:32:02 切换按
「单元变了」停掉 `pppd-telecom`,接着重启 tailscaled;Tailscale SSH 就住在
tailscaled 里，会话随之断开，`--pipe` 接着的 stdout 成了断管。02:32:23
switch-to-configuration 以 101 退出(Rust 打印到断管时 panic),还没走到「启动
单元」那一步，所以 PPPoE 一直没重拨,r5s 和它后面的 tank 掉线五小时，直到现场断电
重启回到旧的启动项。

误导点：一开始以为是 26.11 本身在 r5s 上起不来网，因此决定以后路由器只用 boot。
其实新系统根本没完整激活过；切换的输出没进 journal(给了管道),要从
`nixos-2611-test.service` 的退出码 101 和 tailscaled 停止的时刻对出来。教训：远程
切换不要把输出接回 SSH 会话(不加 `--pipe`,让它进 journal),经 Tailscale SSH 时
尤其如此；路由器做 test 前先放一个定时 reboot 当保险(启动项仍是旧代),确认联网后
再取消。

## 2026-12-03 · encore SMB 卸载后固定挂载目录消失 {#smb-missing-mountpoint}

aegis 的 encore 共享在 16:55 已从挂载表消失，16:57 起自动挂载报
`/Volumes/encore-linwhite` 不存在；encore 的 Samba 仍运行，Tailscale 和 TCP 445
可达。目录消失的具体触发者未确认。误导点：先前以为系统激活时创建的 `/Volumes`
目录会保留，实际上卸载后它可能消失，而用户进程没有权限重建。

检查不存在其他 encore 挂载后，用旧版 NetFS 自动选名重新挂载，落在原路径；读取、
临时文件写入和删除均成功，现有 LaunchAgent 随后报告 healthy。脚本修改为仅在目录
缺失时让 NetFS 创建并选名；目录存在时仍显式指定路径。无论哪条路径，挂载后都核对
身份和固定路径，选到后缀路径则报错，不强制卸载或改变快捷入口。离线回归测试覆盖
缺失目录和意外后缀；新脚本尚须通过系统激活上线，也尚未实测自动断线重挂。

## 2026-12-03 · Rex 更新后 linwhite 的面板变成灰色实底 {#rex-pane-transparency}

Aegis 上的 Rex 更新到 snapshot 2258 后，Flat White 终端面板不再透出背景。缓存中的旧版
2177 玻璃面板说明是「忽略主题背景」，2258 改成「混合主题背景」；但缓存不能证明更新前
运行的恰好是 2177。linwhite 的主题背景正是 `#323232`，新版高级外观的窗口透明度默认为
0%。关闭界面主题染色并未改变面板实底，截图中大面积仍是 `#323232`；误导点是将界面染色
和终端面板透明度当成同一个开关。

在 Rex 设置中启用 Developer → Experimental Features → Advanced appearance，再启用
Interface → Appearance → Advanced customization，将 Transparency 设为 30%。这是沿用
linwhite 的 Ghostty 70% 不透明度，不声称与旧玻璃材质完全一致。设置后面板的大面积像素
发生变化，主题染色与原主题均保留；不需重启 Rex 或服务器。Home Manager 以 Ghostty 的
不透明度计算 Rex 透明百分比，并持久化上述三个原生偏好。新版实验性外观未来可能变化。

## 2026-12-03 · agy-proxy 把内部项目当成 quota project，模型请求返回 403 {#agy-consumer-quota-project}

将 agy-proxy 升到 0.8.1 后，用户先完成了 Google 要求的账号验证，`loadCodeAssist` 已能返回
`cloudaicompanionProject = "aicode-consumers"`，但模型调用报 403 `USER_PROJECT_DENIED`，提示给
该项目授予 `roles/serviceusage.serviceUsageConsumer`。前一轮的 503 确实是
`VALIDATION_REQUIRED`、没有分配项目；完成验证后才暴露了这个独立的代理回归。

根因是我在同步 CLI 1.5.22 时错误地把 Code Assist 内部项目填进了 `X-Goog-User-Project`。
这个 header 指定调用方的 quota/billing project，与 Google 管理的 `cloudaicompanionProject`
不是一个概念。用同一个 token、相同的 `fetchAvailableModels` body 做只读对照：不带 header
返回 200、21 个模型；带 `X-Goog-User-Project: aicode-consumers` 立刻返回 403
`USER_PROJECT_DENIED`。不需要也不应该尝试给自己授予 Google 内部项目的 IAM 权限。

**误导点是离线探针“成功”。** 初版探针在假凭据中写了 `project_id`，相当于主动给官方 CLI
配置了 quota project；随后把观察到的 header 错归因于刚发现的 Code Assist 项目。
回归测试又固定了这个被污染的 fixture，所以单测、race 和 mock turn 全过，也没有证明这个
header 适用于 consumer。探针去掉凭据的 `project_id` 后仍能完成 mock 生成和 usage，所有请求
都不再带该 header。

0.8.2 删除所有 consumer 适配路径推导的 quota header，保留 body 里的 Code Assist project，
原生 relay 仍保留独立原生调用方自己提供的 header。补了 `aicode-consumers` 的发现回归和所有
适配路由的 header 缺省测试，并纠正上游研究文档。诊断只查询控制面，没有重放生成、修改
IAM 或更换账号。

## 2026-12-02 · aegis 插电合盖工作时被自动计时强制睡眠 {#lidguard-forced-sleep}

修复 lidguard 启动后，16:37:00 加载的新进程在 17:07:00 恰好满 30 分钟时记录
`disablesleep -> 0`、`sleep requested (timer)`。macOS 在 17:07:01 确认进入睡眠，
当时仍是 AC 供电、电量 78%；17:07:55 因开盖／用户活动唤醒，休眠约 54 秒。
进程和开机代均未变化，不是掉电、系统崩溃或单独的网络故障。手动覆盖从未开启。

原因是保留了旧的「插电合盖 30 分钟后执行 sleepnow」规则；它既不检查外接屏幕，也不检查
是否正在使用。服务坏着时这条规则不执行，修好启动反而恢复了会打断工作的自动行为。
误导点是把「服务正常运行」等同于「策略符合需求」，并把自动宽限与用户明确开启的手动
30 分钟禁睡混在一起。那次检查虽然指出仍有宽限期，却没有消除这个策略本身的问题。

按用户要求删除全部合盖、电源检测、自动宽限和强制睡眠代码。现在只有手动 `on` 才禁睡
30 分钟，续开重新计时；到期、`off` 或进程重启仅释放禁睡，不要求休眠、不锁屏、不另起
自动计时，让 macOS 按自身设置与连接状态决定。增加假 pmset 的运行测试，约束启动闲置、
计时到期和关闭只会切换 disablesleep，绝不能发出 sleepnow。操作见
`docs/services/lidguard.md`。

## 2026-12-03 · agy-proxy 最后一个号 `main`（hcfenda）被 Google 停用 {#agy-main-tos-ban}

12-03 02:19:44（gizmo 的 journal，UTC+8）Max 的一个 `gemini-4-hydrogen-medium` 请求得到 403
`TOS_VIOLATION`，和 `#agy-account-tos-ban` 同一句话。在 gizmo 本机直连 8319 发 "say ok"，Flash 和
Hydrogen 都是 403，整个号停了，不是某个型号。账号用 access token 问 tokeninfo 得到。`main.json` 挪进
`retired/` 后号池为空，所有 agy 请求变成 503。

那时池里只有 `main`：`work` 12-01 被停，`avenuelgm` 12-01 14:49 也挪进了 `retired/`（原因没记）。
访问日志从 12-01 15:05 起，到封号共 3561 次上游调用（不算 `/quota`），**全部来自 tank**：

| 客户端（按 UA） | 次数 | 输入 token（缓存命中） |
| --- | --- | --- |
| Max（ua 空，流式；Flash tiered 2032、Hydrogen medium 941、high/Argon/Carbon 4） | 2977 | 约 228M（约 208M） |
| gaoji（`AsyncOpenAI/Python`；Flash tiered） | 556 | 约 26M |
| `python-httpx`（推测也是 gaoji：Flash、`gemini-3-flash`、生图） | 25 | 约 0.5M |

Max 单日（12-02）约 1.5 亿输入、0.2M 输出，每轮送 7–8 万 token 上下文、回几百 token。seraph 上的
SillyTavern / Lumiverse 和 linwhite 的 opencode 这段时间没有一次调用。

**先怀疑的是查额度。** `agy-quota-metrics` 从 12-01 15:50 起每 10 分钟用池里的号调一次
`retrieveUserQuotaSummary`（`#quota`），网上也有人问过额度监视工具会不会被封。但对不上：kennethair 在
12:35 就停了，那时查额度的服务还没上；`main` 被停前最后一次查询在 02:12:46，跟 02:19:44 没有对应；
网上找到的封号说法里，Google 一方没有一句提到只读额度的工具（只有用户在问，没人答）。Google 写明
禁止的是把 Antigravity 发的 OAuth token 用在官方运行时之外、把它当外部 agent 循环的裸模型代理、
以及共享或池化个人额度（InfoWorld 2026-12-02 转述的条款第 6 节）——这正是 agy-proxy 本身。查额度
也用同一个 token，属于同一类，但 208 次小请求相比 3500 次生成、2.5 亿 token，不像是决定性的那一个。
更像的是量和形状：两次都是一个号独自扛着 Max 的长上下文流量时被停（kennethair 约一个半小时，
`main` 从 12-01 14:49 起约一天半）。

## 2026-12-02 · aegis 合盖用电池仍能连接 Rex：lidguard 没启动 {#lidguard-startup}

aegis 在背包内合盖、电池供电时仍能通过 Rex 访问。只读检查发现 `SleepDisabled = 1`，
`org.nixos.lidguard` 没有进程，launchd 显示 `runs = 1`、`78: EX_CONFIG` 和 `penalty box`。
服务日志停在 11-11 13:26:30 的 `disablesleep -> 1`；电源设置文件也在同一分钟最后修改，
里面的 `SleepDisabled` 仍为 true。部署的 plist、程序源码与仓库相符，程序存在、权限正常、
签名完整性校验通过。

启动定义直接使用 `serviceConfig.ProgramArguments` 指向 `/nix/store`，绕过了 nix-darwin
`command` 的 `/bin/wait4path /nix/store` 封装。这台的 Nix Store 是独立加密 APFS 卷，
Determinate 启动日志记录了解锁挂载；因此高度怀疑开机时路径尚不可见，启动失败后没有恢复。
但失败当时的原始 errno 已未能从保留日志找回，不能把挂载竞态当作已经现场证实的唯一触发原因。

误导点：以为是 Rex 唤醒了机器，或 macOS 的外接显示器合盖模式；实际是禁睡设置一直保留。
`KeepAlive = true` 也不代表 launchd 在 penalty box 中仍会继续正常重试。

配置改用 `command` 等待 Nix 卷，并加入手动 30 分钟禁睡覆盖和状态机测试；此次只提交配置，
**没有 switch、重启服务或修改现场电源设置**。原有自动合盖策略保留。全局 `pmset` 设置
在进程异常结束时仍可能残留，这次没有改成独立的故障兜底机制。操作见
`docs/services/lidguard.md`。

## 2026-12-02 · ruin 的三星文件管理器连不上 encore SMB {#ruin-smb-dialect}

One UI 8 的三星文件管理器提示地址或其他信息不正确。encore 上 ruin 的 Tailscale IP
`100.64.0.20` 在白名单，TCP 445 可达；临时抓取的协议元数据表明客户端只提出 SMB
2.0.2 和 2.1，服务器最低要求 SMB3，返回 `STATUS_NOT_SUPPORTED`，还没开始验证密码。

误导点：64 位密码看起来太长，通用的连接错误也像地址或凭据出错。实际失败在协议协商。
配置把 encore 的最低版本设为 SMB 2.1，保留 SMB3 和 Tailscale 白名单；seraph 不变。SMB 2.1
没有 SMB3 的协议层加密，设备之间仍由 Tailscale 加密。见 `docs/services/linwhite-smb.md`。

## 2026-12-01 · gizmo 的日志从 11-06 起没推到 tank {#gizmo-journal-upload-stuck}

给 agy-proxy 加访问日志时发现 tank 上 `/var/log/journal/remote/remote-100.64.0.16.journal` 停在 11-06
17:17、96 MiB。两端都“正常”：gizmo 的 `systemd-journal-upload` 是 active，tank 的 19532 在听、tailnet
放行、从 gizmo 能连上（406）。但上传进程一天多发出 0 字节。

上传的状态文件 `/var/lib/systemd/journal-upload/state` 也停在 11-06 17:17，里面的游标序号 `i=18f386f`
比 gizmo 现在最新的 `i=18f0067` 还大，同一个 seqnum ID。上传只发游标之后的条目，所以一直在等序号追上来；
`journalctl -c <游标>` 什么都返回不了。gizmo 的 journald 是 `SyncIntervalSec=5m`：非正常关机会丢掉最后
几分钟已经上传、却没落盘的条目，重启后序号从盘上的最后一条接着编，就倒回去了（gizmo 没有 RTC，boot 列表
的时间也不可信）。

**误导点：** gizmo 的注释说“日常流水账全量推送到 tank”，但上传读的是落盘的 journal，而本地
`MaxLevelStore=notice`，所以 info 及以下从来没离开过内存，tank 上本来也只有 notice 以上。

处理：上传服务启动前检查状态文件里的游标还在不在 journal 里，不在就删掉状态从头传
（`hosts/gizmo/system.nix`）。gizmo 每 10 分钟写一条 notice 心跳；tank 的 `journal-remote-metrics`
导出每个来源最后写入的时间，h610 上的 `JournalUploadStalled` 在一小时没有新写入时告警。

## 2026-12-01 · agy-proxy 的 kennethair 被 Google 停用 {#agy-account-tos-ban}

12:35 起 Max 的 Gemini 请求全部得到 403 `PERMISSION_DENIED`，reason `TOS_VIOLATION`：“This service
has been disabled in this account for violation of Terms of Service”，附申诉链接。agy-proxy 只记
429 和传输错误，看不出是哪个账号；在 gizmo 上给每个账号单独起一个临时代理（复制一份凭据到私有临时
目录，另开端口）各发一个请求，只有 `work`（kennethair）是 403，另两个是 429 额度用完（重置在
12-03 15:02 / 15:17）。账号是谁拿 access token 问 `oauth2.googleapis.com/tokeninfo`，凭据文件里
没有邮箱。

`work` 当天 10:02 才加进来。10:58 另两个账号额度用完（三个模型共用一个重置时间），此后 Max 的
Gemini 请求都落在它上面：到 12:35 共 113 次（Flash 82、Hydrogen 31），约 615 万输入、8.9 万输出
token，大多是 conversation 4 的 7 万多 token 长上下文。封前 Max 最后一次成功是 12:34:53
conversation 4 的一个 Flash turn，内容是普通群聊。agy-proxy 不记访问日志，pi 的流量只能从客户端看：
linwhite 在自己 Mac 上的 pi 同一时段用 `gemini-4-hydrogen-high` 跑一个编程任务（13 条命令、写 24 个
文件、上下文 120.9k），收到的就是这个 403；那时另两个号已经没有额度，这个会话只能落在 kennethair
上。pi 的扩展只换了开场的身份句，工具声明和多轮带工具的请求形状仍是 pi 的，比 Max 的群聊更像第三方
harness，而 Antigravity 识别过 pi 的提示词（`#pi-antigravity-prompt-429`）。不过 11-30 凌晨她的 pi 在
`main` / `avenuelgm` 上跑过约 60 次 Hydrogen High，那两个号没被停；更像是 pi 的请求特征加上量集中在
一个号上。

处理：`work.json` 挪到 `/var/lib/agy-proxy/retired/`（`docs/agy-proxy.md#accounts`），pi 和 fx 不再用
Gemini（`docs/decisions.md#pi-no-gemini`）。代理不认这种 403，仍会把请求分给被停的账号。

## 2026-12-01 · `gemini-3.8-flash-high` 间歇 404：Google 换成了 tiered {#agy-flash-tiered}

Max 的默认模型 `agy-completions/gemini-3.8-flash-high` 上午开始一半左右的请求得到 404
“Requested entity was not found”，conversation 4 连着五个 turn 失败。三个账号都一样，带不带 tools
都一样；同时 Hydrogen 24 次全是 200。一个账号的 `fetchAvailableModels` 里已经没有
`gemini-3.8-flash-{low,medium,high}`，只有 `gemini-3.8-flash-tiered`，另两个账号新旧都列、旧的照样
时有时无：Google 在灰度把三个固定预设并成一个 ID，思考档位按请求给。tiered 只收 LOW / MEDIUM /
HIGH，MINIMAL 和 XHIGH 回 400。所有客户端换成 tiered（Max、SillyTavern、Lumiverse、pi 用它加
effort；gaoji 的 profile 名不变，只换发给上游的 ID），Max 里存了 Flash 的 conversation 一起改，
effort xhigh 的降成 high。

先误判的是签名：当天上午刚加了 `work` 账号、main 重新登录，散列从 mod 2 变成 mod 3，看起来像会话
换了账号、带着别的账号签的 thought signature 被拒。逐账号、带不带 tools 各发四次才看出 404 只跟
型号有关。agy-proxy 按目录分账号（`docs/agy-proxy.md#accounts`）挡不住这种情况：目录一小时一取，
而且列着的型号也会 404。

## 2026-11-28 · taipan 的 NInfer 升到 40dec5ff：视觉预算和投机长度策略 {#taipan-ninfer-40dec5ff}

taipan 先同步到 main（内核 7.3.5、NVIDIA 620.73.04，`--boot` 后重启），旧镜像在新驱动上
照常加载。再把 NInfer 从 `bace20dc` 升到上游 `40dec5ff`（2026-11-25）。上游的 CLI 换成了
TOML 配置，模块改为用 `pkgs.formats.toml` 生成，两个容器只差制品、名字、端口和输出上限。
state slot、continuation、shared prefix 这几个旋钮上游已删掉，由 `context_capacity = "auto"`
和 `host_capacity = "default"` 自己规划。vision48k 补丁改到新位置
`src/models/common/qwen/frontend/resources.h`。两个 v3 制品不用重转。

两个坑：

1. **默认视觉预算放不下 262K。** 原样翻译的配置启动即报
   `Device budget cannot hold model weights and required execution resources`，debug 日志也
   没有明细。逐项试出来是 `[vision] memory_budget` 默认的 1 GiB：降到 512 MiB 后规划出
   device 5.74 GiB + host 9.15 GiB，KV 约 291K token。768 MiB、bf16 线性状态、更小的
   headroom、3 并发都放不下 1 GiB；1 GiB 时 `max_context` 最多到 229376。代价是单张图上限
   从 16384 降到约 8502 个视觉 token（`media_budget_exceeded`），48K 总预算的三图测试过不了。
   Max 把图片缩到长边 1568 px（约 2.4K token），三张同发 7269 token 正常，所以选 512 MiB、保留 262K。
   `memory_headroom = "0B"` 会在 `cudaGraphInstantiate` 缺显存，取 256 MiB。
2. **adaptive 投机长度让并发吞吐掉一半。** serve 默认 `length_policy = "adaptive"`。同一制品、
   `scripts/bench-qwen38-concurrency.py` 同样的负载：旧镜像数数 758、混合 447 tok/s；
   新镜像 adaptive 时 330、391，日志里 4 路 decode-ready 但 host 96%、每 5 秒只出几百 token；
   改 `fixed` 后 762、464，与旧镜像持平。

验收：`scripts/test-qwen38-quasar.py` 两个制品都通过（Swift 含 259241-token 长上下文加图）；
fx 经 Max 调用正常。旧镜像 `qwen38-quasar-bace20dc-vision48k` 和它的 tar 留在 taipan 上，
回滚只需改回 `image`、`imageArchive` 和旧的 cmd。

## 2026-11-28 · Qwen 内置模板拒绝 agent 的多条 system 消息和 `high` {#qwen-template-agent-requests}

Max 的后台 agent（fx）调 `qwen3.8-27b` 都是 400。不带 `--effort` 时报
`Unexpected reasoning effort high`：agent 默认的 effort 是 `high`，模板只认
`xhigh`（默认）、`medium` 和 `low`。改成 `medium` 后报
`System message must be at the beginning.`：抓到的请求是七条 system 消息加一条 user，
模板只读 `messages[0]` 的 system，后面再有 system 就抛异常，`developer` 则是
`Unexpected message role`。
**误导线索：** 经 Max 转发、只带一条 system 的 curl 正常回答，看着像 fx 或 Max 的问题。

`ninfer-serve --chat-template` 换成 `system/modules/qwen38-chat-template.jinja`：
制品自带的模板（两个制品的相同），先把全部 system/developer 消息按顺序以空行拼成
开头那一条，`high` 按 `xhigh` 处理，其余不变。原模板接受的请求渲染结果逐字相同
（jinja2 比对 17 种组合）；fx 的形状等于一条合并后的 system 加 `xhigh`。
Responses 的 `responsesSystemMessages` 过滤还在，换了模板后它只是提前做了同样的合并。

## 2026-11-25 · REALITY 的 dest 拨号被 dae 送回代理：r5s、h610 自己连自己 {#reality-dest-loop}

现象：tank 上访问境外一阵好一阵坏。20:25 连测 6 次 `api.exa.ai` 都在 1 秒内，一分钟后
24 次里 16 次 8 秒超时；GitHub 4–8 秒，`static.crates.io` 超时。国内、局域网、DNS 都正常。
Max 的 `web_search` 报搜索服务连不上，VM 里访问境外站点超时；tank 自己的 `git fetch` 和
nix 下载也是 TLS EOF。h610 同一时间也有，轻一些。

根因是一个回环：

1. portal 上 xray 的 REALITY 入站（`interconn2`、`client-in2`）每进来一个连接，就去拨一次
   dest，`www.aliyun.com:443`。按 `hosts/r5s/system.nix` 里的设想，这一跳解析到本省电信段、
   直连不出省。
2. `www.aliyun.com` 这时解析到 `155.102.41.0/24`。网关上的 geoip 是 `v2ray-geoip-2026-05`，
   它的 CN 列表里没有这一段（把 r5s 的 `cn.dat` 拷下来解析过：8284 个 v4 段，`155.` 开头的
   只有 4 个，都不含它）。
3. dae 按 IP 给这条连接选路（日志里的 `sniffed=` 只是记下来，不参与选路；dae 手里还留着
   这个 IP 对应的域名时才走得到 `domain(geosite:cn) -> direct`，所以偶尔有几条是 direct）。
   `dip(geoip:cn) -> direct` 不中，落到末尾的 `fallback: im`。
4. `im` 组选中本机节点时，这次拨号从本机的 `client-in2` 再进 xray，又触发一次 dest 拨号；
   选中别的节点时，它绕日本出去再回来连阿里云。portal 上每一次握手于是都要先穿一遍隧道。

量到的数字（都是 11-25 晚上）：

- r5s 的 dae 日志 90 秒内 211 条 `pname=xray … www.aliyun.com`，源是 r5s 自己的 WAN 地址，
  全部 `outbound=im dialer=imdomestic-r5s-v2`；同时 165 条
  `failed to dial …: context deadline exceeded`。
- r5s 的 xray 日志同一分钟里 `client-in2 -> portal-r5s` 收下 178 个去 `www.aliyun.com` 的
  连接，全部来自 r5s 自己的公网地址；真实流量大约 50 个。
- `im` 组每分钟都在 `imdomestic-r5s-v2` 和 `imdomestic-h610-v2` 之间来回选，
  `min_moving_avg` 0.8–6.5 秒，两个节点轮流 ALIVE / NOT ALIVE。
- h610 更重：2 分钟 20787 次 dest 拨号（每秒 173 次），20726 次走 `imdomestic-h610-v2`，
  2712 次超时。
- r5s 的 dae 日志只留到 11-24 14:14。按 2 分钟的窗口抽样：11-24 18:00 有 4841 次，23:00
  2431 次，11-25 09:00、17:00、18:20 各三千多次，中间有只有几十次的时段。更早的看不到，
  阿里云哪天换的地址段没法确定。

修法：`system/modules/dae/default.nix` 的 routing 里加 `pname(xray) -> must_direct`。两台
portal 上 xray 的路由都是把所有入站丢进反向隧道，`freedom` 出口没有规则指向它，所以 xray
自己往外拨的只有 dest；让它一律不进 dae，和 geoip 认不认得那个地址无关。只升级 geoip 治得了
这一次，阿里云再换一段还会再来。

走过的弯路：

- 先当成晚高峰的跨境链路或出口节点的问题，因为 tank 和 h610 两个站点同时有。两处同时坏，是
  因为两处跑的是同一份 dae 模块、同一个 dest、同一份 geoip。
- 以为 tank 的网关是 r6s（mihomo），翻了半天 r6s 的配置。tank 那段 LAN 的网关是 r5s
  （`192.168.20.1`，dae），`hosts/tank/system.nix` 里写着。
- dae 的 warning 全天每小时一两万条，`journalctl --since today` 在 r5s 上要翻几分钟；
  `--since -90s` 抽样、再按 `outbound=`/`dialer=` 计数，一条命令就能看出来：
  `journalctl -u dae --since -90s -o cat | grep pname=xray | grep -c aliyun`。

部署（都在 11-25 晚上）：

- **r5s**：`just deploy-built r5s` 把 main（`74f0b189`）装成启动项，22:12 重启，69 秒后回来。
  它之前一直跑着 11-06 的第 77 代，这一下连内核一起从 6.18.57 到了 7.3.5；重启前核对过
  extlinux 默认项指的内核、initrd、`rk3568-nanopi-r5s.dtb` 和 `init` 都在。重启后 PPPoE
  重拨、ddns-go 更新了地址，gizmo 的 bridge 几分钟内连回，`imdomestic-r5s-v2` 重新被选中。
- **h610**：不重启，只换 dae 的配置。它跑的是 `c83ee892`（11-20 的第 606 代）；在那个提交上
  只加这一条规则，就是分支 `pin/h610-xray-direct`（`9002f455`），在 tank 上构建、拷过去再
  `switch`。和原来的系统相比只有 `dae.dae` 和 sops 的 manifest 不同，激活时只重启了
  `dae.service`。**h610 现在跑的是这个分支而不是 main**，下次把 main 部署到 h610 之后删掉它。
  12-02 这个分支上又加了 main 的 `alerts.nix`（`1d5fabbd`），同样在 tank 上构建，只重启了 prometheus。
  12-04 又从 main 回移了删掉 `AgyQuotaLow` 的 `alerts.nix`（`f9f7f8de`），在 h610 上直接从 GitHub 构建，只重启了 prometheus。
  同日分支改名为 `pin/h610`。
  tank 拉不到这个仓库：把源码 `nix copy` 过去再 `path:` 构建，拷给 h610 要 `--no-check-sigs`。
- h310 也用这个模块，没有部署；它下次从 main 部署时带上这条规则。

修完之后量到的：

- r5s 的 dae 日志里 `pname=xray` 的流量 90 秒 0 条（`must_direct` 的连接 dae 根本不经手），
  拨号超时从 165 次降到十来次；xray 收下的去 `www.aliyun.com` 的连接 0 个。
- h610 的 dae 日志 2 分钟从 23894 行降到 131 行，拨号超时从 2712 次降到 0。
- tank 上 `api.exa.ai` 连测 30 次全通（修之前 24 次里 16 次超时），GitHub、
  `static.crates.io`、DuckDuckGo 各 8 次全通。

没查的：gizmo 上这些回环流量占了多少（所有 portal 共用它一个出口）；r6s 的 mihomo 对
同一条 dest 拨号怎么选路。

## 2026-11-24 · AeroSpace 工作区偶尔要按两次 {#aerospace-workspace-focus}

linwhite 报告 Option+数字有时第一次去错工作区，第二次才正确。aegis 当时只有
R27Q71 一个显示器、AeroSpace 0.20.3；通过 `trigger-binding` 在 Rex、微信、Arc
的工作区和空工作区间测试，以及从微信反复切到三个 Arc 窗口，均未复现。
这不能排除实体按键、其他应用或多显示器时的问题，也不能证明已修复。

排查发现两个独立风险：Rex 隐藏回调异步运行，旧回调可能在新回调之后应用过时
状态；现用 `lockf` 串行化，并在锁内读取实时可见工作区。模拟延迟下验证了最后
一次状态正确，但尚未证明这就是用户遇到的焦点问题。

另一个容易误判的地方是配置同时使用 `summon-workspace` 和强制显示器分配。
后者的正则不是允许匹配的显示器集合，而是选择**第一个**匹配的屏幕；接两台
真实屏幕时，AeroSpace 会拒绝把数字工作区召唤到另一台。这个约束是为避免 HDMI
诱骗器吞掉窗口而设，先保留它，不能在没有 KVM/多屏验收的情况下直接删除。
有关不同应用的焦点问题，上游也有 [issue #101](https://github.com/nikitabobko/AeroSpace/issues/101)；
这次没有证据认定与它相同。

## 2026-11-20 · 本地 `nix flake check` 占满 CPU 和内存、跑不完：GC 在反复标记整支舰队 {#flake-check-gc-thrash}

现象：praxic 上 `just check` 或任何一次求值全部主机的 `nix eval`，14 个核全满、
内存涨到十几 GB，几十分钟不结束，Ctrl-C 也要等很久（实验里 SIGTERM 杀不掉，要 `-9`）。

测量（praxic，Determinate Nix 3.24 / 2.35.3）：
- 每个配置单独一个进程、单核求到 drvPath：20 台 NixOS 82 s / 分配 20.9 GB，
  5 台 darwin 17 s / 4.2 GB，46 个 home 149 s / 38.6 GB，合计约 250 s CPU。
  最重的是 tank（12.6 s、3.3 GB：nspawn 容器、microvm、maxx 和 qq-bot 各自带一份
  llm-agents 和 nixpkgs 6dadaf4）、268v（7.3 s，内嵌一个 nixosSystem）和两台 Mac 上
  hank 的 home（7.7 s、2.3 GB）。
- 同样 71 个放进**一个进程**、单核：25 分钟没跑完，RSS 11.7 GB。逐项计时看到每项越来越慢
  （marble 单独 2.3 s，排在第 9 个时 27 s）；`sample` 显示 ~98% 的活跃样本在
  `GC_mark_from` / `GC_mark_some`，求值本身几乎为零。
- `GC_INITIAL_HEAP_SIZE=12G`：前 20 台恢复到单独的速度，堆满（~13 GB）之后每项
  25–230 s，RSS 停在 13–16 GB 不降——这些内存是活的。

原因：一个进程里，求过的配置全都挂在 flake outputs 上，每台约 0.5 GB 一直可达；Boehm
每次回收都要把整个活堆标记一遍，堆越大回收越贵，总时间随配置数超线性增长。Determinate 的
`nix flake check` 正是这样跑的：它按 schema 把全部 nixosConfigurations、
darwinConfigurations 和 92 个 homeConfigurations 名字（46 个不同的 home，跨平台）
放在一个进程里求（未知输出 deploy、deployChecks、fleetTests、nixidyEnvs 不碰）；
`eval-cores = 0` 再让多个配置的工作集同时在堆里，GC 的并行标记线程占满所有核。
CI 用的是普通 Nix，`flake check` 不看 homeConfigurations，所以那边没这么重。

**误导人的地方：** 看上去像某台主机卡住或 IFD 在等 Linux builder——都不是：tank、h610
在 `allow-import-from-derivation = false` 下照样求值，单独跑每台都很快。也不是内存不够
（36 GB 机器上 RSS 十几 GB 就已经慢到不可用）。加大堆只是把拐点往后推。

结论：验证改动按目标分进程求值（每个进程自己的小堆，GC 便宜），不要在本机跑整舰队的
`flake check`；顺带发现 `6203dacf` 起 hackintosh 的 home 求值失败（macmon 只有
aarch64-darwin），CI 抓不到，Determinate 的 check 会停在那里。

## 2026-11-20 · nightly updater 连续三晚超时：steel 把 r6s 打到 OOM {#updater-steel-oom-r6s}

11-18 起 tank 上的 flake-updater 每晚都是 `Nothing passed` + `Out of time`，
issue 里只有这两行。第一个 gate 要构建 57–59 个变了的系统和 home，x86_64 的全部
构建成功，没过的 16 个全是 aarch64（交给 r6s，`/etc/nix/machines` 里 2 个 job）。

根因是 hank 的 helix 模块装的 `pkgs-unstable.steel`：它没有任何缓存里的 aarch64
产物，每次 nixpkgs-unstable 一动就要在 r6s 上用 `cargo -j 8` 重编。11-20 00:50
rustc 把 r6s（7.6 GB、无 swap）打进全局 OOM，nscd 和 tailscaled 跟着重启，
tank 到 r6s 的 ssh-ng 构建连接挂了将近两个小时；01:14 r6s 自己的 home-sync 也在
steel 上 OOM。第二轮重试只剩两分钟，steel 被预算砍掉，所以永远编不完，下一晚重来。
处理：删掉 steel（hank 不用它）。

**误导人的地方：** 报告里看不到任何构建错误。`build_all` 每轮都用 `2>` 覆盖
`build.err`，留下的只是最后两分钟被打断的那一轮；`problems.md` 在超时分支里也不写。
同一时间段 encore、gpd、x470 在 updater 里求值失败（`Failed to fetch git repository
… imdomestic/vex / wgconfigs`），看起来像主因，其实不是：main 和 gate 上都失败，
`changes` 两边都是 null，不进 gate，只是这三台悄悄不被测了。那两把 deploy key 失效
的原因是组织关掉了 deploy key（`deploy_keys_enabled_for_repositories: false`），
仓库的 keys API 返回空列表，不是 key 本身被删。真正的线索在 r6s 的
`journalctl -k`（oom-killer）和 tailscaled 的 PID 变化。

## 2026-11-17 · h610 升级后 Headscale 0.29.4 在 Go 1.27 下编码 MapResponse 失败 {#h610-headscale-go127-mapresponse}

h610 升到 `nixos-26.05.20261113.f1e5c35` 后，最初 `headscale.service`
表面正常，但新写入声明式 `headscale-policy.json` 的 `gaoji@imdomestic.com`
没有拿到 `group:imdomestic` ACL：原因是 `/etc/systemd/system.control/headscale.service.d/50-tokyo-cutover.conf`
仍把 `ExecStart` 指在 Tokyo 迁机时的旧二进制与旧配置上。

移走这份过期的 runtime drop-in 后，新代的 `headscale 0.29.4`（随 nixpkgs
`headscale` 切到了 `buildGo127Module` / Go `1.27.4`）在 `/machine/map`
全部返回 HTTP 500：
`marshalling map response: json: unsupported value: Go struct field SessionDuration has unsupported 'format' tag option`。
0.29.4 依赖的 `tailcfg.MapResponse` 使用了 Go 1.27 标准库 `encoding/json`
拒绝的 `format` tag 选项，编译期不报错，只有下发 netmap 时才触发。

现场先用 runtime drop-in `50-go126-headscale-bin.conf` 配合 GC root
`/nix/var/nix/gcroots/headscale-working-bin` 指回上一代 Go `1.26.8` 构建的
`headscale 0.29.4`，同时读取新声明式配置以立即恢复全网 netmap 与 ACL；
仓库里将 `hosts/h610/system.nix` 的 `services.headscale.package` 显式覆盖为
`buildGo127Module = pkgs.buildGo126Module`，下次切换 h610 时一并清掉临时
runtime drop-in 和 GC root。

**2026-11-18 更新：** 根因在 Tailscale（`82cfea90` 去掉了 `SessionDuration` 的
`format:nano`），headscale 0.29.6 起带上；nixos-26.05 已是 Go 1.27 构建的 0.29.7，
覆盖已删除。同日部署 h610 时删掉了 drop-in 与 GC root；0.29.7 重启后
`/machine/map` 全部 200，在线节点无掉线。

## 2026-11-18 · Tokyo 迁机后 WireGuard 仍拨旧 IP {#tokyo-wireguard-shared-identity}

阿里云放行端口后，Tokyo 的 DERP HTTPS、Tailscale STUN 和 TCP 入口均通，
但 WireGuard 没有握手。最初容易以为还是云防火墙：实际 tank 和 h610 的
`wg0` 都缓存着旧公网 IP，更新 DNS 不会重写已经解析进内核的 endpoint。
对 tank、h610、r6s 和 rpi4 只改现有 peer 的 endpoint 到
`tokyo.imdomestic.com:50722`，不重启网络，随后均看到新握手。

进一步检查发现 r2s 与 r5s 的 `wg0` 均使用 `10.0.0.9/24` 和同一个公钥，
对应服务端同一个 peer。两台都刷新会让同一 peer 的 endpoint 在它们之间
跳变，所以本次不擅自启用这两条。要同时恢复它们，先为其中一台分配独立
WireGuard 密钥、PSK 和地址，并同步修改服务端 peer，再分别切换验收；
不在这次 home 修复里改凭据。离线设备还需自行重新解析或重载 endpoint。

STUN 探针最初也超时，但不是 UDP 被挡：Tailscale 的 derper 只回应带
`SOFTWARE=tailnode` 和正确 fingerprint 的请求，补上后公网 UDP 3478
通过。机器现状见 `docs/hosts/tokyo.md`。

## 2026-11-18 · agy 的通用 502 吞掉了传输失败原因 {#agy-transport-generic-502}

Max 偶发收到 `upstream transport failed; request was not replayed`。
代码路径确认这是 agy-proxy 的 `http.Client.Do` 返回 error、尚未获得可
正常处理的 response，而非 Google HTTP 403/429、签名解析或工具参数错误。
旧 handler 未记录 err 的类别，统一回 502，因此历史记录无法还原成
DNS / TCP / TLS / EOF / headers timeout 中的某一项。

Max 记录到 21:49:13、22:52:45 和 23:38:06 三次该错误；最后一次已经是
v0.4.1、120 秒 header wait。该进程 NRestarts=0，内存峰值约 11 MiB，
没有 OOM/崩溃证据。同一轮内前面的多次生成成功，失败是后续单次调用。
Max 的 llm_usage 只为成功结果留下 timing；例如 turn 2923 的前两次为
11.131 / 7.818 秒，失败调用没有 timing。

最容易误判的是把整轮对话的几分钟跨度当作单次 HTTP timeout，或认为
「更新到 120 秒后仍有 502」就能排除所有超时。轮次里包括工具和等待，
不能这样推断；之前也确有成功请求约 112 秒，120 秒并非足以排除长等待。
没有证据就不能把连接复用或 HTTP/2 定为根因。

v0.4.2 源码增加有界、无 payload 的 httptrace 诊断：失败类别、阶段、
elapsed_ms、请求是否写完、是否收到首字节、连接复用/idle、协议及底层
错误类型，另有公开 diagnostic_id 对应日志。不会记录 err.Error()、URL、
headers、OAuth、账号、prompt 或工具结果；警告前缀能被 gizmo 的
notice-only journald 保留。客户端取消单独标记，不混作模型拒绝。

离线故障注入覆盖 DNS/TLS/超时/EOF/连接重置、真实 header timeout、
复用连接中断及日志防泄漏；非幂等 generation 仍只发一次。未调整 120 秒
上限、HTTP/2、连接池或 Max 的 retries=0。**本次只提交诊断版本，未重启
线上 v0.4.1**；需要加载该版本后捕获实际失败，才能进一步定根因。
`not replayed` 只表示代理没有重发，不表示 Google 肯定没执行该请求。

2026-11-19 更新：用户批准后已随完整系统重启加载 0.4.2；真实生成、
工具回放、Max forwarder 和受控取消日志均验收通过（接口见
[agy-proxy](agy-proxy.md)）。尚未复现原来的自然传输失败，不能据此补写根因。

## 2026-11-18 · CLIProxy Flash：精简真实身份提示词可保留项目上下文与工具 {#pi-cliproxy-flash-compact-prompt}

用户要求先复测 `cliproxy/gemini-3.8-flash-high`，不再处理 seraph。
Pi 1.5.2、线上 CLIProxy 8.0.74，临时恢复该型号到隔离的 models.json，
用同一凭据池与模型测试；未更改正式 Pi 配置、网关配置或账号，未清
cooldown。Pi agent/provider retry 均关闭，统计实际 HTTP 次数。

| 实际 Pi 对照 | 协议 | 结果 |
| --- | --- | --- |
| 默认 Pi prompt，无工具、无项目上下文 | Responses / Chat | 均为 Google 429 RESOURCE_EXHAUSTED |
| 简单 helpful-assistant prompt，无工具 | Chat，分别 developer / system | 均为 200 |
| 精简、真实 coding-assistant prompt，read 工具 | Chat / Responses | 两种协议各两轮均 200，读到 fixture 后正确回复 |
| 同上，保留完整仓库 AGENTS.md | Chat | 两轮 200，系统文本 35168 字符，body 37926/38261 bytes |
| 同上，加载已安装 Hank 扩展及实际 8 工具、保留 AGENTS.md | Chat | 两轮 200，body 68734/69067 bytes，约 14.54 秒 |
| 同上完整上下文与扩展 | Responses | 两轮 200，body 68713/71032 bytes，约 13.71 秒 |

成功实验的系统开头是普通、真实的助手说明，不声称自己是 Google 产品：

```text
You are a coding assistant. Use the provided tools only as requested, preserve user data, and report results truthfully.
```

这用的是 Pi 的 `--system-prompt`，它替换 Pi 默认段，但仍加载仓库上下文
和当前工具 schemas；没有通过删除 AGENTS.md、编造签名或搬用 agy 内部
工具定义来通过。本次显式关闭 MCP / skill discovery 以限制测试变量，
没有声称所有资源组合或长会话都已验收；测试任务只读私有临时 fixture，
不改项目文件。临时目录退出时清理，日志只保留字段、大小、状态与时序。

误导排查的两个因素：一次 Google 429 后，CLIProxy 后续有的请求只返回
本地 model_cooldown，这些不能拿来比较提示词；另一次七工具测试首轮
200、次轮 Google 503 UNAVAILABLE，紧跟的请求被本地 auth_unavailable
拦下。等其自然恢复、确认 cooldown=0 后，完整项目上下文才获得有效
200 对照。未 reset quota、重启网关或换账号。

管理面没有此凭据的 quota provider（501），generic quota 探针又返回
SUBSCRIPTION_REQUIRED / #3501；这不是同一生成请求的具体拒绝理由，
也未据此断言真实额度或许可证状态。同模型最小请求随后 200，足以反驳
「这个账号/型号一概不可用」。

结论限定为：默认 Pi prompt 内容与拒绝相关，单换 Chat/Responses 或
只换 developer/system 不是必要修复；项目上下文很长和工具存在本身也
不足以解释失败。成功版本只是一个已测的不同提示词，不证明长度阈值
或某个词被封。未做敏感词穷举、不可见字符或身份伪装。

正式 Pi 此时默认走 agy/Hydrogen，且 CLIProxy Gemini 已按此前指令从
模型表移除；本次只做用户指定的 CLIProxy Flash 临时试验，尚未将结果
应用到 agy、Hydrogen 或持久配置。agy-completions 的 Pi 签名丢失也是
另一问题，不因这里通过两轮工具而视为已修复。

## 2026-11-17 · 原生 Gemini 入口仍拒绝 Pi 默认提示词 {#pi-agy-native-prompt-429}

Hank 的 Pi Gemini 从 CLIProxy 转到 agy-proxy 的 `google-generative-ai`
入口时，短自定义提示词曾返回 200，但实际 Pi 默认系统提示词搭配 read
工具仍返回 Google 429 / RESOURCE_EXHAUSTED。完整仓库上下文与隔离
无 AGENTS.md 的会话都复现。

容易误判的是「换成原生协议就消除了 CLIProxy 的问题」，或以为把扩展
scope 改成 agy 时漏了此前身份段。离线捕获真实 HTTP body 已确认前两段
是 Antigravity 身份，role 是原生 user，HIGH 和稳定 session header 也在。
降输出预算、parametersJsonSchema 改 parameters、单独移除 tools 均无效；
只作对照移除 systemInstruction 才 200，同一时段普通短请求也仍为 200。
因此不能声称账号整体额度耗尽，也没有 Google 对具体拒绝原因的确认。

本次只完成 Pi 的 8 型号声明迁移、SOPS 调用 key、提示词 scope 与默认
选择迁移脚本。未在正式配置删系统提示、编造签名或重写项目规则来让测试
变绿；未完整 home 激活。验收边界与命令见 `docs/agy-proxy.md`。

## 2026-11-16 · gizmo 的 agy 凭据 ACL 与 runtime unit 优先级 {#agy-gizmo-systemd-credentials}

首次部署 agy-proxy 到 gizmo 时，程序拒绝 systemd LoadCredential 文件。
错误的第一猜是服务尚未就绪；实测文件是 root:root 0440，父目录 0550，
systemd 通过 named-user ACL 授权服务 UID，并不是给普通 group 共享。
v0.2.1 只对 CREDENTIALS_DIRECTORY 下 root-owned、read-only 的受保护
`/run/credentials/` 路径接受此形态；普通 group/world 可读文件仍拒绝。
OAuth 本体继续要求本 UID、私有目录和原子 0600 写入。

登录辅助又暴露另一层：SOPS 的嵌套父目录是 root-only，单把文件 owner
改成服务用户并不能让它穿过目录。改由 root 辅助启动 transient login
service，以 LoadCredential 注入，再用服务 UID 执行登录，不放宽目录。

运行时路由一度没有更新：旧 `/etc/systemd/system/nginx.service` 优先于
同名 `/run/systemd/system/nginx.service`，后者存在不代表已加载。改成
runtime drop-in 显式替换 ExecStart/ExecReload，确认实际 nginx cmdline
及外部 HTTPS 返回值之后才取消回退 timer；不要在仅有进程 active 时
宣称端点就绪，也不要在回退 timer 尚未取消时离开部署。

最终后端、HTTPS 认证边界、控制面不暴露和登录 bootstrap 均通过；
用户浏览器尚未授权新 Google 账号。旧 CLIProxy PID 未变。完整配置只设
启动默认，运行内核未换；路径、临时激活层与后续登录见 `docs/agy-proxy.md`。

## 2026-11-16 · agy 原生请求与透明反代原型 {#agy-native-proxy-profile}

本机 agy 1.5.9 的 Cloud Code 请求可通过 `CLOUD_CODE_URL` 转到临时本地
转发器观察；原 origin 是 daily-cloudcode-pa.googleapis.com。不需要改 App、
装根证书或关闭 TLS 校验。原生探针成功之后实现了 `pkgs/agy-proxy/`：
原生 envelope/SSE 透传，另有只包外壳、不清理历史与签名的 Gemini 入口。
本机 Keychain 登录、动态模型发现、JSON/SSE、带原生签名的两轮工具调用
均实测成功；未替换生产 CLIProxy，也未激活常驻服务。

误导排查的两件事：`AGY_LLM_GATEWAY_URL` 实际启用另一条 gateway 认证和
模型目录，不是 Cloud Code override；`--settings` 也不接受那个 endpoint。
临时 Python relay 起初只按 Content-Length 读 body，却没处理 agy 的
chunked generation request，导致自己转发空 body 后收到 Google 400。
这个 400 是探针的 bug，不是上游协议拒绝。

原生 Hydrogen High 的输出上限 262144 被接受，工具签名可以原样回放。
当前 CLIProxy 8.0.73 确实会删除非 Claude 输出上限并改 schema、历史、签名，
但不能由这些差异断言此前的泛化 429 的原因。协议画像、源码基准、验收和
原型边界见 `docs/agy-proxy.md`；自动到期刷新和完整 Pi 工作负载尚未验收。
原始 OAuth/token、project 和 prompt 没有进入仓库。

## 2026-11-15 · Pi 的默认身份段与 Antigravity 的泛化 429 {#pi-antigravity-prompt-429}

Pi 调用 CLIProxy 的 `gemini-4-hydrogen-high`、`gemini-3.8-flash-high` 时，
Google 的 `daily-cloudcode-pa.googleapis.com` 返回 429 / `RESOURCE_EXHAUSTED`。
最初被「check quota」误导，以为账号额度耗尽；但 Max 和同模型的极短请求
仍能成功，不能据此认定整体额度耗尽。Google 的原始响应没有具体原因或
额度恢复时间，因此这里不把它定名为已证实的风控或某个词的封禁。

同一 Pi 完整请求移除输出上限或降到 8,192 都仍返回上游 429。CLIProxyAPI
8.0.69 的 `antigravity_executor_request.go` 本来就会为非 Claude 型号删除
`generationConfig.maxOutputTokens`，所以改 Pi 的 65,536 预算不是修复。
保留全部 13 个工具和该预算，移除原系统提示词或换成相近长度的普通提示词
则返回 200；原提示词只把 `developer` 改成 `system` 仍返回 429。

本机 Antigravity 的 language server 二进制含有原生身份与任务两段文本。
只用它们替换 Pi 开头的身份段，保留后面的工具规则、项目说明、技能与工作
目录，完整请求返回 200。真正的 Pi 进程使用这两段也正常回复 OK。这证明
该替换在这些请求上有效，不等于获得了 Google 对拒绝原因的确认；未修改
不可见字符、OAuth 凭据、客户端 headers 或服务端冷却状态。

Hank 的 `home/hank/modules/pi/antigravity-prompt.ts` 在原生
`before_agent_start` 钩子里按当前模型替换精确的默认开头；scope 从已有的
Gemini / Hydrogen 模型表生成，不匹配 GPT、Rewind、Vertex 前缀或其他
provider。显式自定义身份不覆盖，正文中再出现 Pi 身份文本也不改。
其余提示词原样保留，不搬用 agy 的工具定义。离线回归命令是
`bash scripts/check-pi-antigravity-prompt.sh`；组合扩展的 Nix scope 另由
`bash scripts/check-pi-render.sh` 检查。本次只修改声明并临时加载验证，
未激活完整 Home Manager；后续 home 激活才会安装持久扩展。

## 2026-11-15 · Hydrogen 的其他三档被 CLIProxy 静态目录过滤 {#antigravity-hydrogen-effort}

在 gizmo 为 Google 账号重新登录 Antigravity 后，公开模型目录只新增
`gemini-4-hydrogen-xhigh`。随后按该版本原生 Hub User-Agent 读取 Google
的 `fetchAvailableModels`，同一账号实际有四个独立预设：

| ID 后缀 | Google `thinkingLevel` | 后端模型枚举 |
| --- | ---: | --- |
| `-low` | 1 | `MODEL_PLACEHOLDER_M527` |
| `-medium` | 2 | `MODEL_PLACEHOLDER_M526` |
| `-high` | 3 | `MODEL_PLACEHOLDER_M525` |
| `-xhigh` | 100 | `MODEL_PLACEHOLDER_M528` |

CLIProxyAPI 8.0.69 的内置 Antigravity 定义只有 Hydrogen 的 `-xhigh`。
`antigravityModelsForHintsWithConfig` 用账号目录过滤内置表，不从原始
目录创建缺失型号；故另外三档被过滤，并非该账号没有它们。第一次用旧
客户端 UA 查询也看不到新型号；查询必须匹配原生 Hub 协议版本。

先前的误判是：内置表声明四档、suffix 解析不拆 `-xhigh`、两次请求都返回
200，便认为该预设的实际推理档位可调。相同 ID 下的 `low` 与 `xhigh`
短请求确实都返回 OK（输出 token 34、96；3.0、3.8 秒），但这些结果只证明
请求被接受，不能证明底层计算档位变化，也不能当作性能对比。

转换器确实将 `reasoning_effort` 写入 `thinkingConfig.thinkingLevel`，发送
阶段没有按连字符后缀强制改写该字段。直接给 Google 发送非法 thinkingLevel
得到 400 / `INVALID_ARGUMENT`，证明字段被解析，却仍不能证明合法值可以
覆盖预设。当前应按真实型号 ID 选择 Low、Medium、High、XHigh；不要创建
全部仍转到 XHigh 的假别名，也不要把 Pi 的四档选择器当成已验证的预设切换。

Max（Rust maxx）的 effort 属于会话或任务，不属于模型表；`/effort` 只改变
请求字段、不改变上游型号 ID。未覆盖时仍继承全局 `high`，但不能据此声称
选中的 XHigh 预设变为 High。后台 Pi 任务还需显式 `--effort` 才会发送推理
参数；这同样不是预设切换的证明。没有改变 Max 的默认聊天、caption、
dreamer 或 job 型号。

Pi 用目录的 1,048,576 上下文和保守的 65,536 输出预算；Max 按用户指令
与现有 Vertex Hydrogen 共用配置，包括 262,144 会话预算与视频开关，
不另设输出上限。两端按 Max 已有的 Hydrogen 公开价格估算：输入 / 缓存
读取 / 输出为 $1.50 / $0.075 / $7.50 每百万 token，不是 Antigravity 订阅账单。

随后按用户指令通过原生 `models.catalog` 配置补齐真实四档：
`lib/cliproxy-catalog.nix` 在完整官方目录快照上合并
`lib/antigravity-hydrogen.nix` 的定义；Pi 每个型号只开放对应档位，Max
四条共用已有 Google Hydrogen 设置。不创建转向 XHigh 的别名。
目录快照维护与生效方式见 `docs/services/cliproxy.md#catalog`。

最初按用户要求不再编译或运行 `nix check`，这里只修改配置。随后用户授权
部署：仅生成配置产物，gizmo 的四条已可调用，Max 已加载同样四条且原有
8 台 VM 未重启。Pi 只发布模型文件并加 GC root，未运行会编译 Node/PostgreSQL
的完整 home 激活；gizmo 的完整新系统留待下次启动。

## 2026-11-11 · tank 被 bambu-studio 的源码编译拖进 swap 两个半小时 {#bambu-studio-build-oom}

11-11 00:23–03:00 HKT(11-10 16:23–19:00 UTC)tank 没有死机，但 SSH 连不上,
h610 抓不到它的 node / alertmanager,tank 自己的 Prometheus 从 00:20 到 03:10
没有数据。

经过:00:00 flake-updater 开跑,nixpkgs 11-05 c56a87d → 11-08 ac588ef,
00:13 开始构建 59 个变了的 system 和 home。其中 linwhite 在 encore 的 home 带
`pkgs.bambu-studio`,cache.nixos.org 上没有(新的 `8nvk1h7x…` 和 encore 正在用的
`2wgdf9k0…` 都是 404;Hydra 上这个 job 最后一次成功是 2026-05-25),于是在 tank 上
以 `-j20` 源码编译。libslic3r 的单个 C++ 编译单元要 1–2 GB。00:19–00:23 匿名内存
22 → 44 GB,15.7 GB 的 zram swap 写满，可用内存 2.2 GB,page cache 4.8 GB;
nix-daemon.service 的 memory.peak 35.7 GB。有 swap 兜着,OOM killer 没出手，全机
在换页里打转;Tailscale SSH 在 tailscaled 里，它被换出去了，所以连不上。03:00
flake-updater 到了 180 分钟预算，杀掉构建(660 步只走到 129),内存立刻回来;
结果是 nothing passed。

误导点:先以为是 `max-jobs = 6` × `cores = 0` 同时编太多东西。看 gate 的
build.err,779 个 building 几乎全是配置文件和 unit,543 个 copying 是下载，真正
编译的只有这一个包;是按 `/nix/var/log/nix/drvs` 里日志的 mtime 和大小找到它的。
另一个误导:`journalctl --list-boots` 和多条命令一起跑时卡住，像是 ssh 还有问题，
其实单条命令 0.6 s 就回来了。同一天 20:09–21:09 的几次 1–2 分钟抖动是另一回事:
一个 root 会话在构建并运行 `vm-test-run-max-vm`。

处理:linwhite 的 Bambu Studio 改用 Flathub 的 `com.bambulab.BambuStudio`
(`home/linwhite/encore.nix`),设置从 `~/.config/BambuStudio` 复制到
`~/.var/app/com.bambulab.BambuStudio/config/BambuStudio`(不含 log、plugins、
cache;网络插件跟版本走，由新版自己下载),原目录保留。没处理的根因：车队里
nix-daemon 没有内存上限(MemoryHigh / MemoryMax 都是 infinity),systemd-oomd 不管
system.slice;下一个缓存里没有的大包还会这样。

## 2026-11-10 · Rewind 的 50 张图片限制被报成了服务器错误 {#rewind-image-limit}

用户偶发看到 `Rewind rejected the request; check model parameters and input size`。
在 gizmo 的 10:08 UTC 错误日志中，只提取脱敏结构统计：Astra 请求
23,165,417 字节，含 83 张图、625 个历史项与 46 个加密 reasoning 项；输出
预算 96,000，effort=xhigh。281 次函数调用和结果配对，没有非法 arguments
JSON 或重复 call ID。原日志在 gizmo 原位解析，只输出结构元数据；对话正文、
原图、密钥与 token 没有输出或拷离机器。

误导点是把通用的 input-size 提示当成字节超限、鉴权问题或换模型后的密文
问题。用独立短文本在同型号、96,000/xhigh 与 encrypted-content include 下
返回 200/OK；一张 128×128 灰色测试图也正常。83 张很小的占位图仍报相同
错误；随后实测 **50 张为 200/OK，51 张即被拒绝**，不依赖大请求体或旧
对话。官网 1.1.7 的 managed profile 与 plugin schema 都把
`maxImagesPerRequest` 设为 50，桌面端要求更旧的图片转为引用并保留原附件。
本次没有重放用户的原始大请求。

另外，插件的 terminal SSE 分类漏掉 `invalid_request_error` 的 400 映射，
落入 502，网关因而可能把确定的请求拒绝当成服务器故障，后续重试/路由又
显示 503。0.2.1 修正该映射，并在签名、会话交换和上游请求前检查整个
Responses input 的图片数量。超限直接报 HTTP 400 / `image_limit_exceeded`
与实际数量，不自动删图或改历史。已知 validation code 与验证过的 param
路径可以安全保留，其余上游消息仍不外传。

测试覆盖 0/1/50/51/83 张、工具结果内图片、JSON 字符串和 schema 不误计、
原始输入不变、超限不读取 key/创建设备或发请求，以及 SSE validation 的
4xx 分类与安全参数路径。原会话仍需由客户端卸载早期截图或新开会话；只有
压缩文字而保留原图片不会解决。边界见 `docs/rewind.md#image-limit`。

随后按用户指令从 r6s 的 `4826d617` 构建并激活 0.2.1，限制 `max-jobs=1`、
`cores=2`。与当前代的闭包差异只有插件 0.2.0 → 0.2.1，CLIProxyAPI、
kernel/modules/initrd 不变。先 `test` 并设置十分钟回退，11:26 UTC 完成
持久 `switch` 后撤销回退；运行和默认代均为
`/nix/store/2w933d7x8np4l7hp1v8sf5vy5rs1pnwp-nixos-system-gizmo-26.05.20261105.c56a87d`。

线上验收：50 张仍为 200/OK，51 与 83 张明确返回 400 并列出数量；负数
`max_output_tokens` 也为 400，不再是 502。持久激活后再次确认 Rewind Astra
短文本为 200/OK、83 张仍为明确 400，余额与 HTTPS 模型目录为 200，设备
hash/时间戳不变，相关服务 active。本次不重启、不激活任何 home，既有
内核待重启状态不变。

普通 Codex `gpt-6.1-sol` 此时返回 429 / `usage_limit_reached`，随后为
provider=codex 的 `model_cooldown`。这是未改变的原生 provider 路径报告的
订阅额度限制，不能记作“普通 GPT 验收通过”；未清冷却、换凭据或绕过额度。
该情况单独保留，不据此回退已正常工作的 Rewind 图片校验。

## 2026-11-10 · Lumiverse 登录后 Arc 保持安全输入 {#lumiverse-secure-input}

用户在 seraph 的 Lumiverse 登录页复现：聚焦密码框开启 macOS Secure
Input，登录成功后仍保持，首次点击聊天输入框或关闭标签页才释放；先填
密码再填用户名则不复现。`ioreg` 当时的 `kCGSSessionSecureInputPID`
指向 Arc（PID 41665）。第一次复查时占用已经消失，单凭这一快照容易误判
成偶发问题；输入顺序和焦点转移才是关键证据。

固定镜像对应的上游 `frontend/src/components/auth/LoginPage.tsx`
在提交时直接设置 loading、调用 login 并导航，没有显式释放密码焦点。
表现符合浏览器在密码控件禁用/卸载过程中未释放安全输入；尚未证明是
Arc 独有的浏览器缺陷。

`system/modules/lumiverse/login-focus.js` 在登录页捕获 submit，先对当前
表单的 `current-password` 输入框执行 blur，再让 React 继续正常登录。
通过 nginx 原生 `sub_filter` 注入独立同源脚本，固定镜像不变，无需重建
整个前端。不读取凭据、不改变密码类型、不取消提交、不干扰聊天或其他
表单。回归测试：`node --test system/modules/lumiverse/login-focus.test.cjs`。
11:52 UTC 从 `cfc9389e` 持久 switch 到
`/nix/store/92m1p7i3nzx6z61bxn7fp6yggj51h3qq-nixos-system-seraph-26.05.20261105.c56a87d`。
闭包差异只有 nginx 配置和小脚本，kernel/modules/initrd 不变，没有重启机器
或 Lumiverse 容器。nginx 与容器 active；线上 HTML 含脚本且脚本哈希与
仓库一致。干净快照 lint、20 个 NixOS 和 5 个 darwin 求值、6 项回归测试
通过；本地 `just lint` 原先被 `.work/` 中无关旧副本挡住，没有改动它们。

Chromium 加载线上登录页，分别用 Enter 和点击按钮提交，验证 blur 发生
在字段 disabled 之前、原登录处理仍执行、密码类型不变。登录 API 在测试
浏览器内 mock，没有向服务器提交测试凭据。macOS Secure Input 的最终
验收仍需要用户刷新页面后在 Arc 重做上述登录流程。

## 2026-11-10 · Rewind 1.1.7 的连接策略不是只换版本号 {#rewind-client-policy-1-1-7}

从官网 `/api/v1/downloads/rewind-harness` 取得最新
`1.1.7-preview.20261109.1` 的 macOS ARM64 安装包，静态解开 DMG 与
`app.asar`，没有运行桌面 App。包的 520,992,877 字节与 SHA-256
`f993e213f61a5a54fd6566de040a85f2ee5a1244349d0b363b567bceda3be0ce`
均与官网 manifest 相符；协议代码来自
`Contents/Resources/harness-update-base/plugin/legacy/apps/account/`。

gizmo 实际映射的插件缓存副本与 0.1.3 的 store 库哈希相同，声明的协议仍为
1.0.15。04:48 UTC，既有设备身份的余额查询为 200、约 $47.34；Luna 的短
Responses 请求为 200/completed/OK。1.0.15 与 1.1.7 的匿名桌面升级检查均
未要求升级，说明这次不是版本门槛导致连接失效，但不能把桌面检查代替模型
接口验收。本次比较的是已部署插件与新安装包，不宣称每个差异都是 1.1.7
才首次引入。

核心域名、P-256 设备身份、五分钟会话和逐请求 DPoP 没换。官方模型连接
在 IPv4/IPv6 间竞争 **TLS 完成**，DNS/TCP/TLS 合用十秒预算，模型静默则是
95 分钟；还把已写出请求后的断线标成执行结果未知，而非可直接重试的
普通网络错误。版本声明同步为 1.1.7，同时保留原设备文件、模型别名和
Rewind 的使用条件，不引入桌面 backup/grant/default-model UI。

两个误导点：Go 的普通 Happy Eyeballs 竞争的是 TCP，不能防住 TCP 通但
TLS 卡住的候选；而 `net/http.Transport` 会剥离 dial context 的取消，所以
仅把原请求 ctx 传给 Transport 仍可能留下 DNS/TLS 工作。新模型 transport
通过原始 ctx 的取消回调与共享 deadline 关闭所有候选，单元测试用阻塞 TLS
和取消发生在响应头之前的请求验收，而不是等待真实链路碰巧超时。

C ABI 的 host HTTP callbacks 没有自定义 dialer 接口，故保留 callbacks
作为单次授权的 loopback hop，使下游取消仍能到达原生 transport。只绑定
随机 `127.0.0.1` 端口，只允许固定 Responses 路径；签名 token 留在进程内，
按原始请求体 hash 校验，ID 用一次即销毁。另一个陷阱是 plugin ABI 的
`retryable:false` 不足以控制 CPA 的重试：执行结果未知通过它已识别的
`stream_truncated` 路由标记返回，消息保留 Rewind 原错误码。现场 8.0.60
的 SDK 还没有该标记语义，不能拿新源码的能力当作旧进程已有；Nix 模块因此
要求 CLIProxyAPI 至少 8.0.63，新插件与新网关必须一起更新。

策略边界与验证项见 `docs/rewind.md#connection-policy`。单元测试覆盖双栈
TLS 胜负、证书/SNI、共享 deadline、取消与连接回收、单次授权、签名字节、
已发送/未发送的失败归因、诊断白名单及跨 chunk 的凭据回显过滤；用
`go test -race` 检查并发。

在 r6s 将 checkout 快进到 `f71496c4`，以 `max-jobs=1`、`cores=2`
构建 gizmo。相对现场当前代，`diff-closures` 只显示 CLIProxyAPI
8.0.60 → 8.0.63 与插件 0.1.3 → 0.2.0，kernel/modules/initrd 均相同。
07:45 UTC 先 `test`，设置十分钟自动回退；07:50 UTC 验收后设为系统 profile
并 `switch`，取消回退计时器。运行与下次启动的默认代均为
`/nix/store/i49wws56rqc1qwg57ncrr048zr27wfry-nixos-system-gizmo-26.05.20261105.c56a87d`。

临时激活和持久激活后两次验收均通过：Rewind Luna 流式返回 200/completed/OK，
强制函数调用为 `echo({"x":42})`，结果续接返回 42；普通 `gpt-6.1-sol` 返回
200/OK，HTTP 与 HTTPS 模型目录和余额接口均为 200。设备文件的 hash 与旧
时间戳保持不变，没有重新注册身份。实际映射的库 hash 与 0.2.0 的 store
库相同；首次从宿主 `/tmp` 查它误报文件不存在，是 `PrivateTmp=yes` 的命名
空间边界，改从 `/proc/<pid>/root` 读取后核对成功。线上未故意制造重复或
结果未知的生成请求，该错误语义由 race 单测与网关 ABI 检查验证。

本次未重启，也未激活任何 home。机器原有的待重启状态保留：当前/默认代
内核都是 6.18.60，实际启动仍是上次的 6.18.57；这不是此次插件更新新增的
内核差异。cliproxy、nginx、tailscaled、xray 均 active，无失败系统 unit。

## 2026-11-10 · SillyTavern 原生布尔参数关闭了认证 {#sillytavern-native-flags}

seraph 首次部署 SillyTavern 1.18.0 时，Nix 求值、构建、SOPS 与 bootstrap
单元测试都通过，服务器 YAML 的 `basicAuthMode` 也是 true，但 Tailnet
未认证的 GET `/` 返回 **200**。发现后立即停止 nginx，关闭入口再修复。

误导点是以为原生 `services.sillytavern.listen = true` 就表示开启 listen mode，
或是 nginx 转发 header 导致了认证行为变化。nixpkgs 的模块用 `toString`
拼 CLI 参数，把 true 写成 `--listen=1` / `--whitelist=1`；应用的 yargs
把这两个参数解析成 **false**。Basic Auth 的挂载又受 `cliArgs.listen` 保护，
因此被静默跳过。用同一包的 yargs 实测 `=true` 则两项均为 true。

`system/modules/sillytavern/default.nix` 保留原生服务、包和 typed options，
只覆盖 ExecStart 的参数序列化，用 `lib.boolToString` 传递 true/false。
服务器配置仍由小片段初始化，让 SillyTavern 自己补全默认值。必须用实际
未认证请求的 401 与 CSRF 的 403 验收，不能只看 systemd active 或 YAML。

同次调查也发现 Connection Manager 会先切 URL，再旋转 active Secret，并在
中间请求 `/models`。不同 Secret ID 不是完整的凭据隔离。部署因此让真实
Bonsai / CLIProxy Key 只存在于 nginx 的 SOPS 私有 header 片段，固定路由注入；
SillyTavern 全部使用无权限占位 Secret。没有 patch 前端，也没有把管理接口
或模型 Key 暴露给浏览器。使用见 [SillyTavern](services/sillytavern.md)。

## 2026-11-09 · Rex 归属工作区 2，却覆盖其他工作区 {#rex-aerospace-visibility}

在 aegis 上，Rex Beta 1887 与 AeroSpace 0.20.3-Beta 同时运行。原有
`on-window-detected` 已匹配 `com.superlogical.rex` 并把窗口移到 2，
但切到其他工作区后 Rex 仍整窗覆盖屏幕。

误导点是把「窗口在错误工作区可见」当成分配规则没触发。现场
`aerospace debug-windows` 显示窗口归属 2、父节点是 TilingContainer、
windowLevel 是 normalWindow；可见工作区为 9 时，它的 AXFrame 却仍是
`x:0 y:31 w:2560 h:1335`。Arc 的非可见窗口已经被移到
`x:2559 y:1334`。再次移到 2、切换 2 → 9、切换 floating → tiling
都没有让 Rex 移到屏幕外。这证明问题在藏窗阶段，不是规则未匹配或置顶窗口；
尚未定位 Rex 内部拒绝／纠正窗口位置的具体代码。

`home/linwhite/aegis.nix` 保留分配规则，另在窗口检测、AeroSpace 启动和
工作区变化时调用 `modules/rex/workspace-visibility.js`，用 AppKit 的
NSRunningApplication.hide/unhide 按工作区 2 是否在任一显示器可见来隐藏／恢复
整个 Rex 应用。启动后短时重查覆盖异步恢复窗口，不常驻轮询，不激活应用，
也不需要给 osascript 辅助功能权限。`exec-on-workspace-change` 是一个进程的 argv，
所以用单个包装脚本依次执行原诱骗器守卫和 Rex 可见性守卫，不能把两个脚本路径
直接并列当作两条命令。

已构建 Home Manager 生成的 AeroSpace TOML，通过 `reload-config --dry-run`，
仅替换当前 AeroSpace 配置链接并热加载，没有切换系统／整个 home。
实测切到工作区 1、0 后 Rex.hidden=true，回到 2 为 false，窗口归属仍为 2，
会话未重启。没有退出并重新启动 Rex，因此冷启动仍需用户下一次启动时验收。
这是应用级兼容处理：离开 2 时 Rex 的设置等其他窗口也会一起隐藏；
不是修复 Rex 本身的屏幕外窗口行为。

## 2026-11-09 · macOS 客体里登录 Apple ID 报 "An unknown error occurred" {#macos-vm-apple-id}

`macos-vm` 装好、身份核对完，在 Messages 里登录 bot 的 Apple ID，输完密码就报 "An unknown error
occurred"，没到 2FA。客体里 `log show` 看 `akd`（AuthKit）：

- 登录前要先做机器的 anisette 预配（provisioning）。`startMachineProvisioning` 返回 200，
  `finishMachineProvisioning` 被 Apple 的服务器回了 **401**，于是
  `Provisioning failed. No Anisette for you today! AKAnisetteError -8008`，SRP 认证根本没开始。
  所以 Apple ID 本身没被拒，也没留下失败的登录记录。
- 同一段里反复出现 `[com.apple.AppleVirtualPlatform:Identity] AVPIdentity: …` 和
  `DeviceIdentity not available`。客体 `sysctl kern.hv_vmm_present` 是 1（QEMU 的 CPUID 带
  hypervisor 位）。macOS 认出自己在虚拟机里，走的是给 Apple 自家 Virtualization.framework
  的身份路径，QEMU 提供不了。

Proxmox 论坛和 quickemu 的 issue（#1547）里是同一件事：Sonoma 还行，Sequoia 起虚拟机里登不上
Apple ID。大家确认有效的办法是 OpenCore 内核补丁：在内核字符串表里把 `hv_vmm_present` 和
`hibernatecount` 两个 sysctl 名对调（等长，各用前一个字符串做锚，15.8.2 的内核里各只匹配一处），
这样 `kern.hv_vmm_present` 读到的是 0。补丁在 `hosts/tank/macos-vm/opencore.py`。
quickemu 那边有人报告 Tahoe 上打了之后 PerfPowerServices 吃满 CPU，升级前留意。

补丁之后 Apple ID 登录和 2FA 都过了，卡在下一层 **iMessage 注册**：`identityservicesd` 收到的
响应整体 status 0，账号那一项是 **6001**（`ServerRegistrationUnsupported`），随即全局登出，
Messages 回到登录页，看起来像闪退。注册请求里还带着 `Failed to baa sign message`
（`IDSBAASignerErrorDomain Code=3`）：iMac20,1 是 T2 机型，客体给不出 T2 的硬件证明。
可不少用 iMac20,1 的黑苹果照样能用 iMessage，所以不能单凭这一条下结论。

**去掉 CPUID 的 hypervisor 位，失败，已回退：** 补丁只改了 sysctl，程序直接执行 `cpuid`
还能看到 `VMM`。QEMU 改成 `-hypervisor,kvm=off` 之后：`kvm.ignore_msrs` 关着（tank 默认）时，
OpenCore 一读 KVM 不模拟的 MSR 就出错，停在 TianoCore 画面；运行时打开 `ignore_msrs`，
能进内核（日志里有 macOS 电源管理写 `0x199`），但先 panic 一次，再引导就卡在苹果标进度条。
macOS 在 KVM 上就靠 hypervisor 位绕开这些电源管理 MSR，并从 VMware 的叶读 TSC 频率。
要走这条路得一并解决计时和电源管理，没再继续。

**换成不带 T2 的 iMac19,1：注册不再被拒，但没有生效。** 这个 Apple ID 在一台 iPhone 上 iMessage
正常过。同一天换成 iMac19,1，配一套全新的 serial/MLB/ROM/UUID（旧的那套从没激活过，可以换），
清掉客体里的 IDS/Messages 状态并重置 NVRAM，再登录：注册返回 status 0，生产环境的 APNs
连上了，Messages 设置里两个地址都勾着。可是从 iPhone 发过来显示"未送达"、地址是绿色；客体
自己查任何地址，Apple 都回 0 个设备（`PeerLookup … Found identity for: 0/1`，状态 2），包括
账号自己的两个地址和一个确定开着 iMessage 的地址。**status 0 不等于能收发**，要用查询结果验证。
BAA 签名在 iMac19,1 上照样失败（`IDSBAASignerErrorDomain Code=3`，请求头
`x-apple-baa-supported: 0`），可见它和 6001 都不是 T2 的事。代价是升不了 Tahoe。
当晚把这个 Apple ID 登到一台真 iPad 上，iMessage 也报激活失败：被卡住的是账号，不只是客体。
多半是这一天里从虚拟机反复登录、换过两套 Mac 身份、吃过几次 6001 招来的。
随后换一个新 Apple ID 登客体（iMac19,1，同一套身份）：注册又是 user 6001（`Server rejected
registration`），Messages 立刻退回登录页。两个账号、两个机型都过不去，共同点只剩客体本身。
同一次登录里 SRP 请求（gsa.apple.com）连着几次被 RST、超时，在 tank 上抓包看到 RST 来自
17.32.194.2；多试几次能过，和注册失败无关。
新账号紧接着登到真 iPad 上，iMessage 里给一个确定在用的地址发消息，地址是红的：在真设备上也用不了。
所以当晚的结果分不开是客体的问题还是账号的问题（新账号本来就常被限制；两个账号又都先碰过客体）。
要分开，得让一个账号先在真设备上激活、确认能用，再只在客体上登一次。

**误导人的地方：** 报错文字毫无信息量；日志里最显眼的是 `DCBAASigner … platform is not
supported by DeviceIdentity` 和 BAA 证明失败，看起来像是 iMac20,1 带 T2、要 T2 做硬件证明，
容易往"换个不带 T2 的机型"上想。可换机型就是换身份，激活过之后绝不能做。真正指向原因的是
`AppleVirtualPlatform` 那几行，加上一条 `sysctl`。

## 2026-11-09 · macOS 客体的盘设成 bcachefs nocow 后，安装第二阶段两次校验失败 {#macos-vm-nocow}

`macos-vm` 装 Sequoia 时，第一阶段（Recovery 里下载、展开，约 15.5 GB）跑在 qcow2 上，没出问题。
第一次重启停在 OpenCore 菜单时，按当时的决定把盘换成 raw（`qemu-img convert`，`qemu-img compare`
确认一致），并给 `/data/services/macos-vm` 设了 `bcachefs.nocow=1`。理由是客体里的 APFS 已经
写时复制，不想 bcachefs 再来一层。新文件继承了 nocow。

之后第二阶段（"macOS Update Assistant"）两次都在约 13 分钟时报 "An error occurred preparing
the software update"。从 tank 上用 `apfs-fuse` 只读挂载数据卷，看
`macOS Install Data/ia.log`，原因都是展开出来的系统文件和 BOM 对不上，而且两次坏的是不同文件：

- `AppleAfterburner.kext/…/live_2.63_0x01_primary.bin`（`aae0c6f8 vs ffffffff`）
- `/usr/bin/mpsgraphtool`（`34edd99 vs 47bd44f7`）

只把这个文件改回 COW（`bcachefs set-file-option --nocow=0`，目录不动，CPU 型号等其余一律不变），
第三次一次就过，进了设置助理。宿主机内核日志里没有任何 bcachefs 或磁盘错误，可 nocow 本来
就关掉了数据校验和，坏了它也发现不了。tank 上别处都没用 nocow（数据、服务、VM、k3s 目录都查过）。

**没有完全钉死：** 两次失败、一次成功，样本小；Dortania 说这个报错有时重试几次自己就过了。
单独测 nocow 是干净的：fio 在 nocow 目录随机原地覆写 24 GiB 并校验，`drop_caches` 之后从盘上
再校验一遍，都没有错。所以如果是 nocow 的问题，触发条件跟 QEMU 的 I/O 方式有关（raw 驱动、
aio=threads、512 字节扇区、discard）。要报上游，得先用 `qemu-io` 在 nocow 和 COW 目录上对照复现。

**误导人的地方：** 报错本身毫无信息量，Update Assistant 里也没有日志窗口，网上的答案五花八门
（磁盘空间、内存、多余的盘）。先按其中一条把 BaseSystem.img 摘掉重试，白跑一次。我还怀疑过
CPU：`-cpu Skylake-Client` 在这台 Haswell（E5-2666 v3）上被 QEMU 去掉了 rdseed/adx/smap/xsavec 等，
客体看到的型号和特性对不上。第三次 CPU 一样也过了，这条才排除。真正有用的是直接读客体盘上的
`ia.log`，第一步就该做。

## 2026-11-06 · h610 重启换了公网 IP，tank 重启后 tailscale 一直连旧地址 {#headscale-ip-change-stale-dns}

内核换默认 LTS 的分批重启里，h610 重启后 PPPoE 换了地址（49.76.121.183 → 114.225.151.62），
ddns-go 17:28:43 就把 `tailscale.imdomestic.com` 更新成功了。tank 18:00 重启进 6.18.57，系统本身
完全正常，但 tailscaled 一直报 `fetch control key … dial tcp 49.76.121.183:8443: connection timed
out`，状态 NoState。tank 掉出 tailnet，连带 `nfs-server` 失败（exports 里的
`h610.inner.imdomestic.com` 要靠 MagicDNS 解析）、`qq-bot-postgres-health` 卡住（到 h610 的复制走
tailnet）。

- **旧地址从哪来：** 没完全钉死。tank 的 resolved 上游只有 r5s（192.168.20.1）。18:12 前后
  `resolvectl query --cache=no` 连续 6 次都是旧地址，18:15 起都是新地址。也就是记录改了之后，
  链路上某一级缓存又撑了至少 45 分钟。r5s 的 resolved 往 ppp0 上移动的 DNS
  （2409:8020:2000::88/::8）和 MagicDNS 转发，国内运营商 DNS 不守 TTL 是最可能的解释。
- **tailscaled 自己也缓存：** DNS 恢复以后它还在拨旧地址；18:13 那次重启正好赶在 DNS 恢复前，
  又缓存了一次旧地址。等解析正确后再 `systemctl restart tailscaled`，一分钟内恢复。Max 用的是
  独立的 `maxx-ops-tailscaled`，整个过程不受影响。之后 `systemctl restart nfs-server` 也好了。

**误导人的地方：** 重启等待脚本只走 tailnet（`tank.inner…`）去探，15 分钟没回应，我就判断成
"tank 没起来"，还开始猜固件卡 POST、6.18 早期 panic。另外 initrd 里的救援 sshd
（192.168.20.50:2222）也不通，看起来像是连 initrd 都没进去。其实 tank 3 分钟就起来了；救援网络
不通是另一回事：它绑在 `enp5s0`，而这个口上次启动也是 NO-CARRIER，没插线（LAN 走的是 `ens6`）。
另外从 Mac 上 `dig` 看到的 TTL 是 0，是本机代理改写过的，不能当成 Cloudflare 的真实 TTL。
**下次先从局域网那一侧看**：r5s 的 `ip neigh`，再 `ssh -J root@r5s.inner.imdomestic.com root@<DHCP 地址>`。
注意 tank 接受了 r5s 广播的 192.168.20.0/24，tailscale 一起来，tank 到自己局域网的流量就改走
`tailscale0`（table 52），这条跳板 ssh 会断掉。

**以后：** 分批重启时 h610 放到最后。哪台在 h610 换地址后一小时内重启的，tailscale 起不来就先查
`resolvectl query --cache=no tailscale.imdomestic.com`，解析对了再重启 tailscaled。

## 2026-11-06 · Safari MRU 漏签 App bundle，授权失败 {#safari-mru-app-signature}

Owner 升级到 Arc 交互的版本 3 后报告不生效。launchd 确认运行的是版本 3，重启后的新进程仍记录
`Waiting for Accessibility permission`，直接失败条件是 `AXIsProcessTrusted()` 返回 false。
同时对安装的整个 app 做 `codesign --verify --strict`，得到
`code has no resources but signature indicates they must be present`；签名标识是 `safari-mru`，
`Info.plist=not bound`，没有 CodeResources。此前只有链接器对 Mach-O 文件的临时签名。

**误导点：进程 running、可执行文件能启动、状态机测试通过，都不能证明整个 app 的签名和权限有效。**
版本 2、3 的 cdhash 也不同；临时签名的身份随代码变化，旧授权不保证继承。本机没有有效签名证书，
TCC 数据库读取被系统拒绝，初步排查时还没有旧授权实际匹配规则的证据。

版本 4 在 strip/fixup 后给整个 bundle 签名，绑定 `com.imdomestic.safari-mru`、Info.plist 和资源。
使用固定 revision 的 sigtool bundle 支持，仅覆盖这个包的构建工具；nixpkgs 的 0.1.3 收到 app 目录会崩溃。
新增 Security.framework 严格校验及 Info.plist 内容变更拒绝测试；Apple codesign 对 Nix 输出及可写副本均验证通过。
增加按需 SIGINFO 状态日志，报告当前权限、热键及事件计数，没有增加轮询。
版本 4 仍使用 ad-hoc 签名；跨版本授权保留需要固定证书，完整 bundle 签名只解决本次打包缺陷。

首次激活版本 4 后，安装的 app 验签成功，但实际 agent 报 `version=(null) bundle=(null)`。
launchd 当时通过 `$out/bin/safari-mru` 的符号链接启动，NSBundle 没有识别到 app。
改为直接启动 `Applications/Safari MRU.app/Contents/MacOS/safari-mru`，CLI 入口也改成 exec 真路径的 binary wrapper。
修正前后 app 可执行文件的 SHA-256 相同，签名未改变。再次激活后 SIGINFO 确认
`version=4 bundle=com.imdomestic.safari-mru`，安装副本的 Apple codesign 严格验证通过；
此时 `permission=no`，已明确交由 owner 重新允许正确的 app，快捷键验收等待该授权。

Owner 在设置中重新允许后，新进程仍返回 false。临时改为运行用户授权的 Home Manager Apps 副本，
以及通过 LaunchServices 启动同一副本，均未改变结果；两处可执行文件和签名相同，撤回路径实验。
随后只针对该 app 采集 `tccd` 的统一日志，确认系统正确归属到 `com.imdomestic.safari-mru`，
允许记录中的 requirement 是 `cdhash H"b91fbfd78655ff3ac2d34ea5acfa1c771d3e0f14"`，
而当前 app 的 designated requirement 是 `cdhash H"537b361b8474a4cb66b92f07e66333d67f85f6bc"`；
匹配旧记录返回 `-67050`。**设置显示允许，不代表记录中的旧代码签名仍匹配当前程序。**
这项证据来自系统日志，没有绕过 TCC 数据库的访问限制。
恢复已提交的启动配置，使用 `tccutil reset Accessibility com.imdomestic.safari-mru` 仅清理该 app 的旧授权，
再由当前签名的 app 经 LaunchServices 调用 `--request-access`，由 owner 完成新授权。
完成后重新 bootstrap 的实际 launchd 实例确认 `version=4 bundle=com.imdomestic.safari-mru permission=yes`。
此前的重复开关没有刷新旧规则；此次定向重置后权限恢复。
随后 Safari 前台识别到 6 个标签并注册热键，实际实例记录 `keyPresses=4 activationRequests=4 activationErrors=0`，
owner 在手动切标签后验证 Ctrl+Tab 正常。该计数只证明本次按键与 AXPress 请求，不代替所有交互分支的验收。

## 2026-11-06 · Safari MRU 的 100 ms AX 轮询增加空闲 CPU {#safari-mru-event-driven}

`pkgs/safari-mru` 初版只对已经发现的标签订阅 AXValueChanged，用 100 ms 定时器检查选中状态，
每秒重扫标签树来补上标签增删。praxic、macOS 27.3、Safari 前台静置的两次短测中，
程序本身约 2.5% 单核 CPU、7.2 MiB physical footprint、10.3 次 interrupt wakeup/s；
Safari 主进程约 3.5% CPU，未运行 helper 的短基线约 0.1%。不是整机瓦数或续航测量。
Safari 自身负载会变化，这段短基线不是严格 A/B，不把 Safari CPU 差值全部归因于 helper。

**误导点：无界面、使用原生 API，不代表没有持续开销。** AX 轮询还会让目标 Safari 进程处理 IPC。
初版没有先证明通知确实存在缺口；应用层 AX 订阅本来就能接收尚未创建元素的后续事件，
不需要逐个发现标签后再补订阅。修正为应用层订阅、过滤网页控件事件、按通知合并结构扫描，
保留 Ctrl+Tab 按下时的即时校验，去掉周期性定时器；授权恢复在切回 Safari 时检查。

CPU 计数需要先用本机 `mach_timebase_info` 校正：此 Apple Silicon 机器是 125/3。
把 `proc_pid_rusage` 的 Mach ticks 直接当成纳秒会少算约 41.7 倍；校正后与结束子进程的
`getrusage(RUSAGE_CHILDREN)` CPU 秒数核对吻合。不能用未校正的 0.06% 宣称低开销。

事件版在锁屏后台的 12 秒短测为 0.0067% CPU、0.417 interrupt wakeup/s；
前台快捷键与实际 AX 通知覆盖仍待解锁后验收，不把锁屏后台数据当成与旧版前台数据的严格 A/B。
Owner 随后自行 switch 启用未提交的事件版；确认 launchd 已运行，仍等待权限。
此前按旧名指向“辅助功能”误导了设置定位：macOS 27 将该页改为 Device Control and Data Access。

## 2026-11-05 · CLIProxy HTTPS 的 DNS-01 等待与 nginx 原生排序冲突 {#cliproxy-https-dns01-ordering}

给 gizmo 保留 HTTP 8317、另加 tailnet HTTPS 443 时，nginx 要等正式证书签发，
并在启动前拒绝 ACME 的临时自签证书。初版添加了 nginx `After=acme-order-renew`；
独立部署前检查发现，当前 nixpkgs 的 nginx 模块在 `enableReload=false` 时原生添加
反向的 `Before=acme-order-renew`，两边合起来成为启动环。

**误导点：`nix eval` 成功只证明选项能合并，不证明 systemd 的启动图可执行。**
原生排序是为先启动 nginx 回答 HTTP-01 challenge，不能直接套在不依赖 nginx 的
Cloudflare DNS-01 上。此主机仅有这个 DNS-01 vhost，清除原生 nginx `before` 边，
保留签发后的顺序与可信证书校验；生成单元的 `systemd-analyze verify` 随后通过。
将来若在 gizmo 增加 HTTP-01 vhost，要重新审视这个主机级排序覆盖。

未部署有环的版本；首次正式签发与测试激活成功，随后设置 boot 默认并取消回退
timer。HTTP/HTTPS、鉴权、SSE、WebSocket 与 fx 真实工具调用均已验收；端到端检查方法见
[CLIProxy](services/cliproxy.md#entrypoints)。

## 2026-11-04 · 跨网 HA 反复接管，改固定 tank 主库并修复 QQ 自恢复 {#gaoji-fixed-primary-20261104}

移动侧 tank 与电信侧 h610 的晚间公网丢包反复引发数据库断连和 HA 接管。Bot 运行进程仍 active，但 QQ 账号租约丢失后永久等待人工 resume，导致短暂网络故障变成长时间停收消息。owner 授权根治并明确选择固定 tank 主库、h610 异步灾备、人工隔离后切主；不再把跨网监控器当成可靠的节点死亡判据。

第一次受控切回只恢复了现场。新配置还在构建时，旧 HA 于 21:17:46 HKT 再次判 tank 不健康，h610 提升至 timeline 29，tank 开始 `pg_rewind`。进度停滞不等于能直接把原 PGDATA 提升；必须把它当作不完整副本。保存 h610 的逻辑和物理备份，经 gizmo 仅做 SSH 流式中转、分块及整包校验后在 tank 解包；`pg_verifybackup` 通过，再先以无 keeper 的只读临时服务追平。原部分 rewind 目录完整保留但不作为可启动备份。

停止 Bot/控制写入并验证复制差为 0，关闭旧 monitor，持久隔离 h610 并确认干净停库。tank 回放超过旧主最后关闭 checkpoint 后才提升到 timeline 30；两边切换为直接 PostgreSQL 17.11 的 systemd unit，h610 从 tank 异步复制，客户端 DSN 只指向 tank。旧控制器不再运行；固定角色护栏、WAL 容量限制、备份/恢复检查和只读复制告警保留。代价是灾难时人工处置和非零 RPO，不是“修好了运营商”。

Bot PR #73 `d39d040` 安全退避重获租约，保留人工暂停/禁用/防双实例边界；历史 message_gap 不再覆盖实际 ready，仍提示可能漏消息。22:43:54 恢复 Bot，持续 ready；新主备健康，复制追平。新主库另做备份并真实恢复到隔离实例验证 0077，通过。人工灾备/回滚约束见 [runbook](runbooks/qq-fixed-primary.md)。

**这次误导过验证的地方：**隔离 PostgreSQL 演练通过，不代表 Nix 生成的 Python bootstrap 也正确。上线时发现可选多行插值破坏缩进，保持安全单主/暂停业务，修复并增加生成脚本 build-time compile 检查后才继续。Prometheus 配置检查通过也不代表新增规则已加载；既有 extraRules 把多份 JSON 拼在一起，后续文档被忽略，与 [GPU 旧事故](#gpu-rule-files) 相同。此次三条 QQ 告警改成独立 ruleFiles，增加五类 promtool 离线语义测试，并在两台运行中的 `/api/v1/rules` 核对三个组内规则 health=ok；其他既有 extraRules 的全局修复另待处理。不能因 restart 清掉内存缺口标记就说历史消息已补齐。

## 2026-11-04 · Rewind App 的额度接口不在官网通用 Key Usage 中 {#rewind-app-balance}

查 Rewind 剩余额度时，先从官网 `/key-usage` 的前端发现
`GET https://rewind-science.com/v1/usage`。gizmo 的生产 Rewind key 在这里返回
401 `INVALID_API_KEY`；在模型入口 `rewind-api.apiwharf.com` 查同一路径则是 404。
这只能证明查错了接口，不能证明用于设备会话的 key 已失效。

**误导点：官网和桌面端都叫 Rewind，但普通平台 API key 与设备会话的鉴权边界
不同。** 官网代码不是桌面端额度协议的证据。下载官方 1.0.15 macOS 包，只读
挂载、静态检查客户端资源后，`ApiKeyClient.quota()` 明确调用
`GET https://rewind-api.apiwharf.com/api/v1/rewind/usage`，使用短期 `model_token`
和绑定 GET、URL、nonce、token 与空请求体的 ES256 DPoP proof，而不是直接
`Bearer <原始 key>`。

返回 `rewind.quota.v1`、USD 十进制字符串、`available_usd` 和最多七种限制窗口。
App 校验响应后展示剩余金额，默认每 60 秒刷新、请求超时 15 秒；打开额度窗口
和每轮结束也刷新。网络失败保留并标记旧数据，鉴权失败清空。

配置采用插件内独立的只读监听，与模型请求共用设备身份、会话和续期锁，避免
另起服务重复交换会话。Pi 只拿已有网关调用密钥读取白名单余额字段，不拿
Rewind 原始 key、设备私钥或 CLIProxy 管理密钥；状态栏不再以估算会话成本冒充
实际余额。接口和部署边界见 `docs/rewind.md#balance-in-pi`。

实现提交 `c329e319`：Go race、离线 Pi UI/FleetView/真实扩展装配回归通过。
用户报告本机全量 Nix 求值占满资源后立即停止，后续不再跑全量 check/lint，
只用 `GOMAXPROCS=1`、`-p=1` 运行余额定向测试；补测并修正关闭超时后强制关闭
已接受连接、等待连接与查询 goroutine 退出，避免动态插件卸载后残留执行。

r6s 在同一提交以 `max-jobs=1`、`cores=2` 构建 gizmo，目标机不编译。闭包仅
更新 CLIProxy 8.0.52 → 8.0.53、插件 0.1.2 → 0.1.3 和余额配置，内核不变。
先 `test`，实测缺失/错误密钥为 401、正确调用密钥为 200，8318 只监听
`100.64.0.16`。首次含会话交换约 10.4 秒，缓存命中约 0.5 秒；上游报告耗尽，
Rewind 生成对应返回 402，普通 GPT 调用仍返回 200 / `OK`。随后设为系统 profile
并 `switch`，运行与持久代均为 `/nix/store/bk4bjw1qz24v2v1q5linmipads3qwimk-nixos-system-gizmo-26.05.20261020.cd4ea8d`。

praxic 只构建并激活 Hank 的 standalone home（单任务、单 core），没有重建
Darwin 系统；已安装的 Pi reader 实际连通。当前 Pi 进程要 `/reload` 才加载
新状态栏，其他客户端跟随各自的 home 激活/同步，不由 gizmo 系统切换接管。

## 2026-11-04 · Pi 子代理启动时 FleetView 停止刷新 {#pi-fleet-startup-race}

把 statusline 移到 FleetView 上方后，用户报告底部只剩 `1 running agent`，
`main` 与子代理列表消失，输入框上方却仍有 Agents 进度树。后者也是 tintin
插件自己的后台进度视图，不是 CC 的工具渲染器抢占。

`@tintinweb/pi-subagents` 0.22.1 的 FleetList 只列出已有 `session` 的任务。
真实 SDK 启动先创建 running/queued 记录，再异步建立 session；启动回调先调用
`fleet.ensureTimer()` 和 `fleet.update()`，但 update 看到列表为空就停掉定时器。
等 session 建立后无人再次刷新，FleetView 一直不注册。原有状态栏调整没有改动
这条启动逻辑，但静态预览与布局测试的记录一开始就有 session，漏掉了这个窗口。

**误导点：上方进度树与下方计数都在刷新，不代表 FleetView 自己也仍在刷新。**
最初怀疑渲染插件或新 footer 布局抢占；隔离的真实 Pi TUI、确定性离线 provider
和真实 SDK 子代理复现出相同症状，才确认与模型网络请求、CC 渲染器无关。

`pkgs/pi-tintin-subagents/fleet-session-start.patch` 在存在尚未建立 session 的
顶层 running/queued 任务时保留 200 ms 刷新，不提前展示无法打开的任务行；
禁用、空闲、启动失败与退出时仍停掉定时器。没有改 statusline、缩进或空行布局。
`scripts/check-pi-subagents.ts` 新增假时钟回归：旧包稳定失败，补丁后通过；覆盖
延迟建立 session、禁用/重启用、无 session 即失败以及卸载。真实 TUI 的同一
离线 SDK 启动场景也确认恢复 `main / Agent` 列表与方向键选择。

## 2026-11-03 · QQ 在数据库接管后暂停且未自动重获租约 {#gaoji-qq-lease-outage-20261103}

用户报告 QQ Bot 不回消息。19:45 HKT 检查时 Gaoji 仍 active，内存充足且没有
systemd failed 单元，但官方健康为 503 / lease_unavailable。h610 已是实际主库，
tank 为健康且追平的 streaming 副本；账号仍 enabled / active，连接池在 h610
有连接，却没有 `gaoji-qq-official-lease` 会话。没有活动后台任务或执行中回合。

monitor 与 Bot 日志对上了时间线：11-02 21:23:23 tank 被判为不健康，触发 h610
接管；21:23:30 Bot 记录 `Official ingress paused: DatabaseError`，21:50 左右
数据库角色收敛。`OfficialRuntime._run` 在错误后清理租约并等待 `_resume`，没有
自动重试，故数据库恢复后 QQ 仍暂停。事前 keeper 多次无法上报 monitor，但本次
未证明底层网络故障的具体来源，不能直接归因运营商。

owner 明确授权恢复 QQ 并切回 tank。先在 h610 保存 PostgreSQL 17 custom 备份：
`/var/lib/qq-bot-postgres-backups/qq-outage-failback-20261103T114936Z/`，归档
95,736,482 字节、0600、pg_restore 目录可读，备份盘剩余约 170 GiB。tank 连续
两次回放延迟为 0；19:50:22–19:51:21 仅执行一次 `qq-bot-postgres-prefer-tank`。
CLI 再次打印 get_nodes 的 group 空参数诊断，但最终返回 0，实际角色已收敛；
没有重放。tank 可写、h610 只读并从 tank 复制，h610 的临时 replication-quorum=false
保持不变，不将异步复制当作零数据风险。

19:51:58 发起第一次 Gaoji 重启，19:52:00 新进程启动。租约恢复，但旧 QQ 会话
在 19:52:06 被腾讯以 4006 拒绝 Resume；随后重新 Identify，19:52:08 已收到并
持久化新 READY。健康接口却一直报 503 / gateway_unavailable。

**误导点：active 不等于 QQ 可用，gateway_unavailable 也不等于当前网关断开。**
`GatewayConnection.message_gap` 在旧会话无法续接时置为 true，并在进程内保留；
`OfficialObservability` 即便网关 ready 也将这个历史缺口算作 unhealthy。起初把
503 理解为网关尚未连接，随后以部署源码哈希、gateway ready 指标和持久 READY
回执纠正。没有用新租约或进程存活替代连接证据。

保留 4006 日志，并告知用户停机期间消息可能无法补齐；确认没有活动任务且新的
checkpoint 已持久化后，20:15:51 发起第二次 Gaoji 重启。此次直接 Resume 新会话，
20:16 起三次健康检查为 ready，有效账号 advisory lock 为 1；20:17 复查仍 ready，
复制多次延迟为 0，写入中单次采样为 192 字节。最终 monitor 为 tank primary /
h610 secondary 且两节点 health=1，h610 SQL 为 recovery，receiver 来源为 tank。

本次只做运维恢复，共两次 Bot 重启，不修改 Bot 代码或 schema 0077；系统仍为
`/nix/store/cndn0j2lx59w648q7g9rx0h8wi89zv3m-nixos-system-tank-26.05.20261020.cd4ea8d`，
运行包仍为 `/nix/store/9s1rfli0s4n3d6j284yirjgzi51823db-gaojibot-0.20.0`。
未主动发真实群消息验收，也没有恢复历史消息缺口。后续需独立修复瞬时存储故障
后的安全重获租约、区分当前连接健康与历史缺口，以及调查反复触发接管的基础设施原因。

## 2026-11-03 · aegis 睡眠后 SMB 会话失效与挂载路径漂移 {#smb-fixed-mountpoint}

用户报告 encore、seraph 经常从 Finder 消失。两者通过 Tailscale 访问；aegis
每 60 秒运行 `scripts/mount-linwhite-smb.py`，凭据取自用户钥匙串。

**已确认的断线链路（本机与服务器均为 JST）：**

- 11-03 14:54:06 是后台 DarkWake，14:54:08 再次睡眠；14:54:21 开始重连 seraph。
- 14:58:17 再次 DarkWake。14:58:18 Tailscale `IPNExtension` 报
  `Rebind; defIf="", ips=[]`；14:58:21 的 en0 只有链路本地 IPv6，
  `v4=false v6=false`，DERP 报 `no route to host` / `rebind-no-localaddr`。
- 14:58:25 才重新取得 en0 的 IPv4。14:58:29 起 SMB 多次 negotiate 成功，
  但旧会话恢复没有完成；14:58:57 记录 `No session key for signing`，随后 seraph
  的旧会话被判为 `is dead`。14:59:02 又进入睡眠，14:59:29 encore 旧会话也被判死。
- 两台服务器该时段的 Samba journal 没有启停记录，`NRestarts=0`；encore
  的服务自 10-23 01:34:42 运行，seraph 自 11-01 22:28:23 运行。

这至少确认一次「睡眠中断底层网络、后台唤醒时网络不完整、SMB 会话恢复失败」；
不是 Finder 单纯隐藏图标，也不能据此声称所有历史断线均是同一原因。negotiate
成功不等于会话认证恢复成功；尚未用抓包/加详细服务端会话日志定位恢复失败的
协议内部原因。不调整签名、多通道、睡眠策略或服务器网络来掩盖证据不足。

**路径漂移是另一处确定的代码缺陷。** `/Volumes/seraph-linwhite` 在 10-28
11:06 留下当前用户拥有、权限 0111 的本地目录；不是挂载点。实际共享挂在
`/Volumes/seraph-linwhite-1`，而 `~/Servers/seraph` 仍指向原路径。现有历史记录
无法确定是谁最初留下目录，只读检查也未绕过权限去断言它为空。

旧代码把 NetFS 的 mountpath 传为 NULL，让系统自动选名，然后又断言结果必须是
不带后缀的固定路径。它只检查预期目录，不按共享身份扫描挂载表；所以已成功挂到
`-1` 时仍反复尝试挂载并报 EEXIST。11-02 检查时累计 seraph 有 3007 次 ETIMEDOUT、
1915 次 EEXIST、64 次路径不符，日志没有时间戳，无法还原每次先后。

**误导点：** `mount`、`smbutil statshares` 有记录、对挂载根目录 `stat` 成功，
都不能证明目录 I/O 可用；本次后续只读检查中 encore 的 TCP 445 一度可达，
但目录枚举超过 8 秒。Samba 无自动重启只能排除对应时段的自动重启，不是排除
所有服务端问题的证据。把快捷入口改指向 `-1` 也只是绕过症状，不会恢复原路径。

修复：nix-darwin 激活时仅创建缺失的固定挂载目录，不 chmod 已挂载卷；用户脚本
识别共享身份并用 NetFS `kNetFSMountAtMountDirKey=true` 明确挂在原路径。目录必须
由当前用户拥有、不是符号链接、不可被他人写入、且为空；只为检查/复用修复
NetFS 遗留的 0111 权限，发现非空时恢复原权限。不删除目录，不隐藏本地文件。
已挂到后缀路径、外来卷占用或快捷入口冲突均停下报错，不自动卸载迁移。

恢复前等待共享消失满 60 秒、两次 TCP 445 检查间隔 3 秒；仍登记的旧挂载只做
有超时的目录访问检查，失败就等待系统重连，不强卸载。用户进程以每共享 flock
互斥，NetFS 子进程 45 秒超时后视为结果未知，下轮先重新扫描，避免盲目重挂。
日志按状态变化输出时间戳，本地状态文件保留最近检查时间；凭据仍只取自钥匙串。

验证：`scripts/test-mount-linwhite-smb.py` 的 27 个离线回归测试通过；全部 24 个
NixOS / nix-darwin toplevel drvPath 求值通过；全部 363 个 git 跟踪的 Nix 文件
格式及 deadnix 通过。`just lint` 被本机忽略的 `.work/` 历史工作树格式问题拦住，
不修改那些文件。
尚未激活、迁移现有 `-1` 卷，未做真实断网/睡眠复现或文件写入测试；不能把这些
离线测试说成已验证 macOS 实际重挂。后续操作见 `docs/services/linwhite-smb.md`。

## 2026-11-02 · Pi 子代理退出卸载主窗口的正文渲染 {#pi-subagent-renderer-lifecycle}

加入 `@tintinweb/pi-subagents` 0.22.1 后，离线真实 SDK 子会话能完成任务，
但组合测试发现子会话退出会删除主窗口的 better-render patch。插件通过 SDK
在同一进程创建无界面会话；它们会重新发现 `pi-render.ts`，并共享组件原型。
`installRenderers` 本来只在 TUI 初始化 better-render，却无条件注册它的
`session_shutdown`，所以没有安装补丁的子会话也能调用 `removePatch()`。

**误导点：上下文隔离和独立会话不是独立进程；加载成功、原生 read 成功，也不能
证明主窗口的全局渲染不会被子会话生命周期影响。** 另一个不可靠尝试是在入口
直接查询子代理包的 AsyncLocalStorage 标记：扩展加载器可能创建另一份模块实例，
此处的标记无法保证与派发侧共享，测试仍然失败。

`home/hank/modules/pi/render.ts` 现在只在 TUI 上执行 CC 事件处理和两套渲染的
退出逻辑。否则 CC 的无界面初始化还会延迟注册 write override，子会话提前退出
后触发 stale extension ctx 异常。没有改动工具执行、模型或消息原文。

`bash scripts/check-pi-render.sh` 使用 Home Manager 实际生成的入口，在主窗口
补丁生效时创建并关闭真实 SDK 子会话，断言 assistant、user 和工具渲染原型均
不变，并连续执行两轮初始化/卸载。修复前稳定复现卸载和 stale-ctx 两类失败，
修复后通过。`bash scripts/check-pi-subagents.sh` 另验真实 SDK 任务、后台、
用量去重、工作流 worker 与取消；都不调用外部模型、不激活 home。

## 2026-11-02 · Gaoji 自动接管后受控切回 tank {#gaoji-tank-failback-20261102}

发布 Bot 的追加要求拒绝反馈修复后，只读验收发现 h610 是实际主库、tank 是副本。
owner 确认预期仍是 tank 主库，核查后明确授权立即受控切回。

monitor 历史显示，11-01 20:26:21 HKT 判定 tank 不健康，设置 tank draining、
h610 prepare_promotion；随后 tank 被降级，h610 接管。20:40:52 tank 已重新追平为
secondary。首选优先级仍是 tank=100 / h610=50，但恢复不会自动 failback，故 h610
继续提供写入。这早于 Bot 在 11-02 00:09 的部署；未据此确认运营商或数据库的底层根因。

**误导点：旧交接中的“tank 为主库”和首选优先级都不是当前运行角色。**
Bot ready 也只证明它连到了可写节点，不证明那个节点是 tank。应同时核对 monitor、
两边的 `pg_is_in_recovery()` 和 WAL receiver 来源，而不是改文档来掩盖期望与现状的偏离。

受控切回前，两节点 health=1、上报新鲜，tank 连续两次复制延迟为 0。
在当前可写的 h610 上保存 PostgreSQL 17 备份，路径
`/var/lib/qq-bot-postgres-backups/tank-failback-20261101T170122Z/`；归档
95,544,784 字节、0600，pg_restore 目录检查通过，所在盘剩余 171 GiB。

01:03:16–01:03:22 在 h610 只执行一次 `qq-bot-postgres-prefer-tank`，退出码 0。
CLI 曾打印 get_nodes 的 group 参数为空的查询错误，但 monitor 实际已完成状态转换；
没有据此重放切换。最终 SQL 确认 tank 可写、h610 只读，monitor 均为对应目标状态，
h610 的 receiver 从 tank streaming。此前 owner 授权的临时
`replication-quorum=false` 保持在 h610，tank 不等待其同步提交；没有修改优先级、
网络、keeper 参数或恢复同步要求。

QQ 的旧账号租约在切换后失效。`OfficialRuntime._run` 在 LeaseLost 后等待恢复信号，
不会自行重试；15 秒内三次检查仍为 503 / lease_unavailable。确认无活动后台任务后，
仅于 01:06 重启 Gaoji 重新获取租约，不修改运行时代码。之后三次健康检查均为 ready，
tank 上可观察到应用连接和有效账号 advisory lock；h610 复制多次追平，连续写入采样
仍可出现几十字节瞬时差。Bot 版本、Nix 系统闭包与数据库 0077 均未改变。
这不是一次真实 QQ 客户端消息验收，也不代表异步复制的既有数据风险已消除。

## 2026-11-01 · Pi 富 diff 的 Shiki 升级覆盖自定义语法配色 {#pi-diff-theme-override}

Hank 的 Evergarden / Kanso 主题已经覆盖 Pi 的全部颜色角色，普通 Markdown
代码块也能使用 `syntax*`，但工具卡里 diff 的代码前景仍像 GitHub 主题。
`pi-cc-extensions` 1.0.8 的富 diff 先以 Pi 的 `highlightCode` 同步打底，随后
用 Shiki 异步替换；默认 `resolveShikiTheme` 只按底色选择 `github-dark` /
`github-light`，不会读取 Pi 的自定义语法颜色。

**误导点：主题 JSON、普通代码块以及 diff 首帧颜色正确，不代表富 diff 的最终
高亮正确。** 增删底色走 Pi 主题，代码前景却有独立的异步路径。另一个遗漏是
Pi 1.4 的扩展名表没有 `.nix`，虽然其高亮器支持 Nix，diff 仍会退回无高亮文本。

`pkgs/pi-cc-extensions/pi-theme-diff.patch` 让默认 diff / 工具代码块保留 Pi
的同步高亮，仅显式设置 `DIFF_THEME` 时才使用 Shiki；同时补上 `.nix` 识别。
没有更改 diff 底色、行内差异、布局、输入框或任何工具执行逻辑。

`bash scripts/check-pi-diff.sh` 对全部九套主题测试真彩色与 256 色，覆盖 edit、
write 新建/覆盖、Nix、分栏/统一布局、窄屏换行、重绘、已有工具卡切换主题、
大文本和未知语言回退，以及显式 Shiki 覆盖。旧包在默认路径发起 6 次 Shiki
请求，回归断言失败；补丁包不再发起默认 Shiki 请求，所有检查通过。
测试失败须显式 `process.exit(1)`：仅设置 `process.exitCode` 会被 RPC 的
`ctx.shutdown()` 正常退出覆盖。测试未激活任何 home，也不等于 Rex 视觉验收。

## 2026-11-01 · 悉尼到 tank 时快时卡:没有直连,中转落在 h610 的 DERP {#sydney-tank-peer-relay}

praxic(悉尼,在 rpi4 后面)到 tank 的 SSH 时快时卡。`tailscale status` 里 tank 是
`relay "h610"`,反过来 tank 看 praxic 是 `relay "syd"`。taipan、rpi4、terciopelo 到
tank、r5s、r2s 也一样。

没有直连的原因:tank 在移动的大内网后面,netcheck 报 `MappingVariesByDestIP: true`
(硬 NAT),到境外没有能用的 IPv6;praxic 隔着 rpi4 和公寓 hotspot 两层 NAT,也没有
IPv6。tank 的 wg0(10.0.0.66)开机 7 天 RX 是 0、从没握手过,10.0.0.x 这条也走不通。

实测(14:00 CST,也就是悉尼 17:00):

| 起点 → 终点 | 路径 | 丢包 | RTT |
|---|---|---|---|
| Mac → tank | DERP h610 | 0% | 平均 773 ms,最大 3956 ms |
| Mac → h610 | 直连电信 IPv4 | 15–20% | 315–358 ms |
| Mac → tokyo | 直连(经 rpi4 的 wg0) | 0% | 105 ms |
| tank → tokyo | 直连 UDP | 2.5% | 68 ms |
| tank → h610 | 移动↔电信 | 7.5% | 17 ms |

h610 Prometheus 里 rpi4 → tank(同一个公寓)从 09-27 有数据起,日中位数就一直在
300–560 ms。按小时看,只有 AEDT 05–11 点能贴着 255 ms 的底,下午到凌晨 2 点涨到
400–670 ms。tokyo → tank 全天中位数 67–78 ms,但 AEDT 23–03 点(国内晚高峰)丢包
10–13%。

处理:tokyo 开 peer relay(UDP 40000,公网端点显式写上,因为 eth0 在 1:1 NAT 后面),
h610 的 headscale policy 加一条 `tailscale.com/cap/relay` grant,只给 hank 常驻悉尼
的设备。peer relay 排在 DERP 前面,grant 给所有人的话,国内两端都打不通的那几对
(desktop-glr3hee、gaoji)也会被拉去东京绕一圈。只给一端就够:magicsock 按
`cap/relay-target` 筛自己能用的 relay,收到 `CallMeMaybeVia` 的一端只检查对方的版本。
tokyo 的带宽只有约 30 Mbit/s,大文件不适合走它。

结果(15:25 CST):Mac 到 tank 走 `peer-relay 10.0.0.1:40000`(经 rpi4 的 wg0 进
tokyo),tank 那端走 tokyo 的公网 IPv4。云厂商防火墙那边 UDP 40000 本来就通。

| Mac → tank | 平均 | 最大 | 标准差 | 丢包 | SSH 建连 |
|---|---|---|---|---|---|
| 之前(DERP h610) | 773 ms | 3956 ms | 793 ms | 0%(被 TCP 藏起来了) | 3.9–4.8 s |
| 之后(peer relay) | 175 ms | 360 ms | 18 ms | 10.8% | 1.7–2.5 s |

丢包全在 tokyo↔tank 那段:Mac → tokyo 0%;同一时刻 tank → tokyo 的 IPv4 ICMP 丢 8%,
tank → gizmo 丢 12%,而 tank 到 tokyo 的 tailnet 直连那会儿换到了 IPv6,0% 丢包但
RTT 190 ms。移动到日本的 IPv4 本身在丢,不只是 UDP。tokyo 上 42 个 relay 会话每个都有
一端在悉尼,国内两端的没有。

误导点:

- 「最近不稳」听上去像是回归,其实五周的数据一直这样,变的只是时段。
- 走 DERP 的 ping 0% 丢包不说明链路好。DERP 跑在 TCP 上,丢包被重传成了几秒的延迟;
  同一时刻直连 h610 的 UDP 丢了 20%。

## 2026-10-31 · Gaoji 主备丢包导致同步提交等待 {#gaoji-temporary-async-replica}

统一上线 Gaoji 改造时，tank 与 h610 的链路持续丢包，Bot 的数据库写入停在
PostgreSQL `SyncRep`。Tailscale 能探测到主机、服务进程仍在运行，并不代表
写入可完成；只看 Bot 连接状态会误以为是网关或模型卡住。

owner 明确授权先恢复可用性：将 h610 的 pg_auto_failover `replication-quorum`
临时设为 `false`。tank 保持 primary，h610 保持 secondary，主库不再等待备库
确认；实测同步等待归零。若主库在备库追平前故障，尚未复制的最近事务可能丢失。
这是监控器中的运行状态变更，不是 Nix 配置或主备方向变更。

网络稳定且备库追平后，在 h610 用该节点的 PostgreSQL 用户与 keeper 环境执行
`pg_autoctl set node replication-quorum --pgdata /var/lib/qq-bot-postgres-node/data true`，
再核对 monitor 的节点状态、tank 的 `synchronous_standby_names` 和实际提交延迟。
上线结束时仍保持临时异步，不能只因 Bot 恢复 ready 就恢复同步。

本次部署的 Bot 为 `787946d`，Nix 配置为 `929c6e6c`；tank 的 Bot 和 h610 的
cluster-control 均已切换。数据库已到 `0077_retired_features`，完整 PostgreSQL 17
归档及旧配置位于 tank 的 `/data/services/gaoji/backups/rework-20261031-final/`。
回滚须一起恢复数据库、宿主配置和旧 generation，不能只切旧程序。

## 2026-10-31 · Magic Context 的 libvips 被旧 patchelf 改坏 {#pi-magic-context-patchelf}

新增 `@cortexkit/pi-magic-context` 0.49.33 时，Mac 的离线工具和记忆测试通过，
在 tank 上构建 x86_64-linux 包也成功，但 Node 22 / 24 加载 `sharp` 时退出 139。
独立加载 `onnxruntime-node` 正常，因此不能把「包构建通过」当成原生依赖可用。

**误导点：最初怀疑 Node ABI 或 glibc / C++ 运行库混用。** `ldd` 的依赖都能找到，
同一 nixpkgs 的 Node 24 仍崩溃；core 把故障定位到动态加载器 `_dl_init` 调用
`libvips-cpp.so.8.18.7 + 0x25c`。

对比原始 npm 库与 Nix 修补后的 ELF：libvips 的 `.init` 位于低地址 `0x25c`。
nixpkgs 默认 patchelf 0.15.2 扩展 RPATH 时把 `.init` / `.plt` 移到新增 RW 段，
但 `DT_INIT` 仍指向旧地址。不是缺库，故不能用忽略缺失依赖来解决。

`pkgs/pi-magic-context/default.nix` 只在 Linux 的 `preFixup` 把 nixpkgs 的
patchelf 0.18.0-unstable-2025-08-13 放到 PATH 前面。新版本保留原始可执行段，
重新构建后 tank 的 ONNX 与 Sharp 都能在 Node 22 中加载；Mac drvPath 不变。
本次只构建包、运行临时数据库测试，没有激活任何 home 或系统。

## 2026-10-31 · Pi 在 Rex 滚动公式时不断累积旧图片 {#pi-rex-math-ghosting}

`pi-better-render` 0.4.0 只把 Kitty / Ghostty 识别为支持 Unicode 图片占位符的
终端。Rex 的 `TERM_PROGRAM=rex`、`TERM=xterm-rex` 不在名单中，于是即使开启
Kitty 图片，也会进入 `direct` 模式。该路径逐行发送没有 placement ID 的
`a=p` 图片切片；重绘增加新 placement，而擦除文字行不会删除旧图片。
上下滚动后便出现整列公式重复、块公式相互覆盖。

**误导点：能生成 PNG、终端支持 Kitty 图片，不代表选中了适合文字重绘的路径。**
先前的离线组合测试强制 `placeholder`，绕过了终端识别，因此没有暴露问题。
Rex Beta 1659 实际支持 Unicode 占位符，无须关闭公式或修改终端。

`pkgs/pi-better-render/rex-placeholders.patch` 将 Rex 的两个终端标识加入识别，
保留图片能力检查、环境变量覆盖和 tmux / screen 的既有限制。
按 [Kitty 协议](https://sw.kovidgoyal.net/kitty/graphics-protocol/#unicode-placeholders)，
虚拟图片跟随占位文字移动和擦除，不再由每次重绘新增实体切片。

在 Rex 中用真实 `RichMarkdown` 生成行内公式、分式、积分、矩阵和求和，回放
61 帧上下往返的视口重绘：旧包重现截图中的大面积堆叠；补丁包同样回放后
公式位置正常、无残影。自动检查另覆盖 Rex 标识、图片能力缺失、tmux、重复重绘、
文字替换与清屏后的图片恢复；原有工具卡、思考、窄屏和两轮重载检查仍通过。
Home Manager 求值通过；本次未激活 home。

## 2026-10-31 · Pi 正文与 CC 思考补丁需要栈式卸载 {#pi-renderer-lifecycle}

将 `pi-better-render` 0.4.0 与 `pi-cc-extensions` 1.0.8 组合时，第一轮离线测试
已能显示工具卡、正文和行内公式，但 `session_shutdown` 后
`AssistantMessageComponent.prototype.updateContent` 没有恢复原函数。
better 包装 assistant 组件，CC 的 compact-thinking 与 compact-mode 也包装同一方法；
各层只在自己拥有当前原型时恢复。按注册顺序正向卸载，内层发现外层仍在便跳过，
随后外层却把已停用的内层函数重新放回原型。

**误导点：工具组件与正文组件不同，不等于两套插件互不重叠。** CC 还有思考与
compact 消息重组；能生成 PNG、能渲染一次，也不证明 `/reload` 能正确收尾。
仅把 better 的启动放到 CC 之后仍不够，CC 内部的两层 assistant 包装也要逆序释放。

`home/hank/modules/pi/render.ts` 在注册期保留 better 的卸载钩子，延迟它的启动到
CC 初始化与零延迟刷新之后；收集 CC 的卸载钩子并逆序执行。
这样先去掉 better，再拆 compact-mode，最后拆 compact-thinking。
没有修改任何消息原文，也没有改 CC 的工具卡实现。

`bash scripts/check-pi-render.sh` 在 Pi 1.4.0 的真实宿主模块中重复两轮测试：
实际 PNG、离线 Mermaid、思考显示/折叠、100→42→100 列、正文开关、CC 模式切换，
以及 assistant 原型和工具 call/result renderer 的恢复均通过。
测试使用模拟 TUI，不代表当前 Rex 窗口已经完成视觉验收；也未激活 Home Manager。

## 2026-10-30 · QQ 数据库复制在丢包时反复从同一段 WAL 重传 {#qq-ha-wal-reconnect-loop}

21 点多 tank 与 h610 的 Tailscale 直连短测丢包 20–25%，SSH、控制 API 和
数据库复制均受影响。tank 一度自动降级并完成基础备份；确认副本健康后，用
`qq-bot-postgres-prefer-tank` 切回 tank。命令等待通知超时，但实际角色已经切换，
不能因此重放切换。随后 h610 每隔一两分钟记录 `terminating walreceiver due to timeout`，
每次都从 `2A/7D000000` 重新开始，始终传不到已有恢复位置。主库等待同步副本的
`SyncRep` 堵住事务，进一步积累行锁，Bot 本机健康请求也超时。

把两端 `wal_sender_timeout` 和 `wal_receiver_timeout` 设为 5 分钟，并只 reload
数据库配置，让慢连接有机会完成追平；不降低同步提交要求，也不重启 keeper。
这只是避免频繁重传，并非修复运营商链路，恢复仍以实际复制位置和应用健康为准。

误导点：Tailscale 探测有响应、进程 active、monitor 显示 secondary，都不证明
复制已追平。临时避开该 peer 的 UDP 直连后，中继短测丢包下降但延迟达到秒级，
没有改善复制；试验规则和自动清理定时器均已撤销，没有留下网络配置改动。
现象与 [此前晚间跨运营商问题](#max-evening-cross-carrier) 相似，但本次没有确认
运营商侧根因。

## 2026-10-30 · Gaoji 官方文件工具被旧的无限制配置关闭 {#gaoji-official-file-export-limit}

真实群聊 PDF 验收没有产物。第一轮先暴露代理流式无参数工具调用的空字符串问题,
Bot 已修复该转换;继续验收仍被模型称为“工具不可用”。实际进程环境中的
`AI_SANDBOX_MAX_FILE_MB=0` 继承了旧路径的不限大小语义,而官方文件执行器
只接受明确的正数导出上限,因此没有向模型提供沙盒工具。误导点是主机文件配置
已启用生成、原生文件探测也成功,却没有核对底层 VM manager 的有效上限。

在 tank 既有 Nix 环境模板中明确覆盖为 20 MiB,与官方文件模块配置一致。
模板在私有 runtime.env 之后加载,消除旧值覆盖;实际群原生投递仍受已验证的
3,500,000 字节路由限制。普通 QQ 消息与管理员凭据不变,模型制作至群内交付
还需新的真实请求验收。

## 2026-10-30 · Rewind 登录成功但模型接口要求升级 {#rewind-minimum-client-version}

tank 的 Rewind 请求返回 426。插件使用 1.0.6,上游 `/v1/responses` 返回
`REWIND_UPDATE_REQUIRED`,明确给出 `minimum_version: 1.0.7`。当日官方发布的
客户端为 1.0.8,其 `rewind-session.cjs` 与先前提取的 1.0.6 文件逐字节一致。

误导点是把 challenge/session 成功当成版本仍受支持:在 tank 上同一密钥、同一
持久设备的 1.0.6 和 1.0.8 会话交换都返回 verified,只有模型接口检查最低版本。
同一短请求在 1.0.6 返回 426,在 1.0.8 返回 200、completed 和 `OK`。

插件升级为 0.1.1,会话声明改为已核对的 1.0.8。保留原 DPoP 和设备身份;
升级报错附带当前版本,并仅在上游最低版本符合有界数字格式时显示它,继续屏蔽
任意上游消息。配置与 Responses 行为见 `docs/rewind.md`。

tank 原生构建与 Go race 检查通过。使用现有生产设备身份的临时 CLIProxyAPI
8.0.47 实例通过 Responses 流式、JSON 函数调用、结果续接(42)及客户端断连检查。

## 2026-10-30 · Gaoji 模型目录与 tank 私有环境漂移 {#gaoji-model-catalog-drift}

官方 QQ 验收中,简单对话实际耗时 48–62 秒。tank 服务读取的私有环境仍含
b650 的旧千问地址、开启的思考模式和过期 GPT 型号,而 h610 的 Nix 模型配置
已指向 taipan。误导点是以为更新 h610 的模板也会更新 tank 的手工环境文件。

模型目录改为 `lib/gaoji-model-profiles.nix`,两台宿主共用。tank 在既有环境文件后
加载 Nix 生成的模型设置,API key 继续由原私有环境提供。CLIProxy 使用 placement
中的 tank 地址;默认 GPT‑6.1 Sol,简单对话 GPT‑6 Luna,默认低推理强度。千问仍可
显式选择,地址修正为 taipan,关闭思考并缩短故障等待。退役型号保留选择别名。

使用原 API key 实测 `/v1/models` 返回 200;短流式请求 Sol 首字 3.89 秒、Luna
2.11 秒,Sol 强制工具调用 3.56 秒通过。taipan 千问相同短请求 0.65 秒且无推理
输出;旧 b650 地址连接失败。这些是小请求连通性证据,不代表长上下文延迟。

## 2026-10-30 · Rex iOS 控制连接成功,终端数据握手超时 {#rex-ios-data-handshake}

praxic 的 `home/hank/modules/rex/tailnet-relay.nix` 将 tailnet TCP 7297 转发到
现有 Rex Unix socket。iPhone(100.64.0.22)运行 Rex Dev 1577,Mac 运行 Rex Beta
1651、server `0.0.1793316310-g0b1328`。iOS 能列出并加入两个现有会话,但终端
一直显示 Connecting。

误导点是把 CLI 的跨机 `rex ls` 成功当成整个客户端的验收:它只证明控制 API,
没有覆盖 `/api/data` 的终端流。实际日志显示 `session.bootstrap`、`data.connect`
都返回 200,数据 WebSocket 也升级为 101,但随后报
`refusing data client that sent nothing after the WebSocket upgrade`,5 秒超时。

临时换成独立的单进程转发器,只记录 HTTP 路径、WebSocket 帧类型和字节数,
不记录会话内容或票据。iOS 重试仍复现:收到数据连接的 101 后,客户端发出的
数据帧为 0 字节,随后服务端发送拒绝并关闭。由此排除 socat fork 和字节转发是
必要原因;尚不能仅凭版本号断言协议不兼容。用户确认 TestFlight 的可用最新版
就是 1577,具体客户端原因仍需 iOS 日志或上游源码确认。

诊断后恢复原 launchd relay。Rex server PID 60878 及原会话保持运行,没有降级
或重启。已验证的是控制连接与 relay 自动恢复,iOS 终端显示仍未通过验收。

同日 17:10 的对照实验排除了 relay 这条路径。另起一个同为 1651 的临时 server,
用 `--extra-listen tailnet://:7298` 直接监听 tailnet,不经 socat,也不再以
本地 uid 501 的身份进入:server 通过 tailscaled 识别出 `hank@imdomestic.com`
和节点 terciopelo,会话也是新建的。iOS 1577 照样能 `session.attach`、
`data.connect`,数据 WebSocket 也升级成功,但 5 秒内仍一个字节都不发 HELLO,被同一条
`refusing data client that sent nothing after the WebSocket upgrade` 拒绝。
所以问题出在 iOS 客户端本身,与 socat、Unix socket 身份和原有会话都无关;本机
已经无法再缩小范围,剩下的要靠 iOS 新版本或上游确认。

顺带发现:praxic 装的是独立版 Tailscale.app,它的 LocalAPI 只有
`127.0.0.1:<ipnport>` 加 `/Library/Tailscale/sameuserproof-*` 令牌,没有
`/var/run/tailscaled.socket`,所以 `tailnet://` 监听起不来,会报
`Failed to connect to local Tailscale daemon`。实验时临时写了个转接程序:在
Unix socket 上接收请求,补上令牌后转给 Tailscale.app,再用
`--tailscaled-socket` 指向它。要把 relay 换成 `tailnet://`,得先解决这件事。

结局:2026-10-31 iPhone 上的 Rex 更新到新版本后,经原 7297 relay 连同一个 1651
server(PID 60878,未重启)即可正常显示终端。server 日志里 10:16 的数据连接
持续了 1 分 14 秒,前一天 17:10 之后再没有出现 `refusing data client`。
repo 与 server 两边都没有改动,确认问题就在 iOS 1577。

## 2026-10-28 · Rewind 在 Linux 上交换会话返回 401 {#rewind-desktop-platform}

`pkgs/cliproxy-rewind/` 的原生 Responses 插件在 Mac 临时实例上通过了流式响应和
工具调用,迁到 tank 后却在 `/api/v1/rewind/sessions` 返回 401
`REWIND_AUTH_DENIED`;前面的 challenge 仍然是 200。

误导点是把 Mac 的成功当成了跨平台协议验证。最初怀疑设备注册或连接路径,
实际在 tank 上用官方客户端认证代码逐项对照:同一密钥、同一设备,IPv4 和 IPv6
都拒绝 `platform=linux`,换成 `platform=darwin` 就返回 verified。

会话里的平台字段要使用桌面协议兼容标识,不能直接取网关的 `GOOS`。修正后在
tank 原生构建插件,通过 CLIProxyAPI 8.0.45 的 Responses 流式、JSON、函数调用、
函数结果续接和断连测试;续接返回 42,Go race 检查通过。配置与状态位置见
`docs/rewind.md`。

## 2026-10-25 · 全车队部署:home 失败连带系统、跨境复制 drv 太慢 {#fleet-rollout-2026-10-25}

一次把 12 个 deploy 节点推到 `fdae36e3`(nixpkgs 21a67dc → cd4ea8d 的 9 台用
`--boot`)。踩到四件事,都会再来:

1. **home 失败会让 deploy-rs 回滚整个节点,系统那一半回滚又失败。** seraph 上
   `deploy .#seraph` 先切好了系统,linwhite 的 home 在 checkLinkTargets 失败,
   deploy-rs 随即 revoke 所有 profile:system profile 退回 29、删掉 30,但
   "reactivate last generation" 报 `No such file or directory`,结果**跑着新系统、
   开机默认旧系统**。之后一律先 `deploy-system`、再逐个 `deploy-home`。
2. **两种 home 接管冲突**,都是旧代留下的东西:
   - opencode 的 `tui.json` 在 44c00a2f(10-18)之前被激活脚本做成可写的真文件,
     常常还有一份 `tui.json.backup`,备份会覆盖它 → 拒绝。修:`force = true`。
   - linwhite 的 `~/.config/zsh` 曾是指向 store 的整目录软链接,新代要往里放文件,
     挪只读文件时报 `Read-only file system`。修:激活前删掉指向 store 的旧链接。
   一开始以为是 `HOME_MANAGER_BACKUP_EXT` 没生效 —— 其实生效了,是备份目标已存在 /
   在只读 store 里。
3. **从 mac 推国内机器,`--remote-build` 卡在复制 drv。** r6s、tank、h610 都在
   `nix copy --derivation` 上耗了 30–90 分钟(上万个小文件走 tailscale),r6s 以
   `Broken pipe` 告终。改在当地构建:tank(20 核)给 tank / h610 / tokyo / h310,
   r6s 给 r6s 和 ARM 小盒子,构建机自己求值、构建,再把成品拷过去;home 也在构建机
   上 build、`nix copy` 过去、以该用户身份跑 `activate`。
4. **构建机上 hank 的 known_hosts 不全。** `nixos-rebuild --target-host root@<自己
   或 rpi4>` 报 `Host key verification failed`,构建已完成、只差拷贝。先
   `ssh -o StrictHostKeyChecking=accept-new` 一次,或者东西已在目标 store 里时直接
   `nix-env -p /nix/var/nix/profiles/system --set` + `switch-to-configuration boot`。

还踩了一下自己:`ssh … "bash -s" <<EOF` 里的内层 `ssh` 没加 `-n`,把后面整段脚本
吞了,任务"成功"结束却什么都没做;zsh 里 `for u in $users` 不按换行拆分。

**之后的重启**(同日 06:20–07:00 HKT,gizmo → r5s → rpi4 → r6s → h310 → tokyo →
h610 → tank,encore 上 linwhite 开着会话没动)。每台 28–91 秒回来,tank 关机就花了
140 秒。都进了新代,但有这几样:

- **保险。** systemd-boot 的机器先 `bootctl set-default <正在跑的那代>`、
  `bootctl set-oneshot <新代>`,起不来断一次电就回旧代,确认后 `bootctl set-default ""`。
  正在跑的那代往往早被 `configurationLimit` 挤出菜单(r6s 116、h610 481、tank 289
  都不在),就把 `/run/booted-system` 的 kernel / initrd 拷到 ESP,临时写一条
  `known-good-<n>.conf`,加 gcroot,验证后删掉;tank 有 initrd secrets,要跑
  `/run/booted-system/append-initrd-secrets <initrd>`。r6s 的 EFI 变量不保存,
  extlinux 的板子也没有 oneshot,只能靠有人在菜单里选。
- **PPPoE 重拨换地址,隧道要等 DNS。** r5s、r6s、h610 重拨后地址都变了。gizmo 的
  xray 按域名连 portal,走 linwhite 家路由器的缓存,r5s 约 5 分钟、r6s 7 分钟后才连上
  新地址。r6s 的 ddns-go 开机第一次请求 Cloudflare 时 mihomo 还没就绪(`EOF`),
  只能等 300 秒后的下一轮。
- **重启 h610,tailnet 控制面和 DERP 中继一起掉。** headscale 和 DERP #610 都在它
  上面,新 IP 的 DDNS 生效、缓存过期之前,h610 在 tailnet 上不可达;经 h610 中继的
  路径(mac → tank)也断了,直连的(r6s → tank)不受影响。用 `ssh -J root@r6s` 跳过去,
  h610 本身直接连它的新公网 IP 上 sshd。
- **h610 换 IP 后 20 分钟才重启的 r2s,tailscaled 还是拿到了 headscale 的旧 IP。**
  开机早期它走了 tailscale.com DERP 的 bootstrap DNS,拿到 58.219.82.34,之后一直
  `fetch control key … connection timed out`、停在 `NoState`,在 tailnet 上就是
  "offline";系统解析早已返回新 IP。机器本身好好的 —— Cloudflare 上它的 AAAA 已被
  ddns-go 更新,这就是它活着的证据。经 r6s 跳到那个公网 IPv6 上 sshd,
  `systemctl restart tailscaled` 就好了。只靠 tailscale 轮询等机器回来,分不清
  "没起来"和"控制面连不上"。

误导过我的:把 gizmo 当成"不要紧"的试验机 —— 它就是原来的 r5sjp,日本出口;tank
突然连不上,以为是它出事了,其实是中继在正在重启的 h610 上。

## 2026-10-24 · AeroSpace 迁移后旧用户启动项仍在 {#aerospace-legacy-agent}

praxic 同时运行 `org.nixos.aerospace` 和
`org.nix-community.home.aerospace`。最初以为是系统没有应用移除 AeroSpace 的配置，
但 `/run/current-system` 与当前求值的系统路径相同，`services.aerospace.enable`
也已经是 `false`。

遗留项是旧 nix-darwin 安装的
`~/Library/LaunchAgents/org.nixos.aerospace.plist`。当前 nix-darwin 的激活脚本只清理
`/Library/LaunchAgents` 中的旧项，不再清理这个用户目录，所以系统切换后旧进程
仍然运行，登录时也会再次启动。

`system/profiles/darwin.nix` 显式禁用系统服务；`home/profiles/gui/darwin.nix`
在 Home Manager 管理 AeroSpace 时，于链接配置和安装新 agent 之前卸载旧 label、
删除旧 plist。清理使用 Home Manager 的 `run`，dry-run 不会停止进程或删除文件。
只修改配置不会立即清理，需激活对应账户的 Home Manager。

---

## 2026-10-23 · OpenCode 升级后 LaTeX 渲染退回源码 {#opencode-latex-opentui-06}

OpenCode 2.1.2 使用 OpenTUI 0.6.6。插件依赖升到同版本后，加载阶段的
`OPENTUI_FORCE_UNICODE` 冲突消失，但 `opentui-math` 0.1.0 仍调用已移除的
`this.yogaNode.setMeasureFunc`；插件捕获构造异常后调用普通代码块渲染器，
因此合法的 `latex` 围栏也只显示源码。文字模式和强制 Kitty 模式均可复现。

**误导点：用户在 tmux 中运行，容易把问题归因于图片透传。** 实际
`allow-passthrough` 已开启、nvim 图片正常；MathJax 单独生成 PNG 也成功。
这次故障发生在发出图片之前。仅对齐依赖版本、确认插件菜单或 PNG 生成，
都不足以证明公式能画出来。此前目录中的临时兼容副本也未被当前 Nix 配置加载。

Nix 包同时适配依赖和插件：布局改用 `setMeasureProvider` 与
`invalidateIntrinsicSize`；图片改用新版 `NativeImage`，在异步光栅化完成后
通过宿主 `ResourceContext` 创建，由原生绘制流程处理 Kitty/SIXEL 与资源释放。
旧的手工图片句柄和直接读取帧缓冲的 SIXEL 合成逻辑不再适用于新版录制式绘制。

`scripts/check-opencode-latex.ts` 经 OpenTUI 的运行时模块桥加载实际 TUI 回调，
检查分式、积分、多行推导、矩阵的文字回退、强制 Kitty、SIXEL、tmux 自动模式，
以及内容更新、缩放和清理。原版在构造阶段失败，修复版通过绘制检查。
测试中的终端能力和像素尺寸为模拟值；真实 tmux 中的最终视觉效果须在激活后验收。

## 2026-10-22 · 迁入用户 profile 未注册 GC 引用导致 shell 工具消失 {#mac-migration-profile-gc}

新机已成功重启、挂载 `/nix`，系统和 Home Manager generation 都正常。随后清理
闲置 Nix 路径时，遗漏了迁入的 `~/.local/state/nix/profiles/profile-91-link` 的
GC 注册；`~/.nix-profile` 经它指向 `8lgx…-user-environment`。虽然磁盘上的 profile
链接存在，fresh store 中却没有对应 GC root。GC 回收了用户环境和其 manifest 两条
路径，新终端因此找不到 git、starship、nvim 等工具。软件包本身仍被 home 闭包保留。

**误导点：问题紧随重启出现，看起来像 `/nix` 未自动挂载或 shell 配置未恢复。**
实际挂载、daemon、系统闭包和 home 闭包均正常；首次 Home Manager 激活发现包集合
没变，没有重新创建旧用户 profile 的 GC 注册，所以“激活成功”并不足以证明可安全 GC。

从旧机 `nix copy` 恢复这两条路径后，使用 `nix-store --realise <user-environment>
--add-root /Users/hank/.local/state/nix/profiles/profile-91-link --indirect` 注册原 generation
链接。再次核对 `--print-roots` 包含用户 profile 和 `current-home`，`--print-dead`
不包含现用用户环境，交互 zsh、git、just、starship、nvim、elan 均恢复；用户新开
终端标签页后确认正常。配置、会话与应用数据未删除。

以后恢复 profile 后、首次 GC 前，必须分别检查系统、Home Manager 与用户 package
profile 的 GC root，不能只检查当前 home generation 的 store 路径还存在。

## 2026-10-22 · Mac 迁移后的 SSH 断连与 Nix 卷重建 {#mac-migration-nix-bootstrap}

M1 Pro 到 M3 Max 的 Apple 迁移未包含“其他文件和文件夹”和 Max Fleet Operator，
但包含了系统与网络设置。新机没有旧 `/nix` 和 `/etc/static`，SSH 配置目录内却有
指向旧 Nix 配置的链接。连接在认证前重置，本机 `sudo /usr/sbin/sshd -t` 报
`099-host-keys.conf: No such file or directory`。将失效链接移出整个 Include 目录后，
SSH 恢复；新机的 SSH host key 也随迁移变为与旧机一致，核对旧机公钥后再信任新地址。

**误导点：最初看起来像 IP 改变、远程登录未打开或密码问题。** Bonjour 找到的新地址
为 `192.168.2.171`，但错误发生在密码验证前；仅重开远程登录不能修复缺失的 Nix 文件。
不能只改配置文件后缀来禁用，因为主配置 Include 的是目录内的 `*`。

加密卷首次规划又发现钥匙串内有 `Nix Store`、`disk3 encryption password` 的旧记录，
但新机没有该卷。3.17.0 安装器接受 `--volume-label`，实际挂载服务仍查找固定的
`Nix Store`，所以改自定义卷名创建出的空卷无法完成安装。核对该卷 UUID、未挂载状态和
仅 24 KB 的占用后移除，只清理匹配 Nix 卷账户、服务、标签和类型的失效钥匙串记录，
按默认名称重建加密、大小写敏感的独立 APFS 卷，最终挂载在 `/nix`。

安装器报告成功时，shell 自检曾报 PATH 缺少 nix 和 daemon socket 尚未出现；后续须
直接检查卷的加密与大小写敏感属性、`nix store info` 以及真实用户的 trusted 状态，
不能把安装器最后一行当作环境验收。两机实际 UID 也须重查：新机迁移前的 `hank` 是
502，用户实际替换 `user` 后迁入账户为 501，配置随之修正。

Codex 的两份迁入数据库以离线 immutable URI 完成 `quick_check`，状态库有 265 个
线程；这证明已迁入的数据库快照可读，不代表 App 登录态和交互已经验收。

激活还遇到新装 Homebrew 7 已删除 `--no_quarantine`，故只在 praxic 移除该参数。
OrbStack 可直接接管迁入的 App；Equinox 迁入版为 5.0、当前 cask 为 7.0，普通接管
会因版本不同失败，单独更新 App 后再次系统激活，最终 bundle 与系统激活均成功。

Tailscale 的 `logout` 和新 authkey 也不足以生成新设备身份：机器密钥随 System
Keychain 迁入，仍取得旧节点 ID 1。**误导点：客户端 HostName 已显示 praxic，不能据此
认定是独立节点。** 必须比较节点 ID、IP 与 DNSName。SIGTERM 未实际结束网络扩展，
最终核对进程路径后以 SIGKILL 结束，仅清理 Tailscale 设备钥匙串记录，再认证取得
独立节点 ID 52、`praxic.inner.imdomestic.com`、`100.64.0.9`，旧机保持停止。

## 2026-10-20 · Pi 去斜体处理误删图片定位颜色参数 {#pi-inline-color-parameters}

组合 `pi-math` 0.2.0 与 `pi-response-renderer` 0.2.0 时，后者的
`stripItalicAnsi` 将每个 SGR 数字都当成独立操作码，直接过滤 `3`、`23`。
实际复现中，前景色 `38;2;3;23;43` 被改成了无效的 `38;2;43`。
这既会损坏语法高亮颜色，也可能改坏 Kitty Unicode 图片占位符的图片 ID。

**误导点：最初看起来只是去掉斜体，与图片无关。** 实际上 RGB 分量和
256 色索引也在同一个参数序列中；能生成 PNG 或发出图形协议并不足以证明
行内图片能正确定位。

当时的 Nix 包对上游加小补丁：把 `38` / `48` / `58` 后面的 RGB 或索引参数
作为一组保留，只在组外删除斜体操作码。组合验证同时检查代码围栏隐藏、
公式 PNG、定位颜色、普通终端回退，以及重新加载后的正文和公式渲染。

## 2026-10-18 · OpenCode LaTeX 插件的浮动 OpenTUI 依赖 {#opencode-latex-runtime}

`opencode-latex@0.2.0` 的服务端能在 OpenCode 2.0.30 中加载，但 npm 自动
安装的 OpenTUI peer dependency 已到 0.6.6，与主程序内置的 0.5.17 冲突。
TUI 日志报 `OPENTUI_FORCE_UNICODE` 已用不同配置注册，渲染模式命令没有出现。

**误导点：`models` 成功只证明服务端加载；终端里出现部分 Unicode 公式也
不足以证明插件完整加载。** 需要同时检查 TUI 日志、插件菜单和图形输出。
单纯跳过 peer dependencies 又会使插件找不到 `@opentui/core`，不能作为修复。

`pkgs/opencode-latex` 保留上游插件源码，以 lockfile 固定 MathJax、光栅化
依赖和 OpenTUI 0.5.17；`@opencode/plugin` 使用主程序提供的运行时。
通过原生 `programs.opencode.settings.plugins` 加载这个 Nix 包。
隔离终端验证了插件菜单、Unicode 回退，以及模拟 Kitty 终端时的图片协议输出。
升级 OpenCode 后应重新核对它的 OpenTUI 版本与这里的 lockfile。

## 2026-10-18 · 代理重启后的头一分钟进不了大厅："Outdated client! Please use 1.21.1" {#mc-via-static-protocol}

部署路由插件第二期后马上用测试客户端登录，两个账号都被断开：`Unable to connect to lobby: Outdated client! Please use 1.21.1`。一分钟后再试就好了。

**误导点：测试客户端用的正是 1.21.1（协议 767），报错却让它"换成 1.21.1"。** 看起来像客户端或大厅的版本配错了。实际上，这句话是大厅收到一个更老的协议号时回的。

**原因：** Velocity 上的 Via 要知道每个后端的版本才能翻译。动态房间由路由插件按 GameServer 标签告诉它，但 velocity.toml 里的静态大厅只能靠 Via 自己探测：启动后 60 秒（`velocity-ping-interval`）才探测第一轮。在那之前，它按 `velocity-servers.default: 393`（1.13）对待大厅，把玩家的握手翻译成 1.13 发过去。代理的数据目录不持久，所以每次重启都会重来一遍。第一期就有这个问题，只是之前测试都在重启一分钟之后才开始，没撞上。

修法：路由插件启动时按 `ROUTER_STATIC_PROTOCOLS`（`lobby=767`，写在 `k8s/apps/mc`）直接告诉 Via。大厅换版本时这里要跟着改。同时给代理加了 TCP 就绪探针，滚动更新会等新代理能接人了再停旧的。

## 2026-10-18 · bingo 的 GameServer 空着一分钟就被判 Unhealthy：服务器自己停了 tick {#mc-pause-when-empty}

bingo 改成 Fleet 之后，GameServer 能到 Ready，但只要没人在线，一两分钟后就被判 Unhealthy、换一台新的。大厅没有这个问题。

**误导点：先看到的是 sidecar 存活探针超时**（`Liveness probe failed: .../healthz: context deadline exceeded`），像是 sidecar 本身或者端口出了问题。逐秒采样后发现 sidecar 的 `/healthz` 一直秒回 200，端口也没有冲突；真正的转折点在服务端日志里：`Server empty for 60 seconds, pausing`。

**原因：** 原版从 1.21.2 起加了 `pause-when-empty-seconds`（默认 60），没人时专用服务器会停止 tick。`minecraft/agones-core` 的 health ping 放在主线程的 tick 里（为的是主线程卡死时能被判死），tick 一停 ping 就停，60 秒后 Agones 判 Unhealthy。大厅是 Paper 1.21.1，没有这个功能。

修法：所有后端设 `PAUSE_WHEN_EMPTY_SECONDS=0`（`k8s/apps/mc`）。之后再出现的新版本服务端都要带上这一项。

## 2026-10-18 · tank 集群里的大厅 GameServer 反复被换掉：Service 名把 itzg 引到了假代理 {#mc-service-links-proxy}

大厅改成 Agones Fleet 之后，GameServer 一直停在 Scheduled，3 分钟后被判 Unhealthy、删掉、换一台新的，如此循环。服务端容器的日志停在 `[init] Resolving type given PAPER`，插件根本没有加载。

**误导点：看起来像 tank 到 PaperMC 的网络慢。** 从 tank 本机和 Pod 里 curl `fill.papermc.io` 都只要 1 秒左右；同一个 itzg 镜像在第一次部署时也下载成功过。真正的线索在进程参数里：itzg 的下载器带着 `-Dhttp.proxyPort=tcp://10.43.98.42:25565`。

**原因：** k8s 默认把同命名空间里每个 Service 的地址以环境变量注入新 Pod（`enableServiceLinks`）。Velocity 的 Service 叫 `proxy`，于是每个 Pod 都有 `PROXY_PORT=tcp://<Velocity 的 ClusterIP>:25565`，而 itzg 把 `PROXY_*` 当作 HTTP 代理配置，下载请求全发给了 Velocity。第一次部署时 Pod 比 Service 先建，没有这些变量，所以那次是好的。

修法：`k8s/apps/mc` 里所有 Pod 都设 `enableServiceLinks = false`。Unhealthy 本身是正确的行为：插件没加载就没人 ping，180 秒宽限期一过就该换掉。

## 2026-10-15 · Taipan Clef 输入上限：12K 接近显存边界，默认提高到 8K {#taipan-clef-context-limit}

用户要求提高输入长度并确认大致上限。在原有 Clef Q4_K_M、Ollama 0.40.4、
单并发配置上，创建共享同一份权重的临时派生模型，分别设置 `num_ctx` 为
8,192、12,288、16,384。通过 SSH 转发访问仅 loopback 监听的 Ollama；测试期间
Clef 保持 llama-swap 的当前独占模型，两个 Qwen 后端没有同时加载。

**误导点：标称窗口、HTTP 200 和显存占用不能单独证明全 GPU 可用。**
Ollama 模型页标称 Clef 64K，上游包默认 `num_ctx = 16384`，但本机能力需要
单独测试。短请求能成功，也不能证明接近满窗口时的峰值。16K 的实际长请求
同样返回 200，却已经自动把 6 层留在 CPU。必须同时核对 `usage.input_tokens`、
启动日志的 `n_ctx/n_batch/n_ubatch`、offload 层数和 GPU 采样。

还有一个测试陷阱：本机网关的 `/upstream/clef-27b/v1/systemone` 仍然把请求
model 重写为配置的 4K 派生名。第一次尝试实际得到的仍是 4K，接近 8K 的输入
返回 400；确认响应 model 后，改用 SSH 转发测试派生模型。正式验收走公共
`/v1/systemone`，并要求实际 token 数接近配置长度，防止再次测错模型。

以下是单次合成文本请求，不是业务准确率或持续负载测试；每 100 ms 采样 GPU，
可能漏掉更短的峰值。padding 后放置退款工单，各档均正确选择 billing 并判断退款。

| 配置窗口 | 实际输入 token | GPU 层数 | 主计算 buffer | 请求耗时 | 请求 GPU 峰值 | 最低空闲 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 8,192 | 8,085 | 65/65 | 2,549.91 MiB | 3.268 s | 22,158 MiB | 1,816 MiB |
| 12,288 | 12,181 | 65/65 | 3,846.05 MiB | 5.034 s | 23,540 MiB | 434 MiB |
| 16,384 | 16,277 | 59/65 | 5,269.75 MiB | 7.894 s | 23,402 MiB | 572 MiB |

16K 的 GPU 权重 buffer 从 17,648.74 降至 16,000.06 MiB，CPU 映射模型区增至
3,361.56 MiB；其热态 226-token 短请求为 0.164 s，8K 同请求为 0.097 s。
表中的峰值取各档完成加载后的长请求阶段，避免混入卸载前上一档的显存。

**结论与配置。** 当前版本与硬件下，12K 是已测试的全 GPU 上边界档位，
434 MiB 余量偏小；16K 可以 CPU/GPU 混合运行，不能称为绝对输入上限。
默认从 4K 提高到 **8K、单并发**，保留图片和临时计算空间。没有逐 token 搜索
极限，也没有验证 32K/64K 或任意图片组合。`contextLength` 同时控制派生模型
参数、环境默认值及网关 metadata/capabilities，健康检查也指向新的 8K 派生名。

**8K 上线验收。** 经正常 Tailnet 网关调用，首个 226-token 请求为 34.189 s，
热态同请求 0.096 s；8,085-token 请求为 3.317 s、GPU 峰值 22,158 MiB。
长文本与 1024×1024 图片合计 7,575 token，2.228 s 正确识别红色，
GPU 峰值 22,254 MiB、最低空闲 1,720 MiB。32 个问题通过；超限请求返回
400，随后短请求仍返回 200。Nix 求值、远端构建、dry-activate 和真实 activation
均完成。切到 Qwen 为 9.613 s，切回 Clef 为 35.246 s，均正常响应；
最后恢复 8K Clef 常驻，系统无失败单元。切换阶段的 Qwen 显存不计入 Clef 峰值。

探测脚本、三个档位的原始 JSON、100 ms GPU 采样及容器日志保存在 Taipan 的
`/var/lib/clef-ollama/deployment-20261015-8k/`。正式部署后的验收见同目录
`validation.json`；复测方法见 [Clef runbook](services/clef.md)。

## 2026-10-15 · Taipan 部署 Clef 27B：运行时版本、就绪检查与显存实测 {#taipan-clef-decision-startup}

Taipan 已在 Linux 在线，实测为 Ryzen 7 9800X3D、RTX 5090 D v2
（24,455 MiB 显存）、约 30 GiB 系统内存，NVIDIA 595.99.02。
初始显存占用 34 MiB，空闲 23,940 MiB。部署了官方 Clef 27B Q4_K_M，
通过现有 Tailnet 网关的 `POST http://taipan:8000/v1/systemone` 调用，
模型名 `clef-27b`，初始 4,096 输入 token、单并发，与两个 Qwen 档位互斥加载；
后续提高到 8K，见[输入上限测试](#taipan-clef-context-limit)。
配置、初始化方法和请求示例见 [Clef runbook](services/clef.md)。

**误导点一：模型页的最低版本不能代替真实拉取验证。** 页面写 Ollama 0.35.1
可用，但实际拉取当前 Q4_K_M 包返回 HTTP 412，要求更新版本。它的 manifest
选择了 `llamacpp` runner。改用稳定版 0.40.4，并固定官方镜像摘要
`sha256:926d40fd6eeeebd346b5c358a63de2a10ec995371cd93dd22f1843200694b1a6`。
主模型 19,232,219,200 bytes，视觉投影器 931,146,304 bytes，均完成完整 SHA-256
校验；source manifest 为 `7885241a86db4803ff95b6a8fc60dc132a5f9612a76db786a304cfa8c760f84b`。

**误导点二：HTTP 已监听不等于派生模型已创建。** 上游参数带 `num_ctx = 16384`，
只设置 `OLLAMA_CONTEXT_LENGTH=4096` 会被它覆盖，所以初始化创建共享权重的
`clef-27b-4k` 派生模型。原先健康检查 `/api/version` 在初始化 hook 完成前即返回
200，首个请求随即 404 `model 'clef-27b-4k' not found`；同一秒稍后 `/api/create`
才成功。改为检查 `GET /v1/models/clef-27b-4k`，等待模型存在。修复后重新创建容器，
首个请求直接 200：154 输入 token、31.459 秒，随后同请求 0.067 秒。

**误导点三：没有生成用 KV cache，仍然要预算计算缓冲区。** 官方 PyTorch
参考实现显式 `use_cache=False`；Ollama 0.40.4 的 `LlamaServerBatch` 对带决策头的
模型把物理 batch 设为有效上下文长度。当前 GGUF 为 `clef` 架构、64 个主干 block、
4 个决策 block、2 个 routing block。启动日志确认 `n_ctx = n_batch = n_ubatch = 4096`，
主图内存分解中 context 为 0 MiB，但还有这些分配：

| 项目 | 日志值 |
| --- | ---: |
| GPU 主模型权重 buffer | 17,648.74 MiB |
| CPU 映射的模型区 | 682.04 MiB |
| GPU 主计算 buffer | 1,317.77 MiB |
| 视觉模型大小 | 887.99 MiB |
| GPU 视觉计算 buffer | 237.43 MiB |
| CPU 主计算 buffer | 352.17 MiB |

65/65 层已 offload 到 GPU；CPU 映射区依然存在。`nvidia-smi` 还包含 CUDA 运行时、
分配器及临时空间，不能简单拿文件大小当作最终显存占用。实际长度、视觉 token、
问题/选项数量、并发、物理 batch、精度和 attention 实现都会影响开销；预留和复用
buffer 也使显存占用不必随每个短请求线性变化。Ollama 对 2,048 及以上 batch 的
2 GiB 额外 allowance 是调度估计，不是本次实测开销。

**验收。** 以下均为同一轮合成请求的单次端到端测量，包含网络，不是稳定均值；
GPU 每 100 ms 采样，可能漏掉更短的峰值。

| 请求 | 输入 token | 耗时 | GPU 峰值 |
| --- | ---: | ---: | ---: |
| 首次加载权重，两个判断 | 226 | 31.744 s | 20,760 MiB |
| 热态，两个判断 | 226 | 0.102 s | 20,768 MiB |
| 较长 state | 2,991 | 1.187 s | 20,808 MiB |
| 32 个问题 | 2,745 | 1.254 s | 20,814 MiB |
| 256×256 红色图片分类 | 217 | 1.979 s | 20,858 MiB |

文本路由选择 billing，退款判断为 true；图片选择 red。5,611 token 的超限请求
返回 400，随后正常请求仍返回 200。Clef 测试阶段最低空闲显存为 3,116 MiB。
切到现有 `qwen3.8-27b-aligned` 用 9.369 秒，返回 `READY.`；切回 Clef 用
35.094 秒并正确决策，确认容器确实互斥。切回阶段的采样会包含卸载前的 Qwen
显存，不能把那一行的高值算作 Clef 独占峰值。最终 Clef 常驻约 20.3–20.4 GiB，
保留约 3 GiB 空闲，系统无失败单元。

完整结果和启动日志保存在 Taipan 的
`/var/lib/clef-ollama/deployment-20261015/`；复测脚本为
`scripts/test-clef-deployment.py`。Nix 求值、远端构建、dry-activate、真实 activation
均完成。大上下文、高并发以及更大图片的峰值未由这次测试证明。

## 2026-10-14 · Max 晚上回复慢:tank 到 h610 的移动↔电信互联丢包,cliproxy 搬到 tank {#max-evening-cross-carrier}

Max 的回复每晚 20–22 点变慢。近 7 天 gemini-3.8-flash 一轮回复的中位数平时约 20 秒,
20 点 116 秒、21 点 286 秒,p90 到 23–28 分钟;gpt-5.6-luna 同时变慢,连很小的图片
描述调用也卡过 36 分钟。两者都经 h610 上的 cliproxy(:8317)。

tank 是移动宽带(`2409:…`),h610 是电信(`240e:…`),tailscale 走 IPv6 直连。h610
上 Prometheus 的 `ping_loss_ratio`:h610 → tank 21–22 点丢包 42–56%,RTT 从 13 ms
涨到 55–101 ms;tank 同一局域网的 r5s → h610 同样 42–54%,电信的 r6s → tank 39–52%;
而 r6s ↔ h610(电信对电信)、tokyo → h610 一直是 0%。tank 的 TCP 重传率平时
0.5–1%,这时升到 12–15%。坏的是移动和电信之间的互联,不是哪一台机器。

h610 自己出境那段同一时间也变差(TCP 重传 3.5% → 8–12%,cliproxy 上游报 EOF、
TLS 握手超时、DNS 解析失败),cliproxy 请求的中位数从 8–12 秒涨到 35–86 秒,但这
是次要的一层。

Max 把它放大了:流式请求一个字节都没收到时最多尝试 6 次,每次只受 profile 的整体
`timeout_seconds` 约束(gemini 300 秒),中间退避 2/8/20/45/90 秒,最坏 1965 秒 ——
10-13 晚上真有一次 gemini 调用正好 1965 秒。同一个对话的回合是串行的,一个卡住,后
面的消息都排队。

处理:cliproxy 搬到 tank,和 Max 在同一台机器上;出境走网关 r5s 的 dae(gizmo 打
r5s 的 portal 是 131 Mbit/s,h610 是 4.8 Mbit/s,见 [代理链路](services/proxy.md#tunnel-root-cause))。
h610:8317 保留一个 TCP 转发给没改配置的客户端。代价是电信那边的客户端(h610 本机、
r6s 后面的机器)现在要反过来跨这段互联。

误导点:

- dae `im` 组的节点整天每小时 ALIVE/NOT ALIVE 来回 60 次左右,和慢的时段对不上,
  不是原因。

## 2026-10-11 · r5s 的 dae 把 sh 解析回已退役的上海 IP,im 组只剩国内反向隧道 {#r5s-dae-stale-sh-address}

tank 上的 Max 从 10-10 起反复报 `getAddrInfo … www.bungie.net … Temporary failure
in name resolution`:12:29、18:29 的清单同步和 19 点、23:08 的玩家调用都失败,同一
时刻百度、LLM 接口都正常。tank 连续 30 次绕过缓存解析都成功,r5s 上游 3–4 ms;失败
是间歇性的。

国外域名的 DNS 在 r5s 的 dae 里走 `tcp://8.8.8.8`,经 `im` 组出去(见
#tank-browser-poisoned-dns)。r5s 日志留下的 10.4 小时(10-10 23:17 起)里,`im`
组「Group has no dialer alive」50 次;`imdomestic-h610-v2`、`imdomestic-r6s-v2`
的 tcp4 检查各掉 100 多次。每次全组判死,bungie.net 就解析不出来。

真正的问题不在这几条抖动的隧道上,而在它们本该被绕开:`imdomestic-sh-v2`(r5s →
tokyo:54322 → gizmo)这段时间 9 成以上是 NOT ALIVE,`au-sh` 同样。tokyo 的 xray
8 天没重启,四个端口都在听,别家的 222.191.x、27.122.x、116.147.x 一直连得进来。
r5s 自己经 dae 解析 `sh.imdomestic.com` 得到的是 **`45.67.223.32`(TTL 0)**,
也就是 10-02 迁走的上海 VPS([tokyo](hosts/tokyo.md));权威 NS、1.1.1.1、223.5.5.5、
114、移动下发的两台 DNS 绕过 dae 查都是 `43.130.229.141`。LAN 上的 tank 经 dae 查
也是新地址,h610 的 dae(09-27 起一直没重启)本机查也是新地址。坏的只有 r5s 这一
个 dae 实例的本机解析,dae 拨 sh 节点用的正是这一份。

tokyo 的 xray 日志给出了断点:r5s 出口 `112.24.128.36` 10-03 到 10-08 每天约 1.8 万
次连接,10-09 01:43:35 JST(00:43:35 CST)之后只剩零星几次。r5s 的 dae 是 10-05
16:52 启动的,之前三天多一直正常 —— 不是启动时缓存了旧地址。是什么在 10-09 凌晨
把旧地址喂进去的查不到了:r5s 的 journal 上限 100M,dae 在 `log_level: info` 下每条
连接一行,日志只留得住 10 小时左右;现在能问到的每个上游都返回新地址,nix-config 历
史里也从没出现过 `45.67.223.32`。

10-11 10:55 `systemctl restart dae`,6 秒恢复。r5s 本机立刻解析到 `43.130.229.141`,
tokyo 同一分钟收到 r5s 经 54322 和 54324 的健康检查。r5s → tokyo 实测 63 ms、40 包
零丢包、抖动 0.46 ms。之后 42 分钟里 `im` 组没有一次全组判死(此前 10.4 小时 50
次),sh 只掉过一次、停 20 秒;h610/r6s/r5s 三条反向隧道照旧会掉,但总有 sh 兜底。

误导点:

- 现象是「国外 DNS 间歇失败」+「几条 im 节点频繁判死」,第一反应是代理线路质量差。
  其实质量最好的那条一直没在用,统计每个 dialer 的掉线次数时它因为「一直是死的」
  掉线次数反而最少。要看的是**停机时长**,不是掉线次数。
- 在 r5s 上按 IP 测 tokyo 端口没有意义:r5s 本机流量也过 dae,未知外国 IP 落到
  `fallback: im`,测的是代理而不是直连。把探测程序复制成 `/tmp/tailscale` 才命中
  `pname(tailscale) -> must_direct`。同理,r5s 上 `dig @1.1.1.1` 也被 dae 截住回答
  (TTL 0 就是标志)。
- 对旧 IP 的探测有的「Connection refused」、有的超时、22 口还能连上 —— 是旧 IP
  现在的主人在回应,tokyo 抓包一个 SYN 都没收到。r5s 是运营商级 NAT(ppp0
  `100.112.139.46`),一开始按 ppp0 地址在 tokyo 上找记录也找不到,要用
  `curl -4 4.ipw.cn` 拿真实出口。
- 先前在 r5s 上 `ping` 出的 167 ms、20% 丢包同样是对旧 IP 量的。

没有解决的:dae 为什么会在本机解析里一直给出旧地址、且不随 TTL 过期刷新。下次 sh
长时间 NOT ALIVE,先在 r5s 上比对 `resolvectl query sh.imdomestic.com` 和绕过 dae
的结果(`cp $(command -v dig) /tmp/tailscale` 再用它查),不一致就重启 dae。

## 2026-10-08 · Codex CLI 的真实请求超出 NInfer Responses 子集 {#qwen-codex-cli-responses}

普通 Responses 的 `200 / OK` 没有覆盖 Codex CLI 0.160.0 的实际请求。真实 CLI
会发送 `custom` 工具、超过 64 字符的 Apps 工具名、
`include: ["reasoning.encrypted_content"]`，以及 `developer` 消息；NInfer
分别拒绝前三项，Qwen 内置模板则对最后一项报 `Unexpected message role`。
**误导线索：** Responses 路由和基础 SSE 通过，被当成了完整客户端兼容性的证据。

本机独立 `qwen` profile 使用 Qwen catalog，将 `apply_patch_tool_type` 设为
`null` 并关闭 Apps；文件编辑仍通过终端工具完成。网关仅对 Qwen Responses
合并顶层 `instructions` 和 `system` / `developer` 文本为初始 system 消息，
保留用户、图像、推理和工具调用历史；计数接口使用相同转换。
NInfer 没有加密推理表示，所以过滤 `include`，不伪造加密内容；明文推理仍可回放。

补丁测试覆盖指令保留、工具和图像历史、幂等性、字符串输入，以及拒绝丢弃
非文本特权消息，macOS 和 Linux 构建测试均通过。Taipan 上线后，真实 CLI 通过
正式入口完成随机标记读取，以及检查源码、修改函数、运行检查的完整循环；
`medium` 推理历史可回放，测试文件独立复验通过。写入测试保留原有 MCP 配置，
并使用 CLI 默认 daemon 路径；测试隔离关闭了 memories、hooks 和 multi_agent。

## 2026-10-08 · Qwen Responses 被两层进度参数注入阻断 {#qwen-responses-progress-injection}

Codex 使用 `/v1/responses`，NInfer 会拒绝这个接口的未知参数。Qwen 原先在
llama-swap 的全局 `filters.setParams` 中注入 `return_progress` 和
`timings_per_token`，导致 Responses 返回 400。

**误导线索：** 把注入限定到 Chat Completions 后，临时 llama-swap 直连真实后端
已经返回 200，但这没有覆盖外层 llama-swap-proxy。首次上线后，对外入口仍报
`unknown parameter: return_progress`；外层启动日志确认其默认自动注入仍开启。

最终由内层 llama-swap 的 `filters.byPath` 统一负责 Chat Completions 的进度和
timings 参数，并复用已有按路径过滤补丁；外层增加
`--disable-return-progress-injection`。带此标志的临时外层网关经过完整链路，
Responses 和 Chat Completions 均返回 `200 / OK`，后者仍含后端 timings。

## 2026-10-06 · Bonsai 转换环境缺少 CI 的 IFD 预热 {#ci-bonsai-ifd-warmup}

合并 Bonsai NInfer 的 `340d16e` 后，`flake-check` 持续失败，直到更新
Determinate Nix 的 `37c57ff` 仍报同一错误。失败位置是
`packages.x86_64-linux.bonsai-convert-env`：包通过
`import (fetchFromGitHub { ... })` 引入固定版本的旧 nixpkgs，求值需要先构建
源码下载任务（IFD），但 `nix flake check --no-build --all-systems` 不允许它，
干净 runner 因此报 `source.drv is not valid`。

**容易误判的线索：** 各主机的 dry-run 和 cachix 构建通过，只有全量检查失败；
Nix 更新后的红叉也是已有错误。现有预热步骤只覆盖 tank 的 cabal2nix，
没有覆盖新加入的包。修复是在 flake check 前增加 Bonsai 转换环境的
`nix build --dry-run`，让求值所需的源码先进入 store。

## 2026-10-06 · praxic 上 codelldb 启动即卡死,改用 Apple 的 lldb-dap {#codelldb-crashes-on-darwin}

接 nvim-dap 时,C 和 Rust 的会话在 dap-ui 里停在 `Launching: …` 不动,
dap-ui 打开了但永远不会停在断点上。praxic 是 Darwin 27,Java(java-debug,不经过
LLDB)同一套配置一次就通。

**先误判的方向**:DevToolsSecurity 当时确实是关的,以为卡在等 taskport 授权弹窗。
开启后 Apple 的 `/usr/bin/lldb --batch -o run` 能正常停在断点,但 codelldb 照旧卡住,
说明授权只是挡住了一层。

真正的原因有三层,逐层验证:

1. vscode-lldb 1.12.1 自带的 nixpkgs LLDB 21.1.8,直接跑 `lldb --batch -o "target create ./prog"`
   就崩溃(只打印 "PLEASE submit a bug report",没有调用栈)。codelldb 在进程内用的就是
   这份 liblldb。
2. 让 codelldb 改用 Apple 的 LLDB(`--liblldb …/LLDB.framework/Versions/A/LLDB`)启动即报
   `dlsym … _ZN4lldb7SBFrame23GetValueForVariablePathEPKc: symbol not found`:
   codelldb 1.12 需要的 SB API,Apple 的 lldb-2103 没有。
3. Apple 的 `xcrun lldb-dap` 可以调试,但 `console = "integratedTerminal"`(rustaceanvim 给
   lldb 的默认值)会让它的终端启动器报 "Timed out trying to get messages from the debug
   adapter" 后退出;C 程序加上同一选项也一样,所以不是 Rust 特有。

做法:macOS 上 C/C++ 和 rustaceanvim 都走 `/usr/bin/xcrun lldb-dap`,rustaceanvim 的配置模板
改成 `console = "internalConsole"`(程序输出进 REPL);Linux 保持 codelldb,那边没有在
本次实测。实测结果:C 停在断点、F10 单步、S-F5 结束;Rust 经 rustaceanvim 构建后停在
断点,`Vec` 等类型正常显示。

顺带踩到的两个坑:

- 写 `dap.nix` 时三个断点图标(U+F192、U+F059、U+F06A)在落盘时丢成了空串。图标文字为空时
  nvim-dap 不报错,但断点根本放不上 —— `dap.breakpoints.get()` 返回空表。
- praxic 的 rustup stable 工具链没装 rust-analyzer 组件,`rust-analyzer` 只是 rustup 的
  代理,一运行就报 "Unknown binary",Rust 的 LSP 在这台机器上一直没起来过。当天用
  `rustup component add rust-analyzer` 补上(机器本地状态,不在仓库里),之后用正常
  PATH 重跑 Rust 调试也通过。新的 Mac 上同样要先装这个组件。

## 2026-10-05 · Bonsai NInfer 网关进度接口验证 {#bonsai-prefill-display}

Bonsai 网关通过 `/prefill-ws` 提供预填充进度订阅，使用 WebSocket 的
`Authorization` 请求头认证。推理请求与进度订阅均经过
`seraph.inner.imdomestic.com:8080`；seraph 访问自身地址经由 `lo`。
服务端监听地址、访问白名单和 API key 规则保持原配置。

真实 Hikari 请求输入 62,450 token，收到 61 次 prefill 更新；后端记录预填充
42.105 秒，平均 1,483.18 token/秒。未认证的进度请求返回 HTTP 401，
`just check` 通过。

## 2026-10-05 · tank 上 Max 浏览器把 reddit 判成保留地址 {#tank-browser-poisoned-dns}

Max 的浏览器打开 `www.reddit.com` 和 `old.reddit.com` 都失败,报
`URL host resolves to a private, local, or reserved address`。这条来自 camoufox-mcp
的导航前检查:它用系统解析器查一遍目标域名,只要有一条结果落在私有或保留网段就拒绝。
tank 的解析结果是 `69.171.235.22`、`157.240.7.20`(Facebook)加 `2001::1`,典型的
UDP 投毒;同一时刻经 DoH 问 1.1.1.1 得到的是 fastly 的正确地址。

根因是 2026-09-07 那次修法只落在 h610 的主机配置上
(`my.dae.foreignDnsOverTcp`,见 #max-native-runtime-dns)。Max 2026-09-27 迁到 tank
后,DNS 由网关 r5s 提供,而 r5s 的 dae 仍让国外域名回落到国内 UDP DNS。r5s 现在也
打开 `foreignDnsOverTcp`,并把 ddns-go 依赖的 `api.cloudflare.com` 设为不经代理的
bootstrap 域名。

误导点:同一时刻 tank 上 `curl https://www.reddit.com` 返回 200,连的正是 `2001::1`
—— r5s 的 dae 按 SNI 嗅探转发,假地址照样能用,于是"网络是好的"。只有先解析、再按
IP 判断的程序(这个浏览器检查)才会暴露投毒。报错文本也像 SSRF 防护误判,而不是 DNS
问题。迁移只核对了 Max 自身的服务,没核对新主机的上游网关是否有同样的 DNS 设置。

16:52 在 r6s 构建、直接 `nix copy --no-check-sigs` 到 r5s 后激活,先挂了 5 分钟的
自动回滚定时器。dae 14 秒内重启完成;tank 刷新解析缓存后 reddit 解析到 fastly
`151.101.x.x`,google、github 为真实地址,百度等国内域名不变,`curl` 均为 200,
`*.inner.imdomestic.com` 仍走 tailscale0。确认后取消回滚。r5s 同时带上了此前未部署的
`nexttrace`。经悉尼中转复制这 25 MiB 二十分钟没传完,改由 r6s 直推才完成。

## 2026-10-05 · seraph 的 Bonsai NInfer 174080 上下文实测 {#seraph-bonsai-ninfer-174080}

RTX 5070 使用开放内核驱动 595.71.05，AMD Granite Ridge 核显的 PCI 地址为
`10:00.0`，NVIDIA 为 `01:00.0`。GNOME/Mutter 使用 AMD；重启后 GLX 和 Vulkan
默认设备均为 AMD，NVIDIA 空闲占用 1 MiB，未发现图形进程，可用显存为
11774 MiB。主机无需物理显示输出，保留现有连接方式。

引擎固定为 `CraneBW/ninfer-ternary-bonsai-ada` 的
`9c875f710c459768468d74632e796d782a7e98fc`。CUDA 13.1.2 镜像使用
`CMAKE_CUDA_ARCHITECTURES=120a`、`NINFER_SM120=1`、48 个 SM，保留 FFmpeg。
构建脚本将 TMPDIR 放在磁盘目录，并使用 6 个编译任务、24 GiB 内存限制。
参考 yutils 的 SM120a 补丁时，需要同时适配当前 CMake 宏分支。

转换使用 Nix 声明的 Python 3.11.15、NumPy 2.3.4、官方 CPU Torch 2.11.0。
模板 revision 为 `dc370fb6295a`，格式为 v2；通过上游 Go template-fetch 读取
转换需要的 419 个对象。主力输入为 revision `e25d197aa62ce0a2f685fc65d76a41b2416c5e66`
中的非 MTP GGUF；Hikari 输入为 `e7f6daf95ab820ef8de7d8f5e883d95d546ab02c`。
两个输入均为 851 个张量，几何、解码、字节往返检查全部通过。
完整 embedding 解码检查需要超过本机 30 GiB 物理内存，使用声明式 64 GiB
磁盘交换文件完成原始检查。转换输出各为 10533732876 字节，1192 个对象；
frontend、draft、MTP、vision、dflash 等 419 个借用对象均与模板逐个核对 SHA256。

| 产物 | SHA256 |
| --- | --- |
| bonsai-main-e25d197aa62ce0a2.ninfer | 244e513ab2809e70d6cb1446ef61e20082bcda51ae3ab3def7c2a7542e47b00f |
| bonsai-hikari-e7f6daf95ab820ef.ninfer | 3674e71fc9016550df976c7a33460e95bcfe8bbfafe80682bce36012e15f4794 |

两者均通过 Paris 补全、中文问答、开源程序反汇编分析请求和真实主机名称工具调用往返。
yutils 的 `ppl_sample.txt` 固定于 `63dad6dbae3575f609dd4284c601cbaa8abda709`，
主力 PPL 为 4.203984，Hikari 为 4.291636。

服务参数固定为 NVFP4 KV、174080 上下文与 KV 容量、MTP、并发 1、prefill chunk 1024。
K=3 时两个模型的权重均为 7641154560 字节，runtime 为 4017176832 字节，
其中 KV payload 为 3409256448 字节；runtime 已经包含 KV，计算总量时不可重复相加。
启动后 CUDA 可用量为 565248000 字节。`nvidia-smi` 峰值为 11238 MiB、
最小剩余 538 MiB；驱动保留显存使 `used + free` 小于显示的物理总量。

| 模型 | K=3 启动秒数 | 长输入 token | 三处信息找回 | 预填充约秒数 | 长输入后生成 tok/s |
| --- | ---: | ---: | --- | ---: | ---: |
| 主力 | 5.274 | 165000 | 全部正确 | 167.5 | 101.6 |
| Hikari | 5.212 | 165002 | 全部正确 | 167.8 | 97.2 |

长输入由固定引擎源代码组成，在开头、中间和结尾加入独立记录；输入、来源列表、
SHA256、逐次响应、100 ms 显存采样与引擎 JSONL 均保存在运行证据中。

同一个 TTL LRU cache 编码任务使用 temperature=1、top_p=0.95、top_k=20、
medium 推理、16384 输出上限，固定三个随机种子，比较 K=3 和 K=5。
本次全部 12 个响应自然结束。以下为三次生成速度的中位数：

| 模型 | K=3 tok/s | K=5 tok/s | 采用值 |
| --- | ---: | ---: | ---: |
| 主力 | 128.126 | 119.192 | 3 |
| Hikari | 126.332 | 123.895 | 3 |

相对旧方案提供的约 96 tok/s，主力和 Hikari 分别高约 33.5% 和 31.6%。
旧数据与本次任务的采样方法不同，这个比例用于参考。K=5 的启动峰值为
11244 MiB、剩余 532 MiB，也能够容纳固定上下文。

32k 困惑度使用引擎自带的真实代码语料 `eval/corpora/perplexity-1m/data/ninfer/00.txt`，
SHA256 为 `ffa159736c11bdafd29e2903bdfd3ae75294c9d26a03b37df071fcbecdc73312`。
共有 64899 个输入 token，评分 64898 个，context 32768、stride 16384。

| 模型 | NVFP4 PPL | BF16 PPL | NVFP4 相对偏差 |
| --- | ---: | ---: | ---: |
| 主力 | 1.746019 | 1.741951 | +0.234% |
| Hikari | 1.739240 | 1.736372 | +0.165% |

PPL 使用 teacher-forced 评分，服务固定使用 NVFP4 与 MTP。代码语料 PPL 与
短篇自然语言样本 PPL 直接比较没有意义。上述质量记录只覆盖这一份语料。

正式服务使用镜像 `localhost/ninfer:bonsai-9c875f71-sm120a-high`，镜像 ID 为
`ec1fff5213c2388a98b4e99719f0546797d699d6624090d847d3c3af5a64b5ac`，
OCI 归档 SHA256 为 `1f7cd72d8a31a42de88f6ac77dd4ee3096e3955e7d4b66b35e3616bd3e4cebaf`。
固定版本的 NInfer 原生推理等级为 low、medium、xhigh；补丁将 API 的 high
映射到 xhigh。llama-swap v224 的 setParams 原生行为是覆盖请求，因此补丁增加
setParamsIfAbsent 和按 HTTP 路径配置的 byPath。主力默认 high，允许单次覆盖；
Hikari 在 Chat、Responses 和 upstream 入口上固定 medium，并保持 thinking 开启。
Responses 参数需使用 `reasoning.effort`，token 计数接口也纳入模型路由。

正式服务的 13 组验证均通过。主力默认请求与显式 high 的 reasoning_tokens 为 130，
显式 low 为 116；服务日志分别确认 xhigh 和 low。Hikari 的关闭 thinking、
low effort 及 upstream 入口覆盖请求均被固定为 medium。
主力与 Hikari 之间三个包含生成结果的换载请求分别耗时 5.916、6.129、5.878 秒，
每次仅有一个模型处于加载状态。正式服务的两次 165k 输入仍全部找回三处记录；
预填充分别为 167.588、167.864 秒，显存峰值和剩余量保持 11238 / 538 MiB。

本机 llama-swap 监听 127.0.0.1:8080；独立网关监听 Tailscale 地址
100.64.0.44:8080，仅允许 aegis 的 100.64.0.25。SOPS 在运行时提供 API key。
网关补丁检查全部入口并向模型列表接口转发 Authorization。缺失及错误密钥均返回
401，tank 的 100.64.0.4 请求超时，nftables 对应规则记录了丢弃的数据包。
配置仅修改 Bonsai 实例，现有 taipan 服务保持原样。

合并提交 `340d16e` 接入 NInfer 并移除旧服务实现，`just check` 通过。
主力模型完成真实工具调用，三个问候函数测试通过且测试文件未被修改。
Hikari 完成中文分析请求，服务日志确认 medium 推理与 thinking 开启。

用户确认清理旧版后，移除旧 Bonsai 分支、专用工作目录、旧 GGUF，以及第 6 至 12
代系统记录，并刷新启动菜单。Nix 引用检查后回收 150 个失效 store 路径，约 1.3 GiB；
总可用空间增加 16702251008 字节。当前系统与显卡模块的校验保持一致，NInfer 的
转换输入、模板、模型和镜像保留。清理后两个模型的中文问答及真实工具调用往返
共 4 组检查通过。

## 2026-10-03 · 268V 首次直通在 QEMU 属性解析阶段失败 {#268v-vfio-qemu-property-type}

10 月 2 日 21:34 的远端自动测试成功重启至 VFIO 特化，`8086:64a0`
绑定到 `vfio-pci`，NixVirt 声明应用成功。但 Windows VM 未能启动，QEMU
报告 `Invalid parameter type for 'x-igd-legacy-mode', expected: string`。
21:36 已自动回到普通 NixOS，显示管理器恢复，核显重新由 `xe` 驱动。
Windows 根本没有启动，所以这次没有显卡驱动状态或内屏输出的验证结果。

误导点是 libvirt XML schema 接受 `qemu:override` 中的布尔值，普通 VM 的
固件启动测试也不包含 PCI 直通设备；这两项通过不能证明 QEMU 私有属性正确。
锁定的 QEMU 10.2.4 将 `x-igd-legacy-mode` 定义为 `OnOffAuto`，
而 `x-igd-opregion` 才是布尔值。前者已改为 `type="string" value="off"`，
并给 `windowsVMChecks` 增加从锁定 QEMU 的 `vfio-pci,help` 读取类型、
核对三份 XML 的检查。这项检查无需解绑 GPU，不能替代下一次实际直通测试。

原始日志在 b650 的 `/var/tmp/268v-vfio-probe-first-20261002/`。首次测试结果仅证明
启动时隔离核显和自动恢复流程有效，尚不能认定 Arc 140V 直通可用。

## 2026-10-02 · 高级独立入口初次启动与注册 {#gaoji-ingress-bootstrap}

高级入口迁入 tank 的 `gaoji-web` 容器。NixOS 容器默认启动时限为一分钟，
但初次 DNS-01 签证对两个域名分别等待 120 秒。容器在启动完成前被反复
重启，系统切换因此返回状态 4。只对这个容器用原生模块覆盖启动时限为
五分钟；后续 tank 切换返回成功。

初次启动也遇到临时公网 DNS 解析失败。Tailscale 的 bootstrap resolver
拿到控制服务器的旧公网地址，导致首次注册超时。确认普通 DNS 查询已
恢复后，只重启容器内 tailscaled，再用短期单次 key 注册；没有写死公网
地址，也没有重启宿主机或 h610 的网络。凭据通过 SSH 管道交给容器内临时
文件，退出时删除。随后取得正式证书，新节点为 `gaoji` / `100.64.0.42`。

容易误判的信号：容器重启完成后立即读取客户端，曾返回 `NoState`。
状态文件仍存在且修改时间未变化；等待后端初始化后，节点 ID 48 和地址
都恢复原值。不能因为初始化瞬间的状态就断言登录数据丢失。

h610 的 `/etc/systemd/system` 指向只读 Nix 闭包，普通 drop-in 无法写入。
首次上线只给 DNS 记录生成器使用 systemd 原生的 `system.control` 覆盖，
并建立闭包 GC root；未来 h610 的正常 Nix 激活会自动清理这两处过渡文件。
对外域名已改用高级节点的 MagicDNS，旧控制台别名跟随它的地址；h610 的
Headscale、tailscaled 和 nginx 服务身份均保持不变。

## 2026-10-02 · Tokyo REALITY target changed with CDN geolocation {#tokyo-reality-cdn}

After replacing the expired Shanghai VPS with Tokyo, both Xray entry ports
accepted TCP but REALITY clients failed with `received real certificate`.
The client UUIDs, short IDs and derived public key all matched the server,
and the loaded service credential matched the rendered SOPS template.

The misleading first signal was the large number of established bridge TCP
connections: these were repeated REALITY fallback connections, not evidence
that the reverse tunnels were usable. Rechecking credentials alone did not
identify the failure.

From Tokyo, `www.aliyun.com` resolved to the Japan origin (`47.245.36.2` or
`47.91.8.6` in the samples). `xray tls ping` measured TLS 1.2 and a 9369-byte
certificate chain. The previous domestic CDN path supported TLS 1.3 and a
2822-byte chain with SNI `www.aliyun.com`.

The Tokyo configuration now dials `www.aliyun.com.w.cdngslb.com:443`, the CDN
alias observed from the domestic resolver, while keeping the existing SNI,
keys and ports. Its observed Tokyo resolution `155.102.209.204` was tested
with the original SNI: TLS 1.3, 2822-byte certificate chain. This CDN alias
is an upstream dependency; retest it if REALITY fallback errors recur.

After activation, fresh local Xray clients returned `219.104.128.80` through
port 54322 (gizmo) and `27.122.122.170` through port 54324 (rpi4).
The host itself returned `43.130.229.141`; DAE is absent.

Installation: [tokyo](hosts/tokyo.md).

## 2026-10-02 · Swift 四并发、模型改名及单路测速 {#b650-swift15-concurrency-four}

后续试用将 Swift-1.5 abliterated 的公开 ID 改为 `qwen3.8-27b`，原 QUASAR
改为 `qwen3.8-27b-aligned`。网关、NInfer 的响应 ID 和 OpenCode 配置同步；
OpenCode 默认仍选 `ninfer/qwen3.8-27b`，现在对应 Swift。两份模型继续互斥加载。

Swift 保留 NVFP4 权重 / KV、MTP3、视觉和 262,144-token KV pool，
`max-concurrency` 从 1 增至 4。262K 是共享池容量，并不是四路各有 262K。
首次四并发文本测试通过，但三路长文字加一路三图时，8 个 host state 槽
限制了 admission，日志一度只有两路运行、两路等待。误导之处是把
`max-concurrency=4` 和纯文本吞吐通过当成所有混合负载都能四路同时运行。
将 host state 槽增到 24 后，同一混合测试确认三路 decode 和一路视觉 prefill
同时运行，期间实际占用达到 10 个 host state 槽。三路文字均输出 8,192 tokens；
三图 49,152 visual tokens 被接受、颜色识别正确，四图按预算返回 HTTP 400。

GPU runtime 从单并发 5.83 GiB 增至约 6.53 GiB，权重仍为 16.3 GiB。
最终配置实测显存占用约 23,670 MiB、余量约 304 MiB，主机可用内存约 14 GiB。
四并发文本排队测试使用每批 12 请求、每项两轮、每请求输出 2,048 tokens：
数数任务合计吞吐 843.2 token/s，代码 / 中文小说 / JSON 混合任务 467.7 token/s。
这是最初 8 host state 槽配置下的测量，不能当作每一路的速度；最终 24 槽配置
另行通过上述混合视觉并发测试。

单路测速保留最终四并发服务配置，但暂时关闭对外网关，通过 SSH 转发直连后端，
串行发送六个请求，收尾时恢复网关。每次使用唯一前缀，确认 cached tokens 为 0；
输入用重复 `neutral` 填充，分别约 7,930 和 63,630 tokens，输出任务为代码、
中文小说和 JSON，每项生成 2,048 tokens，temperature=1、thinking off。
下表使用 API 返回的 prompt / predicted timings，含 MTP3 加速。

| 输入长度 | Prefill token/s | Prefill 耗时 | 代码 decode | 中文小说 decode | JSON decode |
| --- | ---: | ---: | ---: | ---: | ---: |
| 约 8K | 13,805–13,914 | 0.57–0.58 s | 193.7 | 109.4 | 176.0 |
| 约 64K | 7,099–7,141 | 8.91–8.96 s | 172.9 | 102.8 | 172.5 |

Decode 单位均为 token/s。这是固定任务的单次实测，不是所有提示词的保证；
重复填充用于测长度开销，不是长文理解评测。MTP 接受率随内容变化，
例如 8K 的代码约 76.6%，中文小说约 28.7%，两者 decode 速度明显不同。
最终配置下，算术、Python、SQL、SSE、工具调用、视觉六项验收已通过。
约 259K 的补充回归在用户要求停止测试时取消，未作为此次通过项；
前一节的 259K 成功记录来自先前单并发配置。
原始报告、测试脚本和遥测归档在 b650 的
`/var/lib/qwen38/validation/20261002-swift-c4/`。

## 2026-10-02 · b650 试用 Swift-1.5 abliterated NVFP4 {#b650-swift15-abliterated}

新增对外模型 `qwen3.8-27b-abliterated`，保留 `qwen3.8-27b` QUASAR。
两者通过 llama-swap 默认互斥调度共用一张 24 GB RTX 5090 D v2，按请求切换，
不同时加载。新模型的 NInfer 后端只监听 `127.0.0.1:8101`，仍由 Tailnet
网关的 8000 端口提供服务。

来源为 [kaushikvira 的 Swift-1.5 ajgazin ablation 转换](https://huggingface.co/kaushikvira/Qwen3.8-27B-swift15-uncensored-ajgazin-nvfp4full-dflash2-NInfer-v3)，
固定 revision `d52441e7706846f325f0d2d419c93b632b3bdc1a`，v3 文件
`qwen3_8_27b_swift15abl_nvfp4full-dflash2.ninfer`，19,782,447,364 bytes，
SHA-256 `65f9d2ab1161e95d65ecdb20858b42ae937bb40c92d3dabf969fd47bfd03c0cb`。
下载使用 `scripts/fetch-qwen38-swift-abliterated.sh`，校验成功后才将 `.part`
重命名为带 revision 的最终文件；原 QUASAR 权重继续保留。

配置使用文本主干 NVFP4、NVFP4 KV、262,144-token context / KV pool、
单并发、视觉、MTP3 和 proposal head；单次默认输出预算 32,768。
复用已有 `qwen38-quasar-bace20dc-vision48k` 引擎镜像。
容易误判的是把发布者在 32 GB 5090 上的四并发 DFlash2 参数照搬过来，
或者把 18.42 GiB 文件大小当成 GPU 总占用：未选中的 DFlash2 组件不上传，
而 KV、workspace、视觉和并发状态需要额外显存。这里采用单并发 MTP3，
并通过实际长输入验证 262K 配置。

实测启动权重 16.3 GiB、runtime 5.83 GiB；`nvidia-smi` 占用
23,186 MiB、空闲约 788 MiB。七项验收全部通过，其中长输入实际为
259,244 tokens，三处随机代码及图片左右颜色均正确，总耗时 103.52 秒。

验收复用 `scripts/test-qwen38-quasar.py --model qwen3.8-27b-abliterated`，
覆盖算术、Python、SQL、SSE、工具调用、视觉及约 259.5K token 的检索加视觉。
报告保存到 b650 的
`/var/lib/qwen38/ninfer-logs/swift15-abliterated-acceptance.json`；
服务运行参数和内存分配记录在同目录的 `qwen38-abliterated.jsonl`。
这些是部署验收，不是证明能力超过 QUASAR 的综合评测。

## 2026-10-01 · flake-check 连红四天:IFD 预热还在 h610 {#ci-ifd-warmup-stale-host}

`flake-check` 的 `nix flake check` job 从 2026-09-27 的 `273926d`(Max 从 h610
搬到 tank)起每次都失败,到修好前连续四十多次。报错停在
`nixosConfigurations.tank`:

```
error: path '/nix/store/...-cabal2nix-max.drv' is not valid
```

这和 2026-08-12 第一次跑 CI 时的报错一模一样:Max 是 cabal2nix 打包的,求值要先
构建 `cabal2nix-max`(IFD),而 `--no-build` 不肯建。当时的解法是在 flake check
前 dry-run 一遍 h610,把 IFD 产物预热进 store。Max 搬走后 h610 的
`services.max.enable = false`,dry-run 照样成功,只是不再碰 `cabal2nix-max`。

对每台 NixOS host 用 `--option allow-import-from-derivation false` 求值
toplevel,只有 tank 报 IFD,h610 已经没有。修法是把预热目标改成 tank。

**什么让它拖了四天:** 预热那一步自己是绿的 —— dry-run 一个不再需要 IFD 的
host 当然成功,于是红叉只出现在后面的 flake check 上,看起来像那一步自己的问题。
同时 21 个逐台 dry-run job 全绿(它们允许 IFD),整条 workflow 看上去只有一个
"老毛病"在红,很容易被当成噪音。搬 Max 那个提交没有动 `ci.yml`,因为预热步骤
和 Max 所在的 host 之间没有任何东西把它们连起来。

## 2026-10-01 · Ghostty 关闭 shader 动画后 GPU 负载仍高 {#ghostty-shader-vsync}

M1 Pro、macOS 27.0.1、Ghostty `1.3.2-main-+91f66da24`，加载光标拖尾
shader，背景不透明度 0.85、模糊 20。GPU 驱动利用率 10 次一秒间隔采样
平均 55.6%；将 `custom-shader-animation` 改为 `false`、用户激活 Home
Manager 并确认重载后，平均仍为 55.3%。

最小化全部 Ghostty 窗口后，10 个采样为
`56,4,0,0,0,0,2,0,0,0`（包含切换过渡，整段平均 6.2%）；恢复原窗口后
平均回到 52.4%。恢复后 10.388 秒内，AGX 客户端的累计 GPU 时间计数增量为
WindowServer 4,668,201,375、Ghostty 1,131,226,292。窗口合成是主要消费者。
GPU 利用率不是瓦数；`powermetrics` 因缺少 sudo 认证未取得功耗。

误导点是直接相信选项文档的“false 时仅在终端更新时渲染”，且把 GLSL
动画结束后的提前返回等同于停止 GPU 渲染。匹配版本的
[`Thread.zig`](https://github.com/ghostty-org/ghostty/blob/91f66da24/src/renderer/Thread.zig)
只用该选项控制 `syncDrawTimer`；macOS DisplayLink 仍通过 `draw_now`
触发绘制。[`generic.zig`](https://github.com/ghostty-org/ghostty/blob/91f66da24/src/renderer/generic.zig)
的 `hasAnimations()` 直接返回 `has_custom_shaders`，`needs_redraw` 又包含
该值，因此聚焦、开启 vsync 且加载 shader 时仍会重绘。这解释了本机设置
修改无效的现象；不能把它推广为所有 Ghostty 版本或 Linux 后端的行为。

最终在 Hank 的 home 中仅停用 Darwin 上的光标 shader，Linux 保留原来的
动画设置。`just hm-dry m1elite hank`、`just hm m1elite hank`、
`ghostty +validate-config` 通过；生成的 Ghostty 配置只删除两条 shader
设置，透明度和模糊保持原值。用户重载后，两轮各 10 个一秒间隔采样的整段
GPU 平均值分别为 17.7%、16.4%（都保留过渡/尖峰，没有挑掉高值）。第二轮
采样为 `16,13,14,14,13,14,11,42,20,7`；10.332 秒内 WindowServer 的
GPU 时间计数增量为 797,469,000，Ghostty 为 449,245,750。相较恢复窗口时
52.4% 的整段平均，第二轮降低约 69%。这是用户保持窗口和 btop 画面的交互
对照，并非固定输入的严格基准；btop 期间重新启动，仍有动态刷新和桌面噪声。
没有测量省下多少瓦，也没有单独量化模糊的成本。

## 2026-10-01 · 默认浏览器入口与 BROWSER 指向不同的 Zen {#zen-flatpak-browser-environment}

Zen 迁到 Flatpak 后，HTTP/HTTPS/HTML 的 MIME 默认项已指向 Flatpak，但 GNOME、
Vicinae、portal 和终端继承的 `BROWSER` 仍是旧 Nix 版的绝对路径。
`nixos-help` 优先调用 `BROWSER`，因此会启动旧版并使用另外生成的
`~/.config/zen/1te0q6wc.Default Profile`；正在使用的 Flatpak 则打开迁移后的
`~/.var/app/app.zen_browser.zen/.zen/default`。

误导点是 `xdg-mime query default` 完全正确，且 Home Manager 的 session-vars
脚本已更新，但运行会话仍保留旧变量。为 Flatpak 启动器同时声明
`home.sessionVariables.BROWSER` 与 `systemd.user.sessionVariables.BROWSER`，
并开启本地文件转发以支持 NixOS Manual。激活后须刷新会话环境并重启调用浏览器
的旧进程；不修改或删除任何 profile。

## 2026-10-01 · GNOME 滚动配置覆盖 PATH，应用网格消失 {#gnome-shell-dropin-path}

268v 用 `org.gnome.Shell@.service` 的 drop-in 加载 wayland-scroll-factor，
将双指滚动缩放为 0.5。NixOS 的 `systemd.user.services` 同时隐式生成了
只含 coreutils 等服务工具的 `PATH`，覆盖登录会话的程序路径。
GNOME 的 GIO 无法解析 desktop 文件里的 `Exec`，因此隐藏了大部分应用。

最初容易误判为 Flatpak 导出目录或应用网格设置丢失；实际 desktop 文件和
`XDG_DATA_DIRS` 都完整。用运行中 Shell 的环境调用 GIO，只得到 5 个可见应用；
仅将 `PATH` 换成用户 systemd manager 的正常值，就得到 43 个，Zen 和计算器
的 desktop 入口也从加载失败变为成功。先前只验证了 Nix 求值及预加载库能启动，
没有检查 Shell 环境下的应用枚举，漏掉了这个副作用。

修复是在原生模块里设置 `environment.PATH = lib.mkForce null`，让 drop-in
不再生成 `PATH`，继承会话环境。保留滚动系数与 `restartIfChanged = false`；
部署后需正常注销、重新登录，已运行的 Shell 不会自动更换环境。

## 2026-09-29 · 268v 内屏 EDID 与光标闪烁 {#268v-display-edid}

268v 首次原生启动后 GNOME 只有 1024×768，移动鼠标闪屏。只读提取的原生系统 journal 显示 `EDID has corrupt header`，错误数据恰是屏幕 DisplayID 扩展块；Mutter 同时记录 `Cursor update failed: drmModeAtomicCommit: Invalid argument`。xe、DMC、GuC、HuC 和 GSC 固件已加载，GNOME 使用 xe 的 GBM 渲染器，独立 Home Manager 激活也已完成。

最初怀疑安装环境的 nomodeset 遗留，但正式系统的 kernel command line 没有该参数；安装器日志不能替代原生系统日志。Windows 当前活动内屏为 LEN8AC3（LEN140WQ+）。从本机 Windows EDID 缓存读取 384 字节的三块数据，所有块校验和为零，DisplayID 提供 2880×1800 的 60/120 Hz 时序。厂商原始 EDID 有 edid-decode 一致性警告和错误（包括旧式基础时序占位符、缺少部分 CTA/DisplayID 元数据），保留原始数据，不自行编造时序。

`nixos/hosts/268v/display.nix` 通过原生 hardware.display 选项对 eDP-1 提供该 EDID，并显式加入 initrd。Mutter 临时禁用硬件光标以绕过已观察到的 cursor-plane 提交失败，GPU 加速保持启用。此修复仅适用于本机 LEN8AC3 内屏；更换屏幕应重新读取 EDID。构建完成，实机修复效果仍待下一次启动验证。

## 2026-09-27 · tank 高级草稿补发的限定部署 {#tank-gaoji-draft-delivery}

用户仅批准更新高级程序，不重启 QQ、数据库或其他主机。Bot 修复版本为
`071932d`，本仓库 `4cfbbb3` 已固定该输入。完整 tank 配置已构建，但没有 switch。

部署前发现运行系统 `57rab0b8vf8grd0w1lls2cwd394v25wa` 与仓库原版本
`fc04ae5` 的求值产物 `9i7qvpd7i0i9250arjjxc2r212460zap` 不同。
差异涉及独立的 `postgresql.service` / setup、pgvector、accounts-daemon、
dbus 和 polkit。dry-activate 明确会重启这些额外服务，因此中止整机切换，
没有为了机器人修复覆盖现存的数据库配置。只比较提交 SHA 不足以发现这种漂移。

临时使用 `/run/systemd/system/gaoji.service.d/90-task177-package.conf`
替换高级的 ExecStart、ExecStartPre 和 WorkingDirectory，加载已构建的
`/nix/store/anjaadvriw7d9l268f50ra0828vijral-gaojibot-0.20.0`，仅重启
`gaoji.service`。GC root 是 `/nix/var/nix/gcroots/gaoji-task177-package`。
QQ、主库及另一套 PostgreSQL 的 PID/启动时间均保持不变。

这是**运行期部署，不是完整系统切换**：普通高级服务重启继续使用补丁，
整机重启会清除 `/run` 覆盖并回到当前系统 generation 的旧程序。
后续必须先确认、同步上述数据库配置漂移，经授权再切换完整系统。
成功切换到含修复版本的 generation 后，删除上述 drop-in 和临时 GC root，
daemon-reload 并核实有效 ExecStart；不要让运行期覆盖遮挡后续升级。

**已完成（2026-09-27 14:23 HKT）。** 上文的"漂移"来自同日 Max 从 h610 迁到 tank
的暂存部署（先给系统 PostgreSQL 加 pgvector），已随 `273926d` 入库。tank 随后按
`b397084` 整机切换，`gaoji.service` 重启一次；新 generation 的 gaoji 与 drop-in 用
同一个 `anjaadvriw7d9l268f50ra0828vijral-gaojibot-0.20.0`。删除 drop-in、
daemon-reload 后，ExecStart、ExecStartPre 和 WorkingDirectory 不变，随后删除
临时 GC root；drop-in 备份在 `/root/gaoji-dropin-backup/`。

## 2026-09-25 · b650 从三并发提高到四并发 {#b650-quasar-concurrency-four}

用户要求尝试 C4 并与当前 C3 比较。仅将 `--max-concurrency` 从 3 改为 4，
保持 QUASAR NVFP4 QAT 权重、MTP3、262144 共享 KV/context、48K 视觉总预算、
16K 单媒体预算与 Host-KV 配置不变。客户端名称仍为 `qwen3.8-27b`。

测试脚本 `scripts/bench-qwen38-concurrency.py`：暂时停止 llama-swap 及对外
网关，重启后端清空缓存，经相同 SSH 隧道直连 8100；先 warmup，再分别跑
数数与混合生成（Python 代码、中文小说、JSON 书目）。每类两轮，每轮同时
提交 12 个请求，由 C3/C4 调度，输出上限均为 2048 tokens，关闭 thinking。
每个请求用不同前缀避免缓存，两配置的 48 个 payload SHA256 一一相同；
实际缓存命中全部为零。数数 temperature=0，混合=1，seed 同步。

| 负载 | C3 整批平均 tok/s | C4 整批平均 tok/s | 增幅 |
|---|---:|---:|---:|
| 数数 | 658.49 | 847.78 | 28.75% |
| 混合生成 | 403.77 | 502.69 | 24.50% |

整批平均是两轮实际 completion tokens 之和除以两轮 makespan 之和，包含
排队、prefill 和尾部收尾，不取服务瞬时峰值。C3/C4 数数每轮均输出 24576
个 tokens，耗时分别 37.31/37.33 s 与 28.97/29.00 s。混合生成 C3 两轮为
411.90/396.30 tok/s，C4 为 467.62/543.46 tok/s；有明显轮间波动。
C3 混合第一轮一条请求提前 EOS，因此该轮实际 23467 tokens，其余三轮
均为 24576，不能拿固定上限冒充实际输出。含排队的请求耗时中位数：
数数 23.33→19.36 s，混合 34.99→32.81 s。

日志按实例与每轮时间边界核对，C3 为 `serve-1-1790317330219479`，C4 为
`serve-1-1790317593223495`；实际 `running`/`decode_ready` 达到 3/4。
数数 MTP 接受率 99.86%→99.88%，混合 51.40%→51.62%。活跃请求自身
decode 耗时中位数数数 9.12→9.38 s、混合 11.81→12.16 s：吞吐和排队
改善并不意味着每路解码更快。

误导点是把数数接近 100% 的接受率推广到日常请求，或把逐路速率/瞬时峰值
相加。混合生成也是短 prompt 合成负载，不是 Max 长上下文日志回放；两轮
不足以给出各种真实业务的固定增幅，报告应保留范围及实际输出量。

C3/C4 启动空闲显存 500.625→340.625 MiB，增加一路约用 160 MiB；GPU
采样 C3 最低空闲 501 MiB，C4（含并发多图验收）最低 339 MiB。四路仍共享
262144 KV，不能解读为每路都有独立 262K 容量。

三路各 8192 输出上限的文字生成同时进行时，满 48K 的三图请求通过，实际
prompt 49186 tokens，正确输出 Red/Green/Blue；四图 65536 视觉 tokens
按预期 HTTP 400 `media_budget_exceeded`。该期间日志记录 `running=4`、
`decode_ready=3`、`prefilling=1`。无服务自动重启，无内核 OOM/GPU Xid。
网关恢复后六项文字/SSE/工具/图片回归全部通过，保留 C4；系统闭包构建、
激活及运行 store path 比对通过。原始 JSON、GPU 采样与分实例日志存于 b650
`/var/lib/qwen38/validation/20260925-c3-c4/`。

## 2026-09-25 · b650 多模态请求总预算升至 48K {#b650-vision-total-48k}

用户要求先增加一条请求能容纳的图片/视频总量。保持单个媒体项目 16384
视觉 tokens、三并发、262144 context/KV、NVFP4 和 MTP3；仅将 NInfer
`kMaximumPromptVisionTokens` 从 32768 改为 49152，raw-patch 总量随之增长。
一个 `video_url` 的全部采样帧仍算一个媒体项目，因此本次不会提高单个视频
的 16K 上限。视觉工作区仍按单项上限分配，不按请求的图片张数同时扩张。

补丁保存在 `scripts/patches/qwen38-ninfer-vision48k.patch`，由
`scripts/build-qwen38-quasar.sh` 应用到原有 `bace20dc` revision。镜像改用
`localhost/ninfer:qwen38-quasar-bace20dc-vision48k`，archive 同样加 `vision48k`
后缀；旧镜像和 archive 保留供回退。没有改量化权重或客户端模型名称。

误导点是把「单项预算」简称为「单图预算」，容易让人以为视频抽出的每帧都
能各用 16K；另一个误区是把更多图片和更大单图视为相同的 GPU 工作区增长。
首次选择 `/v1/responses/input_tokens` 做验收时，网关没有转发该路由；改用
实际生产的 `/v1/chat/completions`，不能把后端支持等同于网关已暴露。

升级前基线：两张 4096×4096 PNG 共 32768 视觉 tokens，HTTP 200，实际
prompt 32787 tokens；三张共 49152 视觉 tokens 被 HTTP 400
`media_budget_exceeded` 拒绝。验收脚本 `scripts/test-qwen38-vision-budget.py`
对预算内生成、超预算拒绝和多图颜色顺序分别断言。

新实例 `serve-1-1790316836894787` 于 14:14 HKT 就绪：启动日志确认总预算
49152、单项 16384、C3、262144 context。视觉 encode workspace 仍为
866648065 bytes，启动可用显存仍为 524943360 bytes（500.6 MiB）。
三张满尺寸图片 HTTP 200，颜色顺序回答 `Red / Green / Blue` 正确；实际
prompt 49186 tokens、prefill 16.80 s、端到端 17.06 s（合成大图容量验收，
不是自然图片准确率或通用速度）。四张共 65536 视觉 tokens 返回预期的
HTTP 400 `media_budget_exceeded`。

六项文字/SSE/工具/图片回归通过；四秒红蓝视频仍按先红后蓝识别。60 秒、
300 个 GPU 采样中，最低空闲显存 499 MiB、最高占用 23478 MiB；服务无
自动重启，无失败 systemd 单元，内核日志无 OOM/Xid。17 台 NixOS 主机求值
通过，b650 系统闭包构建并激活成功。结果存于 b650
`/var/lib/qwen38/validation/20260925-vision48k/`。

构建脚本按用户要求改为默认使用全部 CPU 线程，仍可通过
`NINFER_BUILD_JOBS` 覆盖。收到指令时本轮 Ninja 已到 406/433；它不能热改
并行度，因此本轮保留两路进程收尾，没有为改并行度重做已完成的编译。
典型的是根因调查过程、当时的实测数据、试过但走不通的路。代码里只留一行指针。

按时间倒序。每条给一个锚点,代码里用 `docs/incidents.md#<锚点>` 引用。

---

## 2026-09-25 · marble 的 Nix 内核误用了 GCC 头文件 {#marble-nix-kernel-headers}

epoll_pwait2 的 Clang 21 构建虽然通过 QEMU 双 ABI 的 66 项测试，但真机
刷入后回到 fastboot。去掉 KernelSU、保留原包 ramdisk 的对照同样失败，
已分别刷回原包 boot_a 恢复；没有动 userdata 或其他分区。拿不到失败启动的
内核 panic 日志，不能仅凭回到 fastboot 就认定是 CFI、AVB 或 epoll 补丁。

从当前 ROM 的 vendor_boot 提取 356 个驱动，对照 Module.symvers，发现
140 个不同的导入符号 CRC 不匹配，主要是 DRM 符号和 vsnprintf/vscnprintf。
先检查的 qcom-scm 的 84 个导入全部匹配，不能把单个模块结果推广至全部。
不在 vmlinux 中的符号可能由其他 vendor 模块提供，不算缺失符号证据。

从 h610 取回旧可用构建的 Android Clang 12.0.5 r416183b，在 b650 用相同
源码和补丁编译：QEMU 同样通过 66 项，但 140 个 CRC 差异与 Clang 21 完全
相同。这排除了“只要把 Clang 降级就能消除这些 CRC 差异”的猜测。
构建对照时要显式使用旧版 ld.lld，避免 Nix compiler wrapper 的 bintools
传播使 LLVM 12 bitcode 被新版链接器处理；这属于对照环境问题，不是真机证据。

进一步只编译 lib/vsprintf.c，保存 .cmd、预处理输出和 .symtypes，发现旧
Makefile 使用 `$(CC) -print-file-name=include`，在 Nix 构建环境得到宿主
GCC 15 的 include 目录。于是虽然 CC 是 Clang，stdarg.h 却来自 GCC，
`va_list` 展开为 `typedef __gnuc_va_list va_list`，而 vendor 使用 Clang 的
`typedef __builtin_va_list va_list`。genksyms 把 typedef 链计入校验值；
这不是已经证明的运行时结构布局变化，却足以令模块加载器拒绝对应驱动。
DRM 结构经 drm_printer/va_format 间接引用 va_list，因此一起受影响。

修复在 postPatch 将头文件查询改成 Clang 的 `-print-resource-dir` 加
`/include`，继续使用 nixpkgs Clang 21 和 ThinLTO，不以禁用 modversions 或
强制加载驱动绕过检查。额外断言 vendor 所需的 vsnprintf `0x00148653`、
vscnprintf `0xaa0c318b`，防止同类问题再次混入成功构建。

正式修复产物是
`/nix/store/f13wv9bzb6nscdygqk6a238d1qkrj6g6-templar-droidspaces-kernel-5.10.252-unstable-2026-03-08`，
Image SHA256 `46f474d200ce6a9a3a202d127ec9166cd38f5f2de7aaeb3d01dfdfffd2f32a92`。
356 个 vendor 模块的 16,397 个 vmlinux 导入全部匹配，差异从 140 个符号
降为零；QEMU 再次通过 66 项。沿用旧可用 KernelSU ramdisk 打包，验证 AVB
hash 和重解包后的 Image/ramdisk，刷 boot_a 后真机成功启动到 Clang/LLD
21.1.8 的 5.10.252-dirty，KernelSU root 可用，boot_completed=1。
真机 native/compat 各 33 项也全部通过，未发现模块版本拒载或 CFI failure。
这次只改头文件选择就从启动失败变为成功，是该构建问题的真机对照证据。

容器 nixos 自动启动、hostname marble，systemd running、零失败单元；
在容器内 `unshare --user --map-root-user --pid --fork true` 返回 0。
Android system_server/SystemUI PID 在观察期间不变，crash buffer 为空；
用户解锁交互验收仍待确认，不将启动成功等同于长期稳定性或性能验收。
另查明 `ssh marble` 超时是容器 tailscaled 为 NeedsLogin、没有 Tailscale IP；
sshd.socket 已 active 且端口 22 正在监听，未修改登录状态或网络配置。

## 2026-09-25 · marble 回移 epoll_pwait2，b650 构建与双 ABI 测试 {#marble-epoll-pwait2}

HyperOS 从 4.0.0.26 升至 4.0.0.31 后，旧 Templar 5.10.252 在解锁后反复
出现 SystemUI/system_server 的 `RenderThread Looper POLL_ERROR!`。
实际 ROM 库的反汇编显示有限超时路径调用 `epoll_pwait2`；独立 syscall 441
探针在自编译内核返回 ENOSYS，在包内 5.10.237 内核成功。换包内内核后解锁
正常，但其 USER_NS/PID_NS 未开启。没有抓到崩溃线程自身的 syscall errno，
不要把独立探针误写为崩溃现场 strace。

误导点是仅凭补丁版本号认为 5.10.252 比 5.10.237 功能更全，以及最初只验证
锁屏/SSH/容器就误判系统稳定；厂商回移接口并不随基础版本号排序。

`pkgs/templar-droidspaces-kernel/epoll-pwait2.patch` 基于 Linux 上游
`7cdf7c20e971`、`58169a52ebc9`、`b0a0c2615f6f`、`450f68e2425e`，
保留 Templar 已有 epoll 锁/唤醒修复，补齐 ARM64 native 和 AArch32 compat，
保持纳秒精度及信号掩码语义。已有 syscall 上限 449 不回退到上游旧值 442。
容器/Gunyah 配置和 ThinLTO 保持不变。

用户指定 b650 构建，不使用本机 Determinate builder。新增 x86_64-linux
包入口，LLVM 显式设置 ARM64 target，构建产物额外保留 System.map 和
Module.symvers，并检查两个 epoll_pwait2 入口符号。执行命令（在 b650）：

```sh
nix build .#packages.x86_64-linux.templar-droidspaces-kernel \
  --max-jobs 1 --cores 12 --builders '' -L
```

测试定义在包内 `tests.nix`，用 nixpkgs 的静态链接交叉工具链生成 ARM64 与
ARM32 测试程序；`run-epoll-tests.sh` 用 QEMU TCG 启动实际 Image，不是用
宿主内核或 qemu-user 代替。独立稳定版 nixpkgs 构建（Clang 21.1.8）已通过
66 项检查：两个 ABI 各 33 项，覆盖超时/非法参数/信号中断及恢复/旧接口回归。
正式 flake 包入口使用主机自己的 pkgs，也已在 b650 编译并再次通过全部 66 项
检查（编译阶段 2 分 47 秒）。最终输出
`/nix/store/kvqp290ljsxfwc2bak3aqq8mqhhh05vq-templar-droidspaces-kernel-5.10.252-unstable-2026-03-08`，
Image SHA256 为 `abd6dab604c115f5c80f4037d22fe14f13e158a9af1f760ae4d50496851f95f4`。
两个 flake 架构入口均通过求值；本轮只编译 x86_64 主机生成的 ARM64 目标。
当时手机尚未刷入；后续真机启动失败及排查见上方
[Nix 内核头文件事故](#marble-nix-kernel-headers)。QEMU 通过不等于高通 vendor 模块、HyperOS 图形、KernelSU
或功耗已经验收。构建有非致命的 Nix compiler-wrapper 跨 target 提示及模块
patchelf 提示，未把这些警告当作运行时问题，也未为消除它们扩大补丁范围。

## 2026-09-24 · QUASAR QAT NVFP4 成为唯一模型，保留视觉和 262K {#b650-quasar-nvfp4-262k}

先替换 `qwen3.8-27b-fast` 做对照；功能和容量验收后，按用户要求移除旧 long
服务及 fast 别名，最终对外只保留 `qwen3.8-27b`。先验收单并发，再按用户要求
升至三并发。NVFP4 权重、NVFP4 KV、MTP3、视觉同时启用，context/KV 为
262144；输入、图像 tokens 和输出共享这个窗口，并不是 262K 输入再加 262K 输出。

采用 [cometkim 的 NInfer 转换](https://huggingface.co/cometkim/Qwen3.8-27B-nvfp4qat-NInfer)，
上游是 [QUASAR QAT](https://huggingface.co/QUASAR-QAT/Qwen3.8-27B-QUASAR-NVFP4)。
模型固定到 `a45b9f5c0b374e0f31c20559ab8d25c92d627a8c`，文件
`qwen3_8_27b_nvfp4qat.ninfer` 共 18,638,510,576 bytes，SHA-256
`8b86901a8cd2a297a3d737e470c793b67e5ce65b49131c48c2f2f0b346fd943c`。
下载及校验用 `scripts/fetch-qwen38-quasar.sh`，落盘名携带 revision，旧权重保留。

新文件用 NInfer v3 格式，使用上游引擎
`bace20dc70249eed6402b66d4852c6c3f9612905`。构建脚本
`scripts/build-qwen38-quasar.sh NEW_BUILD_DIRECTORY [NEW_IMAGE_ARCHIVE]`
默认两路编译、8 GiB 内存上限；在提供 NVIDIA CDI 的 Linux 主机上执行。
镜像 `localhost/ninfer:qwen38-quasar-bace20dc`，归档
`/var/lib/qwen38/ninfer-quasar-bace20dc.tar`，缺失镜像时由独立 import unit 导入。
对照阶段 long 使用旧镜像，最终停用其服务；旧镜像及权重文件保留供回退。
旧引擎的 catalog 修复不能等同于新引擎的验收。

误导过排查的两点：其一，旧 Unsloth 混合 FP8/NVFP4 文件的约 20 GiB
权重预算不适用于 QUASAR，必须看实际加载的组件和 runtime/KV 总驻留。
其二，容器里 `ninfer-serve --help` 也动态依赖 `libcuda.so.1`，不挂 NVIDIA
CDI 会报缺库，不能据此判断编译失败。新上游没有旧补丁的
`--vision-max-tokens`，使用原生视觉容量，并在真实请求中验证。

在 b650 RTX 5090 D v2（24,455 MiB）单并发实测启动成功：权重 17,542,223,360
bytes（16.34 GiB），runtime 6,262,258,945 bytes（5.83 GiB，其中 KV payload
4.78 GiB），CUDA 启动后可用 860,487,680 bytes（820.6 MiB）。
`nvidia-smi` 驻留 23,158 MiB，约 819 MiB 可用；不能把文件大小当成 GPU 总占用。
日志确认 vision=true、MTP draft window=3、NVFP4 KV、262144 context/KV，
原生视觉上限为单图 16384、整条请求 32768 tokens。

验收命令：

```sh
python3 scripts/test-qwen38-quasar.py \
  --url http://b650.inner.imdomestic.com:8000 \
  --model qwen3.8-27b --output REPORT.json
```

七项全部通过：算术、中文 Python 列表别名、SQL NULL、SSE、工具调用、红蓝
图片，以及约 259K 输入中的三处随机秘密检索并同时识别图片。另行验证了工具
返回后的继续对话，以及 4096×4096 图片（16384 视觉 tokens，16423 prompt
tokens，端到端 5.19 s）。经网关切回原 long，再切回 fast 都成功，两个 GPU
容器互斥，服务无自动重启。

| 单请求对照 | 原 long（C3 配置） | 新 fast（C1 配置） |
|---|---:|---:|
| 数数输出 tokens | 1891 | 1891 |
| Decode，不含冷启动 | 225.72 tok/s | 239.67 tok/s |
| MTP 接受 / 草拟 tokens | 1419 / 1419 | 1418 / 1419 |
| 长输入＋图片 prompt tokens | 259238 | 259240 |
| 长请求 prefill | 160.03 s | 102.57 s |
| 长请求答案 | 三处秘密、图片均正确 | 三处秘密、图片均正确 |

短输入补测（独立随机前缀，无缓存命中，均输出 `OK`）：

| 实际 prompt tokens | Prefill | Prefill 耗时 |
|---:|---:|---:|
| 2043 | 11552 tok/s | 0.177 s |
| 8188 | 13842 tok/s | 0.592 s |
| 32768 | 10084 tok/s | 3.250 s |

提升为唯一模型前，在暂停网关、全新后端上运行
`scripts/test-qwen38-kv-cache.py`，17 个请求的回归通过。7 个 45096-token
会话重放均命中 45091 tokens；Main-KV 换出 1,824,915,456 bytes、换入
990,904,320 bytes，Host-KV 峰值 1,936,392,192 bytes。第九个 owner 只淘汰
一个旧 owner，maximal fallback 为 0，最近重用的会话仍能恢复。

三并发实测启动后剩余 524,943,360 bytes（500.6 MiB），`nvidia-smi` 驻留
23476 MiB、可用 501 MiB。三个随机前缀的数数请求同时发送，总输出 4875 tokens，
端到端 8.49 s，总吞吐 574.19 tok/s；各路 API decode 约 223–225 tok/s。
日志确认 running=3、decode-ready=3，包含平均 batch=2.80 的五秒采样窗口。
同一 C3 配置只发一路时 decode 为 239.06 tok/s。数数的 MTP 接受率接近 100%，
不能据此推断复杂代码/推理也有同样速度；同期实际带图和 30 个工具定义的
23695-token 请求，prefill 约 10.7K tok/s、decode 138 tok/s、MTP 接受率 47.6%。
三路共享 262144-token Device-KV 池，不是每路各有一个完整的 262K 池。
升为 C3 后重跑七项验收全部通过；259238-token 文本＋图片的 prefill 为
102.71 s（2524 tok/s）、decode 172.53 tok/s。该请求排队约 10.3 s，运行时
另一个请求因共享 KV 池不足排队，完成后继续处理。实测显存可用最低约
499 MiB，服务无自动重启，未发现 CUDA OOM 或 GPU Xid。

这些合成测试验证功能和容量，不是通用模型质量或真实文档速度评测，也没有
证明 QUASAR 的精度优于旧量化。报告存于 b650
`/var/lib/qwen38/validation/20260924-quasar/`。网关和 OpenCode 仅保留
`qwen3.8-27b`，context 为 262144，OpenCode output 同为 262144。

## 2026-09-24 · opencode 每次启动都报 skill 发现警告 {#opencode-skillful-startup-warning}

`opencode` 一启动就打印

```
[OpencodeSkillful][warn] ... No valid base paths found for skill discovery: [
  "~/.config/opencode/skills", "~/.opencode/skills", "<project>/.opencode/skills"
]
```

根因:`opencode-skillful` 插件在启动时扫描上面三类 skills 目录,本机上三个
都不存在,于是每次(每个项目)都打一条 warn,skill 工具也跟着加载不出任何
skill。日志文件(`~/.local/share/opencode/log/opencode.log`)里只有一条
9-11/9-14 的 fff 警告,查不到它——这条 warn 走的是插件自己的 console 输出,
`opencode serve` 模式下甚至完全静默,只有单进程模式(`opencode run`)和 TUI
启动瞬间才落到终端上。所以最初的排查方向(翻日志、怀疑 model-stats 的
websocket、notificator 的 jsonc)全都不对,用 `script -qec "opencode"` 抓
PTY 输出才复现出来。

修复:在 `home/modules/opencode/default.nix` 加一个 activation,每次激活后
`install -d` 出 `~/.config/opencode/skills` 空目录;目录存在即消除警告,
skill 内容以后用 `home.file."opencode/skills/..."` 放进该目录。

## 2026-09-22 · X 控制面走日本、媒体走澳洲仍会重触年龄确认 {#rpi4-x-split-age-loop}

为绕开 X 在澳洲反复出现的年龄验证循环，第一版只把 `x.com`、`twitter.com`、
`twitteroauth.com` 送进日本 `im` 组，媒体 CDN 保持澳洲直连。首屏看似恢复，但
继续滚动几次后立刻再次要求确认年龄。

失败发生时，dae 日志里的 `api.twitter.com`、`api-stream.twitter.com`、
`probe.twitter.com` 全部是 `outbound=im`，分别由 `imdomestic-sh-v2` 或
`imdomestic-h610-v2` 承载；不是漏掉了一条控制 API。服务保持 active，0 次重启，
普通出口仍由 Cloudflare 识别为 AU/SYD。

最初误导人的证据是首屏正常，以及 `x.com` 的响应落在 NRT；这只能证明页面/API
连接走了日本，不能证明 X 没有把同一会话的媒体/CDN 澳洲连接作为地区信号。为了
隔离这个变量，改为整个 `geosite:twitter` 走日本。若全量 X 仍复现，剩余根因就
是账户或设备侧状态，继续增加域名规则没有意义。

## 2026-09-20 · QQ 进程在线不等于账号在线 {#gaoji-qq-account-health}

高级进程和 NapCat 容器均为 active，未发生 OOM 或进程重启，但 OneBot 的
`get_status` 同时返回 `online=false, good=true`，WebUI 报告登录身份失效。
告警模块只检查适配器连接，仍每约 30 秒发送一次，收到 1006514 网络异常。
这些错误不能反推主机断网，更不能把 `good=true` 当成 QQ 已登录。

修复在发送告警前验证真实账号状态，失败后指数退避，上限 5 分钟；保留待处理
告警和历史采集，不把离线跳过标成已发送。独立 timer 检查账号并输出带检查时间
的 Prometheus 指标，控制台通过活动告警显示账号离线、需扫码或检查过期。
连续三次传输故障才尝试恢复，15 分钟冷却、每天最多三次，预算跨服务重启保留；
登录失效、管理端认证失败和人工停止都不触发自动重启。

NapCat 使用官方 v4.18.28 固定 amd64 镜像，保持原 QQ/配置目录。此升级不代表
腾讯登录凭证失效已获根治：上游没有提供永久在线保证，撤销的凭证仍需用户扫码。
先前容易误判的证据是 WebSocket 重连和 systemd active，它们只证明程序间连接。

## 2026-09-15 · fleet 切换与 SSH 验收 {#max-ssh-fleet-activation}

只在 h610 部署专用客户端后，其他目标尚无 `max` 账户，群内 SSH 被拒绝。
这不是要恢复旧 Hub：补齐 fleet 的系统账户后，10 台真实沙箱 SSH/sudo 均通过。
旧后台目标和保留的 `/work/repos/max` checkout 仍可携带 API 时代的说明；
新客户端、新提示词和旧任务上下文是三个独立状态，不应仅靠重启猜测其同步。

tank → h310 的传输出现大量重传，但工作站和其他节点仍能连接 h310。按用户指令
改为 h310 本机构建，未继续通过跨境工作站搬运闭包。r2s 的首次收尾遇到短 root
SSH 会话结束后用户 bus 消失，保持 SSH 会话并启动 `user@0.service` 后重新完成
同一闭包的收尾，没有改变 linger 配置。

h310 已切换到新系统，switch 却返回 4：multi-user.target 重试了原先失败的
Gaoji 安装 oneshot，后者拉取 whisper.cpp 超过 180 秒。误导点是把非零 switch
直接理解成“旧系统仍在运行”；运行闭包、profile 和 SSH 权限必须分别核对。
保留失败证据，没有反复重试安装或伪造健康状态。具体版本、构建分工和证据位置见
[发布记录](services/max-ssh-operations.md#2026-09-15-fleet-rollout)。

## 2026-09-15 · Max SSH 运维首次切换 {#max-ssh-first-activation}

首次激活保留了服务 UID/GID，但 Max 启动更新已有 sandbox 时被旧数据库
`sandboxes_network_mode_check` 拒绝。Max 迁移 113 增加 `maxops`，数据库回归
覆盖已有记录切到运维网络及撤回。此前真实网络 VM 使用测试服务而非业务数据库，
因此 VM 和原数据库套件通过没有覆盖这个组合。

专用 tailscaled 还继承了宿主 `/etc/hosts` 中指向 `127.0.0.1` 的 Headscale
别名；namespace 内这个地址指向自身。h610 通过原生 systemd 的
`BindReadOnlyPaths` 为该服务提供独立 hosts，将控制域名指向 veth 网关。
只替换 resolver 文件不能修复 hosts 优先解析。沙箱内 `ssh h610` 已验证登录
`max`，`sudo -n id -u` 返回 `0`。

停止 target 不代表成员已全部停止；迁移前显式停止并等待 Max、broker 和 socket。
构建优先在 h610 下载，但其原有 swap 已满，首次求值触发 OOM；加入临时磁盘
swap 后单任务本机构建完成。数据库备份与账号映射备份均保留在 h610 本地。

## 2026-09-14 · PostgreSQL 域名白名单被服务别名破坏 {#qq-bot-postgres-hba-reverse-name}

高级进程仍然 active，但新数据库连接全部被 HBA 拒绝，连接池每次等待 10 秒后
超时，群消息处理和监控接口一起失效。h610 与 tank 的数据库进程、主备身份和
现有复制连接仍在，磁盘也未满，不能据此误判为模型故障或直接重启数据库。

白名单写的是 `h610.inner.imdomestic.com`，但 h610 的地址反查在本机返回旧的
`kennethbot.inner.imdomestic.com`，在 tank 返回 `gaoji.inner.imdomestic.com`。
PostgreSQL 的主机名 HBA 规则先进行反查，再正向核验，并不是只检查域名能否
解析到客户端 IP。服务别名和 NSS 返回顺序足以让原来可用的连接规则失效。
连接池保留的旧连接还可以暂时工作，因此刚部署时检查通过不能覆盖连接轮换。

现在把连接名称与访问授权分开：DSN、节点注册和密码文件继续使用 MagicDNS
名称；`access` 下的三项配置使用明确的单机 `/32` 地址。应用只允许 h610，HA
只允许 h610 与 tank，继续要求 TLS 和 SCRAM；物理复制也有单独的显式规则，
不依赖 pg_auto_failover 生成的尾部规则。没有扩大到整个 Tailscale 网段。

恢复时先确认 h610 为主库、tank 为 streaming 备用库，再原子更新两边专用
HBA 文件并热重载。`pg_hba_file_rules` 无解析错误，数据库启动时间和主备身份
均未改变；两边 health 检查恢复 healthy，Bot `/metrics` 恢复 200。持久配置
保留现有 `restartIfChanged = false`，后续 switch 不应重启数据节点或管理器。

12:49 完成两台的持久配置切换。h610 新系统为 `sja3hjax9hv5spyja7f9xhcmfzdwc920`，
tank 为 `4plybcisdjibgsix3klpqqmalvkp52hl`；两边 keeper 的 InvocationID 未变，
h610 的高级、Max、NapCat、Docker 与 Worker 进程也未重启。使用高级实际 DSN
新建连接可读到 h610 主库，QQ 状态 online/good 均为 true；12:25 后未再出现
HBA 拒绝或连接池超时。运行中节点 HBA 与 Nix 生成文件的 SHA256 一致。

构建时另一个误导点是缓存缺失：把 h610 配置放在 tank 上 dry-run，列出了大量
包括 Max 和 PostgreSQL 的构建项，不代表这次改了这些软件。暂停实际构建后
核对精确 Git ref、输出路径和现有闭包，改为各主机复用本地软件及官方缓存；
h610 实际只构建 29 个配置项，下载约 2.5 MiB，没有重建沙盒镜像。部署前再次
fetch，确认无远端新增提交；dry-activate 确认不会重启数据库和 Bot。

同次维护清理了 h610 的历史系统版本（最终保留 526--533 八个版本）、9 个
已核实的旧构建 GC 根、无引用 store 路径、约 3 GiB 归档日志、7 个超过五天的
llama-server 崩溃转储和未使用的 `kennethbot-sandbox:latest` 镜像。Docker
共享层不能按镜像标称 6.7 GB 计算释放量，该镜像独占部分只有约 0.22 GB。
初始根盘可用 140,248,735,744 字节，最终 148,641,325,056 字节，净增加约
8.39 GB（7.82 GiB），使用率 71% -> 69%。数字包含维护期间正常写入及构建缓存。

数据库、真实用户文件、现用镜像、共享 Nix 缓存与其他账户的 GC 根未删除。
停止的高级任务仍有 partial/未交付状态，工作目录占用很小，不按“容器停止”
就判定为垃圾。保留今天的 pg_autoctl 转储用于下面的独立问题调查；既有每周
Nix GC 定时器继续启用，不为了本次清理改变整个集群的保留政策。

用户要求继续清理后，删除未使用的 Codex 0.144.6/0.146.0 程序包（保留当前
0.147.0 和上一版 0.146.1）、两份 uv 下载缓存、五份旧部署源码副本。核对当前
及仍被停止任务引用的两版镜像后，只移除已删除 Kennethbot 镜像留下的四个
沙盒 GC 根；其余依赖仍被引用，这一步实际仅释放 900.3 KiB，不能按旧基础包
体积虚报。新旧沙盒挂载只读缓存后，Python、Node 和 Nix 均能启动。
第二轮后根盘可用 149,553,262,592 字节，比初始增加约 9.30 GB；Bot 新数据库
连接、QQ online/good、metrics 200 和主库健康检查再次通过。

用户查看整机明细后要求继续清除能确认废弃的大项。先核对 Max 当前浏览器与
沙盒均为 Nix 原生服务，而非旧 Docker 实验镜像；以非强制 `docker image rm`
移除 13 个无容器引用的历史浏览器、沙盒及内核构建镜像，保留 current/latest、
被停止任务引用的镜像和 NapCat 回退镜像。Docker 镜像数 31 -> 18，数据卷和
现存容器均未删除。

对 `/home/hank/migrate/max-nix-volume.tar` 完整遍历 554,539 个归档条目，确认
仅含 Nix store 与管理元数据，再删除该 23,363,686,400 字节软件库迁移归档及
1,847,900,261 字节旧 Docker 镜像导出；三份数据库 dump 均保留。检查进程打开
文件和 cwd 无引用后，删除 go-build、Cabal 下载、npm/pip 下载缓存，以及
`codex-kernel-build-20260812/templar/out` 中可重建的 `.o/.a/.cmd/.d` 文件，
保留源码、Git 历史、Clang 工具链、内核 `.config` 和成品文件。

本轮根盘可用从 149,629,997,056 增至 203,671,076,864 字节，净释放约 54.04 GB，
使用率 69% -> 58%；从当天初始测量累计净释放约 63.42 GB。高级、Max、NapCat
和数据库 keeper 的 PID/InvocationID 未变；QQ 在线、Bot 新建数据库连接和
metrics 200 再次验证通过。命名为 release/验收的两个目录实际装有 production
数据库备份，并非编译缓存，因此未按目录名删除；同样未动共享沙盒数据卷。

期间 keeper 的 node-active 子进程因 `__fdelt_warn` 中止过一次，被既有 supervisor
自动拉起；PostgreSQL 本体未重启。此诊断转储保留，不能把它当作已修复的软件
缺陷。新的 HBA 规则消除了此次持续认证失败，但不声称修复了 pg_autoctl 的
所有异常路径。

## 2026-09-13 · MagicDNS 迁移的运行时兼容性 {#tailscale-name-runtime-compatibility}

`tsIp` 改为 `tsName` 后，17 个 NixOS 系统求值通过，maxops 和 exporter 的
实际监听测试也通过；但这不能证明其他应用内部的所有地址字段都接受域名。
分批部署时出现四处需要补齐的行为：

- Grafana 13.0.7 的内置 API server 拒绝 `http_addr` 中的域名。现在通过原生
  `$__file{...}` 读取启动时解析、且确认属于本机 `tailscale0` 的地址。
- Docker 的 host network 不等于继承宿主机的 DNS 路由。Qwen 容器的
  `/etc/resolv.conf` 实际只有外部 DNS，无法解析 MagicDNS；加上
  `--dns=100.100.100.100` 后，同一镜像的解析和 llama-server 监听正常。
- tank 的 NFS 服务早于 DNS 就绪时执行 `exportfs`，解析失败却仍显示 active，
  实际只导出了另一个 LAN 路径。启动步骤现在等待客户端域名解析成功，再以
  不忽略错误的方式重新加载导出；h610 重新挂载后恢复访问。
- 对已停止 keeper 执行 `pg_autoctl config set pg_autoctl.hostname` 只改本地
  文件。启动后监控器仍保留旧地址，因为没有发现配置变化。改用
  `pg_autoctl set node metadata` 同时更新监控器和本地配置；节点 ID、数据目录
  和复制时间线不变。tank 的一次迁移中间状态使用同一原生命令修复。

误导点分别是“顶层监听能解析域名就代表子服务也能”、“host network 会复制
宿主机 DNS 行为”、“active 就代表导出成功”和“本地配置等于监控器元数据”。
后续验收应检查实际监听、容器内解析、`exportfs -v` 和 `pg_autoctl show state`，
而不只看求值或服务 active。持续运行后的地址变更边界见
[域名迁移说明](services/tailscale-names.md)。

## 2026-09-13 · 灰色建议出现 `_=` 等变量赋值候选 {#zsh-inline-variable-assignments}

最初怀疑是历史里存了异常命令，但 b650 的历史文件中没有以 `_=` 开头的记录。
实际配置为 `ZSH_AUTOSUGGEST_STRATEGY=(history completion)`：历史匹配失败后，
插件还会从普通补全候选中挑选一项。zsh 的 `_command_names` 也提供变量赋值候选，
因此特殊参数 `_` 可以补成 `_=`。

独立 PTY 加载现有配置并清空测试会话历史后，输入 `_` 会出现灰色 `=`，仅有
空格或换行时还会建议 `!`。第一版只保留 `history`，但这会连带关闭所有历史之外
的命令、参数和路径自动预测，范围过大，已撤回。

最终保留历史优先和原有 completion 引擎，用自定义策略包一层：只有补全生成的
完整候选恰为 `_=`（允许前导空白）时才丢弃，其余结果原样返回。Home Manager
的策略选项只接受内建名字，因此函数用 `siteFunctions` 声明，自定义策略名通过
`initContent` 设置；不改全局 completion 样式，也不影响 Tab 候选。

独立 PTY 对比确认：命令、Git 参数、文件路径、历史命令及其他变量赋值的灰色
建议均与原配置一致，只有 `_`、` _`、换行后 `_` 对应的 `=` 被过滤；实际按 Tab
也正常补全测试文件路径。

## 2026-09-13 · zsh 把终端焦点通知当成 vi 插行命令 {#zsh-focus-report-newlines}

b650 的 Ghostty 1.3.1 切换焦点后，提示符下方不断增加空行，灰色补全被挤到下面。
截图最初像自动补全重绘错位；实际检查 ZLE 的 `BUFFER`，发现换行已经写进输入缓冲。

Hank 的 zsh 默认用 `viins`，没有绑定焦点通知 `ESC [ I` / `ESC [ O`。焦点上报
开启时，这些字节会落入 vi 按键解释：`ESC` 切到命令模式，`O` 执行
`vi-open-line-above`，插入一行。没有追溯具体是哪个先前程序启用了焦点上报。

在 b650 的独立 PTY 中加载现有 zsh 配置，发送 3 组失焦/聚焦通知，`ping` 确实
变成了 `\n\n\nping`。修复通过原生 `programs.zsh.siteFunctions` / `initContent`
在 `viins`、`vicmd`、`emacs` 中将两个完整序列绑定到空操作，不修改终端的上报开关。
同一配置加上修复后，各模式连续 20 组通知均保持缓冲、光标和模式不变；空缓冲、
多行缓冲也通过，手动按 vi 的 `O` 仍正常插行。测试未修改用户正在使用的终端会话。

## 2026-09-13 · r5s 同一个 dae 越界 panic，把 tank 的 DNS 一起带走 {#r5s-dae-vless-panic}

tank 看起来"死了"：tailscale 控制台里 offline 四小时，从悉尼连不上。实际上它
运行了 28 天没重启，负载 0.08，只是**没有 DNS**。ICMP 通、HTTPS 到
`223.5.5.5` 的 DoH 接口通，但对任何服务器的 UDP 53 都超时。

根因在 r5s —— **tank 的网关是 r5s，不是 rpi4**。查的时候被两件事误导：
tailscale 把 rpi4 的直连端点显示成 `192.168.20.1:41641`，而悉尼和国内两个局域网
用了同一个 `192.168.20.0/24` 网段，地址正好撞上，于是"tank 的网关是 rpi4"这个
错误结论看起来处处自洽。第二件是 r5s 在 tailscale 里显示 offline、ssh 不通，很
容易当成整机挂了；其实它开机 178 天、负载 0.33，只是 tailscaled 登出了 —— 控制面
headscale 在 h610 上，h610 那段时间自己也不在。从 tank 走内网
`ssh root@192.168.20.1` 一直是通的。

r5s 上 `dae.service` 的调用栈和 2026-09-11 h610 那次逐帧一致：
`vless.(*Conn).reqHeaderFromPool` 越界 panic，退出码 2。上游单元
`Restart=on-abnormal` 盖不住普通非零退出，进程死了没人拉起，而
`br-lan` / `ppp0` / `dae0` 上的 clsact BPF 过滤器还挂着，局域网客户端的 UDP 53
全部进死钩子。r5s 自己解析正常，因为它走 127.0.0.53，不经过转发路径 —— 这也是
"网关活着但客户端没 DNS"这种看起来矛盾的现象的来源。

恢复顺序（`systemctl restart dae` 直接卡死，正是 h610 那条死锁）：

1. `systemctl stop dae` —— 只停不够，三个 clsact 依然在。
2. `tc qdisc del dev {br-lan,ppp0,dae0} clsact` —— 删掉才真正放开 DNS。
3. tank 立刻恢复解析，域内 HTTPS 全部 200；GitHub 仍然不通，因为此时没有代理。
4. `systemctl restart tailscaled`，r5s 重新上线。

修法不再是给 r5s 单独打补丁：`disable_waiting_network` 和
`Restart=on-failure` / `RestartSec=5s` 已经提到 `nixos/modules/dae` 的默认值，
h610 里那份重复的 per-host 覆盖删掉了。这个死锁与机器无关，凡是跑 dae 的都该有。
VLESS 那个越界本身仍未修，这里修的只是恢复路径。

## 2026-09-13 · 在小 ARM 盒子上本地 build，把三台打下线 {#arm-boxes-oom-on-local-build}

全量 `nix flake update` 之后按台 ssh 上去跑 `nixos-rebuild boot`。x86 那几台顺利，
**r2s、r5s、gizmo 三台 aarch64 全部在构建走到最后一步时从网络上消失**，rpi4 也掉过
一次。r5s 掉线还连带把 tank 拖下去了。当时机器在国内，人在悉尼，没有物理手段。

触发点是 **maxops**。它挂在 `nixos/profiles/base.nix` 上，每台 NixOS 主机都吃；
这次 input 从旧版跳到 `a5503bd`，于是每台都得从源码整编一个 Rust 项目。而它不在
`flake.nix` 的 `packages` 里，CI 没有推 cachix，任何二进制缓存都命不中。r2s 只有
1 GB 内存，r5s / gizmo 是 4 GB，编译峰值直接把它们压垮。

三台掉线的位置**完全一样**：日志最后一行都是 `dry-activate.drv`，紧接着 ssh 超时。
这个巧合一开始被当成"构建到某个特定 derivation 时触发了网络重配"去查，方向是错的
—— `nixos-rebuild build` 不激活任何东西。真正的原因是那一步恰好是并行构建的尾巴，
内存占用峰值落在那里。

还有一个次要坑：`nixos-rebuild --sudo` 在无 tty 的 ssh 会话里会失败，报
`a terminal is required to read the password`。预先 `sudo -S -v` 也不管用，因为
nixos-rebuild 内部那次 sudo 不带 `-S`。要么 `ssh -tt`，要么根本不要在目标机上跑。

结论写进了 AGENTS.md：小内存机器一律在指定构建机上编译再 `--target-host` 推过去，
aarch64 那几台归 r6s，`shanghai`（只有 2 GB，40 GB 盘剩 11 GB）归 tank。
另一条没走的路是把 maxops 加进 `packages.aarch64-linux` 让 CI 推 cachix，那样小
盒子才有资格自己 build。

## 2026-09-12 · h610 协调服务的代理启动依赖 {#h610-control-plane-bootstrap}

22:50 的授权系统更新重启网络和 Tailscale 后，WireGuard 恢复，但 Tailscale
地址没有重新配置。Headscale 反复因下载默认 DERP map 时域名解析失败退出；
DAE 同时报告 `no proper dialer for DNS upstream: tcp://8.8.8.8:53`。
Bot 集群控制器因此连本机 `100.64.0.3:55432` 都超时。PostgreSQL node 的 PID
仍是 8264，并不是数据库进程崩溃。沙盒镜像另有加载耗时，但已通过 CJK PDF 检查。

误导点是 `tailscaled` 和 DAE 都显示 active。更换 PPP 接口 DNS 为已配置的
备用 DNS 无效，因为国外域名仍被 DAE 转送给不可用的代理；该临时设置已还原。
单独重启 DAE 同样没有恢复国外域名解析。

在 h610 为 `controlplane.tailscale.com` 声明精确匹配的直连 DNS/流量规则，
不改变其他国外域名的代理策略。同时通过原生 `networking.hosts` 让本机访问
自建协调服务走 loopback，保留 TLS 主机名校验，避免公网 DNS/PPP 回环依赖。
协调服务随后恢复 HTTP 200，本机 Tailscale 地址恢复。另发现 PPP 重拨后的
公网 IPv4 已变化，而 DDNS 访问 `api.cloudflare.com` 也受同一代理 DNS 故障
影响，其他设备仍在连接旧地址；将这个精确 API 域名一并列入启动直连规则。
23:33 DDNS 更新成功，但 peer 数据面仍不通。`/proc/<tailscaled-pid>/comm`
实际为 `.tailscaled-wra`，原有 `pname(tailscaled)` 不匹配 Nix 包装后的进程；
为该内核进程名补齐既有直连规则，保留原名以兼容非包装版本。
验收必须检查协调服务 HTTP、DDNS 更新、Tailscale 地址、数据库连接和 Bot 实际在线状态。

## 2026-09-12 · nixvim 升级掀开一段五个月没生效的 keymaps {#nixvim-plugins-keymaps-dropped}

一次 `nix flake update` 之后，41 个 home 里有 34 个求值失败，报的都是同一句：
`The option 'programs.nixvim.plugins.keymaps' does not exist`。

真相不是新 nixvim 删了什么选项，而是**这个选项从来就不存在**。
`home/modules/nixvim/default.nix`（2026-09-19 改名为 `hank.nix`）里
treesitter-textobjects 的那批
`af`/`if`/`ac`/`ic`、`]m`/`[m`/`]]`/`[[` 绑定，被写在了 `plugins = { … }`
这一层里，和 `treesitter-textobjects` 平级。旧版 nixvim 的 `plugins` 是
freeform 的，多出来的属性既不报错也不生成任何东西 —— 于是这批 keymaps 被
静默丢掉，一次都没进过 `init.lua`。这批绑定 2026-04-14 就写进来了（`df45cf7`），
在仓库里躺了五个月；新版收紧成严格 submodule，才把它顶了出来。

**验证方式值得记下来**：nixvim 产出的 `~/.config/nvim/init.lua` 是 LuaJIT
字节码，`grep` 默认把它当二进制文件、什么都不打印，看上去就像"匹配了 0 次"。
必须 `grep -a`。用 `grep -ac` 对当时正在运行的那份 init.lua 一比：
`nohlsearch`、`bprev` 这些顶层 keymaps 各命中 1 次，
`select_textobject`、`goto_next_start` 命中 0 次 —— 这才坐实了它们从没生效。

**最先误导人的是报错文本本身。** "option does not exist" 读起来像上游改名或
删除，第一反应是去翻 nixvim 的 release notes 找重命名，白找。真正该问的是
"这个选项以前存在过吗"，而这个问题只要看一眼缩进就能回答。

修法是把那段列表挪进顶层 `keymaps`。注意这**不是**纯粹的求值修复：这些键位
从今以后是真的会生效了，nvim 的行为会变。

## 2026-09-12 · NapCat 配套版本核验 {#napcat-paired-version-verification}

`latest` 标签不等于容器正在使用最新内容；版本验收应核对实际镜像摘要、
包内 NapCat/QQ 版本及 OneBot 在线状态，不能只检查 WebSocket 是否连接。
官方 `v4.18.19` amd64 镜像包含 NapCat 4.18.19 和 Linux QQ 3.2.30-50969。
[上游同类问题](https://github.com/NapNeko/NapCatQQ/issues/2027)在此版本仍有报告，
因此升级后的短期在线检查不应被描述为已永久修复会话失效。
公开记录不包含账号、内部部署路径、运行日志或授权材料。

## 2026-09-11 · b650 Windows 原盘启动成功，核显直通仍不稳定 {#b650-windows-igpu-probe}

在 Ryzen 7 9800X3D / MSI B650M GAMING WIFI 上，用 QEMU 10.2.2、KVM 和 OVMF
启动 WD SN740 上已有的 Windows 11，成功进入原来的用户桌面。测试使用 qcow2
差分层，WD 整盘仅作为只读 backing file；写入位于 Linux 的
`/var/lib/windows-vm-probe/`。Fanxiang 盘含正在运行的 Linux 分区，未向虚拟机
暴露整盘，原 Windows 的 E: 数据分区也未接入。差分层依赖原盘内容不变，不能在
原生 Windows 改写原盘后继续复用，也不能当作独立备份。

AMD 核显 `14:00.0`（1002:13c0）及 HDMI 音频 `14:00.1` 分属独立 IOMMU group，
物理显示器确实显示过 Windows。显卡使用本机导出的 VBIOS，音频功能使用
`isc30/ryzen-gpu-passthrough-proxmox` 中 9800X3D 的 GOP ROM；仅供客体使用，
未刷写硬件。NVIDIA 5090 始终保留在宿主机，未做直通，但宿主机恢复重启会中断推理。

首先踩到宿主驱动卸载顺序问题：只 unbind amdgpu、随即绑定 VFIO，之后解除 VFIO
时触发 `vfio_pci_core_sriov_configure` 的 NULL pointer dereference。改为停止
GDM、解除 framebuffer console、完整卸载 amdgpu，再绑定 VFIO 后，不启动客体的
驱动往返测试通过。这个结果没有证明运行 Windows 后仍能正常复位。

实际客体测试仍反复闪屏、黑屏。最后一轮给客体 8 GiB / 8 核，移除模拟 VGA，
使用 `host,kvm=off,hypervisor=off,svm=off` 和 `x-vga=on`，曾短暂恢复正常。
Windows 报告 AMD 驱动 `32.0.21045.5002`、设备错误码 0，且 Direct3D 11 的
HARDWARE device 创建曾连续成功（feature level 11.0），随后用户再次确认闪屏。
宿主机同步记录 `AMD-Vi: IO_PAGE_FAULT`，地址集中在 `0x84f341xxx`。首次 D3D
探测返回 `0x887A0005`（DXGI_ERROR_DEVICE_REMOVED）；由于此前刚切换 4K120 至
4K60，不能单凭这一轮把触发原因归到刷新率或 D3D 调用本身。

误导点有三个：设备管理器正常不等于加速稳定；几次 D3D 创建成功不等于持续可用；
GDM 显示 active 不等于宿主核显已恢复。前几轮退出后出现 `kiq ring test failed`、
`KCQ enable failed`，或 `Unable to set WC memtype` / `gmc_v10_0 failed -22`。
恢复脚本即使启动了 GDM，AMD 设备仍可能没有驱动或 DRM 节点。需要检查真实设备
绑定、DRM 节点、初始化日志以及物理画面，不能只检查服务状态。

21:25 HKT，最后一轮在 ACPI 及客体关机命令后仍未退出，结束 QEMU 后宿主再次
初始化失败；VRAM 起始地址从启动时的 `0xF400000000` 变成异常的
`0xFFFFFF000000`。保存日志后通过宿主重启恢复，不再继续追加直通试验。
恢复过程中用户短暂进入了原生 Windows，之后于 21:27 回到 Linux；核显重新
绑定 amdgpu，card/render 节点和 GDM 均恢复。两份旧差分盘合计约 5 GiB，已重命名
为 `*-invalid-after-native-boot.qcow2`，保留排查证据并阻止旧启动脚本直接复用。
恢复后 Qwen 的实际聊天请求返回 `OK`，`ninfer-serve` 在 5090 上占用 23658 MiB，
没有 Windows 测试单元继续运行；系统和 Home Manager generation 均未切换。

本次没有把试验配置加入 NixOS，也没有启用自动切换服务。结论是已有 Windows
可以在虚拟机内启动；核显直通和往返恢复尚未达到日常使用要求。后续应分别验证
Windows 驱动、固件/UMA 映射及客体关机前设备释放，避免继续同时更改多个变量。
参考：[上游动态交接实测](https://github.com/isc30/ryzen-gpu-passthrough-proxmox/issues/131)、
[Microsoft DXGI 错误定义](https://learn.microsoft.com/en-us/windows/win32/direct3ddxgi/dxgi-error)。

## 2026-09-11 · h610 DAE 崩溃后的启动死锁 {#h610-dae-crash-recovery}

13:40:30 HKT，DAE 1.0.0 的 VLESS `reqHeaderFromPool` 发生越界 panic，进程以
退出码 2 结束。上游 systemd 单元使用 `Restart=on-abnormal`，不覆盖这种普通非零
退出，因此没有自行恢复。13:55 的系统激活尝试重新拉起它，却每两分钟卡在
`Waiting for network...` 后超时重试。

误导点是 SSH 和 QQ 的内网连接仍正常，容易把 GitHub 拉取失败当成单独的 DNS
问题。实测默认 PPP 路由仍在、`223.5.5.5` ping 正常，但公网 DNS 和 IP HTTP
连接超时，`ppp0` 上仍有旧 `dae_wan_egress` BPF 挂钩。源码显示启动探测先于
控制平面重建，而且探测可无限等待；这使“先恢复代理才能联网”和“先联网才能
启动代理”互相等待。

仅在 h610 使用原生 `disable_waiting_network` 配置跳过这个启动前探测，并设
`Restart=on-failure`、`RestartSec=5s`。保留 network-online 依赖、节点健康检查、
分流规则、Tailscale 直连和密钥的 sops/LoadCredential 管理；不清空共享防火墙、
不重启主机。此改动修复恢复路径，不代表原始 VLESS 越界根因已被修复。验收需
核实 DAE ready、DNS、GitHub HTTPS 及内网控制台，而不是只看 systemd active。

14:13:53 HKT，修复配置在 h610 激活，DAE 成功加载 BPF 且进入 running，
`nixos-rebuild switch` 正常退出。随后系统解析 `github.com` 成功，GitHub HTTPS
返回 200（0.805 秒、TLS 校验通过），gaoji 内网控制台 HTTPS 返回 200，h610
直接 `git fetch origin` 成功。Bot、集群控制器、Max、Max NapCat 和 PostgreSQL
node 的 PID 与启动时间均未改变；没有重启主机、删除网络规则或改动其他服务。
本次只验证恢复与正常请求，没有在共享网关上人为制造第二次 panic。

## 2026-09-11 · GPU 告警 JSON 拼接后未被加载 {#gpu-rule-files}

GPU 监控首次上线验收时，采集目标和 Grafana 看板正常，运行中的 Prometheus 却没有
GPU 规则组。原因是 NixOS 把 `services.prometheus.rules` 的字符串列表直接按换行拼接：
两个独立 JSON 对象成为同一文件，而读取规则时只使用第一份文档。

误导点是 GPU 文件单独运行 `promtool check/test rules` 都通过，完整配置检查也没有
拒绝尾部文档；这些检查没有证明运行中加载了预期数量的规则。改用原生 `ruleFiles`
给 GPU 单独生成文件，并在 `check-gpu-monitoring.py --rules <gpu.rules> --prometheus-url <url>`
中逐条核对线上告警名称和求值健康状态。部署验收必须同时覆盖 h610、tank。

## 2026-09-09 · gaoji 内网域名证书遇到 SOA NOTIMP {#gaoji-acme-inner-soa}

新增控制台 HTTPS 后，证书 ensure 单元成功但 order-renew 失败，nginx 暂用自签证书。
误导点是 `acme-gaoji` 的 success 只证明占位证书就绪，不能证明正式签发成功。
lego 在查找 Cloudflare zone 时向系统解析器查询 `gaoji.inner.imdomestic.com` 的 SOA，
内部 DNS 返回 NOTIMP；同机向 `1.1.1.1` 与 `8.8.8.8` 查询则得到正常的 NXDOMAIN
及父域 authority。仅为该证书设置原生 `dnsResolver`，不修改 Tailnet 的日常解析，
并保留现有的 120 秒传播等待；验收须使用正常证书校验访问 HTTPS。

页面验收还发现尾斜杠规范化跳转降到了 HTTP。按路由源地址增加 Docker 桥地址的
信任仍未解决：`getsockname` 显示 `172.17.0.1`，但后端 socket 看到的 peer 被本机
NAT 改成 `10.0.1.1`。绑定 loopback 的同一请求则保留 `127.0.0.1`，并正确返回
HTTPS 跳转。因此 nginx 上游显式 `proxy_bind 127.0.0.1`，应用也只信任 loopback，
不扩大到可能聚合其他来源的 NAT 地址。协议跳转和登录限流据此识别真实代理信息。

## 2026-09-09 · h610 rebuild 预检发现 Max 锁定落后于现网 {#h610-max-pin-drift}

发布 gaoji 账户授权时，dry-activate 意外列出了 Max 和 runtime 重启。仓库中的
Max input 仍是 `8ac010e6`，现网却已经包含 frontend steering 和迁移 101。
误导点是两份包都标为 `0.18.0`；只看版本号会漏掉功能回退。

逐项比较包来源后，确认 `070d43d1` 生成的 Max 包与现网完全一致：
`/nix/store/3mgrgw90c066r20pgdhnail0ipx3q7wp-max-0.18.0`。
将锁定推进到这一已运行提交，避免本次机器人 rebuild 回退其他服务。

## 2026-09-08 · Bot 数据库的共享 socket 被其他实例重启清除 {#qq-bot-postgres-socket-lifetime}

11:20 实测 h610 的 55431、55432 仍在监听，h610 主库和 tank 备库都能通过
TLS 执行只读 SQL，但 `/run/postgresql` 只剩 5432 的 socket 文件。keeper 连续报告
`.s.PGSQL.55432: No such file or directory`，健康检查返回 `OperationalError`。
前一天 19:21 普通 `postgresql.service` 重启，它拥有的 `RuntimeDirectory=postgresql`
默认不保留；目录时间与重启一致。Bot monitor 和 data node 不应把 socket 放在别的
服务负责清理的目录中。

误导点：看到 `postgresql.service` 或 keeper 为 active，并不能证明该实例的本地
连接可用；反过来，健康检查失败也不能直接推出数据库停机。需要同时查 SQL、监听
端口、socket 文件和 keeper 的原始错误。不能只 reset-failed 或关闭健康检查掩盖故障。

修复分别使用 `/run/qq-bot-postgres-monitor` 和 `/run/qq-bot-postgres-node`，由各自
systemd 单元管理；keeper 的 `postgresql.host`、认证初始化、备份、健康检查和维护
命令同步迁移。防误操作的 fencing 验证改查实际 TCP 监听，不把缺少 socket 当成进程
已停止。数据目录、口令、TCP 地址和主备注册不变。上线仍须受控重启及复制验证，
本地配置修改或临时数据库测试均不代表生产故障已经修复。

恢复过程中又遇到一个错误预期：12:25 单独重启 monitor 成功恢复了 55431 socket，
但 12:27 直接重启 h610 keeper 并不是一次不会改变角色的短重启。monitor 立即安排
tank 提升，h610 进入 `demote_timeout -> demoted -> catchingup`，并运行 `pg_rewind`。
日志确认需要复制约 2136 MB；这是 rewind，不是已经完成的重建，也不能将启动成功
等同于 SQL 已可用。Bot 的正常 DSN 随后能连接 tank 可写主库；h610 健康检查在回同步
期间继续失败是实际状态，不能通过清除 failed 或伪造健康结果掩盖。

后续维护必须先确认稳定主备与复制状态，显式进入维护流程；主库维护需要预先安排
受控切换。不要假定 `systemctl restart` 足够快就不会触发 HA，也不要在 rewind 中
重复重启、重新注册或人工覆盖 PGDATA。以同步完成后的 SQL、角色、复制与连续健康
检查结果为验收依据，而不是 systemd 的 active。

12:53 rewind 完成后 PostgreSQL 又因 tank 的绝对证书路径
`/data/lib/qq-bot-postgres-ha/17/server.crt` 不存在而启动失败，keeper 自动退回基础备份。
12:55 基础备份完成，h610 恢复为副本，接收与回放 WAL 位置一致。还发现复制回来的
`qq-bot-ha-local.conf` 带着 tank 的较大 WAL 配额，说明把机器专属配置放进 PGDATA
本身就是问题。修复把节点配置移到 unit 自己的 runtime 目录，PGDATA 使用共同固定
路径的 include；证书改成相对 PGDATA 路径。临时数据库回归覆盖旧 PGDATA 路径消失后
证书仍可加载，以及复制不会替换目标机器的 WAL 配额。

晚间获准切回 h610 前，新备份在隔离实例恢复成功，验证 82 张表和 22293 条消息。
23:27 的原生 switchover 已让 h610 提供写入，但命令等不到完整主备恢复通知而退出
非零；应用 DSN 的实际 SQL 查询证明主库已经改变，不能据此重放 switchover。
迁移顺序还有遗漏：tank 的 runtime include 目标在角色转换后才补齐，旧 keeper
仍按旧 socket 处理恢复。日志显示其自动完成一次约 496 MB 基础备份，随后遇到旧
进程占用 TCP/socket 的冲突。旧主应先受控进入维护，再协调两侧本机配置，而不是
把普通 switchover 当作路径迁移工具。

恢复停机又暴露 health 单元的反向副作用：它 `Wants` 数据节点，每 30 秒的 timer
会再次请求启动正在维护的节点，导致 stop job 被取消。先暂停该检查再等待真实停机；
永久修复去掉 health 的节点启动依赖，只保留排序关系和实际健康验证。维护后须恢复
timer，并用连续检查成功及告警源的实际状态验收，不能只清除 systemd failed 标记。

## 2026-09-07 · Max 状态目录、账号与声明式配置迁移 {#max-unified-state}

Max 的持久目录统一到 `/var/lib/max`，主进程、PostgreSQL role/database 均改名为
`max`。应用、broker、NapCat、浏览器仍分别拥有自己的目录，父目录由 root 管理。
DynamicUser 的 `/var/lib/private/max` 由树内的 `private` 提供 bind mount，保留实例隔离。

h610 的实际配置原先分散在手管 YAML、环境文件和 Nix 环境覆盖项中。现在统一写为
`max.nix` 的属性，密钥保存在 host-scoped SOPS 文件里，运行时渲染成 JSON。
保留实际生效的本机 embedding、模型 profile、桥接目标和 maxops 权限；NapCat 的
OneBot token 使用 `LoadCredential`，与主进程的同一项 SOPS 密钥对应。

迁移脚本先验证数据库/QQ 备份，再移动原目录，保留 UID/GID、数据库对象和工作文件，
归档旧配置及可重建的实例根目录，并重新注册移动过的间接 GC root。b650 的 KVM 演练
验证了账号/数据库改名、文件校验、配置读取、QQ 凭据和权限；原生浏览器/沙盒与 reload
测试也通过。演练暴露的误导点是把 bind 失败只归因于目标目录，实际还必须显式声明
应用 `var` 父目录的属主，避免 tmpfiles 创建 root 父目录后拒绝跨属主路径。

## 2026-09-07 · Max 原生运行时的 DNS 与命名空间挂载 {#max-native-runtime-dns}

Max 从 Docker 迁往 systemd/nspawn 时，10 个工作卷完成离线复制与校验，旧卷和
PostgreSQL、QQ 数据备份保留。现场验收发现三处 VM 最初没有覆盖的宿主机差异：

- nspawn 自动复制了宿主机的 `127.0.0.53`，独立网络的沙盒无法使用这个 stub。
  Max 模板改用 `--resolv-conf=off`，保留 broker 写入的公网 DNS。
- 国内 DNS 返回过 Google 的保留 IPv6 地址与错误的 DuckDuckGo IPv4 地址。
  国外域名改用代理 TCP DNS，同时给代理组设置对应的 DNS 连通性探测，并让
  `imdomestic.com` 经国内 DNS 解析，避免代理节点的解析依赖尚未建立的代理。
- DAE 先挂载了 `/run/netns/daens`，第一次 `ip netns add` 又给父目录增加 bind
  mount，遮住原挂载。DAE 重启因此无法清理并重新创建命名空间。Max 的网络单元
  现在先准备共享的 `/run/netns`，h610 上 DAE 排在它之后；接口匹配也只包括 bridge，
  不再把同名前缀的每个 veth 再挂一次 eBPF。

误导点是单独覆盖 resolver 的浏览器测试已经成功，但这不能证明切换后的 DAE 上游
和探测配置可用；最初的 VM 仅用公网 IP 验证出站，也没有覆盖 DNS 或先存在的 namespace
mount。补充后的 b650 KVM 测试覆盖这两个场景，以及迁移期间跨 NixOS 激活的启动门禁。
运行时 mask 会被 `/etc/systemd/system` 的 NixOS 单元覆盖，门禁改用 runtime drop-in
的 `ConditionPathExists` 并检查实际 inactive 状态。

h610 的真实沙盒通过了域名 HTTPS、只读 store、非 root 和内网阻断检查；原生 browser
模板连续两轮访问 Example、Google、DuckDuckGo 均返回 200。QQ 重新扫码后 OneBot
恢复连接。此验收不代表原有持久投递积压已清零；未删除或重发 outcome-unknown 记录。

## 2026-09-07 · b650 的 telemetry exporter 被 tailscale0 端口规则拦截 {#maxops-b650-exporter-firewall}

b650 加入 MaxOps 后,agent 和服务查询都通过,但 `fleet.overview` 把它标为
`exporter_unavailable`。node_exporter 已在 `100.64.0.33:9100` 监听,本机请求成功,
h610 经 Tailnet 请求却超时。实际 nftables 规则只放行了 b650 的 8000 和 9720,
证明 firewall 启用时,tailscale0 的入站流量仍会受每接口端口列表约束。
放行 9100 后,node target 恢复,同一验收又发现 ping exporter 的 9427 仍被拦截;
两个 exporter 都需要遵循同一条边界规则。

误导点是 telemetry 模块原先声称 tailscale0 不经 `allowedTCPPorts` 判定。现在模块
保持 exporter 只绑定 Tailnet 地址且 `openFirewall = false`,并显式只向 tailscale0
放行 telemetry 端口;防火墙关闭的主机边界不变。

## 2026-09-07 · maxops workspace 检查需要独立可写缓存 {#maxops-check-cache}

h610 完整权限部署后，workspace create、隔离编辑和 diff 都成功，但首个 `h610-eval`
作业立即 exit 1。stderr 显示 Nix 试图创建 `/var/empty/.cache/nix`；默认 diagnostic
用户的 home 是只读 `/var/empty`，所以检查尚未进入 flake 求值。

起初看起来像 workspace 权限或 Nix sandbox 问题，实际工作区目录已经正确开放，失败
只来自默认 cache 路径。diagnostic profile 现在显式使用 transient service 私有的
`/tmp` 作为 HOME 与 XDG cache；仍保持非 root、`ProtectSystem=strict` 和 workspace
路径边界，不需要放宽 executor 服务或读取人的 home。

---

## 2026-09-07 · 24 GB 上的 NInfer Long 档三并发验收 {#b650-ninfer-c3}

b650 的 Long/groupwise 档保持 262,144-token 共享 Device KV、NVFP4 KV、8K Vision 和
MTP3,只把 `--max-concurrency` 从 2 改为 3。远端原生构建并切换后,启动日志确认
`active_lanes=3`:权重 18,197,517,824 bytes,runtime reservation 6,330,502,400 bytes,
启动后剩余 302,645,248 bytes,planner slack 76,952,320 bytes,CUDA Graph allowance
257,949,696 bytes。配置能启动,但 planner 余量只有约 73.4 MiB,显著小于双并发。

后端用三条不同且确定跑满上限的请求实测,各生成 2,048 tokens,耗时 25.04 / 25.14 /
25.77 s。调度日志连续四个完整窗口出现 `running=3`,`decode_ready=3`,平均 batch
3.000,最高聚合 decode 257.8 tok/s。经正式 Tailnet 网关再发三条 512-token 请求,
均返回 HTTP 200,耗时 6.65 / 6.90 / 6.97 s,同一窗口平均 batch 2.993。测试后 Long、
llama-swap 和网关均为 active,服务零重启,日志无 CUDA/OOM。

### 被我带偏的地方

第一轮三条请求使用了完全相同的 prompt,命中了 private response replay/cache-owner
串行化,又恰逢真实客户端请求插入;虽然三条都以 HTTP 200 跑满 2,048 tokens,日志最高
只有 `running=2`,不能拿来证明三并发。改用三个不同 prompt 并避开现有流量后,
`running=3` 和 batch 3.000 才是有效验收证据。

---

## 2026-09-06 · 24 GB 上的 NInfer Long 档可做双并发 {#b650-ninfer-c2}

b650 的 Long/groupwise 档保持 262,144-token 共享 Device KV、NVFP4 KV、8K Vision 和
MTP3,只把 `--max-concurrency` 从 1 改为 2。远端原生构建并切换后,启动日志确认
`active_lanes=2`:权重 18,197,517,824 bytes,runtime reservation 6,079,718,656 bytes,
启动后剩余 468,320,256 bytes,planner slack 327,736,064 bytes。两个 lane 共享原来的
262K KV,不是各自拥有一份 262K。

后端用两条相同、确定跑满上限的请求实测,各生成 2,048 tokens,耗时 12.35 / 12.42 s。
调度日志连续出现 `running=2`,`decode_ready=2`,平均 batch 1.979 / 2.000,聚合 decode
304.6 / 336.0 tok/s。经正式 Tailnet 网关再发两条 512-token 请求,均返回 HTTP 200,
耗时 3.15 / 3.20 s,同一窗口平均 batch 1.955。测试后 Long、llama-swap 和网关均为
active,没有 CUDA/OOM。

误导点是第一轮用了不同提示词:其中一条只生成 492 tokens 就遇到 stop token,另一条
虽跑满 2,048 tokens,但 queue wait 为 2.295 s,日志 batch 始终是 1。两个 HTTP 请求
同时返回成功不能证明模型真并发;必须以 `running=2` 和 decode batch 大于 1 为准。
部署也不能只看 recipe 名字猜构建位置:当前 deploy profile 默认在发起方构建,本次明确
使用 b650 同时作为 `--build-host` 和 `--target-host`。

---

## 2026-09-05 · maxops 首次实机验收暴露 Prometheus 标签与日志编码差异 {#maxops-pilot-acceptance}

h610 首次启动 maxops 后,agent 能通过 D-Bus 返回七个服务和当前系统 closure,
但 `fleet.overview` 把 exporter 标成 `unknown`。起初怀疑 `instance` 与 inventory
名字不一致;实查两者都是 `h610`,Prometheus 的 `up` 也确实是 1。

真正差异在 `__name__`:直接查询 `up` 保留这个标签,`timestamp(up)` 去掉它。
hub 对完整标签对象做相等比较,导致采样时间匹配失败。之前的 mock 两边都没有
`__name__`,所以测试没有覆盖真实响应。maxops `c484672` 只在匹配时移除该标签,
保留其他系列标签;回归用例还加入相同 instance、不同 job 的干扰系列。

日志验收另发现 daemon 默认的 ANSI 颜色使 journald 把 MESSAGE 编码为字节数组。
原以为没有写出启动日志,实际内容存在、只是表示形式不同。hub 和 agent 现在输出
无颜色文本。日志访问、条数/时间限制、双端白名单、身份注入拒绝和真实进程权限
检查分别验证,不把健康接口返回 200 当作验收完成。

root 直接以 Git flake 重建还会碰到 hank 工作树的所有权检查。此次由 hank 构建
固定的系统 store closure,root 对该闭包执行 dry-activate,核对后设置 system profile
并 switch;仓库权限保持原样。当时的 API 部署入口已退役；当前操作见 [SSH 运维](services/max-ssh-operations.md)。

## 2026-09-05 · NInfer 满 catalog 时漏算逻辑准入,搜索超时清空缓存 {#b650-ninfer-catalog-admission}

复查 b650 的同一次进程运行和镜像对应的 NInfer `550d0ac` 源码,确认 H2D 已实现且
实际发生过。12:50:19(+08:00)的请求 #46 换回 Main KV 632,291,328 bytes / 536 页,
耗时 11.378 ms,MTP KV 另换回 39,518,208 bytes;命中 70,546 tokens,只重算 5 tokens,
TTFT 106 ms。`generic-default` 并没有禁止恢复。

此前十会话压测里的 #11 / #19 才是关键:搜索分别用时 5.107 / 5.207 ms,
`stop_reason=time_budget`,并且 `selected_maximal_fallback=true`。每次驱逐 8 个 private
owner 和 1 个 shared owner,丢掉 17 个 checkpoint,Host KV 和 Host state 占用随即清零。
这解释了为何发生 D2H 后,下一轮已经没有可恢复的缓存。

根因是两种容量脱节。ResourceManager 要求新请求有 private publication slot,但 Program
的 `guided_closure_target` 只补齐 physical deficits;将 KV/State 换到 Host 不会腾出 logical
owner。8 个名额占满时,快速生成的保留方案仍被 logical_goal 拒绝,可选搜索至多 5 ms,
来不及找到更好方案就使用预先验证的 root maximal(驱逐全部 eligible owners)。

补丁 `nixos/modules/qwen38-ninfer-catalog-admission.patch` 让 ResourceManager 按 candidate
传递是否必须腾出 private slot。Guided closure 先按现有 owner policy 选择一个 eligible
private eviction,再处理剩余物理压力;shared owner 和受保护的 source 不会被当作可用名额。
有空槽或可以 ConsumeToActive 复用 source slot 时不增加 eviction。5 ms 上限、精确资源
验证和 correctness fallback 保留。

回归测试覆盖 8 个 owner 占满、单次 assessment 超过搜索预算,分别测试无物理压力和
需要三项物理释放的情况:旧版多删 owner,修复后仅淘汰一个,另外七个仍可命中;另测满
catalog 下复用 source slot 不误删其他 owner。42 项 ResourceManager 测试在 macOS Clang 和
Linux GCC 13.3/CUDA 13.1.2 容器内均通过;27B、35B 两个 Variant 和 Engine translation unit
通过 GCC `-fsyntax-only`。补丁与原有 Vision patch 可在干净的固定 revision 上依次应用。
新镜像已在 b650 完整构建,镜像内 ResourceManager 测试通过:
`localhost/ninfer:qwen38-24g-550d0ac-36f8e80f047d`,image ID
`4fabf4b0d7f8affa64ba3351b3e085b32055520ce55027e0ada7e7d41d25d7ea`,归档
`/var/lib/qwen38/ninfer-catalog-image-20260905.tar`。构建使用 host 网络解决容器不能访问
宿主 resolver 的问题,并以 `NINFER_BUILD_MEMORY=12g` 限制构建内存,编译并行度未改。

14:08–14:11(+08:00)暂停入口,以相同生产参数在独立端口运行候选镜像,测试结束恢复旧
生产服务。`scripts/test-qwen38-kv-cache.py` 的 17 个请求全部
通过验收:七个无共享前缀的会话各 45,097 tokens,总计 315,679,超过 Device KV 的 262,144。

| 指标 | 候选镜像实测 |
|---|---:|
| 冷请求耗时 | 15.50–15.83 s |
| 七会话重放命中 | 7/7,每次 45,092 / 45,097 tokens |
| 重放耗时 / TTFT | 0.132–0.242 s / 61.7–92.3 ms |
| Main KV D2H | 4,317,511,680 bytes / 78.32 ms |
| Main KV H2D | 1,821,376,512 bytes / 32.33 ms |
| MTP KV D2H / H2D | 269,770,752 / 113,762,304 bytes |
| 第九个 owner 加入后的累计 private eviction | 1 |
| maximal fallback | 0 |
| 第九会话之后再访问最近使用的会话 | 仍命中 45,092 tokens |
| Host KV / state 峰值 | 4,584,775,680 bytes / 16 槽 |

传输量按 `throughput` 区间 delta 求和,不将单条日志当作累计值。测试用固定生成的合成
长文本和 `max_tokens=8`,验证缓存生命周期与物理恢复,不代表所有真实对话的命中率。

14:19(+08:00)在 rebase 到 `3e8a2d6` 后完成 b650 的 NixOS switch,运行系统和 boot profile
均指向 `/nix/store/xh4vbndi6hw1fdp8jykqv9y22pyvclfd-nixos-system-b650-26.05.20260622.3426825`。
生产容器的 image ID 与上述压测产物一致,后端、llama-swap 和网关均正常,服务没有重启循环。
正式入口两次请求通过:4,590-token 冷请求耗时 1.703 s,重放命中 4,585 tokens,耗时 0.187 s。
rebase 后全部 17 个 NixOS 主机的 toplevel derivation 求值通过。原有未提交的 `flake.lock`
更新单独保留,本次部署使用远端锁文件。

在有 CUDA 构建条件的 Linux 主机上运行(新目录、新归档,不会启动或停止模型):

```sh
sudo scripts/build-qwen38-ninfer.sh /var/tmp/ninfer-catalog-build /var/tmp/ninfer-catalog-image.tar
```

脚本固定上游 revision,叠加现有 24 GB Vision 补丁和本次修复,构建产品二进制,运行
ResourceManager 测试后产出带补丁指纹的镜像。部署时将 `services.qwen38Ninfer.image`
及 `imageArchive` 指向新产物,按仓库 freshness check 验证后再切换。

误导点是把“一段压测里 H2D 为零”推广成“恢复通路不可用”,又只关注 Host 池峰值,
忽略了 `selected_maximal_fallback` 和成批 owner eviction。十会话也超过了八个 logical
owner 的上限,不能当作只测试显存溢出的对照实验。下方旧记录的显存容量结论撤回。

---

## 2026-09-05 · 内存里的 KV 换不回来,能同时缓存几个对话由显存决定 {#b650-ninfer-host-kv-never-restored}

> 后续复核已撤回本节的原因判断和容量结论,原始测量保留。见
> [满 catalog 的逻辑准入修复](#b650-ninfer-catalog-admission)。

扩完 continuation 容量(8 owners / 24 槽)之后做的压测:10 个互不共享前缀的会话,
每个 38,130 tokens,合计 381,300 —— 是 device KV 容量 262,144 的 1.45 倍。两轮,
第二轮发送与第一轮**逐字节相同**的请求。

结果是第二轮一次都没命中:

| | 第一轮 | 第二轮 |
|---|---|---|
| 10 个会话耗时 | 12.68 ~ 13.05 s | 13.05 ~ 13.15 s |
| `prefix_reuse_path` | root ×10 | **root ×10** |
| `prefix_cache_hit_tokens` | 0 | **0** |

同期的缓存内部账:capture 完成 25 次,checkpoint 被丢弃 34 次,private owner 驱逐
16 次;device KV 峰值 **4,096 / 4,096 页(满)**;而 host 池峰值只有
**804 / 8,192 MiB**,host state 槽峰值 **15 / 24**。溢出确实发生了 ——
`main_kv_transfers.d2h` 累计 0.888 GB —— 但 `h2d` 依然**严格为 0**。

### 对照组:装得下的时候缓存完美工作

同样的 payload、同样的 `max_tokens: 8`(结束原因同为 `output_limit`),只跑 2 个会话
(合计 76K,远在 262K 之内):

| | 第一轮 | 第二轮 |
|---|---|---|
| conv1 | 13.03 s,root,hit 0 | **0.096 s**,`private_response_replay`,hit 38,125 |
| conv2 | 13.10 s,root,hit 0 | **0.113 s**,`private_response_replay`,hit 38,125 |

TTFT 从 13.03 秒掉到 0.05 秒,**130 倍**。所以排除了"这种 turn 不可缓存"的解释:
缓存机制本身是好的,10 会话那次失败纯粹是因为被挤出显存之后没有任何人把它换回来。

### 结论:能同时缓存几个对话 = 显存 KV 容量 ÷ 单个对话长度

`262,144 ÷ 38,130 ≈ 6.8`。按实际使用中 60~75K 的对话算,只有 3~4 个。
**扩 `--max-private-continuations` 和 `--host-state-slots` 不会改变这个上限**
(测试里峰值 15/24 槽、804/8192 MiB,两者都没打满),扩 `--host-kv-mib` 同样不会。
在 h2d 通路能用起来之前,内存那层实质上是个只写不读的日志。

唯一可疑的入口仍是 `server_start.engine.context_cost` 里的
`transfer_source: "generic-default"` / `preset_path: ""`,对应
`--context-cost-presets FILE`。实测 d2h 带宽 52 GB/s,换回一个 38K 对话的 KV 约
14 毫秒,而重算要 13 秒 —— 差三个数量级,成本模型不该选重算。但也不排除这个版本
根本没实现 h2d 恢复:我们这边能看到的只有计数器恒为 0。

---

## 2026-09-05 · 429 不是 NInfer 发的,是网关不肯排队 {#b650-ninfer-429-not-queued}

第二个客户端一发请求就吃 `429 Too many requests`。直觉是 `--max-concurrency 1`
把并发挡了,但同样三个并发请求打两个不同的口,结果完全不同:

| → llama-swap `127.0.0.1:8001` | → NInfer 后端 `127.0.0.1:8101` |
|---|---|
| `200 t=0.775` | `200 t=0.767` |
| `429 t=0.00029` | `200 t=1.232` |
| `429 t=0.00027` | `200 t=2.282` |

**0.3 毫秒**的 429 说明请求根本没碰到模型 —— 是 llama-swap 的
`concurrencyLimit: 1` 直接拒的。而同样三个请求直接打后端全部 200,耗时呈阶梯状,
正是 `max_concurrency: 1` 串行消费队列的样子:NInfer 本来就有 admission 队列。

`server_start` 记录里有完整的解析后配置,队列的两个默认值是
`max_pending_requests: 16`、`pending_timeout_ms: 30000`。30 秒在这台机器上偏短:
TTFT p90 是 28.8 秒,总耗时超 60 秒的请求占 9%,排在长请求后面的必然超时 ——
日志里那几条 `inference request expired while waiting for admission` 就是这么来的。

于是三处一起改:llama-swap `concurrencyLimit` 1 → 16(和后端队列深度对齐),
`--pending-timeout-ms` 30000 → 600000,`--max-pending-requests 16` 由默认值改成写死。

同一次切换里还扩了 continuation 容量:`--max-private-continuations` 4 → 8、
`--host-state-slots` 16 → 24。依据是 #b650-ninfer-host-kv-undersized 之后 252 个
请求的实测 —— host KV 池峰值只有 2,926 MiB / 8,192(没满),而 private owner 被驱逐
105 次,说明卡的是 logical owner 数量,不是内存。8 个 owner × (endpoint + replay +
long anchor) = 24 槽,约 3.44 GiB 常驻内存。

### 顺带记下,留给下一次

同一条记录里 `context_cost` 是
`{prefill_source: "generic-default", transfer_source: "generic-default", preset_path: ""}`。
而实测 device→host 带宽是 4.321 GB / 0.083 s ≈ **52 GB/s**,换回一个 62K 对话的 KV
约 23 毫秒,重新 prefill 同样内容要 24 秒 —— 差三个数量级。但同期
`main_kv_transfers.h2d` **严格等于 0**:换出去 4.32 GB,一次都没换回来过。怀疑是
通用传输成本模型把 PCIe 估贵了,规划器永远选择重算。入口是
`--context-cost-presets FILE`,格式待查上游,没敢猜着写。后续压测见
#b650-ninfer-host-kv-never-restored。

### 被我带偏的地方

- 先入为主认定 429 来自 NInfer,因为它确实配了 `--max-concurrency 1`。真正的判据是
  响应时间:微秒级的拒绝不可能经过模型。journalctl 里那行
  `429 29 "pi (darwin...)" 15.93µs` 早就写着答案。
- 绕了一圈才想起 `server_start` 事件里记的是**解析后的完整 engine 配置**,
  `max_pending_requests` / `pending_timeout_ms` / `context_cost` 全在里面。查这类
  "默认值到底是多少" 的问题应该先读它,而不是翻 `--help` 猜。

---

## 2026-09-05 · host KV 池装不下一条 checkpoint {#b650-ninfer-host-kv-undersized}

b650 转原生之后 OpenCode 仍然频繁整轮 Prefill。原生启用后 3.5 小时、146 个请求里,
`prefix_reuse_path=root` 占 89 条(61%),TTFT p90 到 28.8 秒。表面看像
`#wsl-ninfer-state-slot-starvation` 复发,但 host state slot 峰值只有 8/16,槽位没满。

根因在另一根容量轴上。KV 密度是 `5,133,901,824 / 262,144 = 19,584 B/token`,
而实测 prompt 中位数 61,609 tokens —— **一条中位长度的 checkpoint 要 1.21 GB,
整个 host KV 池只有 1 GiB**,连一条都放不下。于是每次 capture 完就被挤掉:

| 指标 | 3.5 小时实测 |
|---|---:|
| host KV 占用峰值 | 1,011 MiB / 1,024(98.7%) |
| checkpoints_dropped | 158 |
| private_owners_evicted | 74 |
| spill_pages | 2,465(d2h 累计 2.29 GB,只读回 0.36 GB) |
| admission 搜索预算耗尽 | 107 / 146(73%) |

`ninfer-serve --help` 里上游默认就是 Host KV = 8192 MiB、Host state = 8 slots;
这里两档都停在 1024。改成两档各 8192 MiB、16 槽(16 槽是
`max-private-continuations 4 × (endpoint + replay + long anchor)` 的最坏情况)。
两个 OCI unit 有 `Conflicts=`,永远只有一个在跑,所以两边都写 8192 不会叠加。

切换后:`host_kv_capacity_bytes=8,589,934,592`,RSS 从 5.29 GB 涨到 12.47 GB
(host KV 是常驻分配),MemAvailable 仍有 17.6 GiB。显存不受影响 ——
`available_after_startup_bytes` 654,966,784 → 640,286,720,`nvidia-smi` 空闲约 609 MiB。

顺带查出两个客户端侧的问题:模板不支持 `reasoning_effort: "high"`(low / medium /
xhigh 都返回 200,high 一律 400),以及 h610 的 `qwen-local` 用 30 秒超时,而原生
时代 38/149 的请求总耗时超过 30 秒。

### 被我带偏的地方

- 先怀疑 `--default-max-tokens` 给到满上下文会在 admission 上出事。实测不会:日志里
  `requested_output_tokens=1,000,000` 的请求照样正常跑完(`stop_token`),服务端不按
  `prompt + max_tokens` 预留 KV。那个默认只决定"客户端漏发 max_tokens 时能跑多久",
  和缓存命中率无关。真正在截断输出的是客户端自己给的 16,384。
- 第一版补丁把 8192 加在了 fast 档上,而饱和的是常驻的 262K 档。两档 KV 密度完全相同,
  判断该给谁扩容要看 occupancy 峰值(fast 486 MiB / long 1,011 MiB),不是看哪档"更长"。

---

## 2026-09-05 · tmux swap-pane / swap-window 的焦点行为实测 {#tmux-swap-focus}

tmux 的键位分工照 hyprland 那套翻译过来:小写 h/j/k/l 移焦点,大写 H/J/K/L 搬
pane(也就是 `swap-pane -s '{left-of}'` 一族)。写这些绑定时有两处直觉是错的,
把过程和实测记在这里,代码里只留结论。

### swap-pane 不加 -d

最初的错误猜测是照网上配置常见写法 `swap-pane -h -d`:把相邻 pane 换到自己
位置,焦点留在原位。直觉是"我在自己的位子上,不该动",但实际想要的是反过来 ——
交换后焦点跟着**自己**的 pane 走到另一边,体感是"整个人过去了"。
独立 socket 实测(初始 `%0`、`%1` 左右并排):

| 操作 | 结果 |
|---|---|
| 初始 | `%0*@x=0`   `%1@x=41` |
| `swap-pane -s '{right-of}'` | `%1@x=0`   `%0*@x=41` ← 焦点跟着 %0 到了右边 |
| 加 `-d` | `%1@x=0`   `%0@x=41` ← 焦点留在左边,不是想要的 |

### swap-window 必须补 select-window

swap-window 恰好相反:窗口编号互换了,焦点不跟过去:

    0:a 1:b*  --swap-window -t +-->  0:a 1:c* 2:b   ← b 挪走了,人没跟过去

所以绑定写成 `swap-window -t + \; select-window -t +`。

### 到处流传的 `-t -1`

`-t -` / `-t +` 才是 man page 里的 target-window 记号(前一个编号 / 后一个编号),
边界会环绕:从窗口 1 按 `-t -` 落回最后一个窗口,实测正常。博客里流传的
`-t -1` 不是文档写法(看起来像"数组下标减一"),tmux 怎么解析它不可预期,不用。

### 被我带偏的地方

两个错误首猜都来自"照抄知名配置":swap-pane 的 `-d` 是网上配置里的高频出现,
但那是"原位互换、人不动"的语义,不是我要的"交换并跟随";swap-window 的
`-t -1` 是看着像数字的习惯写法,而文档里 target-window 的相对目标就是
`-` / `+`,后面不带数字。

---

## 2026-09-04 · b650 原生 NixOS 安装的双 ESP 陷阱 {#b650-native-install}

目标盘是 Fanxiang S500PRO 2TB(`eui.0000000000000001`):p3 是 Windows 的
1 TiB NTFS E:,p4/p5 是 Bazzite 的 XBOOTLDR/root。首次安装严格只重建 p4/p5,
把 p4 当成独立 ESP,避免触碰 Windows 或固件 NVRAM。系统闭包、内核和 fallback
loader 都成功写入,但只读检查发现磁盘最前面的 p1 也是 ESP,里面只剩
`EFI/fedora` 和 Fedora 的 `EFI/BOOT/BOOTX64.EFI`。固件按整盘 fallback
启动时很可能先命中 p1,从而启动已经没有 root 的 Bazzite,而不是 p4 的 NixOS。

最终在确认 p1 没有 `EFI/Microsoft` 或其他实际文件后,将 p1 格式化为
`NIXEFI`,p4 改为 XBOOTLDR 类型并保留 `NIXBOOT`,p5 保持 `NIXROOT`。
systemd-boot 的 fallback loader 位于 p1,内核、initrd 和 generations 位于 p4;
`canTouchEfiVariables = false`,所以整个安装不修改主板 NVRAM。p3 的 GPT UUID
`617afba4-670a-419b-a420-662786333b1f` 和 NTFS UUID
`000F9DEF034EA61E` 在安装前后均未变化。原 GPT 备份留在目标 root 的
`/root/fanxiang-gpt-before-nixos-2026-09-04.bin`。

### 被我带偏的地方

最初只把“不要碰 E:”翻译成“只用 p4/p5”,却没有在制定启动布局前检查同一块盘上
已有 ESP 的内容和固件 fallback 搜索顺序。能把 loader 写进某个 ESP 不等于固件会
选择那个 ESP;多 ESP 场景必须先检查排在前面的分区和现有 `BOOTX64.EFI`。

---

## 2026-09-03 · NInfer 扩了 continuation 却没有物理 checkpoint {#wsl-ninfer-state-slot-starvation}

OpenCode 的长会话在启用 `--preserve-thinking` 和
`--max-private-continuations 2` 后仍然每轮完整 Prefill。服务参数确实已经生效,
但重启后的连续主请求输入 80,403、84,404、85,513 tokens,三次都是
`prefix_cache_hit_tokens=0`、`prefix_reuse_path=root`。所以问题不在 TUI 的 TPS
显示,也不是 system switch 没有替换进程。

JSONL 的资源记录给出了根因:启动后的短标题请求完成了 2 次 checkpoint capture,
把 `host_state_slots=2` 全部占满;之后长会话没有任何新 capture。每次 admission
都在约 5 ms 搜索预算耗尽后丢弃 1 个 checkpoint、驱逐 1 个 private owner,最终从
root 开始。`max_private_continuations` 只是 logical owner/catalog 容量,不会增加
StateImage 的 Device/Host 物理槽位。启用 `preserve-thinking` 后一条 continuation
通常至少保留 `SessionEndpoint` 和 `ResponseReplay`;允许的 long anchor 还会各占
一个完整 StateImage。

首次修复把两个 profile 的 Host State 从 2 恢复到上游默认的 8,Device checkpoint
仍为 0,不增加显存。按这个模型的 48 层 GDN state geometry 计算,每个 Host
StateImage 约 146.8 MiB;8 槽合计约 1.15 GiB pinned system RAM。切换后系统仍有
约 9.0 GiB available RAM。

修复后的真实 API 验证:

| 场景 | prompt | 实算 Prefill | cache hit | 路径 | TTFT |
|---|---:|---:|---:|---|---:|
| 首次短请求 | 62 | 62 | 0 | `root` | 360 ms |
| 完全相同请求 | 62 | 5 | 57 | `private_response_replay` | 40 ms |
| 带 tool call 后追加 tool result | 386 | 68 | 318 | `private_response_replay` | 162 ms |

随后为多应用共用 API 把 logical/private 容量扩为 4 continuations,Host State 扩为
16 slots。四条不同 prompt 首次请求分别建立 continuation,再按原顺序回访时四条全部
命中 `private_response_replay`;没有 private owner eviction 或 checkpoint drop。四条
短会话占用 8/16 slots。Host State backing 约 2.29 GiB,显存仍为约
23,200 MiB used / 836 MiB free,系统 available RAM 约 7.8 GiB。

### 被我带偏的地方

最初把 zero hit 归因于 DCP/Supermemory 每轮动态改写 prompt。插件 transform 的确值得
检查,但缓存计数已经显示后续请求根本没有完成 checkpoint capture;先看物理槽位占用
和 `checkpoints_dropped` 比比较 prompt 内容更直接。另一个误区是把 continuation
descriptor 数量当成 cache 容量;NInfer 明确把 logical catalog、StateImage slots 和
KV bytes 作为三个独立的容量轴。

---

## 2026-09-03 · WSL NInfer 的模型名切换与精确 TPS {#wsl-ninfer-model-gateway}

入口改为 `llama-swap-proxy -> llama-swap -> NInfer`:最外层只监听 Tailnet 的
`100.64.0.14:8000`,llama-swap 只监听 `127.0.0.1:8001`,两个 NInfer OCI unit 分别
监听 `127.0.0.1:8101`(262K)和 `127.0.0.1:8100`(84K)。所以 Tailnet 客户端一直用
同一个 OpenAI base URL,请求体里的 `model` 决定加载哪一档。

`qwen3.8-27b` 是 262K 默认档,`qwen3.8-27b-fast` 是 84K 档。llama-swap 启动模型时
运行一个受 Nix 管理的小 wrapper,wrapper 只启停原有 systemd OCI unit;模型进程、
日志和回滚仍归 NixOS 管,没有把 Podman 生命周期复制进网关配置。实测两次切换均成功:
84K 冷切约 7.9 秒,切回 262K 约 6.8 秒,最后驻留的是 262K。

Prefill 进度沿用 NInfer 的 `prompt_progress`。Decode TPS 不再从 OpenCode 收到的 UTF-8
字节数猜 token 数:llama-swap 强制流式请求开启 `timings_per_token`,本地补丁让
llama-swap-proxy 把 NInfer 的 `predicted_n`、`predicted_ms` 和
`predicted_per_second` 原样发到 `/prefill-ws`;对应的 `opencode-model-stats` 补丁优先
使用这些后端数据,没有 timing 的其他后端才回退到原估算。端到端测试收到连续 timing
更新,最终值为 24 tokens、178.46 ms、128.88 tokens/s,与原始 SSE 完全一致。

第一次 system switch 时入口连续报 `bind: address already in use`,但 `ss` 已没有
listener。误导点是把它当成残留进程;实际 `/proc/net/tcp` 只有旧 NInfer 连接的
`TIME_WAIT`,约一分钟后同一 Tailnet 地址和端口即可正常绑定。另一个噪声来自上游
llama-swap service 默认的 `ProcSubset=pid`:它看不到 `/proc/meminfo`,每五秒报一次统计
错误;这里只为读取系统统计恢复完整 `/proc`,其余 systemd hardening 保留。

看日志:

```sh
journalctl -fu llama-swap-proxy
journalctl -fu llama-swap
journalctl -fu podman-qwen38-long  # 262K
journalctl -fu podman-qwen38       # 84K fast
```

---

## 2026-09-03 · NInfer 从 32 GB RTX 5090 移植到 24 GB 5090 D v2 {#wsl-ninfer-24g}

上游 NInfer 的 Qwen3.8-27B NVFP4 路径确实比通用框架更适合 Blackwell:它原生有
SM120a W4A4、NVFP4/K8V4 KV、Vision、MTP 和 OpenAI/Anthropic API。但作者发布的
数据来自 **32 GiB RTX 5090**,不能把 240K/260K 示例原样搬到这张 **24,455 MiB**
的 5090 D v2。

这次固定在 NInfer commit
`550d0ac3a50cc725c3a1618784a62287ea9df73b`,模型用 Hugging Face revision
`204e3d92c30d9d05f3300d2f52e443ad1edf6ddf` 的
`qwen3_8_27b_nvfp4.ninfer`。文件是 21,492,695,040 bytes,SHA-256 为
`bb3360522a06e136e0367f5703414d26272b7285c8a6ab6194135c17dbd81b32`。

原版 Vision 固定给单个媒体项按 16,384 token 规划 GPU workspace。24 GB 下这会
浪费掉常规图片根本用不到的空间。移植了 4090 fork 的思路,但没有带入它的 Ada
量化内核:只增加 `--vision-max-tokens`,同时约束 frontend 总预算、单项 workspace
和启动日志。可复现补丁是
`nixos/hosts/wsl/ninfer-24g-vision-budget.patch`(SHA-256
`1880c63eaacdbefc0aa519d36b69493ad8b9fcfa9453aa62bc7499d2c7bfb890`)。
镜像 `localhost/ninfer:qwen38-24g-550d0ac-1880c63` 的 image ID 是
`sha256:4984e3700d88760dba0b592749639c3ac1a4f9a20b06438cb37b90457248ee3a`。

### 24 GB 实测

所有行都是单并发、100,000 logical context、100,032 个实际 KV token、CUDA Graph
和 prefix reuse 开启。显存数字来自 NInfer 的 `server_start.memory`,不是从
`nvidia-smi` 总数反推。

| 常驻功能 | KV | 结果 | 权重 bytes | runtime bytes | 启动后剩余 |
|---|---|---|---:|---:|---:|
| Text | NVFP4 auto | 通过 | 20,375,587,264 | 2,182,799,360 | 1,330,642,944 |
| Text + MTP3 | NVFP4 explicit | 通过,但太紧 | 21,183,894,976 | 2,380,771,072 | 397,410,304 |
| Text + 原版 Vision | NVFP4 explicit | 通过,但太紧 | 20,671,298,912 | 2,889,465,856 | 328,204,288 |
| Text + 8K Vision | NVFP4 explicit | 首轮配置 | 20,671,298,912 | 2,456,141,824 | 762,314,752 |
| Text + 8K Vision + MTP3 | NVFP4 explicit | 失败,差 252,443,904 bytes | — | 2,654,113,536 | — |
| Text + 8K Vision + MTP3,80K context | NVFP4 explicit | 通过 | 21,479,606,624 | 2,261,804,288 | 221,249,536 |
| Text + 8K Vision + MTP3,84K context | NVFP4 explicit | **最终配置** | 21,479,606,624 | 2,340,767,488 | 141,557,760 |

正式档随后完成了三项验收:

- OpenAI Responses 输入 98,012 tokens,再生成 8 tokens,总耗时 22.73 秒,没有 OOM;
- 320×240 图片实际走 Vision,正确回答出「狗」,请求后 `nvidia-smi` 仍余约 1.37 GiB;
- 从 tailnet 的 h610 访问 `100.64.0.14` 能取得 `/health` 和 `/v1/models`。

第一轮部署选择 **100K + NVFP4 KV + 8K Vision + 单并发**,不常驻 MTP。随后按
实际 decode 收益接受更紧的余量,先改为 **80K + NVFP4 KV + 8K Vision + MTP3**。
78,012-token 纯文本请求完整生成 68 tokens,prefill 约 4,882 tokens/s、decode 约
139 tokens/s,draft 接受率约 68%;77,603-token 文本 + 图片的同一请求也正确回答
「狗」,证明 Vision 与 MTP 不是只能分开工作。该档 `planned_slack` 为
138,386,176 bytes,`nvidia-smi` 空闲约 856 MiB。

随后把上限微调到 84K,实际分配 84,032 KV tokens。启动账为
`runtime_reservation_bytes=2,340,767,488`,`available_after_startup_bytes=141,557,760`,
`planned_slack_bytes=59,422,976`;82,058-token 无缓存请求再生成 23 tokens,Prefill
约 4,715 tokens/s、Decode 约 143 tokens/s,请求后 `nvidia-smi` 空闲约 898 MiB。

### 262K groupwise-int 档

另下载同一发布的 `qwen3_8_27b.ninfer`:18,210,531,328 bytes,SHA-256
`eec39564993d6e9c7d5e383382a760f093465c9d163ec9a1bd6b80199514bf3e`。它把常驻权重
降到 18,197,503,904 bytes,因此能把省下的约 3.06 GiB 交给 KV。

**262,144 + NVFP4 KV + 8K Vision + MTP3** 仍无法启动:runtime 需要
5,828,934,912 bytes,只有 5,683,800,576 bytes 可用,差 145,134,336 bytes
(138.4 MiB)。把 Vision 上限降到 4K 后启动通过:
`runtime_reservation_bytes=5,612,272,896`,`available_after_startup_bytes=149,946,368`,
`planned_slack_bytes=69,960,448`。

真实无缓存请求输入 260,057 tokens、生成 31 tokens,总耗时 162.44 秒;平均 Prefill
1,604 tokens/s、Decode 115.5 tokens/s,MTP 草拟 33 tokens、接受 21 tokens。另用
256×256 测试图验证 Vision,模型正确识别左上红色方块和右下蓝色圆形。原始
3840×2160 图会按预期返回 HTTP 400 `media_budget_exceeded`;客户端缩到
2048×1152 后通过,整条 prompt 是 2,369 tokens,文字与形状均能识别。4K 指视觉
token 预算,不是 4K 分辨率;超预算图片需由客户端预缩放。这个档后来成为网关的默认
模型,对应公开 ID `qwen3.8-27b`;84K 档改用 `qwen3.8-27b-fast`。两个 OCI unit 本身
都不随 multi-user target 自动启动,由 llama-swap 按模型名启停,仍借助 systemd
`Conflicts=` 保证互斥。原 vLLM 100K 回退档仍是 `podman-qwen38-vllm.service`,三者互斥。

重建本地镜像时,在上述 commit 的干净 checkout 上应用补丁后运行仓库 Docker build。
OCI module 使用 `--pull missing`,所以固定 tag 必须先存在于本机 image store;模型文件
必须位于 `/var/lib/qwen38/ninfer-models/qwen3_8_27b_nvfp4.ninfer` 并先核对 SHA-256。

### 被我带偏的地方

- 最初只看到作者写“RTX 5090”,忽略了性能文档明确是 **32 GiB**;这让 240K 上下文
  和多组件并存看起来像可以直接复制。
- “27B × 4 bit ≈ 13.5 GB”只算了理想化的全 4-bit 权重。这个 artifact 还包含
  FP8/BF16 Text 层、Vision、MTP、proposal head 和 frontend,文件本身就是 20.02 GiB;
  启动时只按所选组件驻留,仍远大于 13–14 GB。
- 能启动不代表配置健康。原版 Vision 和 MTP3 各自都能靠取消 1 GiB 自动 headroom
  塞进 100K,但内部只剩 313–379 MiB;必须读结构化内存账本并做 98K 实际请求。

---

## 2026-09-03 · 24 GB 上的 100K 上下文与 DSpark 不能兼得 {#wsl-qwen-100k-dspark}

给 WSL 上的 Qwen3.8-27B NVFP4 扩窗口时,先用 vLLM 0.28.0 把
`max_model_len` 设成 100,000,固定分配 `4300M` FP8 KV。vLLM 实际把它解析成
4,508,876,800 bytes,给出 **124,285 tokens** 的 KV 容量。98,000-token prompt
加 4-token 输出完整跑通,耗时 20.05 秒;日志里的平均 prefill 是
9,799 tokens/s。请求后 `nvidia-smi` 显示约 **23,122/24,455 MiB**,只剩
914 MiB,所以 100K 已经接近这张 24 GB 卡适合长期使用的上限。

随后测试的不是内置 MTP,而是模型作者给最终 checkpoint 配套的
`Qwen3.8-27B-DSpark-NVFP4` 草稿模型。最终主模型已经明确删除 MTP head:
`config.json` 是 `mtp_num_hidden_layers = 0`,safetensors index 里也没有 MTP
tensor。DSpark 只能走专用 `lmsysorg/sglang:qwen38-27b` 构建。

24 GB 下的实测余量不够:

| SGLang 配置 | 实际 KV tokens | 结果 |
|---|---:|---|
| static 0.90,8 个 Mamba slot | 0 | 权重后无法创建 KV pool |
| static 0.95,8 slot | 9,536 | 能启动,远低于声明的 100K |
| static 0.97,4 slot,关闭 Radix/prefill graph | 27,882 | 27K 请求通过,但只剩 156 MiB |

主模型在 SGLang 中占 **17.35 GB**,DSpark 再占 **1.44 GB**;Mamba cache 和
目标、草稿各自的 KV cache 还会继续吃显存。最后一行已经牺牲 prefix cache,
并把状态槽压到单请求所需的绝对下限,不适合作为常驻服务。简单的 256-token
microbenchmark 热态约 90 tokens/s,加速是真的,但不值得把 100K 窗口换成不足
28K。正式配置因此保留 vLLM 100K、单并发和 4.2 GiB FP8 KV,不启用推测解码。

### 被我带偏的地方

- 模型卡里仍有“built-in MTP head”的历史对照数据,看上去像当前权重能直接开;
  实际最终版已经把它删掉,必须同时检查 `config.json` 和 tensor index。
- `/v1/models` 会照配置报告 `max_model_len = 100000`,即使 SGLang 实际只分到
  9,536 个 KV token。能启动、API 报 100K 都不能替代真实长 prompt 测试。
- `--language-only` 在这个 SGLang 构建里没有降低实测的 17.35 GB 权重占用,
  不能把它当作可用显存预算。

---

## 2026-09-02 · WSL 上的 vLLM:CDI 驱动串版与 IPv4 回环黑洞 {#wsl-vllm-nvfp4}

在 24 GB 的 RTX 5090 D v2 上部署 Qwen3.8-27B NVFP4,模型本身能跑,
真正拦路的是 WSL 两个边界条件。

第一处是 NVIDIA CDI。只开 `hardware.nvidia-container-toolkit.enable` 和
`discovery-mode = "wsl"` 后,生成的 CDI spec 仍把 nixpkgs 的 Linux 595
用户态驱动和 `nvidia-smi` 挂进容器;Windows 提供的实际驱动则是 610。
结果不是普通的"找不到 GPU",而是 595 用户态与 610 WSL 驱动混用。
`mount-nvidia-executables = false` 和
`mount-nvidia-docker-1-directories = false` 去掉这些覆盖后,容器里的
`libcuda`/`libnvidia-ml` 才稳定指向 WSL driver store,SM120 的
`FlashInferCutlassNvFp4LinearKernel` 也随即正常启用。

第二处是 mirrored networking。host-network 容器把 API 绑定到
`127.0.0.1:8000` 时,`ss` 明明显示 vLLM 正在 listen,但宿主和同容器内的
连接都立即 `ECONNREFUSED`。对照实验很明确:临时 Python server 绑
`0.0.0.0` 可以连,绑 WSL 的 `10.255.255.254` 可以连,绑 `::1` 也可以连;
只有 IPv4 loopback 绑定坏掉。本机访问时 IPv6 loopback `::1` 可以绕过;
后来需要从 tailnet 访问,正式配置就直接绑定 WSL 的 Tailscale 地址
`100.64.0.14`,没有为了好连而把无鉴权 API 暴露到局域网。

最终实测不是"4 bit 所以 27B 只占 13.5 GB":仓库里的两个 safetensors
合计 **16.69 GiB**,加载后的模型显存 **16.19 GiB**。vLLM 另留了
最初为求稳用 eager 模式留了 **5.0 GiB FP8 KV cache**(126,217 tokens),
总驻留约 **23.5/24.5 GB**,但热态 256-token 请求只有 **13.4 tokens/s**。
32K 单并发实际不需要这么大的 cache:改成固定 **2 GiB** 后仍有 49,758
tokens,同时 CUDA Graph 捕获只占 **0.46 GiB**。相同请求变成
**63.1 tokens/s**(4.7 倍),空闲驻留约 **20.2/24.5 GB**。

### 被我带偏的地方

- `discovery-mode = "wsl"` 看名字很像会自动排除 Linux 驱动,其实不排除
  那两个额外挂载选项;必须读生成后的 CDI JSON 和容器内 `ldconfig -p`。
- API 日志出现 `Application startup complete` 不等于客户端可达。最初沿着
  vLLM、端口和容器 namespace 查,但一个最小 Python server 已足够证明是
  绑定地址问题。
- bridge + `-p` 看似能绕过 host network,但冷启动还要访问只监听宿主
  `127.0.0.1:7897` 的代理;bridge 中的 `host.containers.internal:7897`
  实测被拒绝。IPv6 loopback 保留 host network,同时解决了 API 可达性。

---

## 2026-09-01 · 悉尼→日本:打洞比中转慢一倍,但带宽是中转的三倍 {#syd-jp-relay-beats-direct}

起因是一个看着不合理的现象:同在悉尼那条上行后面,**Mac ping gizmo 130ms,
rpi4 稳定 276ms**。同一条线、同一个目标,差一倍。

原因不在机器,在**隧道走法**。tailscale 给两台选了不同的路:

| | Mac(m1elite) | rpi4 |
|---|---|---|
| 路径 | relay `tok`(东京 DERP) | direct `219.104.128.80:4632` |
| RTT | 110–132 ms | 276.05 / **276.21** / 276.39 ms(mdev **0.113**) |

rpi4 那个 mdev 0.113ms 是关键信号:**抖动几乎为零 —— 不是拥塞、不是丢包,
是路由绕远**。mtr 打 UDP 4632 过去:

```
 2. 27.122.122.169   1.1ms   bdr01-ipt-47bourke-syd.au.as38195.net   ← Superloop,悉尼
 3. 172.21.68.229  148.2ms   ← 一跳之内 +147ms,太平洋已经过去了
 7. 89.149.184.237 168.1ms   ae0.cr10-lax2.ip4.gtt.net               ← GTT,洛杉矶
 9. 203.181.106.x  147.0ms   ← IIJ,日本
10-12. 106.187/27.85/27.86/106.139  250–280ms  ← NTT 消费线最后一段
```

**悉尼 → 洛杉矶 → 东京,横穿太平洋两次。** 而 tailscale 自己的 netcheck 给出
的真实悉尼→东京是 **105ms**(rpi4 上 `tok: 100.4ms`)。276 − 105 ≈ 170ms
全是绕路的代价。gizmo 挂在 NTT 消费线上,它的上游选了 GTT,这一段我们改不了。

Mac 之所以快,是因为它**打洞失败了** —— `tailscale ping 100.64.0.16` 从 Mac
上全部超时(它在 rpi4 NAT + hotspot NAT 后面,三层 NAT),于是老实退回东京
DERP。rpi4 只隔一层 NAT,打洞成功,然后被那条烂路坑了 146ms。

### 两条路的完整对照

同一台 rpi4、同一个 gizmo,靠临时 nft 规则丢掉去往 `219.104.128.80:4632` 的
UDP 来切换(约 10 秒回落),iperf3 各跑 10 秒:

| | 打洞 direct | 中转 DERP `tok` |
|---|---|---|
| RTT | 276.3 ms | **111.4 ms** |
| 上行 单流 | **62.1** Mbps | 21.5 Mbps |
| 下行 单流 | **76.1** Mbps | 21.8 Mbps |
| 上行 8 流 | 53.5 Mbps,重传 **14905** | 22.1 Mbps,重传 5 |
| 下行 8 流 | **82.9** Mbps,重传 **15797** | 22.1 Mbps,重传 3 |

三个读数值得单独记:

1. **DERP 是被限速的,不是被拥塞的。** 单流 21.5、八流 22.1,一模一样,而重传
   只有个位数。零重传 + 加流不涨 = 令牌桶。这 22 Mbps 是硬顶。
2. **直连的瓶颈是那条 100M 上行,不是 276ms 的 RTT。** 单流就能跑到 62–76
   Mbps —— 原本担心的 LFN/窗口问题不存在。
3. **直连上多开流是净损害。** 上行八流从 62 掉到 53.5,代价一万五千次重传。
   和 [#syd-hotspot-no-multilink](#syd-hotspot-no-multilink) 是同一个教训:
   这条线上「并发叠加」永远不成立,瓶颈在最后一公里。

结论是没有哪条全面更优:传文件用直连(带宽 3.5×),交互用中转(延迟 2.5×)。
所以做成了手动开关 `ts-relay on|off|status`(`nixos/modules/ts-relay`),
而不是选一个固定下来。

### 被我带偏的地方

**一、拿两台机器对比,以为在比机器。** 最初的问题是「Mac 和 rpi4 为什么差一
倍」,很容易顺着往「rpi4 的网络栈/CPU/MTU」上找。实际两台的差别只有一个:
tailscale 给它们选的路不同。**要比路径就必须在同一台机器上切换路径**,否则
永远分不清是机器差异还是路径差异。

**二、`ping` 到公网 IP 全丢包,差点以为链路不通。** gizmo 那个 IP 和东京 DERP
都不回 ICMP。真实路径得用 mtr 打**实际在用的那个 UDP 端口**(`-u -P 4632`)
才看得见,ICMP 探测在这里完全没有参考价值。

**三、把 `-P 8` 当成"测上限"的标准手法。** 在这条链路上它测出来的是更低的数字
加一万多次重传。多流只在单流受窗口限制时才有意义,而这里不是。

---

## 2026-08-31 · 悉尼公寓的 hotspot 能多拨,但带宽叠不起来 {#syd-hotspot-no-multilink}

想法是国内宽带那套「多拨」:hotspot 按 MAC 认证(`check-login.html` 里
`username` 就是 MAC),那在 rpi4 上开几个 macvlan 造多个 MAC,各自认证一遍,
是不是就能叠出几份 100Mbps。运营商也说"最多支持 5 个同时在线"。

**技术上完全可行,但带宽不叠。** macvlan 那条链路每一步都成功了 ——
独立 DHCP 地址、独立过 portal:

```
"ip":"172.24.206.114"
"mac":"02:11:22:33:44:01"
"loggedIn":"yes"
```

可一压并发就对半分。最终那组干净数据(两台真实设备、不同物理介质、
非 Cloudflare 源):

| 场景 | 速率 |
|---|---|
| Mac(wifi) 单独 | 13.23 MB/s |
| rpi4(有线) 单独 | 13.09 MB/s |
| 并发 Mac | 6.51 |
| 并发 rpi4 | 7.47 |
| **并发合计** | **13.98 MB/s** |

合计等于单线。**限速挂在账号或公寓出口那一层,不在 station 也不在链路层**,
所以 5 个 session 只是把同一个 100Mbps 切碎,还白占 4 个设备名额。
"5 个同时在线"是设备并发数,不是带宽通道数。

**踩过三个坑,每个都足以得出相反结论:**

- **第一版实验用 macvlan,分辨不出限速在哪一层。** 所有 macvlan 都从同一个
  物理端口出去,所以"对半分"既可能是账号级限速,也可能是端口/station 级 ——
  这两种的后续方案完全不同(后者意味着换成 wlan0 + 有线双物理链路就能叠)。
  必须拿**两台真实设备、不同介质**重测才能区分。结论是账号级。
- **Cloudflare 测到一半开始返 429,那批数据全是假的。** speed.cloudflare.com
  被我们打太多次之后,`speed_download` 掉到 11 B/s 一路"极慢",看着特别像
  "限速狠"。实际 `http_code` 是 429。另外它对 `bytes=104857600` 直接 403,
  上限在 50MB。**测速脚本一定要把 http_code 一起打出来**,只看速度会被骗。
  换 AARNet(`mirror.aarnet.edu.au`,澳洲学术网)之后数据才稳定。
- **所有设备共享 NAT 后的同一个公网 IP**,所以"同一目标对源 IP 限流"是真实
  风险,不能拿单一 CDN 的并发结果下结论。

hank 最初观察到手机和 Mac 同时测能明显破 100Mbps,复测后确认是看错(多半是
两次测速没重叠,各自峰值相加)。**这个观察一度是唯一指向"能叠"的证据**,
差点让人去做 wlan0 双链路那套 —— 值得记住的是它被推翻只用了一次同步复测。

所以 rpi4 保持单线,配置里没有任何多拨/负载均衡的东西。要更快只能动套餐
(portal 前端有 change-plan / purchase,走 eWAY)。

## 2026-08-31 · 悉尼到国内绕欧洲,而且是晚高峰才绕 {#syd-cn-route-via-europe}

rpi4 落到悉尼公寓之后,到国内 451ms。`nexttrace sh.imdomestic.com` 的形状:

```
2  27.122.122.169  Superloop 悉尼本地           0.91 ms
3  172.21.68.229   RFC1918 + MPLS             286.10 ms   ← 一跳 +285ms
...  (9 跳 MPLS 私有地址,全部 285ms 上下,纹丝不动)
12 212.222.6.54    GTT  法国马赛              286.65 ms
13 213.200.117.178 GTT  荷兰阿姆斯特丹        292.30 ms
14 81.173.18.1     ChinaTelecom 阿姆斯特丹    293.86 ms
16 202.97.83.145   ChinaTelecom 上海          404.57 ms
26 101.132.183.117 阿里云上海                 451.90 ms
```

**判据是 hop2 → hop3 那一跳:0.91ms 变 286.10ms,而之后九跳全部停在 285ms
不动。** 那 285ms 不是某一跳慢,是整条跨洋链路的 RTT —— 到 hop 3 时人已经在
欧洲了,后面那串 RFC1918 是 Superloop 的 MPLS 内网。所以这是
悉尼 → 马赛 → 阿姆斯特丹 → 上海,绕了大半个地球,太平洋方向那条 ~130ms
的路压根没走。

**是时段性的,不是固定路由。** hank 白天测到日本约 120ms,当晚(悉尼傍晚)
`tailscale ping gizmo` 是 257ms —— 而且那是 direct(`219.104.128.80`),
不是 relay 绕的。同一条链路白天正常、高峰绕欧洲,像是 Superloop 在高峰
把出国流量甩给 GTT transit。

**别拿 anycast 目标当"到国内"的样本。** `ping 223.5.5.5` 只有 191ms,
`ping 1.1.1.1 / 8.8.8.8 / www.google.com` 更是 0.7ms —— 前者阿里 DNS 有
海外节点,后者是公寓网络里就有 Google Global Cache。这些数字全都不反映
到中国大陆真实服务器的路径,只有 451ms 那个才是。第一次量的时候差点被
0.7ms 骗过去,以为"这网络哪都快"。

这条路 rpi4 改不了,是上游的 transit 选择。真正能做的是别让本地配置雪上
加霜 —— 见 docs/decisions.md#rpi4-drop-dae。

## 2026-08-31 · rpi4 搬到悉尼公寓 —— 挖出 captive portal 的登录表单 {#rpi4-sydney-captive-portal}

rpi4 从国内的 PPPoE 网关变成悉尼公寓里的旁路路由,上游是 Vostro/Superloop 的
`iglu` 网络,先认证才给网。要让一台没人值守的机器自己登进去,得先知道表单长什么样。

**portal 的地址不用猜,DHCP 就给了。** `ipconfig getpacket`(macOS)/networkd 的
租约里有 option 114 `captive_portal_url = https://iglu.authentication.technology/api`,
这是 RFC 8908。那个 `/api` 端点返回 `{"captive":false,"seconds-remaining":86191}`,
可以直接当"还剩多久掉线"用。

**登录是两段,而只有第二段真的放行网络。** 前端是个 Gatsby SPA(`iglu.vostro.live`),
第一段 `POST https://iglu-api.vostro.app/rest.api/login` 收 JSON `{userName,password}`,
返回 JWT —— 那是给 portal 自己(改套餐、管设备)用的。真正让网关放行的是第二段:
SPA 里一个隐藏的 `<form method="post">` 提交到网关,

```
POST https://iglu.authentication.technology/login
Content-Type: application/x-www-form-urlencoded
radius11=hotspot&username=<user>&password=<pass>
```

`radius11=hotspot` 是写死的隐藏字段。网关是 MikroTik hotspot —— 认出来是因为
`/check-login.html` 的返回里有 `link-login`、`interface-name`,还有一个没被替换的
模板变量 `"uptime-sec": "$(uptime-sec)"`。状态判据就用这个端点的 `.loggedIn == "yes"`。

**怎么挖出来的:source map 是开着的。** `iglu.vostro.live` 上每个 chunk 都能取到
同名 `.js.map`,`sourcesContent` 里是完整的 React 源码,`src/controls/login.jsx`
一眼就看到那个隐藏 form。不用逆混淆代码,也不用真的登录一次去抓包。

**踩过的两个坑:**

- **在已认证的机器上测不出成功/失败。** 拿假用户名 POST 过去,返回的也是 302 到
  SPA 首页,和成功一模一样;已登录的客户端网关根本不做认证。想验证只能先登出,
  代价是真的断网,所以判据只能靠事后查 `/check-login.html`。
- **用户名不是邮箱。** 邮箱能过第一段(REST API 支持按 email 查),但第二段是把
  表单原样丢给 RADIUS 的。账号真实的 `userName` 是一串数字(portal 的
  `getCurrentUser` 里能看到)。当时在已认证的机器上分辨不出哪个能用,所以脚本
  写成按候选列表依次试;**实测结果是数字 userName 过,列表已收敛成它一个**。
  候选循环的机制留着 —— 换一处网络时它还是那个"先试哪个"的问题。

**部署时踩的:`writeShellApplication` 的 runtimeInputs 就是全部 PATH。** 第一版
漏了 gawk,服务起来直接 `awk: command not found` —— systemd 给的 PATH 里没有它,
不像交互 shell 那样有 `/run/current-system/sw/bin` 兜着。取网关那一步因此改成
`ip -j` 出 JSON 交给 jq(反正要用 jq 读 check-login),顺带把 `sleep` 依赖的
coreutils 也显式列上。同一类错误还有一个在后面等着:脚本在 awk 那行就 errexit
退出了,`sleep` 那处根本没走到。

**为什么脚本用 `curl --resolve` 而不是靠 DNS:** `iglu.authentication.technology`
的 A 记录指向 `172.24.0.1`,也就是默认网关自己(公共 DNS 也这么返回)。认证之前
walled garden 只放行到网关,dae 配的那些上游(alidns / dns.google)一个都解析不出来。
`--resolve` 把域名钉到网关地址,同时保留 SNI 和证书校验,不用降级成 `--insecure`。

顺带:portal 的设备是登录时自动注册的(`deviceLimit: 100`,已经躺着 4 个 MAC),
所以 rpi4 不需要事先去 portal 里登记 MAC。

## 2026-08-31 · tmux-agent-sidebar 的状态图标挤成一团 —— ghostty 回退到中文字体 {#ghostty-ambiguous-width-fallback}

**症状:** 刚装上 tmux-agent-sidebar,顶部那排过滤器 `≡1 ●2 ◎0 ◐1 ○1 ✕0` 里,
圆圈后面的计数数字看不见,几个图标糊在一起。而第一个 `≡1` 显示完全正常。

**根因是字体回退,不是插件。** 图标定义在插件的 `src/ui/icons.rs`,七个默认字形
逐个查 `RecMonoSmCasualNerdFontMono-Regular.ttf` 的 cmap:

| 码位 | 字符 | 用途 | 字体里有没有 |
|---|---|---|---|
| U+2261 | `≡` | all | 有 |
| U+25CF | `●` | running | **缺** |
| U+25CE | `◎` | background | **缺** |
| U+25D0 | `◐` | waiting | **缺** |
| U+25CB | `○` | idle | **缺** |
| U+2715 | `✕` | error | **缺** |
| U+00B7 | `·` | unknown | 有 |

缺的五个正好就是显示错乱的五个。这五个都是 UAX #11 里的 **East Asian
Ambiguous** 宽度字符:插件用 Rust 的 `unicode-width` 算宽度,非 CJK 模式下一律
返回 1;而字体里没有,ghostty 顺着 `font-family` 的下一项回退到 PingFang SC ——
中文字体把这些几何符号按全角设计,画出来占两格。程序按一格排版、字体按两格画,
后面那一列就被盖掉了。

**误导我的是原来那条注释。** 它写的是「Recursive 没有 CJK 字形,不给 fallback
的话 ghostty 会挑到宋体楷体」—— 于是我一开始只往「中文显示」的方向找,还去数了
`~/Library/Fonts` 里的 SimSun/SimHei,怀疑是它们被 cascade 选中。实际问题是
**非 CJK 的符号也会掉进这条回退链**,而链上第二级(也是最后一级)偏偏是中文字体。
两级回退、且末级是 CJK 字体,这个组合本身就是坑。

**修法:** 在中间插一层拉丁等宽字体。Menlo 是 macOS 自带的,查过 cmap,那五个
字形全有、都是半角;它完全没有 CJK 字形,所以中文照样落到 PingFang SC,顺序不会
被抢。

绕过去的办法也有:插件自己暴露了 `@sidebar_icon_*`,可以换成 Nerd Font 的 PUA
图标(U+F0C9 / F111 / F192 / F042 / F10C / F00D,`NerdFontMono` 变体的字形本来
就被压进单格)。但那只治这一个插件,下一个用几何符号的 TUI 还会再撞一次,所以
最后改的是字体链。

---

## 2026-08-19 · 未提交的 flake.lock 让 h610 上三次 max 部署被静默回滚 {#max-uncommitted-lock-rollback}

**症状:** 14:50 部署完 max 的镜像功能,验证通过 —— QQ 群消息扇出到 iMessage,
`relay:108806:28` 落库。三分钟后同样的操作不再产生 relay 行,`message_deliveries`
只剩 `source:` 一条。数据库里 endpoint 28 从 `mirror` 变回了 `standalone`。

**根因:** 14:52:59 有人从**已提交的树**跑了一次 rebuild。当时 `flake.lock` 里
max 的 bump 只在工作区,没提交:

```
committed flake.lock max rev: 7ef8ee35   ← 当天所有工作之前
工作区 flake.lock max rev:   bb64147
```

于是 gen 338 把当天三次部署一起换掉了:

```
gen 336  14:32:20  max=nh8qv2ym   iMessage @ 修复
gen 337  14:50:33  max=3g7mrkdf   镜像
gen 338  14:52:59  max=m3xf7ssv   ← 从 committed tree 构建,退回 7ef8ee35
```

直接 grep 两个 build 的源码快照,不用猜:

```
gen 337 的 source: mirrorQQGroup 8 次
gen 338 的 source: mirrorQQGroup 0 次,anchorSelf 也 0 次   ← 连 @ 修复都没有
```

**回滚不是"少了个功能",它会改数据。** 旧 max 的 `iMessageWorker` 里
`EndpointStandalone` 和 `Nothing` 是写死的,启动时执行

```sql
UPDATE conversation_endpoints SET endpoint_mode = 'standalone' ... WHERE endpoint_id = ?
```

把 endpoint 28 降了级。max 那边配置是权威、每次开机覆盖 DB,所以**把二进制换旧等于
让它按旧配置重写状态**。这类设计下,回滚一个版本和回滚一次数据迁移是同一件事。

**误导我的地方:** 我先去查镜像的代码和扇出 SQL 了。14:50 拓扑对、14:53 拓扑错,
中间只隔三分钟,第一反应是条件写错或者配置没生效。真正的线索是日志里少了一个字段:

```
14:50:37 iMessage worker started  endpoint_id=28 mode=mirror native_replies=true
14:53:03 iMessage worker started  endpoint_id=28 native_replies=true      ← 没有 mode
```

`mode` 是当天新加的字段。**它不是值变了,是根本没打印** —— 说明换掉的是二进制,不是
数据。两行并排看才反应过来。教训:排查"刚才还好现在不好"时,先确认跑的还是不是同一个
东西,再去看它的行为。

**AGENTS.md 早就写了这条。**「After a rebuild: commit and push promptly」下面第一句就是
"A machine running code that is not on the remote is unreproducible. The next deploy
from a clean checkout silently reverts it, and nobody sees a conflict — the change just
disappears."我跳过了 rebuild 前的 freshness check,而那一步正是会发现 flake.lock
未提交的地方。

**修复:** 回到 gen 337 激活 —— endpoint 28 自愈成 mirror,因为新二进制读得到
`mirror_qq_group`,不用手改数据。然后提交推送 `flake.lock` 与 `system.nix`。验证是从
**已提交的干净树**重新构建,和正在跑的系统同一个 store path:

```
built:   /nix/store/pl7r7p25...-nixos-system-h610
running: /nix/store/pl7r7p25...-nixos-system-h610
```

## 2026-08-17 · h610 冷启动后 headscale 对外失联 13 小时 —— nginx 和 tailscaled 互等 {#nginx-tailnet-bind-deadlock}

**症状:** h610 在 10:45 硬崩(日志戛然而止,没有任何 shutdown 序列),22:38 重新
开机之后,tailnet 一直没有恢复。人还能从公网 ssh 进去,`systemctl status
headscale` 是 active、进程在跑、日志在刷 —— 但外面所有节点都连不上。

**headscale 本身从头到尾没出过问题。** 它监听 `127.0.0.1:8080`,一直好好的;
headplane-agent 能连上是因为走 loopback。真正挂掉的是它前面的 nginx:

```
× nginx.service - failed (Result: start-limit-hit) since 22:39:04
  nginx-pre-start: bind() to 100.64.0.3:80 failed (99: Cannot assign requested address)
```

**根因是一个自锁的环:**

```
nginx 起不来
   └─ 要 bind 100.64.0.3:80          (kennethbot 那个 tailnet-only 的 server 块)
        └─ 这个地址由 tailscaled 分配
             └─ tailscaled 登录不上
                  └─ 要连 https://tailscale.imdomestic.com:8443/key
                       └─ 解析到 114.225.151.40:8443 = h610 自己的公网口
                            └─ connection refused ← 因为 nginx 没起来
```

三个证据同时成立才敢下这个结论:

| 探针 | 结果 |
|---|---|
| `ip -brief addr show tailscale0` | 只有 `fe80::/64`,**没有 IPv4** |
| `tailscale status` | `You are logged out. fetch control key: … connect: connection refused` |
| `ss -lntp \| grep 8443` | 空 —— 没有任何监听者 |

**为什么不自愈:** `Restart=always` 看着像会一直重试,但 `StartLimitBurst=5`
在 51 秒内(22:38:13 → 22:39:04)就被耗尽,systemd 从此拒绝再启动它。
`Restart=always` 和"永远会重试"不是一回事。

**为什么以前没事:** 这个环一直都在。热重启时 tailscaled 常常能从状态文件里
快速恢复地址,赶在那 5 次重试窗口内;这次冷启动 + 前面 12 小时宕机,赶不上了。
**能自愈的竞态和不能自愈的死锁,区别只在于运气。**

**救火:**

```bash
sysctl -w net.ipv4.ip_nonlocal_bind=1
systemctl reset-failed nginx.service && systemctl start nginx.service
```

`reset-failed` 不能省 —— 不清掉 start-limit 计数,`start` 会被 systemd 直接
拒绝,而且不给任何解释。

**永久修法:** `boot.kernel.sysctl."net.ipv4.ip_nonlocal_bind" = 1`(允许绑定
尚不存在的地址,从根上打断环)+ `systemd.services.nginx.startLimitIntervalSec = 0`
(别再永久放弃,后者防的是别的晚到资源,比如 ACME 证书)。两条都在
`nixos/hosts/h610/system.nix`。

**最值得记的一条:一个只服务内网的 server 块,可以把整台机器的对外服务全部
带走。** nginx 的 config test 是全有或全无 —— `kennethbot.inner.imdomestic.com`
这个只给 tailnet 用的面板绑不上地址,连带 8443 上的 headscale 和订阅端点一起
起不来。凡是 listen 到"要等别的服务才存在"的地址上,都有这个性质。

---

## 2026-08-16 · tailnet 上的 web 面板在浏览器里全是 502,curl 却全绿 {#tailnet-panels-502}

**症状:** 刚部署好的 headplane,浏览器开 `http://100.64.0.3:3001/admin` 返回
502。服务本身没问题 —— h610 上 `systemctl is-active headplane` 是 active、
`ss -ltn` 看得到 `100.64.0.3:3001`,从 h610 本地和从 mac 上 curl 都拿到 302。

**这不是 headplane 的问题,而且不只 headplane。** 走代理时整个 tailnet 的面板
都是 502:

```
http://100.64.0.3:3000/    (Grafana)      502
http://100.64.0.5:9090/ui  (metacubexd)   502
http://100.64.0.3:9009/    (Prometheus)   502
```

**根因是 mac 上的 Clash Verge。** 三种写法的结果不一样,而差别正好指出机制:

| 写法 | 直连 | 经 `-x 127.0.0.1:7897` |
|---|---|---|
| `http://h610:3001/admin`(MagicDNS 短名) | 302 | **302** |
| `http://h610.inner.imdomestic.com:3001/admin` | 302 | 502 |
| `http://100.64.0.3:3001/admin` | 302 | 502 |

- **裸 IP:** Verge 的系统代理 bypass 用的是它的默认表(`use_default_bypass:
  true` + `system_proxy_bypass: null`),里面有 `127.0.0.1` / `192.168/16` /
  `10/8` / `172.16/12`,**唯独没有 `100.64.0.0/10`**。浏览器于是把 tailnet
  地址交给了 mihomo。规则文件里其实有 `IP-CIDR,100.64.0.0/10,DIRECT,no-resolve`
  (主配置第 153 行),但当前 profile 挂着 `script` 扩展 —— **live 配置和文件里
  读到的不是一回事**,照样 502。
- **FQDN:** 命中 `DOMAIN-SUFFIX,imdomestic.com,DIRECT`,可 DIRECT 要 mihomo
  自己解析,而它那套 DNS 不认 `100.100.100.100`;TUN 模式又劫持了 DNS,
  `dig h610.inner.imdomestic.com @1.1.1.1` 返回 `198.18.0.4` —— fake-ip 段,
  连不出去。
- **短名能过**是因为它走系统 resolver + 搜索域 `inner.imdomestic.com`,直接落到
  `100.100.100.100`。

**修法:** 面板地址一律用 MagicDNS 短名(`http://h610:3001/admin`)。想让裸 IP
也能用,得在 Clash Verge 的系统代理 bypass 里加 `100.64.0.0/10` —— 那是 GUI
应用自己的配置,不归这个仓库管。

**最值得记的一条:`curl` 验证不出这个问题。** curl 不读 macOS 系统代理设置
(只认 `http_proxy` 环境变量,那台没设),所以它天然绕过 Verge,三种写法全是
302。要复现浏览器那条路必须显式 `curl -x http://127.0.0.1:7897 ...`。这和
[#dae-breaks-lego-dns01](#dae-breaks-lego-dns01) 那次正好反过来 —— 当时是 curl
成功而 openssl 失败,这次是 curl 全绿而浏览器全挂。**判定一个服务"没问题"之前,
先确认你的探针和真实使用者走的是同一条路。**

---

## 2026-08-15 · 加了一台机器,`nix flake check` 就撑爆 runner {#deploy-schema-timeout}

**症状:** `flake-check` 工作流里的 `nix flake check` job,卡在

```
checking derivation checks.x86_64-linux.deploy-schema...
```

十几分钟不动,然后 `exit code 143`(SIGTERM)。日志里没有 OOM、没有磁盘告警,
所有 NixOS 配置在这之前都已经检查通过。

**触发点:** 最后一次绿是 2026-08-14 11:31,之后进来的第一批就是
`4a90b29 added h310` 那几个 commit。h310 进了 deploy 节点,还带 4 个 home:

```
deploy 节点数 9,profile 总数 35
h310: [home-fendada, home-hank, home-kenneth, home-linwhite, system]
```

**机制:** `checks` 原本是 `deployLib.deployChecks self.deploy` —— 吃的是**整个**
deploy,于是 `nix flake check` 在一个进程里深度展开 9 个节点、35 个 profile
(其中约 26 个是 home)。注意用的是 `--no-build`,所以卡的是**求值**不是构建。
再加一台带 4 个 home 的机器就越过了 runner 的资源线。

**排查时踩的坑(值得记):** 一开始怀疑是同一天开的 `nix.gc` 改了所有 host 的
closure、导致缓存全失效。**这个猜测是错的** —— 翻我第一个 commit 之前的三次
run,签名完全一样(14m32s / 12m57s / 12m24s,全部卡在 deploy-schema、全部 143)。
比对「最后一次绿之后进来了什么」比对着现象猜快得多。

**修法:** 拆成每台一个,并从 `checks` 挪到非标准输出 `deployChecks`:

- `nix flake check` 不再碰它(只会说一句 "unknown flake output",已在 ci.yml 的
  警告白名单里)。本地实测从「跑不完」变成 **21.5 秒**。
- 真正的验证挪进矩阵 job:那边每台**本来就**求值过自己的 toplevel,顺手验自己
  这一个节点几乎不要钱。而且从「一个大 check」变成「每台一个」,哪台坏了一眼
  看得出来。
- 顺带补上一个真实缺口:矩阵原本只验 system 不验 home
  (`just switch` 也是 system only),现在每台会一并求值自己的 home profile。

矩阵覆盖的机器比 deploy 节点多(笔记本、WSL、没有 tsIp 的那些),CI 里用
`nix eval` 探一下 attr 存不存在来跳过,而不是再维护一份主机名单 —— 那种名单
一定会和 `mkDeployNodes` 的判据漂移。

---

## 2026-08-15 · CI 连红 8 次而本地全绿 —— Nix 版本对重复属性的宽容度不同 {#nix-dup-attr-ci}

**症状:** `flake-check` 连续 8 次失败,而本地 `nix eval` 17 台全过、
`nix-instantiate --parse` 也过,怎么试都复现不出来。

**错误:**

```
error: attribute 'firewall' already defined at nixos/hosts/tank/system.nix:376:5
at nixos/hosts/tank/system.nix:250:3
```

文件里同时有:

```nix
networking.firewall.interfaces.tailscale0.allowedTCPPorts = [2049];   # 250 行
...
networking = { ... firewall = { ... }; ... };                         # 371-381 行
```

**根因是 Nix 版本差异,不是配置逻辑错。** 小实验:

```nix
{ a.b.c = 1; a = { b = { d = 2; }; }; }
```

- 本地 Determinate Nix 3.21.9 (2.34.8):**合并**成 `{ a.b = { c = 1; d = 2; }; }`
- CI 的 `cachix/install-nix-action@v27` 装的旧 Nix:**报错**

所以「本地绿、CI 红」而且本地无法复现 —— 差别不在代码,在跑代码的那个 Nix。

**修法:** 把同一个 `networking.firewall` 的定义合并到一个块里。tank 和 h610 各
有一处(h610 那处当时还没炸,是 tank 修好后的下一颗雷)。改完两台的 toplevel
drvPath **与改前逐一比对完全一致** —— 纯结构调整,语义零变化。

**留下的护栏:** 两个 firewall 块上面都写了「别在文件别处再写
`networking.firewall.xxx =`」。扫描全仓库的命令:

```sh
for f in $(find nixos -name "*.nix"); do
  b=$(grep -cE "^\s*networking\s*=\s*\{" "$f"); d=$(grep -cE "^\s*networking\.[a-zA-Z]" "$f")
  [ "$b" -gt 0 ] && [ "$d" -gt 0 ] && echo "$f"
done
```

**更值得记的一点:** 「我本地验过了」在这个仓库里不足以证明 CI 会绿 —— 本地是
Determinate Nix,CI 是 install-nix-action 的 stock Nix,两者对语法的宽容度不同。

---

## 2026-08-15 · 手机 QQ 图片转半天才出来 —— mihomo 静默丢掉了所有 QUIC {#quic-blackhole}

**症状:** 换到 mihomo 之后,手机 QQ 看图要转很久才出来。其它上网感觉正常。

**原因:** 规则第一条是无条件的
`AND,(NETWORK,UDP),(DST-PORT,443),REJECT` —— 把**所有** QUIC 都拦了。dae 时代
没有任何等价规则,是换 mihomo 引入的。

关键不在于拦,而在于**拦的方式是静默丢包**。实测从 LAN 往 UDP/443 发包,3 秒内
零响应、也没有 ICMP port unreachable。客户端拿不到「此路不通」的信号,只能把
QUIC 握手超时整个等完才回退 TCP —— 表现就是图片转半天然后突然出来。要是回一个
ICMP,客户端会毫秒级回退,根本察觉不到。

**影响面(r6s,一天):** 拦掉 22,074 个连接,其中 **42%(9,467 个)打的是国内
目标** —— 本来就该 DIRECT,拦它纯亏。被拦的里面有 `shquic.weixin.qq.com`(腾讯
自己的 QUIC 入口)、腾讯上海的 `101.227.133.99`、以及南京本地的 CDN 边缘节点
(单台设备一天撞 1,186 次)。

**排除掉的两个嫌疑:**

- *路由错了*:走代理的连接里一条腾讯域名都没有。QQ 拿图是直连 IP
  (`multimedia.nt.qq.com.cn`、`gchat.qpic.cn` 在 3 天日志里一次都没出现),
  匹配 `GEOIP(cn) → DIRECT`,正确。
- *中转性能*:同一个腾讯云 CDN 文件,LAN 客户端经 mihomo 中转 62 MB/s,比 r6s
  自己直连的 36 MB/s 还快。userspace 中转不是瓶颈。

**修法:** 拦 QUIC 的唯一理由是逼客户端回退 TCP(反向隧道对 UDP 支持差),而这个
理由**只对要进代理的流量成立**。所以按出口拆:每个 `,im` 的 GEOSITE 前面配一条
同域的 QUIC REJECT,兜底的 `MATCH,im` 前面再放一条无条件的;直连目标全部保留
QUIC。TCP 的规则顺序一条没动。

---

## 2026-08-15 · r6s 根从 eMMC 迁到 SD 卡,中途失联一小时 {#r6s-root-migration}

**影响:** 全家断网约一小时,人工拔电九次。

**背景:** r6s 的 eMMC 28G 只剩 12G,升 nixpkgs 时 `nixos-rebuild` 撞过 ENOSPC;
同时它 `life_time` 已经 0x03(用掉 20~30%),而 19.7 GB/天的写入里 92% 来自
journald(mihomo info 级日志 49 万行/天)。所以把根迁到一张 256G 的 SD 卡上。

**直接原因:步骤顺序错了。** 迁移脚本先做完 rsync 并卸载,**之后**才
`nixos-rebuild boot` 生成新一代。新一代的 closure 因此不在新根上,内核起来了、
f2fs 根也挂上了,但 `init=/nix/store/<hash>/init` 指向一个不存在的路径,卡死在
stage-1 —— 无头机器上表现为彻底失联。

验证方法(现在写进了迁移流程):

```sh
INIT=$(grep ^options /boot/loader/entries/nixos-generation-N.conf \
       | tr " " "\n" | grep ^init= | cut -d= -f2)
[ -x "/mnt/新根${INIT}" ] || 别重启
```

**为什么自动回退没生效(拔九次而不是三次):**

1. `bootctl set-oneshot` 在这块板子的 EDK II 上**不持久** —— 变量写进 efivarfs
   能读回,重启后就没了。第一次尝试因此根本没加载新一代,直接起了旧的。
   EFI 变量在这台机器上不可靠,只能用 ESP 上的**文件**机制。
2. 改用 boot counting(文件名 `nixos-generation-N+3.conf`)之后,又在
   `loader.conf` 里写了显式的 `default nixos-generation-114*`。**那个 glob 会把
   已经被标记为坏的条目也强行选中**,于是回退链失效。去掉 `default` 让
   systemd-boot 按自然顺序选(最高代且未标坏),3 次失败即自动回退。

**走过的两条弯路(都是错的,记下来免得重犯):**

- *以为是 ESP 撑满*。/boot 当时确实 91% 满,但比对 initrd 在 ESP 上和 store 里的
  大小是**完全一致**的,没有截断。
- *以为是 f2fs 模块没进 initrd*。`nix eval` 显示 `modules-load.d/nixos.conf`
  内容一直是对的;从 initrd 里提取失败是我的 cpio 用法有问题,不是配置问题。

**顺带查清的事实:**

- 卡实测:顺序写 48 MB/s、读 66 MB/s,4K 同步写 1630 IOPS(裸块)。持续写 6 GB
  全程钉在 48 MB/s,**没有 SLC 缓存崖**。
- 公平对比(都经文件系统)eMMC 反而更快:顺序 141 vs 46.5 MB/s、4K 同步写
  1075 vs 737 IOPS。**迁移的理由是空间和保护 eMMC,不是性能。**
- 迁移后 eMMC 写入归零,SD 上稳态约 9.7 GB/天 —— 比原来 eMMC 上的 19.7 低一半,
  和选 f2fs 的理由(log-structured 对 4 MB 擦除块写放大更低)方向一致。

相关:[r6s 恢复手册](runbooks/r6s.md)

---

## 2026-08-15 · SD 卡写入告警的阈值和窗口是怎么定出来的 {#sd-card-write-threshold}

**背景:SD 卡没有健康指标可读。** eMMC 有 `life_time` / `pre_eol`
(`/sys/block/mmcblk*/device/`),SD 卡什么都不暴露 —— 它是毫无预兆地坏。累计
写入量是唯一能拿到的磨损替代指标。

所以这条规则盯的是**速率异常**,不是绝对寿命。绝对寿命 Prometheus 存不住
(retention 90 天),要长期跟踪只能手工记账。速率异常才是能自动抓的:写入量
突然翻几倍意味着有东西在失控地写(跑飞的日志、重试循环),那才是真正会提前
烧掉卡的情形。

**阈值 40 GB/天的来历**(2026-08-15 实测全 fleet 稳态):

| 设备 | GB/天 |
|---|---|
| r6s mmcblk0(SD 根,f2fs) | 9.7 ← 最高的一台 |
| r2s mmcblk0 | 3.1 |
| r5s mmcblk1 | 2.2 |
| r6s mmcblk1(只剩 /boot) | 0.0 |

r6s 迁到 SD 之前在 eMMC 上是 19.7 GB/天(92% 来自 journald),也就是说"正常但
偏高"能到 20。取 40 = 稳态最高值的 4 倍、历史最坏值的 2 倍。

**窗口用 24h 不是 6h,这是拿真实数据试出来的。** 写完规则先在 h610 的
Prometheus 上跑了一遍:6h 窗口下 r6s mmcblk0 报 103 GB/天,直接触发 —— 那不是
故障,是当天迁移的两次 14GB rsync 加 6GB 写测试落在窗口里。6h 窗口 + `for 6h`
意味着一次大操作能让它响最多 12 小时。换 24h 窗口后同一时刻降到 25.7,不触发;
等那批写入滚出窗口会回到 ~10。

**教训:告警规则上线前拿实测数据验一遍**,否则第一周就把群刷炸,然后所有人
开始无视这个群。相关:[#r6s-root-migration](#r6s-root-migration)。

---

## 2026-08-15 · 这个 fleet 从来没跑过 GC,而补上的时候漏了 darwin 分支 {#nix-gc-never-ran}

**症状:** 升 nixpkgs 时 `nixos-rebuild` 撞 ENOSPC。

**根因:GC 一次都没跑过。** r6s 上实测 `nix-gc` / `nix-optimise` 两个 unit 是
`linked, ignored` —— 有 unit 文件、没 timer。8 代 generation 堆着,nix store
11G,而根分区总共才 28G。

**保留期取 30d 而不是原来注释里写的 1w:** generation 是出事时唯一的回退手段,
一周太短。30 天既能压住增长,又留得下足够的回滚余地。

`randomizedDelaySec` 是因为这些机器的 timer 会同时到点 —— h610 上并发的 GC
加上正在跑的构建,把内存打满过一次(见 `modules/monitoring/alerts.nix` 里
MemoryPressureHigh 那条)。

**当天的二次事故:漏了 darwin 分支,4 台 darwin 全部求值失败。** `modules/nix.nix`
被 `darwin/profiles/base.nix` 一起 import,而 nix-darwin 那边 `dates` /
`randomizedDelaySec` 根本没有对应选项(它用 launchd 的 `interval`),并且
`nix.gc.automatic` 要求 `nix.enable` —— 那几台跑的是 Determinate Nix,
`nix.enable` 是关的,GC 由它自己管。**本地只验了 nixos 就推了。** 这正是
AGENTS.md 里"逐台验证求值"那条规矩的由来。

---

## 2026-08-14 · 开一个交互 zsh 要 1458ms —— 两个 compinit 互相判废对方的 dump {#zsh-double-compinit}

**症状:** 这台 mac 上开一个交互 zsh 要 1458ms,其中约 1170ms 是补全缓存**每次
启动都在重建**。

**根因:有两个 compinit 抢同一个 `~/.zcompdump`。**

1. nix-darwin 的 `/etc/zshrc`(`programs.zsh.enableCompletion`)跑一次
2. home-manager 生成的 `.zshrc` 再跑一次

两次之间 home-manager 往 `fpath` 里塞了插件目录,所以第二次数到的文件数和第一次
不一样。而 compinit 复用 dump 的条件正是「dump 头一行记的文件数 == 这次数到的」
—— 于是两边永远互相判定对方的 dump 失效:每开一个 shell 就重扫三千多个补全
文件、重写 89KB 的 dump 两遍。给 home-manager 那次一个 `-d` 指向**自己的** dump
文件,两边就不打架了。

**fpath 里还有一堆重复目录:** `~/.nix-profile`、`/run/current-system/sw`、
`/nix/var/nix/profiles/default` 三条路径指向 store 里同一份 zsh(各 1233 个
文件),macOS 上还要再算一份自带的 `/usr/share/zsh/5.9` —— 跟正在跑的 5.9.1
都不是同一个版本。`typeset -U` 去不掉,因为路径字符串本身不同。

**去重时只拿解析后的真实路径当 key,保留原来的写法。** 直接把 fpath 换成
`/nix/store/...` 的真实路径会出事:compaudit 判断安全性时会一路检查父目录,走到
group-writable 的 `/nix/store` 就把整个 fpath 判成 insecure,于是系统那份
compinit 弹出交互确认 —— 在没有 tty 的嵌套 shell 里直接 "initialization
aborted"。而 `~/.nix-profile/...` 这种写法它只看软链本身,不会走到 `/nix/store`。

`-C` 是在此之上再跳过"有没有新补全"的扫描。代价是装了新工具 dump 不会自己更新,
所以配了 activation 在每次 home-manager 切换后删掉它。

---

## 2026-08-09 · tank 的默认构建并发是灾难性超额订阅 {#tank-build-concurrency}

**症状:** 一次 ARM 构建期间,tank 上 load1 = 42、CPU 93%、47 个 `qemu-aarch64`
进程,连 node_exporter 的抓取都从 ~20ms 涨到 **504ms**。

**机制:** 默认值在这台上是超额订阅(和它是不是构建机无关,自己编东西也一样):

```
max-jobs = auto  → nproc = 20,而这是 E5-2666 v3,10 物理核 / 20 线程
cores    = 0     → 每个构建再用满 20
```

最多 20 个并发构建 × 每个 20 路并行 = 400 个进程抢 10 个核。

**关键在于这不是"用满硬件",而是比不超额还慢** —— 上下文切换的开销吃掉了并行
收益。ARM 构建全是 QEMU 用户态模拟,纯 CPU 密集、吃执行单元,SMT 在这种负载下
几乎没有增益,按线程数配等于按两倍物理核配。

**修法:** 6 × 2 = 12 路并行,略高于 10 个物理核(构建有一部分时间在等 I/O),
剩下的留给这台上跑着的 matrix-synapse、postgres、minecraft、samba、
Prometheus/Grafana。

---

## 2026-08-09 · h610 摘掉 binfmt —— 问题是溢出,不是抢跑 {#h610-drop-binfmt}

h610 以前是 deploy-rs 的构建机,靠 QEMU 模拟给 r6s/rpi4/r5s 那几台 SBC 编闭包,
那个角色已经交给 tank 了。摘掉 binfmt 的理由**是溢出,不是"抢在 tank 前面"**。

**nix 的调度本来就是远程优先:** `derivation-building-goal.cc` 先问 build hook,
hook 在 tank 有空闲 slot 时就 accept,所以 ARM 构建本来就会去 tank。

**但 binfmt 会把 `aarch64-linux` 加进 `extra-platforms`**,于是
`build-remote.cc` 里的 `couldBuildLocally` 为真;一旦 tank 的 16 个 slot 全占满,
hook 返回 **decline 而不是 postpone** —— 溢出的 ARM 构建就落到这台 12 核 /
15 GiB 的机器上用 QEMU 跑。那是最坏的组合,而这台当天已经 OOM 两次。

摘掉之后那种情况变成 postpone(排队等 tank),不再有慢速回落。**代价:** tank
不可达时这台编不了 ARM(直接失败而不是慢慢磨),`just build-local <arm-host>`
在这台上也不再可用 —— 那条路本来就慢到没有实用价值。

相关:[#tank-build-concurrency](#tank-build-concurrency)。

---

## 2026-08-09 · deploy 改成在目标机构建 {#deploy-remote-build}

**默认(`remoteBuild = false`)是发起方组装完整闭包再 `nix copy` 过去**,那意味着
发起方要把目标平台的全部产物在本地物化一遍。实测 `deploy .#r6s`:发起方要下载
641 MiB / 549 个路径,而这些路径 **r6s 自己已经有 88%**(上一代 generation
留下的)。抽样 60 个"待下载"路径,r6s 上有 53 个,h610 上一个都没有。

**这部分开销 remote builder 帮不上忙** —— 那些路径是缓存命中的**下载**不是构建,
而 `buildMachines` 只 offload 构建。

顺带解决另一件事:ARM 目标机原生构建比拿 x86 机器 QEMU 模拟快得多。实测同一个
derivation(drv 哈希一致),r6s 原生 4.3s,tank 模拟 15.7s —— 快 3.7 倍,尽管
tank 有 20 线程而 r6s 只有 8。

**代价:** 目标机得自己扛构建。对 rpi4 这种弱机,遇到真要编的大东西会慢。

**⚠️ 当前状态和上面这段结论相反,注意别被误导。** `lib/mkDeployNodes.nix` 里那行
现在是注释掉的(commit `0645dfa` "disable remote build and added dev on marble"
把 `remoteBuild = true;` 改成了 `# remoteBuild = false;`),而 deploy-rs 的默认
值就是 false。**所以现在实际是在发起方构建。** 后果:从 mac(aarch64-darwin,
没有 builders)部署任何 linux 主机都必须显式加 `--remote-build`,否则会尝试本地
构建 x86_64-linux 然后失败。2026-08-16 踩到一次。

---

## 2026-08-08 · headscale 的 SSH 策略有三个坑,照抄 tailscale 官方示例会踩 {#headscale-ssh-policy-traps}

策略在 `nixos/hosts/h610/system.nix` 的 headscale `policy` 里(`ssh` 段)。

**1. `dst` 不能用 group。** headscale 的校验里 Group 不是合法的 SSH destination
(实测报 `alias *v2.Group is not supported for SSH destination`)。允许的是 tag、
`autogroup:self/member/tagged`,以及"同一个人自己的用户名"。

这里用 `autogroup:member` —— 它是"所有用户拥有的非 tag 节点",正好覆盖全部机器,
**不需要给节点打 tag**。打 tag 反而会出事:tag 化的节点不再属于
`group:imdomestic`,上面那条 acl 的 `dst` 就匹配不到它们了。(同一个陷阱在
headplane agent 的 pre-auth key 上又出现了一次 —— 那把 key 也不能带 `--tags`。)

**2. `action` 必须是 accept,不能是 check。** check 要求发起方每隔一段时间
(默认 12 小时)在浏览器里重新认证一次,会直接打断 deploy-rs 和远程构建这类
非交互场景。

**3. `headscale policy check` 是必要条件不是充分条件。** 实测它能抓住第 1 条
(类型错误),但 `action: "check"` 和**漏写 `users`** 这两种它都照样报
"Policy is valid" —— 尽管源码里就有 `ErrSSHUsersMustBeSpecified`。**校验过了
不等于行为符合预期。**

改这一段要 rebuild + switch h610(策略是 nix store 里的文件)。需要频繁调试时
可以临时切 `policy.mode = "database"` 用 `headscale policy set` 热更新,定稿再
切回来。

---

## 2026-08-08 · tailscale SSH 在 r6s 上的实测行为 {#tailscale-ssh-r6s-probe}

记在这里免得以后重新推一遍。

- **不带任何密钥**(`IdentityFile=/nonexistent` + `IdentityAgent=none`)能以 root
  登进去 —— 认证确实走 tailnet 身份。
- **带密钥的 ssh 也照常能连**,但日志显示它同样是 tailscaled 处理的,只是策略
  放行了 —— 那把密钥根本没被用到。
- **来自 wireguard 地址(10.0.0.x)的连接仍然走 sshd**,publickey 认证,完全不受
  影响。**这是永远的退路。**
- 附带好处:tailscaled 会记 `audit: SSH login: user=root ...
  ts_user=hank@imdomestic.com node=h610...`。以前四个人共用一份 master
  authorized_keys 登 root,日志里分不出是谁,现在分得出。

一旦某台开了 `--ssh`,**从 tailnet 地址过去的 22 端口就由 tailscaled 接管**,
成败改由 headscale 的策略决定,带密钥也救不回来 —— 所以策略要先落地、节点后开。
策略本身的坑见 [#headscale-ssh-policy-traps](#headscale-ssh-policy-traps)。

---

## 2026-08-08 · Grafana 数据源加了 uid 之后整个服务起不来 {#grafana-provisioning-uid}

**症状:** 给数据源加上 `uid = "prometheus"` 之后 Grafana 直接起不来,浏览器
"refused to connect",而 Prometheus 和 Alertmanager 还好好的 —— 很容易往网络
方向排查。

**根因:** 给一个**已经存在于 `grafana.db` 里的**数据源改 uid,provisioning 会
报 "data source not found" —— 它按新 uid 去找要更新的记录,而库里那条是旧的
随机 uid。

**而 Grafana 把 provisioning 失败当致命错误,不是警告。** 数据源配错、看板
JSON 不合法,都会让整个服务拒绝启动。

**修法:** provisioning 里长期留一条"先删同名的再建",而不是手动删一次 ——
tank 万一从旧的 `grafana.db` 恢复,同样的冲突会再来一遍。删掉再建对一个纯声明式
的数据源没有任何代价:它不存查询、不存状态,uid 又是钉死的,看板的引用不会断。

---

## 2026-08-08 · r6s 和 rpi4 之间的直连只能走 IPv6,而隐私扩展会把它周期性打断 {#r6s-rpi4-ipv6-privacy}

**IPv4 直连在这一对之间结构性不可能。** 两边的 WAN v4 都是电信 CGNAT 地址
(r6s `100.84.115.12`,rpi4 `100.112.172.41`),双双落在 `100.64.0.0/10` 里,于是
互相被对方 tailscale 的反欺骗规则丢掉:

```
ip saddr 100.64.0.0/10 iifname != "tailscale0" drop
```

(同一条规则的另一个症状见 `modules/singbox` 里 autoRedirect 的说明。)

**所以只剩 IPv6,而隐私扩展会让临时地址定期轮换**,tailscale 通告出去的端点跟着
失效,直连就周期性断掉回落到 DERP。实测抓到过:r6s 把 rpi4 钉在
`2409:8a20:1951:a350:...` 上,而那时 rpi4 的首选临时地址已经换到
`2409:8a20:1905:228f` 前缀了 —— 用的是一个**还没过期但已不是首选**的旧地址,
等它彻底失效这条直连就断。

**取舍:** 隐私扩展防的是"通过接口标识符追踪这台设备",但这是路由器自己的 WAN
地址,运营商给的前缀本来就标识了这条线路,标识符稳不稳定几乎不增加暴露面。换来
唯一可用的直连路径不再周期性抖动。前缀本身仍会在 PPPoE 重拨时变,那躲不掉,但比
每天一次的临时地址轮换少得多。

---

## 2026-07-31 · dae 劫持 DNS,导致 lego 的 DNS-01 永远失败 {#dae-breaks-lego-dns01}

**影响:** h610 和 shanghai 从 7/31 起拿不到真证书,每天定时器跑一次、每次都是
`propagation: time limit exceeded ... NS ophelia.ns.cloudflare.com.:53 returned SERVFAIL`。

**根因不在 acme 也不在 Cloudflare,在 dae 劫持 DNS。** dae 把所有 53 端口流量按
自己的 `dns.routing.request` 改道(当时 `fallback: alidns`),**目的地址被丢弃**
—— 除非规则显式写 `-> asis`。而 lego 的传播检查恰恰是「绕开递归缓存、直连权威
NS 问一遍」,这个前提被 dae 拆掉了。

同一条 dig,应答标志一眼看出区别:

```
h610 / shanghai (dae 开) : flags: qr rd ra      ← 递归解析器答的
gizmo           (dae 关) : flags: qr aa rd      ← 真·Cloudflare 权威
```

于是 lego 的「问权威 NS」实际问到了 alidns,而 alidns 去查一条刚建几秒、
Cloudflare 托管、带 DNSSEC 的记录会返回 SERVFAIL,重试满 2 分钟后放弃 ——
从没让 LE 去验证过。手动「停 dae → 跑 order → 开 dae」能成,就是因为停掉之后
劫持消失。

**修法:** `--dns.propagation-wait 120s` 让 lego 完全不探测,固定等 120s 再让 LE
去验。LE 在境外,那里没有 dae。120s 是在 shanghai 上拿 LE staging 实测过的。

**不要用 `dnsPropagationCheck = false`:** 它展开成 `--dns.propagation-disable-ans`,
是把检查整个取消而不是换一种做法 —— lego 建完记录 2 秒就让 LE 去验,记录还没生效
→ NXDOMAIN。而且这两个标志互斥。

**后果不只是「少一张证书」:** shanghai 上 derper 会拿 NixOS 生成的自签占位证书
照常启动,而节点选 home DERP 只看 UDP 3478 的 STUN 延迟 —— 那个是通的。于是
tank/rpi4/r5s 都把 shanghai 选成了 home DERP,再连 TLS 时被拒。**一个证书坏掉的
DERP 比没有 DERP 更糟 —— 它会把节点吸过来再拒绝服务。**
