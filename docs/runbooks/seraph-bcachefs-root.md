# seraph：根从 ext4 搬到 bcachefs

2026-12-08 完成。迁移期间的临时配置（`hosts/seraph/root-migration.nix`：initrd sshd、缩 ext4 和试启动
bcachefs 的两个 specialisation）已删掉，见 git 历史（`4d06578b`、`006808cf`）。

## 为什么这样搬

- **不 kexec。** kexec 失败没有退路，也不经过固件，不重置 USB 设备和 GPU。
  12-07 用 kexec 进 WD 盘上的 bypass，机器失联约三个半小时，直到人工重启。
- **不用外部中转盘。** 根有 316 GiB，WD 盘只有 120 GiB，已经拔掉。
- **不用跑在内存里的救援系统。** encore 当初在 U 盘救援系统里转换时，tmpfs
  在大量读写下频繁出错。这里只有缩 ext4 这一步离线，在 seraph 自己的 initrd 里做，
  读写都是盘到盘；大批复制在完整的系统里跑。
- **旧根留到新根验证完为止。** ext4 只能从尾部缩，所以 bcachefs 先放在尾部；
  确认新根能用后，再用 `bcachefs device evacuate` 在线把数据搬回前面，合成一个分区。

## 分区

都在 970 EVO Plus 2 TB 上原 p4 的 748 GiB 范围内（扇区 383782912–1952452607），
前面的 ESP（p3）和后面 Windows 的数据分区（p2）不动。

| 阶段 | p4 | p5 | p6 |
| --- | --- | --- | --- |
| 开始 | ext4 748 GiB | | |
| 缩小后 | ext4 300 GiB（PARTUUID 不变） | bcachefs 384 GiB | swap 64 GiB |
| 最终 | bcachefs 约 684 GiB | 删除 | swap 64 GiB |

swap 分区是给 Bonsai 转换用的（`system/modules/bonsai-conversion.nix`）：
bcachefs 没有 swapfile 支持，原来的 64 GiB `convert.swap` 已删除。
缩小前的 GPT 备份在 `/root/seraph-migration/gpt-before-shrink.bin` 和
ESP 上的 `/boot/seraph-gpt-before-shrink.bin`（`sgdisk --load-backup` 可恢复）。

数据分类见 seraph 上的 `~linwhite/fs-transfer/`（KEEP、CARRY、REGEN）。缩小 ext4
之前 KEEP 类打包在 encore 的 `~linwhite/seraph-keep-backup/keep.tar.zst`
（10.9 GB，sha256 `555de597…c445b6`）。encore 空间紧张：**新根上的数据核对完立刻删除。**

## 回退

- 每次试新东西都用 `bootctl set-oneshot`：只启动这一次，任何重置都回到默认项。
- 缩小那次启动带 `panic=10`；内核 panic 后 10 秒重启回默认项。
- initrd 里有 sshd（端口 2222，`system/modules/ssh/keys.nix` 里的 key，专用 host key 在
  `/etc/secrets/initrd/`），静态地址 `10.1.2.194`：

  ```sh
  ssh -p 2222 root@10.1.2.194             # 10.1.2.0/24 由 gizmo 广播进 tailnet
  ssh -J hank@gizmo -p 2222 root@10.1.2.194
  ```

## 1. 缩小 ext4（离线，在 initrd 里）——12-08 完成

12-08 11:40–11:49 JST：`e2fsck` 只优化了 extent 树，`resize2fs` 挪了约 144 GiB，
总共 9 分钟；之后只读 `e2fsck` 干净，p5、p6 建好，swap 启用。shrink-root 那一项已经
从配置里删掉；下面是它当时的做法。

那次启动后 NetworkManager 把 initrd 留下的静态地址当外部配置接管，没跑 DHCP，系统
里没有 DNS，smbd 的 `tailscale-bind-ready` 因此超时。`nmcli con up seraph-ethernet`
恢复；配置里加了 `boot.initrd.network.flushBeforeStage2 = true`。

`nixos-rebuild boot` 之后启动菜单里多一项带 `shrink-root` 标签的 specialisation。
它的 initrd 在挂根之前运行 `seraph-shrink-root.service`：

1. 等最多 15 分钟，直到有人从 initrd sshd 执行 `touch /run/seraph-shrink-go`；
   等不到就什么都不做，照常启动。
2. `e2fsck -f -y`，`resize2fs -P` 确认能缩到 300 GiB，然后 `resize2fs`。
3. 一次 `sgdisk` 改成上表「缩小后」的布局，`mkswap -L seraph-swap`。
4. 照常挂上（已缩小的）ext4，进入系统。

分区表在 `resize2fs` 成功、块数核对过之后才改；p5 已存在时整个服务直接跳过。

```sh
sudo bootctl list                                 # 找带 shrink-root 的那项
sudo bootctl set-oneshot <entry>.conf && sudo systemctl reboot
ssh -p 2222 root@10.1.2.194
journalctl -f -u seraph-shrink-root &             # 看着它
touch /run/seraph-shrink-go
```

## 2. 复制到 bcachefs（在线）——12-08 完成，17:39 起从 bcachefs 运行

第一遍 rsync 379 万个文件、262 GB，bcachefs 上占 232G；第二遍（服务停掉后）补了
9.7 万个文件、542 MB。bcachefs-root 那一项一次启动成功，之后根写进了
`hardware-configuration.nix`，specialisation 删掉，旧 ext4 那几代还留在启动菜单里。
第二遍到重启之间隔了三个半小时，旧 ext4 上这段时间只多了 Rex 终端快照、日志和
会自动重建的状态（k3s agent 证书、监控指标），没有拷过来。


p5 已格式化（`bcachefs format --fs_label=seraph-root --discard`，和 encore 一样不压缩），
UUID `a97d74ba-17f1-4cb3-b182-00734ea591be`，挂在 `/mnt/newroot`。

1. 服务照常运行时 `rsync -aHAXS --numeric-ids --one-file-system` 跑第一遍
   （排除 `/mnt`、`/tmp`、`/var/tmp` 的内容），日志在 `/root/seraph-migration/`。
2. `nixos-rebuild boot` 装上带 `bcachefs-root` specialisation 的一代：它的根指向上面的
   UUID，带 `panic=10`；根挂不上时进 emergency，10 分钟后（除非 `touch /run/seraph-stay`）
   重启回默认项。默认项仍是 ext4 那一代。
3. 停掉服务和 nix-daemon，`rsync --delete` 再跑一遍补差。
4. `bootctl set-oneshot` 选 bcachefs-root 重启。新根验证过后，把 bcachefs 写进
   `hardware-configuration.nix`、删掉 specialisation，再 `nixos-rebuild boot` 让它成为默认。
   然后立刻删掉 encore 上的 KEEP 备份。

## 3. 合成一个分区（在线）——12-08 完成

18:25–18:33 JST，脚本在 `/root/seraph-migration/step4-merge.sh`、`step4-resume.sh`。
`evacuate` 搬 232G 用了 6.5 分钟（500–900 MB/s）。系统 PATH 里没有 `sgdisk`，第一遍在改分区表前停下，
数据已经搬完，换成 nix store 里的 sgdisk 续上。合并后重启一次，从单个 684 GiB 分区正常启动。
旧的 ext4 系统代（52–55）已删除。


新根跑稳之后：删掉旧 p4，原位置建 300 GiB 的新分区，`bcachefs device add`，
`bcachefs device evacuate` p5，`bcachefs device remove` p5，删掉 p5，把 p4 扩到 p6
之前，`bcachefs device resize`。删旧根之前按 `fs-transfer/README.md` 检查
`~/.work` 里没推送的提交和 `localhost/ninfer` 镜像。
