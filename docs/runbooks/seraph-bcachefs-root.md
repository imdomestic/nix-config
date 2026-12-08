# seraph：根从 ext4 搬到 bcachefs

2026-12 进行中。临时配置在 `hosts/seraph/root-migration.nix`，搬完删掉。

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

## 1. 缩小 ext4（离线，在 initrd 里）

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

## 2. 复制到 bcachefs（在线）

在 ext4 系统里 `mkfs.bcachefs` p5，`rsync -aHAXS --one-file-system` 先跑一遍；
停掉所有服务和 nix-daemon 再跑一遍补差。新系统代把 `fileSystems."/"` 指向
bcachefs，装进 ESP 后用 `bootctl set-oneshot` 试启动；默认项仍是 ext4 那一代。

## 3. 合成一个分区（在线）

新根跑稳之后：删掉旧 p4，原位置建 300 GiB 的新分区，`bcachefs device add`，
`bcachefs device evacuate` p5，`bcachefs device remove` p5，删掉 p5，把 p4 扩到 p6
之前，`bcachefs device resize`。删旧根之前按 `fs-transfer/README.md` 检查
`~/.work` 里没推送的提交和 `localhost/ninfer` 镜像。
