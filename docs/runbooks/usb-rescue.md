# x86_64 救援U盘

`nixosConfigurations.x86_64-rescue` 提供用于 encore、seraph 和其他 x86_64
机器的 NixOS 救援与安装系统。构建出的标准 USB 镜像使用 GRUB；encore 当前实机介质
的 UEFI ESP 已改为 systemd-boot，BIOS GRUB 路径保留。系统包含通用硬件驱动及固件，
根目录位于内存，安装介质以只读方式挂载。本地磁盘的分区、文件系统和固件启动项由
维护操作显式管理。

## 网络与登录

有线网卡通过 NetworkManager 自动获取 DHCP 地址。配置通过网卡类型匹配，
适用于不同的接口名称和 MAC 地址。现有 Wi-Fi 配置随U盘保留，合上笔记本
盖子后救援系统继续运行。

`root` 和 `nixos` 接受 linwhite 的 SSH 公钥，`nixos` 可以使用免密码 sudo。
SSH 关闭密码认证。局域网主机名为 `nixos-rescue.local`：

```sh
ssh root@nixos-rescue.local
```

seraph 的网线经 gizmo 的 `br-lan` 桥接到路由器，救援系统从路由器获取
`10.1.2.0/24` 网段地址。gizmo 的局域网地址为 `10.1.2.107`。需要从
Tailscale 网络进入该局域网时，可以使用：

```sh
ssh -J hank@gizmo root@<救援系统的局域网地址>
```

控制台提供 `ip -brief address` 和 `nmcli device status` 查询网络。
救援系统每次启动生成 SSH 主机密钥，重新连接时应核实主机密钥变化。

## 构建和写入

在 x86_64 Linux 构建机执行：

```sh
nix build .#nixosConfigurations.x86_64-rescue.config.system.build.isoImage
```

输出位于 `result/iso/`。`system/installers/grub-iso.nix` 使用 NixOS 的
UEFI GRUB 镜像及 `grub-mkrescue` 生成 ISO，系统内容和启动菜单均保存在
ISO 中。

Wi-Fi 凭据保存在受保护并被 Git 忽略的工作目录，文件名为
`installer-network.env`，提供 `INSTALLER_WIFI_SSID` 和
`INSTALLER_WIFI_PASSWORD`。制作最终镜像时执行：

```sh
xorriso -indev base.iso -outdev nixos-rescue.iso \
  -map installer-network.env /installer-network.env \
  -boot_image any replay
```

NetworkManager 从 `/iso/installer-network.env` 读取凭据。救援系统显式让
`NetworkManager-ensure-profiles.service` 等待该文件所在的 `/iso` 挂载，避免开机竞态
让凭据文件不可读、Wi-Fi profile 创建失败。最终镜像和U盘包含这些凭据，需要与原有
安装介质一样妥善保管。

构建磁盘镜像生成工具，再将包含凭据的 ISO 放入标准 GPT 磁盘镜像：

```sh
nix build .#nixosConfigurations.x86_64-rescue.config.system.build.usbImageBuilder \
  --out-link usb-image-builder
sudo ./usb-image-builder/bin/build-rescue-usb-image \
  nixos-rescue.iso .work/usb-image
```

输出为 `.work/usb-image/rescue-usb.img`。工具将救援文件生成为纯 ISO9660
数据镜像 `rescue-data.iso`，并将其写入第三分区。工具需要 Linux 的 loop
设备及挂载权限，输出目录应位于受保护、被 Git 忽略的工作目录中。
磁盘布局为：

| 分区 | 容量 | 格式 | 用途 |
| --- | --- | --- | --- |
| 第一分区 | 512 MiB | FAT32，EFI System Partition | `EFI/BOOT/BOOTX64.EFI` 和 GRUB 文件 |
| 第二分区 | 2 MiB | BIOS Boot Partition | GRUB BIOS 引导程序 |
| 第三分区 | 随 ISO 大小确定 | ISO9660，`NIXOS_RESCUE` | 完整救援系统和 Wi-Fi 配置 |

UEFI 和 BIOS 的 GRUB 均从第三分区读取系统启动菜单。UEFI 使用标准
可移动介质路径；在其他机器上启动无需提前登记固件启动项。

写入前通过设备型号、序列号、USB 总线及所有分区的挂载状态确认目标，
并备份现有安装镜像。将 `rescue-usb.img` 写入整个U盘，刷新缓存并逐字节
比较镜像覆盖范围，随后使用 `sgdisk --move-second-header` 将备份 GPT
移到实际设备末尾。重新读取分区表，检查 GPT 和 FAT32，再分别比较第一
分区与磁盘镜像、第三分区与 `rescue-data.iso`，确认文件系统内容一致。调整 GPT 后的整个
设备散列与原始磁盘镜像不同。

启动测试使用 QEMU/KVM，将镜像或实际U盘作为只读 USB 磁盘，分别检查
UEFI、BIOS、SSH 公钥登录、有线 DHCP、DNS、Wi-Fi 配置及维护工具。

## 当前介质

encore 上插着的 ELECOM MF-DAU3（序列号 `07083421BA974624`）于 2026-12-06 更新：

- p1 ESP：UUID `9CC9-7992`、PARTUUID `89a6b4ed-7286-4a3a-a33c-6f244d79ad71`。
  UEFI fallback 使用 systemd-boot，`loader.conf` 默认 `rescue.conf`、等待 5 秒；
  encore 固件的 `Boot0001` 指向该 ESP。救援 kernel/initrd 位于 ESP 的 `/boot/`。
- p2 BIOS boot 分区与 GRUB 文件保留，BIOS 路径仍由 GRUB 启动。
- p3 PARTUUID `473d1620-bb7d-4d9d-b2e5-c44637af7e55`，1.5 GiB ISO9660，label
  `NIXOS_RESCUE`，系统版本 `26.11.20261202.24fa04f`（内核 6.18.66）。其中包含
  Wi-Fi 凭据；NetworkManager profile 服务显式等待 `/iso/installer-network.env`
  挂载，避免启动过早时凭据缺失导致 Wi-Fi 不自动连接。镜像自带 bcachefs 内核模块
  （树外，`boot.extraModulePackages` + `kernelModules` 启动加载）与 `bcachefs-tools`
  （`mkfs.bcachefs` 等），可在离线状态下创建/挂载/迁移 bcachefs 根。
  当前 ISO SHA-256：`863c34f5b45d032e75dcbc477b8a0e10c749c2a02152d84fe987a55831c6b3ec`。

标准 `usbImageBuilder` 仍生成 GRUB-based 镜像；重新整盘写入后需重新应用 encore 的
systemd-boot UEFI overlay。此次更新前 ESP 和 ISO 分区的原始备份，以及当前含凭据的
ISO，保存在 encore 的 WD 盘 `/mnt/wd/`（不进 Git，按含 Wi-Fi 凭据的介质保护）。
U 盘适用于 Linux 驱动支持的 x86_64 机器；UEFI 启动需要关闭 Secure Boot。各机器的
分区与启动项见 [encore](../hosts/encore.md)、[seraph](../hosts/seraph.md)。
