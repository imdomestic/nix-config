# 根从 ext4 搬到 bcachefs 期间的临时配置，搬完删掉。
# 步骤、分区布局和回退方式见 docs/runbooks/seraph-bcachefs-root.md。
{
  lib,
  pkgs,
  utils,
  ...
}: let
  # 原 p4（ext4 根）的 PARTUUID。NVMe 编号每次启动都会变，只认 GUID。
  rootPartUuid = "e8c716ff-d60e-4c1f-a42c-934548694f84";
  rootPartDevice = "/dev/disk/by-partuuid/${rootPartUuid}";
  # p4 占着的 748 GiB（512 字节扇区）：前面是 ESP，后面是 Windows 的数据分区。
  regionStart = 383782912;
  regionSectors = 1568669696;
  gib = 2097152;
  ext4GiB = 300;
  swapGiB = 64;
  p4End = regionStart + ext4GiB * gib - 1;
  p6Start = regionStart + regionSectors - swapGiB * gib;
  p6End = regionStart + regionSectors - 1;

  shrinkScript = ''
    set -euo pipefail
    part=$(readlink -f ${rootPartDevice})
    name=''${part##*/}
    diskName=$(basename "$(readlink -f "/sys/class/block/$name/..")")
    disk=/dev/$diskName
    echo "root partition $part on $disk"

    if [ -e "/sys/class/block/''${diskName}p5" ]; then
      echo "$disk already has a partition 5; nothing to do"
      exit 0
    fi
    if [ "$(cat "/sys/class/block/$name/partition")" != 4 ] \
      || [ "$(cat "/sys/class/block/$name/start")" != ${toString regionStart} ] \
      || [ "$(cat "/sys/class/block/$name/size")" != ${toString regionSectors} ]; then
      echo "$part is not the 748 GiB partition 4 this was written for; leaving $disk alone"
      exit 1
    fi

    # 没有人从 initrd sshd 确认就不动盘：照常启动。
    echo "waiting up to 15 min: ssh -p 2222 root@10.1.2.194, then touch /run/seraph-shrink-go"
    for _ in $(seq 900); do
      [ -e /run/seraph-shrink-go ] && break
      sleep 1
    done
    if [ ! -e /run/seraph-shrink-go ]; then
      echo "no go; leaving $disk alone"
      exit 0
    fi

    rc=0
    e2fsck -f -y -C 0 "$part" || rc=$?
    if [ "$rc" -gt 1 ]; then
      echo "e2fsck exit $rc; not shrinking"
      exit 1
    fi
    target=$((${toString ext4GiB} * 262144))
    min=$(resize2fs -P "$part" 2>/dev/null | sed -n 's/^Estimated minimum size of the filesystem: //p')
    echo "minimum $min blocks, target $target blocks"
    if [ -z "$min" ] || [ "$min" -ge "$target" ]; then
      echo "cannot shrink to ${toString ext4GiB} GiB; leaving $disk alone"
      exit 1
    fi

    resize2fs -p "$part" ${toString ext4GiB}G
    blocks=$(dumpe2fs -h "$part" 2>/dev/null | sed -n 's/^Block count: *//p')
    bsize=$(dumpe2fs -h "$part" 2>/dev/null | sed -n 's/^Block size: *//p')
    echo "ext4 now $blocks blocks of $bsize"
    if [ "$bsize" != 4096 ] || [ -z "$blocks" ] || [ "$blocks" -gt "$target" ]; then
      echo "ext4 is not within ${toString ext4GiB} GiB; partition table left alone"
      exit 1
    fi

    sgdisk \
      -d 4 -n 4:${toString regionStart}:${toString p4End} -t 4:8300 -c 4:NixOS-root \
      -u 4:${lib.toUpper rootPartUuid} \
      -n 5:${toString (p4End + 1)}:${toString (p6Start - 1)} -t 5:8300 -c 5:seraph-bcachefs \
      -n 6:${toString p6Start}:${toString p6End} -t 6:8200 -c 6:seraph-swap \
      "$disk"
    sgdisk -p "$disk"
    partx -u "$disk" || true
    partx -a "$disk" || true
    udevadm settle
    mkswap -L seraph-swap "/dev/''${diskName}p6"
    rc=0
    e2fsck -f -n "$part" || rc=$?
    echo "read-only e2fsck after the shrink: exit $rc"
  '';
in {
  # 从还在 ext4 上的系统里格式化、挂载新根。
  boot.supportedFilesystems = ["bcachefs"];

  # 根挂不上时 tailscale 起不来；LAN 上的 initrd sshd 是唯一的远程入口。
  # 10.1.2.0/24 由 gizmo 广播进 tailnet，路由没生效时用 ssh -J hank@gizmo。
  boot.initrd = {
    availableKernelModules = ["r8169"];
    network = {
      enable = true;
      ssh = {
        enable = true;
        port = 2222;
        # 专用 key，走 boot.initrd.secrets：nixos-rebuild boot 之前先在 seraph 上生成。
        hostKeys = ["/etc/secrets/initrd/ssh_host_ed25519_key"];
        authorizedKeys = import ../../system/modules/ssh/keys.nix;
      };
    };
    systemd.network = {
      enable = true;
      networks."10-initrd-lan" = {
        matchConfig.MACAddress = "34:5a:60:4a:c2:40";
        networkConfig = {
          Address = "10.1.2.194/24";
          Gateway = "10.1.2.1";
        };
        linkConfig.RequiredForOnline = "no";
      };
    };
  };

  # 只在这一项里缩 ext4、建 bcachefs 和 swap 分区：用 bootctl set-oneshot 选它。
  specialisation.shrink-root.configuration = {
    system.nixos.tags = ["shrink-root"];
    boot.kernelParams = ["panic=10"];
    boot.initrd.systemd = {
      extraBin = {
        e2fsck = "${pkgs.e2fsprogs}/bin/e2fsck";
        resize2fs = "${pkgs.e2fsprogs}/bin/resize2fs";
        dumpe2fs = "${pkgs.e2fsprogs}/bin/dumpe2fs";
        sgdisk = "${pkgs.gptfdisk}/bin/sgdisk";
        partx = "${pkgs.util-linux}/bin/partx";
        mkswap = "${pkgs.util-linux}/bin/mkswap";
        sed = "${pkgs.gnused}/bin/sed";
      };
      services.seraph-shrink-root = let
        device = "${utils.escapeSystemdPath rootPartDevice}.device";
      in {
        description = "Shrink the ext4 root; carve the bcachefs and swap partitions";
        wantedBy = ["initrd.target"];
        requires = [device];
        after = [device];
        before = ["sysroot.mount" "systemd-fsck-root.service" "initrd-root-fs.target"];
        unitConfig.DefaultDependencies = false;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          TimeoutStartSec = "infinity";
          StandardOutput = "journal+console";
        };
        script = shrinkScript;
      };
    };
  };
}
