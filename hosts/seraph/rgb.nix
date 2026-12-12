# seraph 的灯：开机把主板 Mystic Light（JAF、JARGB 1–3 上接的一切）设成恒亮橘红。
# 761-byte 控制器只有 Direct 模式，断电后回到固件灯效，所以每次开机设一次。
{pkgs, ...}: let
  color = "FF4000";
  openrgb = "${pkgs.openrgb}/bin/openrgb";
in {
  systemd.services.seraph-rgb = {
    description = "主板 ARGB 设为恒亮橘红";
    wantedBy = ["multi-user.target"];
    after = ["systemd-udev-settle.service" "systemd-udevd.service"];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      # OpenRGB 要往 $HOME/.config 写配置。
      RuntimeDirectory = "seraph-rgb";
      Environment = "HOME=/run/seraph-rgb";
      # 只给 hidraw：DDR5 的 SMBus 探测有写坏 SPD 的先例，/dev/i2c-* 一概打不开。
      DevicePolicy = "closed";
      DeviceAllow = ["char-hidraw rw"];
    };
    # 控制器的 hidraw 节点可能比服务晚出现，等它被识别到再设颜色。
    script = ''
      for _ in $(seq 30); do
        if ${openrgb} --noautoconnect -l 2>/dev/null | grep -q 'MSI MYSTIC LIGHT'; then
          # ARGB 接口在 OpenRGB 里默认 0 颗灯，Direct 模式下就全灭；30 是这块板的上限，
          # 多于实际灯珠无害。
          exec ${openrgb} --noautoconnect -d 'MSI MYSTIC LIGHT' \
            -z 0 -sz 30 -z 1 -sz 30 -z 2 -sz 30 -z 3 -sz 30 \
            -m direct -c ${color}
        fi
        sleep 2
      done
      echo "MSI Mystic Light not found" >&2
      exit 1
    '';
  };
}
