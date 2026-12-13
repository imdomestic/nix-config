# seraph 的灯：NixOS 下主板 ARGB（JARGB 2 机箱风扇、JARGB 3 水冷）和两条内存
# （阿斯加德女武神，ENE 灯控）恒亮橘红，和 Windows 的灯效区分开。
{
  lib,
  pkgs,
  ...
}: let
  color = "FF4000";
  openrgb = "${pkgs.openrgb}/bin/openrgb";
  # 内存所在的 SMBus；ENE 灯控在 0x71/0x73。
  dramBus = "i2c-0";
  dramBusName = "SMBus PIIX4 adapter port 0 at 0b00";

  # OpenRGB 把配置里没列出的探测器当作启用，所以白名单得列全：在没有任何设备的
  # 构建沙箱里跑一次让它写出完整的探测器表，再只留下这三个。别的 I2C 探测器会往
  # 总线上乱写，DDR5 上有写坏 SPD 的先例。
  openrgbConfig = pkgs.runCommand "openrgb-seraph-config" {nativeBuildInputs = [pkgs.openrgb pkgs.jq];} ''
    export HOME=$TMPDIR
    openrgb --noautoconnect -l >/dev/null 2>&1 || true
    cfg=$HOME/.config/OpenRGB/OpenRGB.json
    jq -e '.Detectors.detectors
      | has("ENE SMBus DRAM") and has("MSI Mystic Light Common") and has("MSI Mystic Light X870")' $cfg
    jq '{Detectors: {detectors: (.Detectors.detectors | with_entries(.value = (
      .key == "ENE SMBus DRAM" or .key == "MSI Mystic Light Common" or .key == "MSI Mystic Light X870"
    )))}}' $cfg > $out
  '';
in {
  boot.kernelModules = ["i2c-dev"];

  systemd.services.seraph-rgb = {
    description = "主板 ARGB 与内存设为恒亮橘红";
    wantedBy = ["multi-user.target"];
    after = ["systemd-udev-settle.service" "systemd-udevd.service" "systemd-modules-load.service"];
    path = [pkgs.coreutils pkgs.gnugrep pkgs.jq];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      RuntimeDirectory = "seraph-rgb";
      Environment = "HOME=/run/seraph-rgb";
      # 只给 hidraw 和内存那一条 SMBus：显卡的 I2C 总线、别的设备一概打不开。
      # 总线编号若变了，下面的名字检查会跳过内存，而不是去碰别的总线。
      DevicePolicy = "closed";
      DeviceAllow = ["char-hidraw rw" "/dev/${dramBus} rw"];
    };
    script = ''
      install -Dm644 ${openrgbConfig} "$HOME/.config/OpenRGB/OpenRGB.json"

      if [ "$(cat /sys/class/i2c-dev/${dramBus}/name 2>/dev/null)" != ${lib.escapeShellArg dramBusName} ]; then
        echo "${dramBus} is not the DRAM SMBus; leaving the memory alone" >&2
        cfg="$HOME/.config/OpenRGB/OpenRGB.json"
        jq '.Detectors.detectors["ENE SMBus DRAM"] = false' "$cfg" > "$cfg.new" && mv "$cfg.new" "$cfg"
      fi

      # 控制器的 hidraw 节点可能比服务晚出现，等主板灯控被识别到。
      for _ in $(seq 30); do
        devices=$(${openrgb} --noautoconnect -l 2>/dev/null | grep -E '^[0-9]+: ')
        if printf '%s\n' "$devices" | grep -q ': MSI MYSTIC LIGHT$'; then
          break
        fi
        devices=
        sleep 2
      done
      [ -n "$devices" ] || { echo "MSI Mystic Light not found" >&2; exit 1; }

      # 设备按编号选（两条内存同名）。主板的 ARGB 接口默认 0 颗灯，Direct 模式下就全灭；
      # 30 是这块板的上限，多于实际无害。颜色要逐个接口给，-c 只作用于最后选中的接口。
      set --
      while IFS= read -r line; do
        idx=''${line%%:*}
        case "$line" in
          *": ENE DRAM")
            set -- "$@" -d "$idx" -m static -c ${color} ;;
          *": MSI MYSTIC LIGHT")
            for z in 0 1 2 3; do
              set -- "$@" -d "$idx" -z "$z" -sz 30 -m direct -c ${color}
            done ;;
        esac
      done <<< "$devices"
      exec ${openrgb} --noautoconnect "$@"
    '';
  };
}
