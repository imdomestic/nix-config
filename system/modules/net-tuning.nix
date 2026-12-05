# Where a small router's packet processing runs: each NIC's hardware IRQ on a
# core of its own, RPS/RFS spreading the protocol stack over the others, and
# socket buffers big enough for QUIC (Hysteria) and wireguard-go. Ring sizes
# belong in the NIC's .link (RxBufferSize=): a stmmac resets its link on
# `ethtool -G`. Measurements: docs/services/proxy.md#arm-net-tuning.
{
  config,
  lib,
  pkgs,
  ...
}: let
  inherit (lib) mkOption types;
  cfg = config.my.netTuning;

  ifaceOpts = {name, ...}: {
    options = {
      irqName = mkOption {
        type = types.str;
        default = name;
        description = "The name the IRQs carry in /proc/interrupts (a USB NIC's is its xhci controller's).";
      };
      irqCpus = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "1";
        description = "smp_affinity_list for every IRQ named irqName.";
      };
      rpsCpus = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "e";
        description = "Hex CPU mask for RPS on every RX queue; leave out the IRQ's own core.";
      };
      udpGroForwarding = mkOption {
        type = types.bool;
        default = false;
        description = "rx-udp-gro-forwarding on, rx-gro-list off: what Tailscale asks of a forwarding NIC. Useless under PPPoE.";
      };
    };
  };

  orDash = v:
    if v == null
    then "-"
    else v;
  tuneIface = name: i:
    lib.optionalString i.udpGroForwarding ''
      ethtool -K ${name} rx-udp-gro-forwarding on rx-gro-list off || true
    ''
    + ''
      tune ${lib.escapeShellArgs [name i.irqName (orDash i.irqCpus) (orDash i.rpsCpus)]}
    '';
in {
  options.my.netTuning.interfaces = mkOption {
    type = types.attrsOf (types.submodule ifaceOpts);
    default = {};
    description = "Per-interface IRQ, RPS and offload settings, applied at boot by net-tuning.service.";
  };

  config = lib.mkIf (cfg.interfaces != {}) {
    boot.kernel.sysctl = lib.mapAttrs (_: lib.mkDefault) {
      # quic-go asks for 7 MiB of socket buffer and falls back silently.
      "net.core.rmem_max" = 16777216;
      "net.core.wmem_max" = 16777216;
      "net.core.netdev_max_backlog" = 16384;
      # One softirq round handles more packets before yielding (time_squeeze).
      "net.core.netdev_budget" = 600;
      "net.core.rps_sock_flow_entries" = 32768;
    };

    # It would move the IRQs this pins.
    services.irqbalance.enable = false;

    systemd.services.net-tuning = {
      description = "Pin NIC IRQs and set RPS and offloads";
      wantedBy = ["multi-user.target"];
      after = ["network.target"];
      path = [pkgs.gawk pkgs.ethtool];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        shopt -s nullglob
        irqs() { awk -v n="$1" '$NF == n { sub(":", "", $1); print $1 }' /proc/interrupts; }
        tune() {
          local dev=$1 irqname=$2 irqcpus=$3 rps=$4 q i
          if [ "$irqcpus" != - ]; then
            # A GMAC requests its IRQ only when the link comes up.
            for _ in $(seq 30); do
              [ -n "$(irqs "$irqname")" ] && break
              sleep 1
            done
            for i in $(irqs "$irqname"); do
              echo "$irqcpus" > "/proc/irq/$i/smp_affinity_list" || echo "irq $i ($irqname): cannot pin to $irqcpus" >&2
            done
          fi
          if [ "$rps" != - ]; then
            for q in /sys/class/net/$dev/queues/rx-*; do
              echo "$rps" > "$q/rps_cpus"
              echo 4096 > "$q/rps_flow_cnt"
            done
          fi
        }
        ${lib.concatStrings (lib.mapAttrsToList tuneIface cfg.interfaces)}
      '';
    };
  };
}
