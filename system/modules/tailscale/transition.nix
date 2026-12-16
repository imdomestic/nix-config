# While the fleet moves from headscale to the official tailnet: every server's
# names in /etc/hosts (the registry's tsName first, what a reverse lookup
# answers; then the other tailnet's name and the bare host name), and
# `tailscale-migrate` to move this node across with a way back.
# docs/decisions.md#official-tailscale.
{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.my.tailscale;
  tailnet = import ../../../lib/tailnet.nix;
  inherit (config.my.fleet) hosts;
  # The name a server's tsName is not, on the other tailnet's domain.
  short = tsName: builtins.head (lib.splitString "." tsName);
  alias = tsName:
    if lib.hasSuffix ".${tailnet.domain}" tsName
    then "${short tsName}.${tailnet.legacyDomain}"
    else "${short tsName}.${tailnet.domain}";
  present = lib.filterAttrs (n: _: (hosts.${n}.tsName or null) != null) tailnet.transitionAddresses;
  server = config.my.host.tsName != null;

  migrate = pkgs.writeShellApplication {
    name = "tailscale-migrate";
    runtimeInputs = [config.services.tailscale.package pkgs.jq pkgs.gawk pkgs.coreutils pkgs.systemd];
    text = ''
      self=$(readlink -f "$0")
      state=/var/lib/tailscale-migrate
      target=${lib.escapeShellArg tailnet.domain}
      minutes=''${TAILSCALE_MIGRATE_MINUTES:-15}

      suffix() { tailscale status --json | jq -r '.CurrentTailnet.MagicDNSSuffix // empty'; }
      profile() { tailscale switch --list | awk 'NR > 1 && $NF ~ /\*$/ { print $1 }'; }
      need_root() { [ "$(id -u)" = 0 ] || { echo "tailscale-migrate: 需要 root" >&2; exit 1; }; }

      case "''${1:-status}" in
        status)
          echo "当前 tailnet: $(suffix)  地址: $(tailscale ip -4 2>/dev/null || echo -)"
          tailscale switch --list
          if systemctl is-active -q tailscale-migrate-rollback.timer; then
            echo "回滚计时器在跑:$(systemctl show -P NextElapseUSecRealtime tailscale-migrate-rollback.timer) 切回 $(cat "$state/previous")"
          fi
          ;;
        start)
          need_root
          if [ "$(suffix)" = "$target" ]; then echo "已经在 $target 上"; exit 0; fi
          # 换 tailnet 会断掉经 tailnet 进来的 ssh,真正的活在自己的 unit 里跑。
          systemd-run --unit=tailscale-migrate --collect --property=Type=oneshot \
            --setenv=TAILSCALE_MIGRATE_MINUTES="$minutes" "$self" run
          echo "已在后台开始:journalctl -u tailscale-migrate;''${minutes} 分钟内不 confirm 会自动切回"
          ;;
        run)
          need_root
          mkdir -p "$state"
          profile > "$state/previous"
          tailscale ip -4 > "$state/previous-address" || true
          systemd-run --unit=tailscale-migrate-rollback --collect \
            --on-active="''${minutes}min" --timer-property=AccuracySec=5s "$self" rollback
          if ! timeout 120 tailscale login \
            --login-server=${lib.escapeShellArg tailnet.loginServer} \
            --auth-key=file:${config.sops.secrets.tailscale_server_authkey.path} \
            --advertise-tags=tag:server \
            --hostname=${lib.escapeShellArg config.networking.hostName}; then
            echo "登录失败,切回" >&2
            exec "$self" rollback
          fi
          # 路由、exit node、--ssh=false 这些是每个 profile 各自的,新 profile 要重新 set。
          systemctl restart tailscaled-set.service
          echo "已切到 $(suffix),新地址 $(tailscale ip -4),原地址 $(cat "$state/previous-address")"
          echo "在后台把地址改回原地址,确认能连上后:tailscale-migrate confirm"
          ;;
        confirm)
          need_root
          systemctl stop tailscale-migrate-rollback.timer 2>/dev/null || true
          echo "回滚计时器已停,留在 $(suffix);旧 profile 还在,要回去用 tailscale-migrate rollback"
          ;;
        rollback)
          need_root
          systemctl stop tailscale-migrate-rollback.timer 2>/dev/null || true
          tailscale switch "$(cat "$state/previous")"
          systemctl restart tailscaled-set.service
          echo "已切回 $(suffix)"
          ;;
        *)
          echo "用法: tailscale-migrate [status|start|confirm|rollback]" >&2
          exit 2
          ;;
      esac
    '';
  };
in {
  config = lib.mkIf cfg.enable (lib.mkMerge [
    {
      networking.hosts = lib.mapAttrs' (n: ip: lib.nameValuePair ip [hosts.${n}.tsName (alias hosts.${n}.tsName) (short hosts.${n}.tsName)]) present;
    }
    # NixOS maps the host name to 127.0.0.2, ahead of the line above: `tank` on
    # tank would then miss every service bound to the tailnet address. Deleting
    # the table brings this back unless the own line stays.
    (lib.mkIf (present ? ${config.networking.hostName}) {
      networking.hosts."127.0.0.2" = lib.mkForce [];
    })
    (lib.mkIf server {
      sops.secrets.tailscale_server_authkey = {
        sopsFile = ../../../secrets/clients/tailscale.yaml;
        key = "server_authkey";
      };
      environment.systemPackages = [migrate];
    })
  ]);
}
