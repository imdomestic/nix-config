{
  config,
  pkgs,
  ...
}: {
  services.headplane.package = import ../../lib/tailscale-bind-package.nix {
    inherit pkgs;
    package = pkgs.headplane;
    programs = ["headplane"];
    kind = "headplane";
    tsName = config.my.host.tsName;
  };
  # resolved, not MagicDNS directly: it also answers from /etc/hosts, where the
  # move between tailnets keeps both names (system/modules/tailscale/transition.nix).
  services.nginx.resolver = {
    addresses = ["127.0.0.53"];
    valid = "30s";
    ipv6 = false;
  };
  services.nginx.upstreams.matrix-tailnet = {
    servers."${config.my.fleet.hosts.tank.tsName}:8008".resolve = true;
    extraConfig = "zone matrix_tailnet 64k;";
  };

  services.headscale.settings.dns.extra_records = [
    {
      name = "vex.inner.imdomestic.com";
      type = "A";
      value = "100.64.0.43";
    }
  ];
}
