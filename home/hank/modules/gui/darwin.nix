{
  pkgs,
  lib,
  ...
}: {
  imports = [./common.nix];

  home.packages = [pkgs.macmon];
}
