# GitHub Actions 构建 + 推 imdomestic.cachix.org 的目标清单。
#
# 只放 cache.nixos.org 一定没有的东西 —— 免费额度就 5G,把 Hydra 已经有的
# 路径推上去纯属浪费。判据是"本地非编不可"。
#
# deploy-rs 不在这里:它已经改成用 nixpkgs 里 Hydra 构建好的那个二进制了,
# 见 flake/builders/deploy.nix,不需要我们自己编更不需要缓存。
#
# 全部从 **host 自己的 pkgs / config** 里取,而不是 nixpkgs.legacyPackages:
# 这些 host 是带 overlay 的(flake/builders/systems.nix 叠了 nur,modules/nix.nix
# 还有一层),换个 pkgs 实例 callPackage 出来的 drv hash 可能对不上 —— 那样推上去
# 的缓存一条都命不中,CI 白跑。
{
  config,
  inputs,
  ...
}: let
  nixos = config.flake.nixosConfigurations;
  darwin = config.flake.darwinConfigurations;
  agyProxy = cfg: (cfg.pkgs.extend inputs.agy-proxy.overlays.default).agy-proxy;
  font = cfg: cfg.pkgs.callPackage ../../pkgs/recursive-mono-cascadia-italic {};
  templarDroidspacesKernel = cfg: cfg.pkgs.callPackage ../../pkgs/templar-droidspaces-kernel {};
in {
  flake.packages = {
    aarch64-linux = {
      # smart 分支目前只有 r6s 开着(别的机器用的还是上游 mihomo)。直接取 config
      # 里那个值,保证和 r6s 真正要的是同一个 drv;哪天别的机器也开 smart,
      # 按同样写法往对应 system 下加一条。
      mihomo-smart = nixos.r6s.config.services.mihomo.package;
      # 原生 ARM64 构建入口；只产出 Android Image，不是 NixOS kernelPackages。
      templar-droidspaces-kernel = templarDroidspacesKernel nixos.rpi4;
      cliproxy-rewind = nixos.gizmo.config.services.cliproxy.rewind.package;
      agy-proxy = nixos.gizmo.config.services.agy-proxy.package;
      recursive-mono-cascadia-italic = font nixos.asahi;
      # 不是我们编的:从 nix-community 的缓存转存过来,这样 r6s 夜间构建 asahi 时
      # 直接下载,不去编内核(docs/decisions.md#asahi)。
      asahi-boot = let
        inherit (nixos.asahi) config pkgs;
        inherit (config.boot.kernelPackages) kernel;
      in
        pkgs.linkFarm "asahi-boot" {
          kernel = kernel.out;
          inherit (kernel) modules;
          "boot.bin" = config.system.build.m1n1;
        };
    };
    x86_64-linux = {
      bonsai-convert-env = nixos.seraph.pkgs.callPackage ../../pkgs/bonsai-convert-env {};
      agy-proxy = agyProxy nixos.taipan;
      vfio-igd-rom = nixos."268v".config.my.windowsVM.igdROM;
      # 在 taipan 等 x86_64 Linux 主机上通过 LLVM 构建 ARM64 Android 内核。
      templar-droidspaces-kernel = templarDroidspacesKernel nixos.taipan;
      # taipan / x470 两台解析出来是同一个 drv,取哪台都一样。
      recursive-mono-cascadia-italic = font nixos.taipan;
    };
    aarch64-darwin = {
      recursive-mono-cascadia-italic = font darwin.praxic;
      agy-proxy = agyProxy darwin.praxic;
    };
  };
}
