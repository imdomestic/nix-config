# tank 的 bcachefs 用上游 1.40.2，不用 nixpkgs 的 1.39.7：1.39.7 的外置模块在
# 7.3.7、7.3.9 和 6.18.68 上都把页缓存页的 mapcount 少记 256（Bad page map），
# 1.40 重写了整个 VFS 层（docs/incidents.md#tank-bcachefs-mapcount）。
{
  inputs,
  pkgs,
  ...
}: let
  src = inputs.bcachefs-tools;
in {
  boot.bcachefs.package = pkgs.bcachefs-tools.overrideAttrs (final: prev: {
    version = "1.40.2";
    inherit src;
    # nixpkgs 的补丁是给 1.39.7 修 7.3 头文件的，1.40 已经包含。
    patches = [];
    # 1.40 的 Makefile 自己认 CARGO_BUILD_TARGET，只留 modprobe 的绝对路径。
    postPatch = ''
      substituteInPlace src/commands/mount.rs \
        --replace-fail 'std::process::Command::new("modprobe")' 'std::process::Command::new("${pkgs.lib.getExe' pkgs.kmod "modprobe"}")'
    '';
    cargoDeps = pkgs.rustPlatform.fetchCargoVendor {
      inherit src;
      hash = "sha256-GyrJmoLKAa/OImk4ARmBbVXXTqlJrBfDyERXagm8A50=";
    };
    # 模块按上游自己的 module-build.nix 编：1.40 的模块要用 cargo 编 dkms 树里
    # vendored 的 crate，nixpkgs 的 kernel-module.nix 还是 1.39 的做法。
    passthru = prev.passthru // {kernelModule = import "${src}/module-build.nix" final.finalPackage;};
  });

  # 不让 1.40 把盘上格式升到 1.40：留在 1.39，退回 1.39.7 的模块不用降级。
  fileSystems."/".options = ["version_upgrade=none"];
}
