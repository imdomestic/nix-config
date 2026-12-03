{
  description = "imdomestic's fleet: NixOS, nix-darwin, standalone Home Manager and system-manager configurations";

  # Every file under flake/ is a flake-parts module (import-tree), plus each
  # host's registry entry (hosts/<name>/host.nix) and each account's
  # table entry (home/<dir>/user.nix). Start at flake/schema/hosts.nix.
  outputs = inputs:
    inputs.flake-parts.lib.mkFlake {inherit inputs;} {
      imports = [
        (inputs.import-tree ./flake)
        (inputs.import-tree.match ".*/host\\.nix" ./hosts)
        (inputs.import-tree.match ".*/user\\.nix" ./home)
      ];
    };

  inputs = {
    vex = {
      url = "git+https://github.com/imdomestic/vex?ref=dev";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    agy-proxy = {
      url = "github:imdomestic/agy-proxy";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # Every platform builds from this one, NixOS included: nixpkgs-26.11 waits for
    # Hydra's Linux and darwin builds, nixos-26.11 only for Linux and the NixOS
    # tests (docs/decisions.md#nixpkgs-single).
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-26.11";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
    import-tree.url = "github:vic/import-tree";
    disko = {
      url = "github:nix-community/disko";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # nixpkgs-unstable, not nixos-unstable: it waits for Hydra's Linux and darwin
    # builds alike, and this is only used as a package set (docs/decisions.md#nixpkgs-single).
    nixpkgs-unstable.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

    nix-index-database.url = "github:nix-community/nix-index-database";
    nix-index-database.inputs.nixpkgs.follows = "nixpkgs";

    nix-darwin = {
      url = "github:lnl7/nix-darwin/nix-darwin-26.11";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    determinate.url = "https://flakehub.com/f/DeterminateSystems/determinate/*";

    deploy-rs = {
      url = "github:serokell/deploy-rs";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    nixos-hardware = {
      url = "github:NixOS/nixos-hardware/master";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    lanzaboote = {
      url = "github:nix-community/lanzaboote/v1.2.0";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    nixos-wsl = {
      url = "github:nix-community/NixOS-WSL";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    home-manager = {
      url = "github:nix-community/home-manager/release-26.11";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    system-manager = {
      # 跟 main:它跟 nixos-unstable,只在开出 release 分支后才有对应 26.11 的分支,
      # 而 26.11 时没有开(2026-12-04)。main 接受 26.11 的 nixpkgs,哪天不接受了,
      # updater 求值会失败、不推送。
      url = "github:numtide/system-manager";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    llm-agents.url = "github:numtide/llm-agents.nix";

    # Rex 的 Linux alpha,snapshot 频道;flake.lock 记的是服务器给出的定版 URL。
    rex = {
      url = "https://pkgs.superlogical.com/rex/nix/snapshot.tar.gz";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    nix-flatpak.url = "github:gmodena/nix-flatpak/v0.7.0";

    wayland-scroll-factor = {
      url = "github:daniel-g-carrasco/wayland-scroll-factor/v1.0.0";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    llama-swap-proxy = {
      url = "github:emanspeaks/llama-swap-proxy/272260e56f4a47911dd46c5b2adf315df07c9938";
      flake = false;
    };

    sops-nix = {
      url = "github:Mic92/sops-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    NixVirt = {
      url = "https://flakehub.com/f/AshleyYakeley/NixVirt/*.tar.gz";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    nixvim = {
      url = "github:nix-community/nixvim/nixos-26.11";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    defaulx = {
      url = "github:HCHogan/defaulx";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # Max, the Rust rewrite, on tank as maxx.
    maxx = {
      url = "github:HCHogan/max";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    qq-bot = {
      url = "github:airKenneth/gaojibot";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    zsh-hank = {
      url = "github:HCHogan/zsh";
      flake = false;
    };

    zsh-linwhite = {
      url = "github:linwh1te/zsh";
      flake = false;
    };

    zjstatus = {
      url = "github:dj95/zjstatus";
    };

    nur = {
      url = "github:nix-community/NUR";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # 运营集群的 k8s 配置用 Nix 写，渲染成 YAML 交给 Argo CD，见 k8s/。
    nixidy = {
      url = "github:arnarg/nixidy/latest";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };
}
