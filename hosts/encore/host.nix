{inputs, ...}: {
  hosts.encore = {
    system = "x86_64-linux";
    kind = "nixos";
    roles = ["server" "gpu-compute" "desktop" "gui"];
    tsName = "encore.tail57be15.ts.net";
    ageKey = "age1f6suumsw5f3e5sqf46j63kmympqk0anexjvuwsg7uh02wxnkwymqmkj32v";

    modules = [
      ../../system/modules/fleet-node.nix
      ../../system/modules/home-sync.nix
      ../../system/modules/sudo-pwfeedback.nix
      ./cooling.nix
      ./keyboard.nix
      ./retained-services.nix
      ../../system/modules/linwhite-smb/nixos.nix
      ./smb.nix
      ../../system/modules/vex
      ./vex.nix
    ];

    externalModules = [
      inputs.nixos-hardware.nixosModules.asus-zephyrus-gu603h
      inputs.nix-index-database.nixosModules.default
    ];

    users = {
      hank.ageKey = "age1wh7zpq8aaqx5anad9nxk9cr40q0rq2qcnsrpujmrmsf8z59aycsqhlpmth";
      linwhite.ageKey = "age1kmgn6snvphehfluadsztazkvlj5q8u6rydzm3at0y3muu45ny43szct0qr";
      # SSH 密钥仅为 sops-nix 派生 age key 而生成,无登录用途。
      fendada = {
        # dev 档:profiles/dev.nix 里的工具链、pi 和 claude-code(本体在那里,登录靠 home/fendada/encore.nix 的 sops token)。
        tier = "dev";
        ageKey = "age1cf5effssa4jdyrxz9hwuk2gcee2uce5csyt5krhaf30nn0ps9glq4sshh5";
      };
    };
  };
}
