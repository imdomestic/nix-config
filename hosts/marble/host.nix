{
  hosts.marble = {
    system = "aarch64-linux";
    kind = "nixos";
    inChina = true;
    roles = ["server"];
    sshUser = "hank";
    # tsName = "marble.tail57be15.ts.net";

    users.hank = {
      extraGroups = ["wheel"];
      nixos = {
        linger = true;
        openssh.authorizedKeys.keys = [
          "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILUdWAJA+GYaOtVHVkrvrEpwGpK//0hYdAYjYq/rzvtn ysh2291939848@outlook.com"
        ];
      };
    };
  };
}
