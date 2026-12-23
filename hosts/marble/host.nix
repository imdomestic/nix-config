{
  hosts.marble = {
    system = "aarch64-linux";
    kind = "nixos";
    inChina = true;
    roles = ["server"];
    sshUser = "hank";
    # tsName = "marble.tail57be15.ts.net";

    users.hank = {
      ageKey = "age1w48mpck9x9xmh80cnp28wrn8uuchtlt366tjqg5kx0qku49hcpysthjw0u";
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
