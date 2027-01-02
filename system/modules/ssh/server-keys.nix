# The servers' own keys (each one's hank account), so that any server can ssh to
# any other as any account, root included. Imported by
# system/profiles/server.nix and hosts/rhel: personal machines don't trust these.
# tank, r6s, h310 and h610 are not here because ./keys.nix already has theirs.
{lib, ...}: {
  environment.etc."ssh/authorized_keys.d/servers" = {
    text = lib.concatLines [
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB6RRstiPA+NZVgFzkhibQ6WgILMcxAl2hvm3c81yEeY hank@taipan"
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPC33gBFeypeUJJ7Ym4zR/tsq3w+g0IpUzgkY5zThMW+ hank@r5s"
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDFxBSawt1dWjYis561uByf6Z5oFBcwRQqz4Y2qvD0vV hank@gizmo"
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKZyM23fiZP9P9cvlmV5uRZOo/BC94aX1ZqbcYfJazVE hank@rpi4"
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ14rWer5Mr9ytXbahdQS+qqZc2fCIarKHxZXH+vYNFr hank@encore"
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINSsyJISNR2QbSNwDGD7o5MNjRMFjsu1qPGDWnSobN62 hank@asahi"
    ];
    mode = "0444";
  };

  services.openssh.authorizedKeysFiles = ["/etc/ssh/authorized_keys.d/servers"];
}
