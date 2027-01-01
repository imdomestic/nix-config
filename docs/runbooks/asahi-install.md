# asahi: installing NixOS from macOS, without a USB stick

`asahi` (NixOS) and `m1elite` (macOS) are the two systems of one M1 Pro MacBook Pro
([decision](../decisions.md#asahi)). `hosts/asahi/installer.nix` builds the NixOS side as an
OS package for the [Asahi installer](https://github.com/AsahiLinux/asahi-installer), which
writes it to the internal disk from macOS.

## Build and copy

```sh
nix build -o result-asahi .#nixosConfigurations.asahi.config.system.build.asahiInstaller
ssh hank@m1elite 'mkdir -p asahi-install/os'
scp result-asahi/installer_data.json hosts/asahi/install.sh hank@m1elite:asahi-install/
scp result-asahi/os/asahi.zip hank@m1elite:asahi-install/os/
```

## On the Mac

1. On AC power, logged in at the desktop: `~/asahi-install/install.sh` in a terminal. It asks
   for the Wi-Fi name and password, which go only into the local package, then starts the
   installer.
2. In the installer: `r` resizes macOS, then `f` installs `NixOS (asahi)` into the free space.
   Keep the OS name `NixOS`: `/boot` is mounted by the label `ASAHI-NIXOS`.
3. It shuts the Mac down. Wait 25 seconds, hold the power button until the startup options
   appear, choose NixOS, and follow the prompts in recovery (the macOS password is needed).
   At "Select a volume to recover" choose Macintosh HD, not Nix Store.

Never delete or resize the first partition (`iBootSystemContainer`) or the last
(`RecoveryOSContainer`): the Mac then needs a DFU restore from another computer.

## First boot

It registers the Nix store, grows the root file system and moves the Wi-Fi profile from the
ESP to `/etc/NetworkManager/system-connections`. sshd takes the keys in
`system/modules/ssh/keys.nix`, as root. The installer image logs root in on the console, for a
machine that is not on the network; the first switch to the normal configuration ends that.

Then, from another machine:

1. `ssh-keyscan -t ed25519 <ip> | ssh-to-age` into `hosts.asahi.ageKey` (a reinstall makes a
   new host key); `just sops-config`, `sops updatekeys` on the files it reads.
2. `nixos-rebuild switch --flake .#asahi --target-host root@<ip>`.
3. On asahi: `tailscale login --advertise-tags=tag:server` with
   `--auth-key=file:/run/secrets/tailscale_server_authkey`. If the address changes, update
   `botTargets` in `hosts/h610/system.nix`.

## Choosing the system

Hold the power button at startup for the boot picker. Holding Option while choosing makes
that system the default.
