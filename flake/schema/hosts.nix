# The host registry: one `hosts.<name>` entry per machine, contributed by
# hosts/<name>/host.nix. The builders in flake/builders turn each entry
# into whichever configurations its `kind` asks for, and flake/_lib/host-modules.nix
# hands the facts to every evaluation as `config.my.host`.
{lib, ...}: let
  inherit (lib) mkOption types;
  tiers = import ../_lib/tiers.nix {inherit lib;};
  ageKeyType = types.strMatching "age1[0-9a-z]{58}";
  modulesOption = description:
    mkOption {
      type = types.listOf types.raw;
      default = [];
      inherit description;
    };

  accountType = types.submodule {
    options = {
      tier = mkOption {
        type = types.nullOr tiers.type;
        default = null;
        description = "Overrides the account's default tier (`users.<name>.tier`) on this host; `maxTier` still caps it.";
      };
      extraGroups = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
        description = "Replaces the default groups system/modules/users.nix gives the account.";
      };
      nixos = mkOption {
        type = types.attrsOf types.raw;
        default = {};
        description = "Merged into `users.users.<name>` by system/modules/users.nix (NixOS and nix-darwin).";
      };
      ageKey = mkOption {
        type = types.nullOr ageKeyType;
        default = null;
        description = ''
          This account's sops key on this machine: its ~/.ssh/id_ed25519 through
          ssh-to-age, with the private half in ~/.config/sops/age/keys.txt
          (`ssh-to-age -private-key -i ~/.ssh/id_ed25519`). Recipients are
          chosen in flake/secrets.nix.
        '';
      };
    };
  };

  hostType = types.submodule ({
    name,
    config,
    ...
  }: {
    options =
      import ../_lib/host-facts.nix {inherit lib;}
      // {
        sshUser = mkOption {
          type = types.str;
          default = "root";
          description = "Account deploy-rs connects as.";
        };
        ageKey = mkOption {
          type = types.nullOr ageKeyType;
          default = null;
          description = ''
            The host's sops key, its /etc/ssh/ssh_host_ed25519_key through
            ssh-to-age (`ssh-keyscan -t ed25519 <host> | ssh-to-age`). A host
            with a key can read secrets/hosts/<name>.yaml (flake/secrets.nix).
          '';
        };
        maxTier = mkOption {
          type = tiers.type;
          default = "dev";
          description = "Highest home tier any account gets on this host, for machines too small for the dev toolchain.";
        };
        buildOn = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = ''
            Registry name of the machine that builds this host's system, for
            hosts too small to build it themselves
            (docs/incidents.md#arm-boxes-oom-on-local-build). `just deploy`
            skips them and `just deploy-host` refuses them; `just deploy-built`
            builds on this machine and pushes.
          '';
        };
        pinnedTo = mkOption {
          type = types.nullOr types.str;
          default = null;
          example = "pin/h610";
          description = ''
            Branch this host's system is deployed from instead of main
            (docs/decisions.md#pinned-hosts). `just deploy` pushes only its
            homes, `just deploy-host` / `deploy-system` / `deploy-built` refuse
            it, and `just deploy-pinned` builds that branch on the host itself.
          '';
        };
        builtHere = mkOption {
          type = types.bool;
          readOnly = true;
          default = lib.elem config.system lib.systems.flakeExposed;
          description = ''
            Whether main's nixpkgs still supports this host's platform. When it
            doesn't, main has no system or home configurations for it and the
            host must be pinned (`pinnedTo`) to a branch that builds it.
          '';
        };

        dir = mkOption {
          type = types.path;
          default = ../../hosts + "/${name}";
          defaultText = lib.literalExpression ''../../hosts + "/<name>"'';
          description = "The host's directory; system.nix, hardware-configuration.nix and system-manager.nix there load by name.";
        };
        modules = modulesOption "System modules beyond the ones that load by name from `dir`.";
        hardwareModules = modulesOption "nixos-hardware modules.";
        externalModules = modulesOption "Third-party modules out of flake inputs.";

        systemManager = {
          enable = lib.mkEnableOption "a system-manager configuration (Linux only)";
          modules = modulesOption "system-manager modules.";
          overlays = mkOption {
            type = types.listOf types.raw;
            default = [];
            description = ''
              nixpkgs overlays for system-manager. They go here and not in
              `nixpkgs.overlays`: system-manager builds pkgs itself, and defining
              overlays on top recurses through users-groups.nix's `pkgs.shadow`.
            '';
          };
        };

        users = mkOption {
          type = types.attrsOf accountType;
          default = {};
          description = "Accounts on this host; each must also have an entry in the top-level `users` table.";
        };
        usernames = mkOption {
          type = types.listOf types.str;
          readOnly = true;
          default = builtins.attrNames config.users;
          description = "The attribute names of `users`.";
        };
      };

    config = {
      name = lib.mkDefault name;
      operators = lib.mkDefault (lib.elem "server" config.roles);
    };
  });

  # Invariants nothing else would catch: each fails silently at runtime.
  check = hosts: let
    routes = lib.concatMap (h: h.lanRoutes) (lib.attrValues hosts);
    dupRoutes = lib.unique (lib.filter (r: lib.count (x: x == r) routes > 1) routes);
    kindMismatch = lib.attrNames (lib.filterAttrs (_: h:
      h.kind != "home" && (h.kind == "darwin") != lib.hasSuffix "darwin" h.system)
    hosts);
    # A builder must exist, share the system, be reachable and build for itself.
    # An account's <host>.nix sits next to these in home/<account>/, and homes.nix
    # picks files by name.
    reserved = ["user" "default" "modules" "profiles"];
    unbuildable = lib.attrNames (lib.filterAttrs (_: h: !h.builtHere && h.pinnedTo == null) hosts);
    shadowing = lib.filter (n: lib.elem n reserved) (lib.attrNames hosts);
    badBuilders = lib.attrNames (lib.filterAttrs (_: h: let
      b = hosts.${h.buildOn} or null;
    in
      h.buildOn != null && (b == null || b.system != h.system || b.tsName == null || b.buildOn != null))
    hosts);
  in
    lib.throwIf (unbuildable != []) "hosts: main's nixpkgs can't build these, so they need pinnedTo: ${toString unbuildable}"
    (lib.throwIf (shadowing != []) "hosts: these names are account file names in home/<account>/: ${toString shadowing}"
      (lib.throwIf (dupRoutes != []) "hosts: lanRoutes advertised by more than one host: ${toString dupRoutes}"
        (lib.throwIf (kindMismatch != []) "hosts: kind does not match system for ${toString kindMismatch}"
          (lib.throwIf (badBuilders != []) "hosts: buildOn must name a host of the same system with a tsName that builds for itself: ${toString badBuilders}"
            hosts))));
in {
  options.hosts = mkOption {
    type = types.attrsOf hostType;
    default = {};
    apply = check;
    description = "The host registry.";
  };
}
