# maxx's database, backed up every night to h610 by restic: a copy of the
# SQLite file made with VACUUM INTO while maxx runs, which restic cuts into
# chunks and keeps once each, compressed and encrypted, so that a night
# adds about what changed. Once a week the latest is restored to a scratch
# file and looked at. Restoring, and a backup before a deploy:
# docs/runbooks/maxx-backup.md.
{
  config,
  pkgs,
  ...
}: let
  sqlite = "${pkgs.lib.getBin pkgs.sqlite}/bin/sqlite3";
  # tank's root is h610's root through Tailscale SSH, with no key; a user
  # of its own on h610 would hold nothing back. tailscaled shows h610's
  # /etc/ssh/ssh_host_ed25519_key.
  knownHosts = pkgs.writeText "h610-known-hosts" ''
    h610.inner.imdomestic.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH76Na3Lc8mPT2wjG/su5xRaE7OptqY1nlVoRf+yDRPy
  '';
  sftp = "ssh -o BatchMode=yes -o UserKnownHostsFile=${knownHosts} root@h610.inner.imdomestic.com -s sftp";
  repository = "sftp:root@h610.inner.imdomestic.com:/var/lib/restic/tank-maxx";
  password = config.sops.secrets."maxx/restic-password".path;

  # A consistent copy of the database, to standard output: VACUUM INTO
  # writes one as of a single read transaction, as maxx's user, beside the
  # file. A copy that fails fails the backup, rather than keep what it
  # wrote.
  dump = pkgs.writeShellApplication {
    name = "maxx-dump";
    runtimeInputs = [pkgs.util-linux pkgs.coreutils];
    text = ''
      copy=/var/lib/maxx/backup.db
      rm -f "$copy"
      trap 'rm -f "$copy"' EXIT
      runuser -u maxx -- ${sqlite} -readonly -bail -cmd '.timeout 30000' /var/lib/maxx/max.db \
        "vacuum into '$copy'"
      cat "$copy"
    '';
  };

  # The latest backup in a file of its own in a private /var/tmp: it is
  # whole, has a turn's migration and messages from the last two days.
  restoreCheck = pkgs.writeShellApplication {
    name = "maxx-restore-check";
    runtimeInputs = [pkgs.restic pkgs.openssh pkgs.coreutils];
    text = ''
      work=$(mktemp -d /var/tmp/maxx-restore-check.XXXXXX)
      trap 'rm -rf -- "$work"' EXIT
      restic -o sftp.command="${sftp}" --retry-lock=30m dump latest /max.db > "$work/max.db"
      sql() { ${sqlite} -readonly -bail "$work/max.db" "$1"; }
      integrity=$(sql "pragma integrity_check")
      migrations=$(sql "select count(*) from _sqlx_migrations where success")
      messages=$(sql "select count(*) from messages")
      hours=$(sql "select (cast(unixepoch('subsec') * 1000000 as integer) - max(received_at)) / 3600000000 from messages")
      echo "restored: $integrity, $migrations migrations, $messages messages, the newest $hours h old"
      if [ "$integrity" != ok ] || [ "$migrations" -eq 0 ] || [ "$hours" -gt 48 ]; then
        echo "the latest backup is broken, empty or stale" >&2
        exit 1
      fi
    '';
  };
in {
  sops.secrets."maxx/restic-password".sopsFile = ../../secrets/hosts/tank-max.yaml;

  services.restic.backups.maxx = {
    inherit repository;
    passwordFile = password;
    initialize = true;
    extraOptions = ["sftp.command='${sftp}'"];
    command = ["${dump}/bin/maxx-dump"];
    extraBackupArgs = ["--stdin-filename=max.db" "--tag=maxx"];
    pruneOpts = ["--keep-daily 14" "--keep-weekly 8" "--keep-monthly 12"];
    runCheck = true;
    timerConfig = {
      OnCalendar = "*-*-* 04:20:00";
      Persistent = true;
    };
  };

  systemd.services.maxx-restore-check = {
    description = "Restore maxx's latest backup to a scratch file and look at it";
    wants = ["network-online.target"];
    after = ["network-online.target"];
    environment = {
      RESTIC_REPOSITORY = repository;
      RESTIC_PASSWORD_FILE = password;
      RESTIC_CACHE_DIR = "/var/cache/maxx-restore-check";
    };
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "${restoreCheck}/bin/maxx-restore-check";
      CacheDirectory = "maxx-restore-check";
      CacheDirectoryMode = "0700";
      PrivateTmp = true;
      TimeoutStartSec = "1h";
    };
  };
  systemd.timers.maxx-restore-check = {
    wantedBy = ["timers.target"];
    timerConfig = {
      OnCalendar = "Sun *-*-* 05:50:00";
      Persistent = true;
    };
  };
}
