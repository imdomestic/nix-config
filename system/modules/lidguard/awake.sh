action=${1:-status}
if [[ $# -gt 1 ]]; then
  echo 'Usage: lidguard-awake [on|off|status]' >&2
  exit 2
fi
case "$action" in
  on|off|status) ;;
  *) echo 'Usage: lidguard-awake [on|off|status]' >&2; exit 2 ;;
esac

service=$(/bin/launchctl print system/org.nixos.lidguard 2>&1) || {
  echo 'lidguard is not loaded; activate the updated system configuration first.' >&2
  exit 1
}
if ! /usr/bin/grep -Eq '^[[:space:]]*pid = [0-9]+' <<<"$service"; then
  echo 'lidguard is not running; inspect: launchctl print system/org.nixos.lidguard' >&2
  exit 1
fi

case "$action" in
  on|off)
    if [[ $(/usr/bin/id -u) != 0 ]]; then
      echo "Run with sudo: sudo lidguard-awake $action" >&2
      exit 1
    fi
    if [[ $action == on ]]; then
      /bin/launchctl kill SIGUSR1 system/org.nixos.lidguard
      echo 'Requested 30 minutes awake (including closed lid on battery).'
      echo 'Check with: lidguard-awake status'
    else
      echo 'Cancelling the manual timer; AC-adapter protection stays on while connected. No sleep is requested.'
      /bin/launchctl kill SIGUSR2 system/org.nixos.lidguard
    fi
    ;;
  status)
    if [[ -r /var/run/lidguard-ac-connected ]]; then
      IFS= read -r connected </var/run/lidguard-ac-connected
      if [[ $connected == 1 ]]; then
        echo 'AC adapter connected: sleep inhibition requested without a time limit.'
      else
        echo 'No AC adapter detected; only an active manual timer inhibits sleep.'
      fi
    else
      echo 'AC adapter state unavailable; inspect /var/log/lidguard.log.'
    fi
    if [[ -r /var/run/lidguard-awake-until ]]; then
      IFS= read -r until </var/run/lidguard-awake-until
      printf 'Manual awake requested until %s (UTC).\n' "$until"
    else
      echo 'Manual awake is off; on battery, normal macOS sleep behavior applies.'
    fi
    ;;
esac
