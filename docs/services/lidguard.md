# AC-adapter and manual sleep inhibition on aegis

`hosts/aegis/system.nix` enables `system/modules/lidguard`. Its entire policy is:

| AC adapter attached | Manual 30-minute timer active | Behavior |
| --- | --- | --- |
| Yes | Either | Inhibit sleep indefinitely while attached |
| No | Yes | Inhibit sleep until the manual deadline |
| No | No | Release inhibition; normal macOS behavior |

**Adapter attachment takes precedence over everything else.** Lid position,
external displays, idle time and whether the battery is currently charging do
not change the policy. Detection uses the attached adapter's public IOKit details,
not the battery's charging flag. The daemon subscribes to power-source changes;
it does not poll the lid or run an automatic sleep countdown.

The helper **never requests sleep**, locks the screen or forces a display off.
Unplugging, manual expiry and `off` only recompute the table above; they never
call `pmset sleepnow` or start a new countdown. macOS may naturally sleep once
inhibition is released, for example with a closed lid on battery.

## Commands

After activating the updated **system** configuration:

```sh
sudo lidguard-awake on   # manual 30-minute inhibition, including closed on battery
lidguard-awake status    # show adapter protection and the manual deadline separately
sudo lidguard-awake off  # cancel only the manual timer; AC protection remains
```

- Another `on` restarts the 30-minute manual countdown. Plugging/unplugging the
  adapter does not pause, renew or reset it.
- A manual timer expires normally while on AC, **without turning AC protection
  off**. Unplugging afterward returns to macOS rather than reviving the expired
  timer. Unplugging before expiry retains the remaining manual time.
- `off` cannot disable AC protection. The helper only restores
  `pmset -a disablesleep 0` when **both** adapter and manual timer are absent.
- Daemon startup applies the AC rule immediately, without creating a manual
  lease. Restart discards any old manual lease and reapplies the adapter rule.
- The helper does not alter system sleep timers, hibernation settings or other
  preferences. Its former automatic closed-lid sleep policy remains removed.

The manual timer lives in the root daemon, not the terminal, so closing Rex or
losing the iPad connection does not cancel it. Its monotonic clock includes
sleep and is unaffected by wall-clock corrections; `status` prints an estimated
UTC expiry time. Control commands acknowledge signal delivery. Adapter status
and manual deadlines report the detected/requested state, not a guarantee that
every power-management call succeeded; failures are logged and retried every
five seconds. `status` refuses stale state when the daemon is not running.

This uses `pmset disablesleep` because ordinary `caffeinate -t 1800` does not
provide battery-powered closed-lid operation. An OS crash or SIGKILL can still
interrupt cleanup because that setting is persistent; restart reapplies the
policy. While enabled, consider ventilation and battery consumption,
particularly in a backpack. Hardware shutdown and critical battery/thermal
protections are not overridden.

## Inspection and tests

```sh
launchctl print system/org.nixos.lidguard
pmset -g
tail -n 30 /var/log/lidguard.log
```

The launchd `command` waits for the Nix volume before executing the binary.
Why only AC attachment and a manual lease remain:
[policy decision](../decisions.md#lidguard-ac-or-manual).
The former automatic policy interrupted plugged-in use:
[forced sleep incident](../incidents.md#lidguard-forced-sleep).
Earlier startup failure: [Nix volume timing](../incidents.md#lidguard-startup).

Build-time tests cover battery/AC startup, plug/unplug transitions, unlimited AC
protection, manual renewal/expiry/cancellation on both power sources, cleanup,
retry and the command interface. Runtime tests compile a temporary unprivileged
copy with fake adapter events, fake `pmset` and temporary state files; they never
change the host's real power state. The tests reject forced sleep and lid
detection and allow no power command beyond toggling `disablesleep`.
