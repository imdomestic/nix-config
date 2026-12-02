# Manual 30-minute awake timer on aegis

`hosts/aegis/system.nix` enables `system/modules/lidguard`. Despite the historical
name, lidguard **does not monitor the lid, power source, external displays or
user activity, and never requests sleep**. It only provides a manually started,
fixed-duration sleep inhibition. All ordinary sleep decisions belong to macOS.

After activating the updated **system** configuration:

```sh
sudo lidguard-awake on   # inhibit sleep for 30 minutes, even closed on battery
lidguard-awake status    # read the requested deadline, or show normal macOS mode
sudo lidguard-awake off  # cancel early; only release the sleep inhibition
```

- Only `on` starts inhibition. Starting the daemon does not start a countdown.
- Another `on` restarts the 30-minute countdown. Lid/power/display changes have
  no effect on it.
- At expiry or `off`, the helper only restores `pmset -a disablesleep 0` and
  becomes idle. **It never calls `pmset sleepnow`, starts another countdown,
  locks the screen or forces a display off.** A Mac being used with AC and an
  external display is left to its normal macOS clamshell behavior.
- Restoring normal behavior is not a guarantee that the Mac stays awake:
  macOS may naturally sleep according to its existing settings and connected
  hardware, for example with the lid closed on battery. The helper does not
  change the system's sleep timers, hibernation settings or other preferences.
- Daemon restart discards any lease and releases stale inhibition. There is
  no automatic renewal or restoration of a previous lease.

The timer lives in the root daemon, not the terminal, so closing Rex or losing
the iPad connection does not cancel it. Its monotonic clock includes sleep and
is unaffected by wall-clock corrections; `status` prints an estimated UTC
expiry time. Control commands acknowledge signal delivery, and `status` shows
the requested deadline, not a guarantee that every power-management call
succeeded. A failed release is logged and retried every five seconds; its state
file is retained until release succeeds. `status` refuses to report a stale
deadline when the daemon is not running.

This uses `pmset disablesleep` because ordinary `caffeinate -t 1800` does not
provide battery-powered closed-lid operation. An OS crash or SIGKILL can still
interrupt cleanup because that setting is persistent; restart releases it.
While enabled, consider ventilation and battery consumption, particularly in
a backpack. Hardware shutdown and critical battery/thermal protections are
not overridden.

## Inspection and tests

```sh
launchctl print system/org.nixos.lidguard
pmset -g
tail -n 30 /var/log/lidguard.log
```

The launchd `command` waits for the Nix volume before executing the binary.
The old automatic policy was removed after it interrupted plugged-in use:
[forced sleep incident](../incidents.md#lidguard-forced-sleep).
Earlier startup failure: [Nix volume timing](../incidents.md#lidguard-startup).

Build-time tests cover the manual lease, command interface and daemon's idle,
renewal, expiry, cancellation, cleanup and retry behavior. Runtime tests compile
a temporary unprivileged copy with fake `pmset` and temporary state files;
they never change the host's real power state. The tests reject automatic
lid/power detection and any power command beyond toggling `disablesleep`.
