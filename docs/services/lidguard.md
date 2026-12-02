# lidguard on aegis

`hosts/aegis/system.nix` enables `system/modules/lidguard`. The root launch daemon
normally keeps an open-lid Mac awake, sleeps immediately on battery with the lid
closed, and allows 30 minutes on AC with the lid closed before sleeping. It does
not check whether an external display is connected.

## Manual 30-minute override

After activating the updated **system** configuration:

```sh
sudo lidguard-awake on   # stay awake for 30 minutes, even closed on battery
lidguard-awake status    # read the requested deadline, or show automatic mode
sudo lidguard-awake off  # cancel early and return to automatic mode
```

Calling `on` again starts a fresh 30-minute countdown; opening/closing the lid or
plugging/unplugging AC does not extend it. The override runs in the daemon, not
the terminal, so closing Rex or losing the iPad connection does not cancel it.
The deadline uses a monotonic clock that includes sleep, not the wall clock.
The timestamp printed by `status` is a human-readable UTC estimate of that deadline.

Expiry and `off` restore the original policy, rather than forcing sleep in all
circumstances: a closed lid on battery sleeps immediately (disconnecting Rex), an
open lid remains awake, and a closed lid on AC starts its normal 30-minute grace
period. Daemon restart discards the override and resumes the automatic policy.
Control commands acknowledge signal delivery; use `status` and the daemon log to
check the resulting request. `status` refuses to report a stale deadline if the
daemon is not running.

This uses `pmset disablesleep` because ordinary `caffeinate -t 1800` does not
provide battery-powered closed-lid operation. It is not a hard guarantee against
an OS crash or SIGKILL: the setting is persistent, and signal cleanup cannot run
in those cases. Do not treat this as a guarantee that a Mac in a backpack is
asleep; keep workloads light and watch temperature and battery consumption.

## Inspection

```sh
launchctl print system/org.nixos.lidguard
pmset -g
tail -n 30 /var/log/lidguard.log
```

The launchd definition uses nix-darwin's `command` option to wait for the Nix
volume before executing the binary. Why that matters, and the investigation's
evidence limits: [startup failure](../incidents.md#lidguard-startup).

The package runs the pure policy tests in `system/modules/lidguard/tests.swift`
at build time. They do not execute `pmset`, send signals, or change host power
settings.
