#!/usr/bin/env python3
"""Exercise copied sources with fake pmset/launchctl; never change host power state."""

import os
from pathlib import Path
import shlex
import signal
import subprocess
from tempfile import TemporaryDirectory
import time


SOURCE = Path(__file__).resolve().parent


def replace_once(text, old, new):
    assert text.count(old) == 1, f"test substitution must match exactly once: {old!r}"
    return text.replace(old, new)


def check_daemon(root):
    state, calls = root / "deadline", root / "pmset-calls"
    adapter_input, adapter_status = root / "adapter-input", root / "adapter-status"
    adapter_input.write_text("0")
    fail_off = root / "fail-next-release"
    fake = root / "fake-pmset"
    fake.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$*\" >> {shlex.quote(str(calls))}\n"
        'case "$*" in\n'
        '  "-a disablesleep 0"|"-a disablesleep 1") ;;\n'
        '  *) exit 99 ;;\n'
        "esac\n"
        f'if [ "$*" = "-a disablesleep 0" ] && [ -e {shlex.quote(str(fail_off))} ]; then\n'
        f"  /bin/rm {shlex.quote(str(fail_off))}\n"
        "  exit 1\n"
        "fi\n"
    )
    fake.chmod(0o755)
    text = (SOURCE / "lidguard.swift").read_text()
    for forbidden in ("sleepnow", "IOPMrootDomain", "Clamshell", "graceSeconds"):
        assert forbidden not in text, f"forced sleep/lid detection must not return: {forbidden}"
    text = replace_once(text, "import IOKit.ps\n", "")
    text = replace_once(
        text,
        "func adapterConnected() -> Bool {\n"
        "    IOPSCopyExternalPowerAdapterDetails()?.takeRetainedValue() != nil\n}",
        'func adapterConnected() -> Bool {\n'
        f'    (try? String(contentsOfFile: "{adapter_input}", encoding: .utf8)) == "1"\n'
        '}',
    )
    text = replace_once(
        text,
        'guard let powerSource = IOPSNotificationCreateRunLoopSource({ _ in applyLease() }, nil)?.takeRetainedValue()\n'
        'else {\n'
        '    pmset("-a", "disablesleep", "0")\n'
        '    log("cannot register power-source notifications")\n'
        '    exit(1)\n'
        '}\n'
        'CFRunLoopAddSource(CFRunLoopGetMain(), powerSource, .defaultMode)',
        'signal(SIGHUP, SIG_IGN)\n'
        'let testPowerSource = DispatchSource.makeSignalSource(signal: SIGHUP, queue: .main)\n'
        'testPowerSource.setEventHandler { applyLease() }\n'
        'testPowerSource.resume()',
    )
    assert "IOPS" not in text
    text = replace_once(
        text,
        'guard geteuid() == 0 else { fputs("lidguard must run as root\\n", stderr); exit(1) }',
        "",
    )
    text = replace_once(text, "/usr/bin/pmset", str(fake))
    text = replace_once(text, "/var/run/lidguard-awake-until", str(state))
    text = replace_once(text, "/var/run/lidguard-ac-connected", str(adapter_status))
    assert "/usr/bin/pmset" not in text
    main = root / "main.swift"
    main.write_text(text)
    policy = root / "policy.swift"
    policy.write_text(replace_once(
        (SOURCE / "policy.swift").read_text(),
        "seconds: TimeInterval = 1800",
        "seconds: TimeInterval = 1.0",
    ))
    binary = root / "daemon-under-test"
    subprocess.run([
        "swiftc", "-framework", "Foundation", str(policy), str(main), "-o", str(binary)
    ], check=True)

    # A restart must discard an old deadline, not resume inhibition.
    state.write_text("stale deadline\n")
    output = root / "daemon.log"
    with output.open("w") as log:
        process = subprocess.Popen([str(binary)], stdout=log, stderr=log)

    def commands():
        return calls.read_text().splitlines() if calls.exists() else []

    def wait_for(predicate, message):
        end = time.monotonic() + 8
        while time.monotonic() < end:
            if predicate():
                return
            assert process.poll() is None, output.read_text()
            time.sleep(0.02)
        raise AssertionError(message + "\n" + output.read_text())

    def set_adapter(connected):
        adapter_input.write_text("1" if connected else "0")
        process.send_signal(signal.SIGHUP)
        wait_for(lambda: adapter_status.exists() and adapter_status.read_text().strip() == str(int(connected)),
                 "adapter change was not handled")

    try:
        wait_for(lambda: commands() == ["-a disablesleep 0"] and not state.exists() and adapter_status.exists(),
                 "startup must release stale inhibition")
        time.sleep(1.1)
        assert commands() == ["-a disablesleep 0"], "idle must never start an automatic timer"

        process.send_signal(signal.SIGUSR1)
        wait_for(lambda: state.exists() and commands().count("-a disablesleep 1") == 1,
                 "manual on did not inhibit sleep")
        process.send_signal(signal.SIGUSR1)
        wait_for(lambda: output.read_text().count("manual awake for") == 2,
                 "manual renewal not handled")
        wait_for(lambda: not state.exists() and commands().count("-a disablesleep 0") == 2,
                 "expiry must only release inhibition")
        after_expiry = commands()
        time.sleep(1.1)
        assert commands() == after_expiry, "expiry must not arm an automatic follow-up timer"

        process.send_signal(signal.SIGUSR1)
        wait_for(lambda: state.exists() and commands().count("-a disablesleep 1") == 2,
                 "second on not applied")
        process.send_signal(signal.SIGUSR2)
        wait_for(lambda: not state.exists() and commands().count("-a disablesleep 0") == 3,
                 "off must only release inhibition")

        # A failed release must be retried, not mistaken for success.
        process.send_signal(signal.SIGUSR1)
        wait_for(lambda: state.exists() and commands().count("-a disablesleep 1") == 3,
                 "third on not applied")
        fail_off.touch()
        process.send_signal(signal.SIGUSR2)
        wait_for(lambda: "failed to set disablesleep -> 0" in output.read_text(),
                 "release failure was not recorded")
        assert state.exists(), "failed release must not report an inactive state"
        wait_for(lambda: not state.exists() and commands().count("-a disablesleep 0") == 5,
                 "failed release was not retried")

        # AC is unconditional and has no timer. Manual expiry must not turn it off.
        set_adapter(True)
        assert commands()[-1] == "-a disablesleep 1"
        on_ac = commands()
        time.sleep(1.1)
        assert commands() == on_ac and not state.exists(), "AC protection must not time out"
        process.send_signal(signal.SIGUSR1)
        wait_for(state.exists, "manual timer on AC not started")
        wait_for(lambda: not state.exists(), "manual timer on AC not expired")
        assert commands() == on_ac, "manual expiry must not release AC inhibition"
        set_adapter(False)
        assert commands() == on_ac + ["-a disablesleep 0"], "expired timer must not survive unplugging"

        # Off cancels only the manual timer, not AC protection.
        set_adapter(True)
        process.send_signal(signal.SIGUSR1)
        wait_for(state.exists, "manual timer on AC not restarted")
        on_ac = commands()
        process.send_signal(signal.SIGUSR2)
        wait_for(lambda: not state.exists(), "off did not cancel the manual timer on AC")
        assert commands() == on_ac, "off must not release AC inhibition"

        # A still-valid manual timer bridges unplugging without being renewed.
        process.send_signal(signal.SIGUSR1)
        wait_for(state.exists, "manual timer before unplugging not started")
        deadline = state.read_text()
        set_adapter(False)
        assert commands() == on_ac and state.read_text() == deadline
        wait_for(lambda: not state.exists(), "manual timer after unplugging did not expire")
        assert commands() == on_ac + ["-a disablesleep 0"]

        before = commands()
        process.send_signal(signal.SIGUSR1)
        wait_for(lambda: state.exists() and commands() == before + ["-a disablesleep 1"],
                 "manual timer on battery not started")
        deadline, before = state.read_text(), commands()
        set_adapter(True)
        set_adapter(False)
        assert commands() == before and state.read_text() == deadline, "power changes must not renew the timer"
        wait_for(lambda: not state.exists(), "manual timer after power changes did not expire")

        set_adapter(True)
        process.send_signal(signal.SIGUSR1)
        wait_for(state.exists, "manual timer before shutdown not started")
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=5) == 0
        assert not state.exists() and not adapter_status.exists()
        assert commands()[-1] == "-a disablesleep 0"

        # A fresh daemon on AC must inhibit immediately, without a transient release or manual lease.
        state.write_text("stale deadline\n")
        before = commands()
        output = root / "restart.log"
        with output.open("w") as log:
            process = subprocess.Popen([str(binary)], stdout=log, stderr=log)
        wait_for(lambda: not state.exists() and adapter_status.exists(), "AC startup not applied")
        assert commands() == before + ["-a disablesleep 1"]
        time.sleep(1.1)
        assert commands() == before + ["-a disablesleep 1"], "AC startup must have no timeout"
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=5) == 0
        assert commands()[-1] == "-a disablesleep 0"
        assert set(commands()) == {"-a disablesleep 0", "-a disablesleep 1"}, commands()
        print("lidguard: mocked battery/AC startup, plug/unplug, manual expiry/off, retry and cleanup passed; no sleep request")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def check_cli(root):
    launchctl, uid = root / "launchctl", root / "id"
    state, signals = root / "cli-deadline", root / "signals"
    adapter_status = root / "cli-adapter"
    adapter_status.write_text("0\n")
    launchctl.write_text('''#!/bin/bash
case "$1" in
  print)
    case "$MOCK_SERVICE" in
      running) printf 'state = running\\n  pid = 123\\n';;
      stopped) printf 'state = spawn scheduled\\n';;
      missing) exit 1;;
    esac;;
  kill) printf '%s %s\\n' "$2" "$3" >> "$MOCK_SIGNALS"; exit "${MOCK_KILL_EXIT:-0}";;
  *) exit 90;;
esac
''')
    uid.write_text('#!/bin/bash\nprintf "%s\\n" "$MOCK_UID"\n')
    launchctl.chmod(0o755)
    uid.chmod(0o755)
    text = (SOURCE / "awake.sh").read_text()
    text = text.replace("/bin/launchctl", str(launchctl)).replace("/usr/bin/id", str(uid))
    text = text.replace("/var/run/lidguard-awake-until", str(state))
    text = text.replace("/var/run/lidguard-ac-connected", str(adapter_status))
    script = root / "awake.sh"
    script.write_text("set -euo pipefail\n" + text)
    checks = 0

    def run(args=(), *, service="running", user="0", code=0, contains="", kill_exit="0"):
        nonlocal checks
        env = {**os.environ, "MOCK_SERVICE": service, "MOCK_UID": user,
               "MOCK_SIGNALS": str(signals), "MOCK_KILL_EXIT": kill_exit}
        result = subprocess.run(["bash", str(script), *args], env=env, text=True, capture_output=True)
        assert result.returncode == code, (args, result.returncode, result.stdout, result.stderr)
        assert contains in result.stdout + result.stderr, (args, result.stdout, result.stderr)
        checks += 1

    run(user="501", contains="normal macOS sleep behavior")
    adapter_status.write_text("1\n")
    run(["status"], contains="without a time limit")
    adapter_status.unlink()
    run(["status"], contains="state unavailable")
    adapter_status.write_text("0\n")
    run(["on"], contains="Requested 30 minutes")
    assert signals.read_text() == "SIGUSR1 system/org.nixos.lidguard\n"
    run(["off"], contains="No sleep is requested")
    assert signals.read_text().endswith("SIGUSR2 system/org.nixos.lidguard\n")
    state.write_text("2026-12-02T08:30:00Z\n")
    run(["status"], contains="2026-12-02T08:30:00Z")
    run(["status"], service="stopped", code=1, contains="not running")
    run(["status"], service="missing", code=1, contains="not loaded")
    before = signals.read_text()
    run(["on"], user="501", code=1, contains="sudo lidguard-awake on")
    run(["off"], user="501", code=1, contains="sudo lidguard-awake off")
    assert signals.read_text() == before
    run(["invalid"], code=2, contains="Usage:")
    run(["on", "extra"], code=2, contains="Usage:")
    run(["on"], code=7, kill_exit="7")
    print(f"lidguard: {checks} mocked CLI checks passed")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="lidguard-test-") as directory:
        root = Path(directory)
        check_daemon(root)
        check_cli(root)
