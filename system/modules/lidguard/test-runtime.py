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
    for forbidden in ("sleepnow", "IOKit", "IOPS", "Clamshell", "graceSeconds"):
        assert forbidden not in text, f"automatic sleep/detection must not return: {forbidden}"
    text = replace_once(
        text,
        'guard geteuid() == 0 else { fputs("lidguard must run as root\\n", stderr); exit(1) }',
        "",
    )
    text = replace_once(text, "/usr/bin/pmset", str(fake))
    text = replace_once(text, "/var/run/lidguard-awake-until", str(state))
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

    try:
        wait_for(lambda: commands() == ["-a disablesleep 0"] and not state.exists(),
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

        process.send_signal(signal.SIGUSR1)
        wait_for(lambda: state.exists() and commands().count("-a disablesleep 1") == 4,
                 "fourth on not applied")
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=5) == 0
        assert not state.exists()
        assert commands()[-1] == "-a disablesleep 0"
        assert set(commands()) == {"-a disablesleep 0", "-a disablesleep 1"}, commands()
        print("lidguard: mocked daemon startup, idle, on, renew, expiry, off, retry and exit passed; no sleep request")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def check_cli(root):
    launchctl, uid = root / "launchctl", root / "id"
    state, signals = root / "cli-deadline", root / "signals"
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
