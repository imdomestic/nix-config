import Foundation

var checks = 0
func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    checks += 1
    guard condition() else { fatalError(message) }
}

func action(_ policy: inout LidguardPolicy, _ time: TimeInterval,
            closed: Bool = true, ac: Bool = false) -> LidguardPolicy.Action {
    policy.evaluate(now: time, lidClosed: closed, onAC: ac)
}

var policy = LidguardPolicy(graceSeconds: 1800)
expect(action(&policy, 0, closed: false) == .awake, "open lid stays awake")
expect(policy.nextDeadline == nil, "open lid has no timer")
expect(action(&policy, 1) == .sleep, "battery + closed lid sleeps immediately")
expect(action(&policy, 2) == .sleep, "failed sleep remains retryable")
policy.didSleep()
expect(action(&policy, 3) == .none, "successful sleep is not repeated")
expect(action(&policy, 4, closed: false) == .awake, "opening resets slept state")
expect(action(&policy, 5) == .sleep, "closing again requests sleep")

policy = LidguardPolicy(graceSeconds: 1800)
expect(action(&policy, 100, ac: true) == .awake, "AC + closed lid gets grace period")
expect(policy.nextDeadline == 1900, "AC grace deadline")
expect(action(&policy, 200, ac: true) == .awake, "AC events preserve deadline")
expect(policy.nextDeadline == 1900, "AC events do not renew grace")
expect(action(&policy, 1899, ac: true) == .awake, "AC stays awake before deadline")
expect(action(&policy, 1900, ac: true) == .sleep, "AC sleeps at deadline")
expect(action(&policy, 1905, ac: true) == .sleep, "failed AC sleep remains retryable")

policy = LidguardPolicy(graceSeconds: 1800)
_ = action(&policy, 100, ac: true)
expect(action(&policy, 200) == .sleep, "unplugging during AC grace sleeps immediately")
expect(policy.nextDeadline == nil, "battery clears AC timer")

policy = LidguardPolicy(graceSeconds: 1800)
policy.startManual(now: 100)
expect(policy.nextDeadline == 1900, "manual override lasts exactly 30 minutes")
expect(action(&policy, 100) == .awake, "manual mode overrides battery + closed lid")
expect(action(&policy, 200, ac: true) == .awake, "plugging in preserves manual mode")
expect(action(&policy, 300, closed: false) == .awake, "opening preserves manual mode")
expect(action(&policy, 400) == .awake, "closing preserves manual mode")
expect(policy.nextDeadline == 1900, "lid and power events do not extend manual mode")
expect(action(&policy, 1899) == .awake, "manual mode stays awake before deadline")
expect(action(&policy, 1900) == .sleep, "manual expiry on battery + closed lid sleeps")
expect(policy.manualUntil == nil, "manual expiry clears override")

policy = LidguardPolicy(graceSeconds: 1800)
policy.startManual(now: 100)
policy.startManual(now: 1000)
expect(policy.nextDeadline == 2800, "another on restarts the 30-minute countdown")
expect(action(&policy, 1900) == .awake, "renewed override outlives original deadline")
expect(action(&policy, 2800) == .sleep, "renewed override still expires")

policy = LidguardPolicy(graceSeconds: 1800)
policy.startManual(now: 100)
policy.endManual()
expect(policy.nextDeadline == nil, "off cancels manual timer")
expect(action(&policy, 200) == .sleep, "off on battery + closed lid sleeps immediately")

policy = LidguardPolicy(graceSeconds: 1800)
policy.startManual(now: 100)
expect(action(&policy, 1900, closed: false) == .awake, "expiry with open lid resumes open-lid policy")
expect(policy.manualUntil == nil && policy.nextDeadline == nil, "open-lid expiry leaves no override")
expect(action(&policy, 2000) == .sleep, "next battery lid close still sleeps normally")

policy = LidguardPolicy(graceSeconds: 1800)
policy.startManual(now: 100)
expect(action(&policy, 1900, ac: true) == .awake, "AC expiry resumes normal grace period")
expect(policy.manualUntil == nil && policy.graceUntil == 3700, "AC grace starts on return to automatic mode")
expect(action(&policy, 3700, ac: true) == .sleep, "AC grace after manual expiry still ends")

policy = LidguardPolicy(graceSeconds: 1800)
policy.didSleep()
policy.startManual(now: 100)
expect(action(&policy, 200) == .awake, "manual mode clears prior slept state")
expect(action(&policy, 5000) == .sleep, "elapsed deadline is enforced after a delayed callback/wake")

policy = LidguardPolicy(graceSeconds: 1800)
expect(policy.manualUntil == nil, "a restarted daemon never restores a manual override")
expect(action(&policy, 0) == .sleep, "startup with battery + closed lid returns to automatic policy")

print("lidguard: \(checks) policy checks passed")
