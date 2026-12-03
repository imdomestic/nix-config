import Foundation

var checks = 0
func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    checks += 1
    guard condition() else { fatalError(message) }
}

var lease = AwakeLease()
expect(!lease.isActive(now: 0), "startup must not inhibit sleep")
expect(lease.until == nil, "idle has no automatic timer")
expect(!lease.isActive(now: 100_000), "elapsed idle time must not start a lease")
expect(lease.until == nil, "idle remains timer-free")

lease.start(now: 100)
expect(lease.until == 1900, "manual on lasts exactly 30 minutes")
expect(lease.isActive(now: 100), "manual on inhibits sleep immediately")
expect(lease.isActive(now: 1899), "lease remains active before deadline")
expect(lease.until == 1900, "checking a lease never extends it")
expect(!lease.isActive(now: 1900), "expiry releases sleep inhibition")
expect(lease.until == nil, "expiry leaves no automatic follow-up timer")
expect(!lease.isActive(now: 100_000), "expired lease stays inactive")

lease.start(now: 100)
lease.start(now: 1000)
expect(lease.until == 2800, "another on restarts the 30-minute countdown")
expect(lease.isActive(now: 1900), "renewal outlives the first deadline")
expect(!lease.isActive(now: 2800), "renewed lease still expires")

lease.start(now: 100)
lease.cancel()
expect(lease.until == nil, "off cancels the timer")
expect(!lease.isActive(now: 200), "off releases inhibition without another action")
lease.cancel()
expect(!lease.isActive(now: 300), "off is idempotent")

lease.start(now: 100)
expect(!lease.isActive(now: 5000), "delayed callback/wake still respects the deadline")
lease = AwakeLease()
expect(!lease.isActive(now: 0), "daemon restart never resumes a lease")

lease = AwakeLease()
expect(lease.shouldInhibitSleep(now: 0, adapterConnected: true), "AC startup inhibits sleep immediately")
expect(lease.until == nil, "AC protection never starts a manual countdown")
expect(lease.shouldInhibitSleep(now: 100_000, adapterConnected: true), "AC protection never times out")
expect(!lease.shouldInhibitSleep(now: 100_001, adapterConnected: false), "unplugging without a lease releases inhibition")

lease.start(now: 100)
expect(lease.shouldInhibitSleep(now: 100, adapterConnected: false), "manual lease protects battery operation")
expect(lease.shouldInhibitSleep(now: 200, adapterConnected: true), "plugging in preserves manual protection")
expect(lease.until == 1900, "plugging in never renews the manual deadline")
expect(lease.shouldInhibitSleep(now: 300, adapterConnected: false), "unplugging keeps an unexpired manual lease")
expect(lease.until == 1900, "unplugging never renews the manual deadline")
expect(lease.shouldInhibitSleep(now: 1900, adapterConnected: true), "manual expiry must not disable AC protection")
expect(lease.until == nil, "manual lease expires even while on AC")
expect(!lease.shouldInhibitSleep(now: 1901, adapterConnected: false), "unplugging must not resurrect an expired lease")

lease.start(now: 100)
lease.cancel()
expect(lease.shouldInhibitSleep(now: 200, adapterConnected: true), "off must not disable AC protection")
expect(lease.until == nil, "off still cancels the manual timer while on AC")
expect(!lease.shouldInhibitSleep(now: 201, adapterConnected: false), "unplugging after off returns to macOS")

print("lidguard: \(checks) manual lease and AC policy checks passed")
