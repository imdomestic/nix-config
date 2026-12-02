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

print("lidguard: \(checks) manual lease checks passed")
