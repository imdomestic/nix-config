import Foundation

struct AwakeLease {
    static let seconds: TimeInterval = 1800
    private(set) var until: TimeInterval?

    mutating func start(now: TimeInterval) { until = now + Self.seconds }
    mutating func cancel() { until = nil }

    mutating func isActive(now: TimeInterval) -> Bool {
        if let end = until, now < end { return true }
        cancel()
        return false
    }

    mutating func shouldInhibitSleep(now: TimeInterval, adapterConnected: Bool) -> Bool {
        // Expire the lease even on AC, so unplugging cannot resurrect an expired timer.
        let manual = isActive(now: now)
        return adapterConnected || manual
    }
}
