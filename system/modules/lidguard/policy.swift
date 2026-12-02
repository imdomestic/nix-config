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
}
