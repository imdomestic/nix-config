import Foundation

struct LidguardPolicy {
    enum Action: Equatable {
        case awake
        case sleep
        case none
    }

    static let manualSeconds: TimeInterval = 1800
    let graceSeconds: TimeInterval
    private(set) var manualUntil: TimeInterval?
    private(set) var graceUntil: TimeInterval?
    private(set) var slept = false

    var nextDeadline: TimeInterval? { manualUntil ?? graceUntil }

    mutating func startManual(now: TimeInterval) {
        manualUntil = now + Self.manualSeconds
        graceUntil = nil
        slept = false
    }

    mutating func endManual() {
        manualUntil = nil
        graceUntil = nil
        slept = false
    }

    mutating func didSleep() {
        graceUntil = nil
        slept = true
    }

    mutating func evaluate(now: TimeInterval, lidClosed: Bool, onAC: Bool) -> Action {
        if let until = manualUntil, now >= until { endManual() }
        if manualUntil != nil { return .awake }
        if !lidClosed {
            graceUntil = nil
            slept = false
            return .awake
        }
        if slept { return .none }
        if !onAC {
            graceUntil = nil
            return .sleep
        }
        if graceUntil == nil { graceUntil = now + graceSeconds }
        return now >= graceUntil! ? .sleep : .awake
    }
}
