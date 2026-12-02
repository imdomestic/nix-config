// Event-driven lid/power policy with a manual 30-minute awake override.
// SIGUSR1 starts/renews the override; SIGUSR2 returns to the automatic policy.
// Operations and startup failure: docs/services/lidguard.md.

import Darwin
import Foundation
import IOKit
import IOKit.ps

setvbuf(stdout, nil, _IOLBF, 0)
guard geteuid() == 0 else { fputs("lidguard must run as root\n", stderr); exit(1) }

let grace: TimeInterval = ProcessInfo.processInfo.environment["GRACE"].flatMap(Double.init) ?? 1800
let stateFile = URL(fileURLWithPath: "/var/run/lidguard-awake-until")
var policy = LidguardPolicy(graceSeconds: grace)

func log(_ msg: String) {
    let f = DateFormatter()
    f.dateFormat = "yyyy-MM-dd HH:mm:ss"
    print("\(f.string(from: Date())) \(msg)")
}

// This clock includes sleep and is unaffected by wall-clock corrections.
func now() -> TimeInterval { Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000_000 }

let rootDomain = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPMrootDomain"))
guard rootDomain != 0 else { log("IOPMrootDomain not found"); exit(1) }

func lidClosed() -> Bool {
    guard let v = IORegistryEntryCreateCFProperty(rootDomain, "AppleClamshellState" as CFString,
                                                  kCFAllocatorDefault, 0)?.takeRetainedValue()
    else { return false }
    return (v as? Bool) ?? false
}

func onAC() -> Bool {
    let info = IOPSCopyPowerSourcesInfo().takeRetainedValue()
    guard let type = IOPSGetProvidingPowerSourceType(info)?.takeUnretainedValue() else { return true }
    return (type as String) == "AC Power"
}

@discardableResult
func pmset(_ args: String...) -> Int32 {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/pmset")
    p.arguments = args
    do { try p.run(); p.waitUntilExit(); return p.terminationStatus }
    catch { log("pmset \(args) failed: \(error)"); return -1 }
}

var sleepDisabled: Bool? = nil
@discardableResult
func setDisableSleep(_ on: Bool) -> Bool {
    if sleepDisabled == on { return true }
    guard pmset("-a", "disablesleep", on ? "1" : "0") == 0 else {
        log("failed to set disablesleep -> \(on ? 1 : 0)")
        return false
    }
    sleepDisabled = on
    log("disablesleep -> \(on ? 1 : 0)")
    return true
}

func clearManualState() { try? FileManager.default.removeItem(at: stateFile) }

var timer: Timer?
func evaluate(_ trigger: String) {
    timer?.invalidate(); timer = nil
    let time = now()
    let wasManual = policy.manualUntil != nil
    let action = policy.evaluate(now: time, lidClosed: lidClosed(), onAC: onAC())
    if wasManual && policy.manualUntil == nil {
        clearManualState()
        log("manual awake expired; resuming automatic policy")
    }
    var deadline = policy.nextDeadline
    switch action {
    case .awake:
        if !setDisableSleep(true) { deadline = time + 5 }
    case .sleep:
        if setDisableSleep(false) && pmset("sleepnow") == 0 {
            policy.didSleep()
            deadline = nil
            log("sleep requested (\(trigger))")
        } else {
            deadline = time + 5
            log("sleep failed; retrying in 5s")
        }
    case .none:
        break
    }
    if let end = deadline {
        timer = Timer.scheduledTimer(withTimeInterval: max(0.01, end - now()), repeats: false) { _ in
            evaluate("timer")
        }
    }
}

func startManual() {
    let until = Date().addingTimeInterval(LidguardPolicy.manualSeconds)
    let text = ISO8601DateFormatter().string(from: until) + "\n"
    do { try Data(text.utf8).write(to: stateFile, options: .atomic) }
    catch { log("cannot record manual awake deadline: \(error)"); return }
    policy.startManual(now: now())
    log("manual awake for 1800s, until \(text.trimmingCharacters(in: .whitespacesAndNewlines))")
    evaluate("manual on")
}

let kClamshellStateChange: natural_t = 0xE003_4100
let notifyPort = IONotificationPortCreate(kIOMainPortDefault)
CFRunLoopAddSource(CFRunLoopGetMain(),
                   IONotificationPortGetRunLoopSource(notifyPort).takeUnretainedValue(),
                   .defaultMode)
var interestNotifier: io_object_t = 0
let kr = IOServiceAddInterestNotification(notifyPort, rootDomain, "IOGeneralInterest",
    { _, _, messageType, _ in
        if messageType == kClamshellStateChange { evaluate("clamshell event") }
    }, nil, &interestNotifier)
guard kr == KERN_SUCCESS else { log("IOServiceAddInterestNotification failed: \(kr)"); exit(1) }

let psSource = IOPSNotificationCreateRunLoopSource({ _ in evaluate("power source") }, nil).takeRetainedValue()
CFRunLoopAddSource(CFRunLoopGetMain(), psSource, .defaultMode)

var signalSources: [DispatchSourceSignal] = []
for sig in [SIGTERM, SIGINT, SIGUSR1, SIGUSR2] {
    signal(sig, SIG_IGN)
    let s = DispatchSource.makeSignalSource(signal: sig, queue: .main)
    s.setEventHandler {
        switch sig {
        case SIGUSR1:
            startManual()
        case SIGUSR2:
            policy.endManual()
            clearManualState()
            log("manual awake cancelled; resuming automatic policy")
            evaluate("manual off")
        default:
            clearManualState()
            pmset("-a", "disablesleep", "0")
            log("exit, disablesleep -> 0")
            exit(0)
        }
    }
    s.resume()
    signalSources.append(s)
}

clearManualState()
log("start (GRACE=\(Int(grace))s)")
evaluate("startup")
RunLoop.main.run()
