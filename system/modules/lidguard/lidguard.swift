// Inhibit sleep whenever an AC adapter is attached, or a manual 30-minute lease is active.
// SIGUSR1 starts/renews the lease; SIGUSR2 cancels only the lease. Never request sleep.
// Operations: docs/services/lidguard.md.

import Darwin
import Foundation
import IOKit.ps

setvbuf(stdout, nil, _IOLBF, 0)
guard geteuid() == 0 else { fputs("lidguard must run as root\n", stderr); exit(1) }

let stateFile = URL(fileURLWithPath: "/var/run/lidguard-awake-until")
let adapterStateFile = URL(fileURLWithPath: "/var/run/lidguard-ac-connected")
var reportedAdapter: Bool?
var lease = AwakeLease()
var timer: Timer?

func log(_ msg: String) {
    let f = DateFormatter()
    f.dateFormat = "yyyy-MM-dd HH:mm:ss"
    print("\(f.string(from: Date())) \(msg)")
}

// This clock includes sleep and is unaffected by wall-clock corrections.
func now() -> TimeInterval { Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000_000 }

func adapterConnected() -> Bool {
    IOPSCopyExternalPowerAdapterDetails()?.takeRetainedValue() != nil
}

@discardableResult
func pmset(_ args: String...) -> Int32 {
    let p = Process()
    let done = DispatchSemaphore(value: 0)
    p.executableURL = URL(fileURLWithPath: "/usr/bin/pmset")
    p.arguments = args
    // Do not pump the main run loop while applying a change: signals must be serialized.
    p.terminationHandler = { _ in done.signal() }
    do { try p.run(); done.wait(); return p.terminationStatus }
    catch { log("pmset \(args) failed: \(error)"); return -1 }
}

var sleepDisabled: Bool? = nil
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

func recordAdapter(_ connected: Bool) {
    guard reportedAdapter != connected else { return }
    do {
        try Data((connected ? "1\n" : "0\n").utf8).write(to: adapterStateFile, options: .atomic)
        reportedAdapter = connected
        log("AC adapter \(connected ? "connected" : "disconnected")")
    } catch { log("cannot record AC adapter state: \(error)") }
}

func applyLease() {
    timer?.invalidate(); timer = nil
    let wasActive = lease.until != nil
    let time = now()
    let connected = adapterConnected()
    let inhibited = lease.shouldInhibitSleep(now: time, adapterConnected: connected)
    if wasActive && lease.until == nil { log("manual awake expired; AC adapter rule still applies") }
    let applied = setDisableSleep(inhibited)
    recordAdapter(connected)
    if lease.until == nil && applied { clearManualState() }

    var deadline = lease.until
    if !applied { deadline = min(deadline ?? (time + 5), time + 5) }
    if let end = deadline {
        timer = Timer.scheduledTimer(withTimeInterval: max(0.01, end - now()), repeats: false) { _ in
            applyLease()
        }
    }
}

func startManual() {
    let until = Date().addingTimeInterval(AwakeLease.seconds)
    let text = ISO8601DateFormatter().string(from: until) + "\n"
    do { try Data(text.utf8).write(to: stateFile, options: .atomic) }
    catch { log("cannot record manual awake deadline: \(error)"); return }
    lease.start(now: now())
    log("manual awake for 1800s, until \(text.trimmingCharacters(in: .whitespacesAndNewlines))")
    applyLease()
}

guard let powerSource = IOPSNotificationCreateRunLoopSource({ _ in applyLease() }, nil)?.takeRetainedValue()
else {
    pmset("-a", "disablesleep", "0")
    log("cannot register power-source notifications")
    exit(1)
}
CFRunLoopAddSource(CFRunLoopGetMain(), powerSource, .defaultMode)

var signalSources: [DispatchSourceSignal] = []
for sig in [SIGTERM, SIGINT, SIGUSR1, SIGUSR2] {
    signal(sig, SIG_IGN)
    let s = DispatchSource.makeSignalSource(signal: sig, queue: .main)
    s.setEventHandler {
        switch sig {
        case SIGUSR1:
            startManual()
        case SIGUSR2:
            lease.cancel()
            log("manual awake cancelled; AC adapter rule still applies")
            applyLease()
        default:
            clearManualState()
            try? FileManager.default.removeItem(at: adapterStateFile)
            pmset("-a", "disablesleep", "0")
            log("exit, disablesleep -> 0")
            exit(0)
        }
    }
    s.resume()
    signalSources.append(s)
}

// Discard any old manual lease; only AC attachment can inhibit sleep at startup.
log("start (AC adapter or manual lease; never request sleep)")
applyLease()
RunLoop.main.run()
