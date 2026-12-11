import AppKit
import ApplicationServices
import ScreenCaptureKit
import Vision

private enum DriverError: Error {
    case unavailable, focus, target, capture, pin
    case timeout(String)
}

private struct Caption {
    let text: String
    let box: CGRect

    func matchesDraft(_ prefix: String) -> Bool {
        text.range(of: "\\bpsbt " + prefix + "\\b", options: .regularExpression) != nil
    }
}

@available(macOS 14, *)
private struct Driver {
    let app: NSRunningApplication
    let launchDate: Date
    let windowID: CGWindowID
    let frame: CGRect
    let filter: SCContentFilter
    let deadline: ContinuousClock.Instant

    static func windows() -> [[String: Any]] {
        CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements],
                                  kCGNullWindowID) as? [[String: Any]] ?? []
    }

    static func frame(of window: [String: Any]) -> CGRect? {
        guard let bounds = window[kCGWindowBounds as String] as? NSDictionary else { return nil }
        return CGRect(dictionaryRepresentation: bounds)
    }

    static func owner(of window: [String: Any]) -> pid_t? {
        window[kCGWindowOwnerPID as String] as? pid_t
    }

    static func id(of window: [String: Any]) -> CGWindowID? {
        window[kCGWindowNumber as String] as? CGWindowID
    }

    static func isNormal(_ window: [String: Any]) -> Bool {
        window[kCGWindowLayer as String] as? Int == 0
    }

    static func matchesProcess(_ pid: pid_t, executable: String, profile: String) throws -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/ps")
        process.arguments = ["-ww", "-p", String(pid), "-o", "command="]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        let command = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let normalized = command.replacingOccurrences(of: "(?<!/private)/var/folders/", with: "/private/var/folders/",
                                                      options: .regularExpression)
        return process.terminationStatus == 0 && normalized == "\(executable) --datadir \(profile) --testnet4"
    }

    init(pid: pid_t, executable: String, profile: String, seconds: Int) async throws {
        let deadline = ContinuousClock.now + .seconds(seconds)
        guard try Self.matchesProcess(pid, executable: executable, profile: profile) else {
            throw DriverError.target
        }
        let expected = URL(fileURLWithPath: executable).resolvingSymlinksInPath()
        var registered: NSRunningApplication?
        while registered == nil && ContinuousClock.now < deadline {
            if let candidate = NSRunningApplication(processIdentifier: pid),
               let binary = candidate.executableURL, candidate.launchDate != nil {
                guard binary.resolvingSymlinksInPath() == expected else { throw DriverError.target }
                registered = candidate
            } else {
                try await Task.sleep(for: .milliseconds(200))
            }
        }
        guard let app = registered, let launchDate = app.launchDate else {
            throw DriverError.timeout("WINDOW")
        }
        _ = app.activate(options: [.activateAllWindows])
        var match: (SCWindow, CGRect)?
        while match == nil && !app.isTerminated && ContinuousClock.now < deadline {
            let visible = Self.windows().filter { Self.isNormal($0) && Self.owner(of: $0) == pid }
            if visible.count == 1, let id = Self.id(of: visible[0]), let frame = Self.frame(of: visible[0]),
               frame.size == CGSize(width: 1024, height: 800),
               NSWorkspace.shared.frontmostApplication?.processIdentifier == pid {
                let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
                if let window = content.windows.first(where: {
                    $0.windowID == id && $0.owningApplication?.processID == pid && $0.frame == frame
                }) {
                    match = (window, frame)
                }
            }
            if match == nil { try await Task.sleep(for: .milliseconds(240)) }
        }
        guard let (window, frame) = match, try Self.matchesProcess(pid, executable: executable, profile: profile) else {
            throw DriverError.timeout("WINDOW")
        }
        self.app = app
        self.launchDate = launchDate
        self.windowID = window.windowID
        self.frame = frame
        self.filter = SCContentFilter(desktopIndependentWindow: window)
        self.deadline = deadline
    }

    func check(_ point: CGPoint, beforeDeadline: Bool = true) throws {
        guard (!beforeDeadline || ContinuousClock.now < deadline), !app.isTerminated, app.launchDate == launchDate,
              NSWorkspace.shared.frontmostApplication?.processIdentifier == app.processIdentifier,
              frame.contains(point) else { throw DriverError.focus }
        guard let top = Self.windows().first(where: {
            Self.isNormal($0) && Self.frame(of: $0)?.contains(point) == true
        }), Self.owner(of: top) == app.processIdentifier, Self.id(of: top) == windowID,
              Self.frame(of: top) == frame else { throw DriverError.focus }
    }

    func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
        CGPoint(x: frame.minX + x * frame.width, y: frame.minY + y * frame.height)
    }

    func captions() async throws -> [Caption] {
        try check(point(0.5, 0.5))
        let config = SCStreamConfiguration()
        config.width = Int(frame.width) * 2
        config.height = Int(frame.height) * 2
        config.ignoreShadowsSingleWindow = true
        config.showsCursor = false
        let image: CGImage
        do {
            image = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
        } catch {
            throw DriverError.capture
        }
        try check(point(0.5, 0.5))
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.recognitionLanguages = ["en-US"]
        request.usesLanguageCorrection = false
        try VNImageRequestHandler(cgImage: image).perform([request])
        return (request.results ?? []).compactMap { observation in
            guard let candidate = observation.topCandidates(1).first else { return nil }
            let text = candidate.string.lowercased().replacingOccurrences(of: "’", with: "'")
            let box = observation.boundingBox
            return Caption(text: text, box: CGRect(x: box.minX, y: 1 - box.maxY,
                                                  width: box.width, height: box.height))
        }
    }

    func wait<T>(_ stage: String, _ find: ([Caption]) -> T?) async throws -> T {
        while ContinuousClock.now < deadline {
            do {
                let value = find(try await captions())
                guard ContinuousClock.now < deadline else { break }
                if let value { return value }
            } catch DriverError.focus where ContinuousClock.now >= deadline {
                break
            }
            try await Task.sleep(for: .milliseconds(240))
        }
        throw DriverError.timeout(stage)
    }

    func post(_ event: CGEvent?, at point: CGPoint) throws {
        try check(point)
        guard let event else { throw DriverError.unavailable }
        event.post(tap: .cghidEventTap)
    }

    func postPair(down: CGEvent?, up: CGEvent?, at point: CGPoint) throws {
        guard let down, let up else { throw DriverError.unavailable }
        guard ContinuousClock.now + .milliseconds(30) < deadline else { throw DriverError.focus }
        try post(down, at: point)
        // Finish the pair even at the deadline. If focus changed, send
        // only the release, directly to the original process.
        do {
            try check(point, beforeDeadline: false)
            up.post(tap: .cghidEventTap)
        } catch {
            if !app.isTerminated, app.launchDate == launchDate {
                up.postToPid(app.processIdentifier)
            }
            throw error
        }
    }

    func click(_ x: CGFloat, _ y: CGFloat) throws {
        let point = point(x, y)
        try check(point)
        guard CGWarpMouseCursorPosition(point) == .success,
              let source = CGEventSource(stateID: .hidSystemState) else { throw DriverError.unavailable }
        func event(_ kind: CGEventType) -> CGEvent? {
            let event = CGEvent(mouseEventSource: source, mouseType: kind,
                                mouseCursorPosition: point, mouseButton: .left)
            event?.setIntegerValueField(.mouseEventClickState, value: 1)
            event?.setIntegerValueField(.mouseEventWindowUnderMousePointer, value: Int64(windowID))
            event?.setIntegerValueField(.mouseEventWindowUnderMousePointerThatCanHandleThisEvent, value: Int64(windowID))
            return event
        }
        try post(event(.mouseMoved), at: point)
        Thread.sleep(forTimeInterval: 0.08)
        try postPair(down: event(.leftMouseDown), up: event(.leftMouseUp), at: point)
        Thread.sleep(forTimeInterval: 0.08)
    }

    func click(_ caption: Caption) throws { try click(caption.box.midX, caption.box.midY) }

    func key(_ code: CGKeyCode, at target: CGPoint) throws {
        try postPair(down: CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: true),
                     up: CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: false), at: target)
        Thread.sleep(forTimeInterval: 0.06)
    }

    func draftRow(_ draft: String) async throws -> Caption {
        let initial: [Caption] = try await wait("PROPOSALS") { rows in
            guard rows.contains(where: { $0.text == "in progress" || $0.text.hasPrefix("in progress ") }),
                  rows.contains(where: { $0.text.hasSuffix("import psbt") }),
                  rows.contains(where: {
                      $0.text.range(of: #"^psbt [0-9a-f]{8}\b"#, options: .regularExpression) != nil
                  }) else { return nil }
            return rows
        }
        let target = point(0.70, 0.66)
        var rows = initial
        for page in 0...10 {
            // Let a newly painted row or an intermittent OCR miss settle
            // before advancing the viewport.
            for attempt in 0..<3 {
                guard ContinuousClock.now < deadline else { throw DriverError.timeout("PROPOSALS") }
                let matches = rows.filter { $0.matchesDraft(draft) && $0.box.minX > 0.2 && $0.box.maxY < 0.98 }
                if matches.count == 1 { return matches[0] }
                guard matches.isEmpty else { throw DriverError.timeout("PROPOSALS") }
                if attempt < 2 {
                    try await Task.sleep(for: .milliseconds(400))
                    rows = try await proposalCaptions()
                }
            }
            guard page < 10 else { break }
            // Scroll less than a screenful to overlap successive captures.
            try check(target)
            guard CGWarpMouseCursorPosition(target) == .success else { throw DriverError.unavailable }
            let event = CGEvent(scrollWheelEvent2Source: nil, units: .pixel, wheelCount: 1,
                                wheel1: -300, wheel2: 0, wheel3: 0)
            event?.location = target
            try post(event, at: target)
            try await Task.sleep(for: .milliseconds(320))
            rows = try await proposalCaptions()
        }
        throw DriverError.timeout("PROPOSALS")
    }

    private func proposalCaptions() async throws -> [Caption] {
        do {
            return try await captions()
        } catch DriverError.focus where ContinuousClock.now >= deadline {
            throw DriverError.timeout("PROPOSALS")
        }
    }

    func reopen(cube: String, draft: String) async throws {
        let cubeName = cube.lowercased()
        func unique(_ rows: [Caption], _ matches: (Caption) -> Bool) -> Caption? {
            let matching = rows.filter(matches)
            return matching.count == 1 ? matching[0] : nil
        }
        let locked: Caption = try await wait("LAUNCHER") { rows in
            guard rows.contains(where: { $0.text == "1 cube" }),
                  rows.contains(where: { $0.text.contains("testnet4") }),
                  rows.contains(where: { ($0.text == cubeName || cubeName.hasPrefix($0.text))
                      && $0.text.count >= 8 && $0.box.minY > 0.4 && $0.box.maxY < 0.8 }) else { return nil }
            return unique(rows) { $0.text == "pin prompt" && $0.box.minY > 0.4 && $0.box.maxY < 0.8 }
        }
        // Opening the launcher tile can show an intermediate Cube details face.
        try click(0.543, locked.box.midY - 0.16)

        func pinField(_ rows: [Caption]) -> Caption? {
            guard let heading = unique(rows, { $0.text.hasPrefix("open ") &&
                cubeName.hasPrefix(String($0.text.dropFirst(5))) && $0.text.count >= 13 }),
                unique(rows, { $0.text.hasSuffix("bitcoin testnet4") && $0.box.minY > heading.box.maxY }) != nil,
                unique(rows, { $0.text == "enter this cube's pin." }) != nil else { return nil }
            return unique(rows) { $0.text == "pin" && $0.box.minY > heading.box.maxY }
        }
        enum CubeFace {
            case pin(Caption)
            case details(Caption)
        }
        let face: CubeFace = try await wait("CUBE_FACE") { rows in
            if let pin = pinField(rows) { return .pin(pin) }
            guard rows.contains(where: { $0.text == cubeName && (0.23...0.29).contains($0.box.minY) }),
                  rows.contains(where: { $0.text.contains("bitcoin testnet4") && (0.29...0.35).contains($0.box.minY) }),
                  let open = unique(rows, { $0.text == "open" && (0.29...0.40).contains($0.box.minX)
                      && (0.55...0.73).contains($0.box.minY) }) else { return nil }
            return .details(open)
        }
        let pin: Caption
        switch face {
        case .pin(let field):
            pin = field
        case .details(let open):
            try click(open)
            pin = try await wait("PIN_FORM", pinField)
        }
        guard var bytes = readLine()?.utf8.map({ $0 }), bytes.count == 4,
              bytes.allSatisfy({ (48...57).contains($0) }) else { throw DriverError.pin }
        defer { for index in bytes.indices { bytes[index] = 0 } }
        // The launcher's PIN controls are relative to its PIN heading. The
        // widget advances focus after each digit and submits on Return.
        let firstX = pin.box.minX + 23 / frame.width
        let firstY = pin.box.maxY + 31 / frame.height
        let target = point(firstX, firstY)
        try click(firstX, firstY)
        let codes: [CGKeyCode] = [29, 18, 19, 20, 21, 23, 22, 26, 28, 25]
        for digit in bytes { try key(codes[Int(digit - 48)], at: target) }
        try key(36, at: target)

        let review: Caption = try await wait("VAULT_REVIEW") { rows in
            guard rows.contains(where: { $0.text.contains("testnet4") && $0.box.minY < 0.14 }),
                  let summary = unique(rows, { $0.text.contains("vault transaction")
                      && ($0.text.contains("awaiting signatures") || $0.text.contains("ready to broadcast"))
                      && $0.box.minY > 0.5 }) else { return nil }
            return unique(rows) { $0.text == "review" && $0.box.minX > 0.75
                && abs($0.box.midY - summary.box.midY) < 0.02 }
        }
        try click(review)
        try click(try await draftRow(draft))
        // Only observe from here on. This view can contain a Broadcast button.
        let _: Bool = try await wait("DRAFT_DETAIL") { rows in
            guard rows.contains(where: { $0.matchesDraft(draft) && $0.text.contains("testnet4") }),
                  rows.contains(where: { $0.text == "signatures" }) else { return nil }
            return true
        }
    }
}

@main
private enum Main {
    static func main() async {
        guard #available(macOS 14, *), AXIsProcessTrusted(), CGPreflightScreenCaptureAccess() else {
            print("DESKTOP_PERMISSIONS")
            exit(2)
        }
        let args = CommandLine.arguments
        if args.count == 2 && args[1] == "preflight" {
            print("READY")
            return
        }
        guard args.count == 8, args[1] == "reopen", let pid = pid_t(args[2]), pid > 1,
              args[6].range(of: "^[0-9a-f]{8}$", options: .regularExpression) != nil,
              let seconds = Int(args[7]), (1...3600).contains(seconds) else {
            print("DESKTOP_TARGET")
            exit(2)
        }
        do {
            let driver = try await Driver(pid: pid, executable: args[3], profile: args[4], seconds: seconds)
            try await driver.reopen(cube: args[5], draft: args[6])
            print("DRAFT_OPEN")
        } catch DriverError.focus {
            print("DESKTOP_FOCUS")
            exit(2)
        } catch DriverError.unavailable {
            print("DESKTOP_INPUT")
            exit(2)
        } catch DriverError.capture {
            print("DESKTOP_CAPTURE")
            exit(2)
        } catch DriverError.timeout(let stage) {
            print("DESKTOP_LAYOUT_\(stage)")
            exit(2)
        } catch {
            print("DESKTOP_TARGET")
            exit(2)
        }
    }
}
