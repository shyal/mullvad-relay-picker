// The menu bar item of the mullvad-relay-picker program.
//
// In the bar: the city code of the current relay and its newest small-test
// time, for example "MNL 13 ms". On a click: the current relay, a chart of its
// recent small tests, the best relays, the last relay change, and a link to the
// full history page.
//
// The data comes from the `mullvad-relay-picker ui` job at http://127.0.0.1:8765/data.json.
// This program only reads. It does not change Mullvad.

import AppKit

let dataURL = URL(string: "http://127.0.0.1:8765/data.json")!
let pageURL = URL(string: "http://127.0.0.1:8765/")!
/// Seconds between two reads of the data.
let refreshSeconds = 60.0
/// The chart shows the small tests of this many seconds.
let chartSeconds = 2.0 * 3600
/// Rows in the list of best relays.
let bestRows = 8
/// A relay below this part of the median download speed is not in the list of
/// best relays. The mullvad-relay-picker program uses the same rule when it selects a relay.
let minDownRatio = 0.5

// MARK: - Data

struct FullTest {
    let relay: String
    let at: Double
    let dns: Double
    let loaded: Double
    let mbps: Double
    var score: Double { dns + loaded }
    /// A test that holds a timeout value (DNS 4 s, round trip 2 s) or that
    /// downloaded nothing has no result. It is a failed test, not a measurement.
    var failed: Bool { dns >= 3999 || loaded >= 1999 || !(mbps > 0) }
}

struct Event {
    let relay: String
    let at: Double
    let kind: String
    let ms: Double?
    let from: String?
    let by: String?
}

struct History {
    var connected: String?
    var selected: String?
    var cities: [String: String] = [:]
    var tests: [FullTest] = []
    var events: [Event] = []

    var current: String? { connected ?? selected }

    init?(json: Any) {
        guard let d = json as? [String: Any] else { return nil }
        connected = d["connected"] as? String
        selected = d["selected"] as? String
        cities = d["cities"] as? [String: String] ?? [:]
        for row in d["samples"] as? [[String: Any]] ?? [] {
            guard let relay = row["relay"] as? String, let at = row["at"] as? Double,
                  let dns = row["dns_ms"] as? Double, let loaded = row["loaded_ms"] as? Double else { continue }
            tests.append(FullTest(relay: relay, at: at, dns: dns, loaded: loaded, mbps: row["down_mbps"] as? Double ?? 0))
        }
        for row in d["events"] as? [[String: Any]] ?? [] {
            guard let relay = row["relay"] as? String, let at = row["at"] as? Double, let kind = row["kind"] as? String else { continue }
            events.append(Event(relay: relay, at: at, kind: kind, ms: row["ms"] as? Double, from: row["from"] as? String, by: row["by"] as? String))
        }
    }

    /// The small tests of one relay, oldest first. `nil` = no handshake.
    func smallTests(of relay: String, since: Double) -> [(at: Double, ms: Double?)] {
        events.filter { $0.relay == relay && $0.at >= since && ($0.kind == "light" || $0.kind == "no_answer") }
            .map { ($0.at, $0.kind == "light" ? $0.ms : nil) }
    }

    /// The relays with a full test that gave a result: median score, best first.
    /// A relay with a download speed that is too low is not in the list.
    func ranking() -> [(relay: String, score: Double, mbps: Double, count: Int)] {
        let good = tests.filter { !$0.failed && $0.relay != "direct" }
        let all = Dictionary(grouping: good, by: { $0.relay }).map { relay, rows in
            (relay: relay, score: median(rows.map { $0.score }), mbps: median(rows.map { $0.mbps }), count: rows.count)
        }
        let floor = minDownRatio * median(all.map { $0.mbps })
        return all.filter { !($0.mbps < floor) }.sorted { $0.score < $1.score }
    }
}

func median(_ values: [Double]) -> Double {
    let v = values.sorted()
    return v.isEmpty ? .nan : v[(v.count + 1) / 2 - 1]
}

/// "se-got-wg-001" -> "GOT"
func cityCode(_ relay: String) -> String {
    let parts = relay.split(separator: "-")
    return parts.count > 1 ? parts[1].uppercased() : relay
}

func whole(_ value: Double) -> String {
    value.isFinite ? String(Int(value.rounded())) : "-"
}

func ago(_ at: Double) -> String {
    let s = Date().timeIntervalSince1970 - at
    if s < 90 { return "now" }
    if s < 5400 { return "\(Int((s / 60).rounded())) min ago" }
    if s < 129600 { return "\(Int((s / 3600).rounded())) h ago" }
    return "\(Int((s / 86400).rounded())) d ago"
}

// MARK: - Views

/// A line of the small tests. A gap in the line is a test with no handshake.
final class ChartView: NSView {
    var points: [(at: Double, ms: Double?)] = [] { didSet { needsDisplay = true } }
    var from = 0.0
    var to = 1.0

    override func draw(_ dirtyRect: NSRect) {
        let left = 34.0, right = 12.0, top = 8.0, bottom = 16.0
        let plot = NSRect(x: left, y: bottom, width: bounds.width - left - right, height: bounds.height - top - bottom)
        let values = points.compactMap { $0.ms }
        let small = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .regular)
        let ink: [NSAttributedString.Key: Any] = [.font: small, .foregroundColor: NSColor.secondaryLabelColor]
        guard let highest = values.max(), to > from else {
            ("No small test in the last 2 hours" as NSString).draw(at: NSPoint(x: left, y: bounds.midY - 6), withAttributes: ink)
            return
        }
        // The axis starts at zero and ends at a round value above the highest test.
        let step = pow(10, floor(log10(max(highest, 1))))
        let ceiling = max(ceil(highest / step) * step, 1)
        let x = { (t: Double) in plot.minX + (t - self.from) / (self.to - self.from) * plot.width }
        let y = { (v: Double) in plot.minY + v / ceiling * plot.height }

        NSColor.separatorColor.setStroke()
        for v in [0, ceiling / 2, ceiling] {
            let grid = NSBezierPath()
            grid.move(to: NSPoint(x: plot.minX, y: y(v)))
            grid.line(to: NSPoint(x: plot.maxX, y: y(v)))
            grid.lineWidth = 1
            grid.stroke()
            let label = whole(v) as NSString
            let size = label.size(withAttributes: ink)
            label.draw(at: NSPoint(x: plot.minX - size.width - 5, y: y(v) - size.height / 2), withAttributes: ink)
        }
        let clock = DateFormatter()
        clock.dateFormat = "HH:mm"
        let first = clock.string(from: Date(timeIntervalSince1970: from)) as NSString
        let last = clock.string(from: Date(timeIntervalSince1970: to)) as NSString
        first.draw(at: NSPoint(x: plot.minX, y: 1), withAttributes: ink)
        last.draw(at: NSPoint(x: plot.maxX - last.size(withAttributes: ink).width, y: 1), withAttributes: ink)

        let line = NSBezierPath()
        line.lineWidth = 2
        line.lineJoinStyle = .round
        line.lineCapStyle = .round
        var pen = false
        for p in points {
            guard let ms = p.ms else { pen = false; continue }
            let at = NSPoint(x: x(p.at), y: y(ms))
            if pen { line.line(to: at) } else { line.move(to: at) }
            pen = true
        }
        NSColor.systemBlue.setStroke()
        line.stroke()
        // The newest test has a dot, so one test alone is visible too.
        if let end = points.last(where: { $0.ms != nil }), let ms = end.ms {
            let dot = NSBezierPath(ovalIn: NSRect(x: x(end.at) - 3.5, y: y(ms) - 3.5, width: 7, height: 7))
            NSColor.systemBlue.setFill()
            dot.fill()
        }
    }
}

/// Lines of text in a menu, with the left margin of a menu item.
func textRow(_ text: NSAttributedString, width: CGFloat) -> NSMenuItem {
    let label = NSTextField(labelWithAttributedString: text)
    label.frame = NSRect(x: 14, y: 4, width: width - 28, height: 10)
    label.preferredMaxLayoutWidth = width - 28
    label.lineBreakMode = .byWordWrapping
    label.maximumNumberOfLines = 0
    let height = label.sizeThatFits(NSSize(width: width - 28, height: 1000)).height
    label.frame.size.height = height
    let view = NSView(frame: NSRect(x: 0, y: 0, width: width, height: height + 8))
    view.addSubview(label)
    let item = NSMenuItem()
    item.view = view
    return item
}

func styled(_ text: String, size: CGFloat = 13, weight: NSFont.Weight = .regular, dim: Bool = false, digits: Bool = false) -> NSAttributedString {
    let font = digits ? NSFont.monospacedDigitSystemFont(ofSize: size, weight: weight) : NSFont.systemFont(ofSize: size, weight: weight)
    return NSAttributedString(string: text, attributes: [.font: font, .foregroundColor: dim ? NSColor.secondaryLabelColor : NSColor.labelColor])
}

// MARK: - App

final class Bar: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let width: CGFloat = 300
    var item: NSStatusItem!
    var history: History?
    var problem: String?

    func applicationDidFinishLaunching(_ note: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        // With a saved name, macOS keeps the place that the user gives the item (Cmd-drag).
        item.autosaveName = "com.orb.vpn-bar"
        item.button?.font = NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .regular)
        item.button?.title = "VPN ..."
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        let timer = Timer(timeInterval: refreshSeconds, repeats: true) { [weak self] _ in self?.load() }
        RunLoop.main.add(timer, forMode: .common)
        load()
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        build(menu)
        load()
    }

    func load() {
        var request = URLRequest(url: dataURL)
        request.timeoutInterval = 8
        request.cachePolicy = .reloadIgnoringLocalCacheData
        URLSession.shared.dataTask(with: request) { data, _, error in
            let parsed = data.flatMap { try? JSONSerialization.jsonObject(with: $0) }.flatMap { History(json: $0) }
            DispatchQueue.main.async {
                if let parsed = parsed {
                    self.history = parsed
                    self.problem = nil
                } else {
                    self.problem = error?.localizedDescription ?? "The data is not valid."
                }
                self.showTitle()
            }
        }.resume()
    }

    /// The text in the bar.
    func showTitle() {
        guard problem == nil, let h = history else { item.button?.title = "VPN ?"; return }
        guard let relay = h.connected else { item.button?.title = "VPN off"; return }
        let newest = h.smallTests(of: relay, since: 0).last
        if let newest = newest, let ms = newest.ms {
            item.button?.title = "\(cityCode(relay)) \(whole(ms)) ms"
        } else if newest != nil {
            item.button?.title = "\(cityCode(relay)) no answer"
        } else {
            item.button?.title = cityCode(relay)
        }
    }

    func build(_ menu: NSMenu) {
        menu.removeAllItems()
        defer {
            menu.addItem(.separator())
            let open = NSMenuItem(title: "Open the full history", action: #selector(openPage), keyEquivalent: "")
            open.target = self
            menu.addItem(open)
            menu.addItem(NSMenuItem(title: "Quit", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
        }
        guard let h = history, problem == nil else {
            menu.addItem(textRow(styled("No data from the mullvad-relay-picker ui job.", weight: .semibold), width: width))
            menu.addItem(textRow(styled(problem ?? "The first read is not complete.", size: 11, dim: true), width: width))
            return
        }

        // The current relay and its newest full test.
        let relay = h.current
        let city = relay.flatMap { h.cities[$0] }.flatMap { $0 == "-" ? nil : $0 }
        let state = h.connected != nil ? "Mullvad is connected" : "Mullvad is not connected"
        menu.addItem(textRow(styled(relay ?? "No relay is selected", size: 15, weight: .semibold), width: width))
        menu.addItem(textRow(styled([city, state].compactMap { $0 }.joined(separator: " - "), size: 11, dim: true), width: width))
        if let relay = relay, let test = h.tests.last(where: { $0.relay == relay && !$0.failed }) {
            let line = "Last full test: score \(whole(test.score)) ms, \(whole(test.mbps)) Mbps, \(ago(test.at))"
            menu.addItem(textRow(styled(line, size: 11, dim: true, digits: true), width: width))
        }

        // The small tests of the current relay.
        if let relay = relay {
            menu.addItem(.separator())
            menu.addItem(textRow(styled("Small tests of this relay, ms, last 2 hours", size: 11, dim: true), width: width))
            let now = Date().timeIntervalSince1970
            let chart = ChartView(frame: NSRect(x: 0, y: 0, width: width, height: 84))
            chart.from = now - chartSeconds
            chart.to = now
            chart.points = h.smallTests(of: relay, since: now - chartSeconds)
            let row = NSMenuItem()
            row.view = chart
            menu.addItem(row)
            let lost = chart.points.filter { $0.ms == nil }.count
            if lost > 0 {
                menu.addItem(textRow(styled("\(lost) of \(chart.points.count) tests had no handshake. A gap in the line shows each one.", size: 11, dim: true), width: width))
            }
        }

        // The best relays.
        let ranking = h.ranking()
        if !ranking.isEmpty {
            menu.addItem(.separator())
            menu.addItem(textRow(styled("Best relays: median score of the full tests. Bold is the current relay.", size: 11, dim: true), width: width))
            for row in ranking.prefix(bestRows) {
                let name = row.relay.padding(toLength: 15, withPad: " ", startingAt: 0)
                let score = String(repeating: " ", count: max(0, 5 - whole(row.score).count)) + whole(row.score)
                let mbps = String(repeating: " ", count: max(0, 4 - whole(row.mbps).count)) + whole(row.mbps)
                // One line for each relay. The current relay is bold; a longer row breaks into two lines.
                let text = NSAttributedString(
                    string: "\(name)\(score) ms \(mbps) Mbps",
                    attributes: [.font: NSFont.monospacedSystemFont(ofSize: 11, weight: row.relay == relay ? .semibold : .regular), .foregroundColor: NSColor.labelColor])
                menu.addItem(textRow(text, width: width))
            }
            if ranking.count > bestRows {
                menu.addItem(textRow(styled("and \(ranking.count - bestRows) more in the full history", size: 11, dim: true), width: width))
            }
        }

        // The last relay change.
        menu.addItem(.separator())
        if let change = h.events.last(where: { $0.kind == "change" }) {
            let line = "Last change: \(change.from ?? "?") to \(change.relay), by \(change.by ?? "?"), \(ago(change.at))"
            menu.addItem(textRow(styled(line, size: 11, dim: true), width: width))
        } else {
            menu.addItem(textRow(styled("No relay change is in the history.", size: 11, dim: true), width: width))
        }
    }

    @objc func openPage() {
        NSWorkspace.shared.open(pageURL)
    }
}

// `--dump` prints the data that the menu shows, as text, and stops. It makes no menu bar item.
if CommandLine.arguments.contains("--dump") {
    guard let data = try? Data(contentsOf: dataURL), let json = try? JSONSerialization.jsonObject(with: data),
          let h = History(json: json) else {
        print("no data from \(dataURL)")
        exit(1)
    }
    let now = Date().timeIntervalSince1970
    print("current: \(h.current ?? "none") | connected: \(h.connected != nil)")
    if let relay = h.current {
        let small = h.smallTests(of: relay, since: now - chartSeconds)
        print("small tests, last 2 h: \(small.count), no handshake: \(small.filter { $0.ms == nil }.count), newest: \(small.last?.ms.map(whole) ?? "-") ms")
        if let test = h.tests.last(where: { $0.relay == relay && !$0.failed }) {
            print("last full test: score \(whole(test.score)) ms, \(whole(test.mbps)) Mbps, \(ago(test.at))")
        }
    }
    for row in h.ranking().prefix(bestRows) {
        print("\(row.relay) score \(whole(row.score)) mbps \(whole(row.mbps)) tests \(row.count)")
    }
    print("relays in the ranking: \(h.ranking().count) | failed tests: \(h.tests.filter { $0.failed && $0.relay != "direct" }.count)")
    print("last change: \(h.events.last(where: { $0.kind == "change" }).map { "\($0.from ?? "?") to \($0.relay)" } ?? "none")")
    exit(0)
}

let app = NSApplication.shared
let bar = Bar()
app.delegate = bar
app.setActivationPolicy(.accessory)
app.run()
