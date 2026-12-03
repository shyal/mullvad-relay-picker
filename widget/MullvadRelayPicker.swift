// The menu bar item of the mullvad-relay-picker program.
//
// In the bar: a small graph of the recent small tests of the current relay, one
// bar for each 6 minutes of the last 2 hours, and next to it the city code of
// the relay above its newest small-test time and its download speed: the
// median of its newest full tests, or the newest one if it is faster (see
// `History.barSpeed`). A red bar is a test with no handshake. On a click: the
// current relay with its newest time, a chart of its recent small tests, the
// best relays as bars, the last relay change, and a link to the full history
// page.
//
// The app bundle has the mullvad-relay-picker program in it. The app starts
// `mullvad-relay-picker run` (the test loop and the history page in one process)
// and stops it on Quit. Before the first start it asks, then runs `setup`.
// The data comes from that job at http://127.0.0.1:8765/data.json.
//
// "Countries" in the menu sets the pool of the job: by default the country set in
// Mullvad, and the user can add countries. The job gets them as `--countries`.
//
// "Watch only" in the menu, saved between launches, starts the job with
// `--dry-run`: it tests, and Mullvad is not changed. The bar then says so, and
// names the relay that the job would switch to. The question before the first
// setup offers it too, checked.
//
// `--data <address>` reads the data from a different address and starts no job.
// `--dry-run` starts the job with `--dry-run` at this launch, whatever the menu saved.
// A build with no program in the bundle starts no job: it only reads.

import AppKit
import ServiceManagement

let dataURL: URL = {
    let args = CommandLine.arguments
    if let flag = args.firstIndex(of: "--data"), flag + 1 < args.count, let url = URL(string: args[flag + 1]) { return url }
    return URL(string: "http://127.0.0.1:8765/data.json")!
}()
let pageURL = URL(string: "http://127.0.0.1:8765/")!

/// `--now <Unix time>` with `--snapshot`: the time of the picture, so that two
/// snapshots of the same data are the same picture.
let fixedNow: Double? = {
    let args = CommandLine.arguments
    guard args.contains("--snapshot"), let flag = args.firstIndex(of: "--now"), flag + 1 < args.count else { return nil }
    return Double(args[flag + 1])
}()

/// The time now, in Unix seconds: `fixedNow` if it is set.
func nowSeconds() -> Double {
    fixedNow ?? Date().timeIntervalSince1970
}

/// The request for the data. The server gives the data only with the header
/// `X-Relay-Picker: 1`: another website cannot send it. A `file://` address works too.
/// It asks only for the events of the chart (`since`): the server adds the newest
/// relay change and the newest small test of the connected relay, which the menu
/// shows however old they are. The full tests all come.
func dataRequest() -> URLRequest {
    var url = dataURL
    if url.scheme == "http" || url.scheme == "https", var parts = URLComponents(url: url, resolvingAgainstBaseURL: false) {
        let since = URLQueryItem(name: "since", value: String(Int(nowSeconds() - chartSeconds)))
        parts.queryItems = (parts.queryItems ?? []) + [since]
        url = parts.url ?? url
    }
    var request = URLRequest(url: url)
    request.timeoutInterval = 8
    request.cachePolicy = .reloadIgnoringLocalCacheData
    request.setValue("1", forHTTPHeaderField: "X-Relay-Picker")
    return request
}
/// Seconds between two reads of the data.
let refreshSeconds = 60.0
/// The chart shows the small tests of this many seconds.
let chartSeconds = 2.0 * 3600
/// The graph in the bar has this many bars for the same time.
let barBuckets = 20
/// Rows in the list of best relays.
let bestRows = 8
/// A relay below this part of the median download speed is not in the list of
/// best relays. The mullvad-relay-picker program uses the same rule when it selects a relay.
let minDownRatio = 0.5
/// The speed in the bar, or "failed", is dim when the newest full test of the
/// relay is older than this many seconds. A relay gets a full test only when the job compares it
/// with another relay.
let staleSpeedSeconds = 6.0 * 3600
/// The speed in the bar is the median of this many newest full tests of the
/// relay with a result, or the newest of them if it is faster, so one slow
/// test alone does not lower it. See `History.barSpeed`.
let barSpeedTests = 3
/// Of these, only the tests that are at most this many seconds older than the
/// newest one count. The mullvad-relay-picker program also takes the same 7
/// days for the usual speed of a relay (`USUAL_AGE`), but counts them from now.
let barSpeedAgeSeconds = 7.0 * 24 * 3600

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
    /// Each country with a relay, by name.
    var countries: [(code: String, name: String)] = []
    var tests: [FullTest] = []
    var events: [Event] = []
    /// The relays that the job selects from now, as the job reads them: its
    /// countries, or Mullvad's location, with Mullvad's provider and ownership.
    /// `nil`: not known.
    var poolRelays: Set<String>?
    /// The location set in Mullvad: a country code, "all" for any location, or
    /// `nil` if the job does not know it (for example a custom list).
    var mullvadLocation: String?
    /// True if `mullvadLocation` is the country of a relay that an earlier version
    /// of the job set: the location setting from before that is not known.
    var mullvadLocationLost = false

    var current: String? { connected ?? selected }

    /// The change that a job with `--dry-run` showed and did not make: the newest
    /// `would_change` event, if it is from the current relay to another one and
    /// no relay change came after it. `nil` if there is none.
    var wouldChange: Event? {
        guard let current = current, let shown = events.last(where: { $0.kind == "would_change" }),
              shown.from == current, shown.relay != current else { return nil }
        if let change = events.last(where: { $0.kind == "change" }), change.at >= shown.at { return nil }
        return shown
    }

    init?(json: Any) {
        guard let d = json as? [String: Any] else { return nil }
        connected = d["connected"] as? String
        selected = d["selected"] as? String
        cities = d["cities"] as? [String: String] ?? [:]
        for row in d["countries"] as? [[String: Any]] ?? [] {
            if let code = row["code"] as? String, let name = row["name"] as? String { countries.append((code, name)) }
        }
        if let pool = d["pool"] as? [String: Any], let relays = pool["relays"] as? [String] { poolRelays = Set(relays) }
        mullvadLocation = d["mullvad_location"] as? String
        mullvadLocationLost = d["mullvad_location_lost"] as? Bool ?? false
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

    /// The newest full test of one relay, failed or not. `nil` if it has none.
    func newestFullTest(of relay: String) -> FullTest? {
        tests.filter { $0.relay == relay }.max { $0.at < $1.at }
    }

    /// The full tests that the speed in the bar takes for `relay`: its newest
    /// `barSpeedTests` full tests with a result, of the `barSpeedAgeSeconds`
    /// before the newest of them. Empty if it has none.
    func barTests(of relay: String) -> [FullTest] {
        let all = tests.filter { $0.relay == relay && !$0.failed }.sorted { $0.at > $1.at }
        guard let newest = all.first else { return [] }
        return all.prefix(barSpeedTests).filter { newest.at - $0.at <= barSpeedAgeSeconds }
    }

    /// The speed in the bar for `relay`: the median of `barTests`, or the
    /// newest of them if it is faster. A test can measure a speed that is too
    /// low (the line busy with something else, a server that sends little), not
    /// one that is too high. So one slow test does not lower the speed, and one
    /// fast test raises it at once. With an even count, the median is the
    /// higher of the two in the middle; the program takes the usual speed of a
    /// relay the same way. `nil` if it has none.
    func barSpeed(of relay: String) -> Double? {
        let bar = barTests(of: relay)
        guard let newest = bar.first else { return nil }
        let speeds = bar.map { $0.mbps }.sorted()
        return max(speeds[speeds.count / 2], newest.mbps)
    }

    /// Where the speed in the bar comes from when it is not the speed of the
    /// newest full test: the median of `barTests`.
    func barSpeedSource(of relay: String) -> String {
        let count = barTests(of: relay).count
        return count == 2
            ? "the faster of the newest 2 full tests with a result"
            : "the median of the newest \(count) full tests with a result"
    }

    /// The countries of the location set in Mullvad. Empty if it is not known.
    var mullvadCountries: [String] {
        guard let location = mullvadLocation else { return [] }
        return location == "all" ? countries.map { $0.code } : [location]
    }

    /// The saved countries that have a relay. The job leaves the others out too,
    /// checking the countries again against each new relay list
    /// (`split_locations`), and with none left, uses the country set in Mullvad.
    var knownSavedCountries: [String] {
        let saved = savedCountries
        if saved == ["all"] { return saved }
        return saved.filter { code in countries.contains { $0.code == code } }
    }

    /// The saved countries with no relay in the list now. The job keeps them and
    /// takes them up again once a new relay list has them, so the menu keeps
    /// them too, though it doesn't show them.
    var unknownSavedCountries: [String] {
        let saved = savedCountries
        if saved == ["all"] { return [] }
        return saved.filter { code in !countries.contains { $0.code == code } }
    }

    /// The countries with a check mark in the menu: the countries saved there, or
    /// with none saved, the countries of the location set in Mullvad.
    var checkedCountries: [String] {
        let saved = knownSavedCountries
        if saved == ["all"] { return countries.map { $0.code } }
        if saved.isEmpty { return mullvadCountries }
        return saved
    }

    /// The relays of the pool with a full test that gave a result: median score, best
    /// first. A relay with a download speed that is too low is not in the list.
    /// The current relay is in the list also outside the pool, to compare.
    func ranking() -> [(relay: String, score: Double, mbps: Double, count: Int)] {
        let pool = poolRelays
        let current = self.current
        let good = tests.filter {
            !$0.failed && $0.relay != "direct" && (pool?.contains($0.relay) != false || $0.relay == current)
        }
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

/// The countries that the job selects relays from, as the user set them in the menu.
/// Empty: the country set in Mullvad. ["all"]: all countries.
let countriesKey = "countries"
var savedCountries: [String] {
    get { UserDefaults.standard.stringArray(forKey: countriesKey) ?? [] }
    set { UserDefaults.standard.set(newValue, forKey: countriesKey) }
}

/// The job runs with `--dry-run`, as the user set it in the menu or in the first question.
let watchOnlyKey = "watchOnly"
var savedWatchOnly: Bool {
    get { UserDefaults.standard.bool(forKey: watchOnlyKey) }
    set { UserDefaults.standard.set(newValue, forKey: watchOnlyKey) }
}

/// "se-got-wg-003" -> "GOT 3": the city code and the number of the relay.
func shortName(_ relay: String) -> String {
    guard let number = relay.split(separator: "-").last.flatMap({ Int($0) }) else { return cityCode(relay) }
    return "\(cityCode(relay)) \(number)"
}

extension String {
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }
}

func whole(_ value: Double) -> String {
    value.isFinite ? String(Int(value.rounded())) : "-"
}

func ago(_ at: Double, now: Double = nowSeconds()) -> String {
    let s = now - at
    if s < 90 { return "just now" }
    if s < 5400 { return "\(Int((s / 60).rounded())) min ago" }
    if s < 129600 { return "\(Int((s / 3600).rounded())) h ago" }
    return "\(Int((s / 86400).rounded())) d ago"
}

// MARK: - Views

/// A line of the small tests with a handshake.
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

        // The tests with a handshake are one line, with a fill below it. A test
        // with no handshake is not drawn: the line goes on to the next test.
        let run = points.compactMap { p in p.ms.map { NSPoint(x: x(p.at), y: y($0)) } }
        let fill = NSGradient(starting: NSColor.systemBlue.withAlphaComponent(0.35), ending: NSColor.systemBlue.withAlphaComponent(0.03))
        if run.count > 1 {
            let area = NSBezierPath()
            area.move(to: NSPoint(x: run[0].x, y: plot.minY))
            run.forEach { area.line(to: $0) }
            area.line(to: NSPoint(x: run[run.count - 1].x, y: plot.minY))
            area.close()
            fill?.draw(in: area, angle: -90)
            let line = NSBezierPath()
            line.lineWidth = 1.5
            line.lineJoinStyle = .round
            line.lineCapStyle = .round
            line.move(to: run[0])
            run.dropFirst().forEach { line.line(to: $0) }
            NSColor.systemBlue.setStroke()
            line.stroke()
        }
        // Each test with a handshake has a dot, so one test alone is visible too. The newest dot is larger.
        NSColor.systemBlue.setFill()
        for (i, at) in run.enumerated() {
            let r = i == run.count - 1 ? 3.5 : 1.5
            NSBezierPath(ovalIn: NSRect(x: at.x - r, y: at.y - r, width: 2 * r, height: 2 * r)).fill()
        }
    }
}

/// One bar of the graph in the menu bar.
enum Bucket {
    case empty
    case ms(Double)
    case lost
}

/// The small tests in `count` equal parts of the time. A part with more than one
/// test shows the slowest one. A test with no handshake has priority.
func buckets(_ points: [(at: Double, ms: Double?)], from: Double, to: Double, count: Int) -> [Bucket] {
    var out = [Bucket](repeating: .empty, count: count)
    for p in points where p.at >= from && to > from {
        let i = min(count - 1, Int((p.at - from) / (to - from) * Double(count)))
        switch (out[i], p.ms) {
        case (.lost, _): break
        case (_, nil): out[i] = .lost
        case (.ms(let old), let ms?): out[i] = .ms(max(old, ms))
        case (.empty, let ms?): out[i] = .ms(ms)
        }
    }
    return out
}

/// The download speed in the bar, from the newest full tests of the current
/// relay: see `History.barSpeed`.
enum Speed {
    /// The relay has no full test.
    case noTest
    /// The newest full test has a result, and the newest tests give this
    /// speed. `stale`: the newest test is older than `staleSpeedSeconds`.
    case mbps(Double, stale: Bool)
    /// The newest full test failed. `stale`: it is older than
    /// `staleSpeedSeconds`.
    case failed(stale: Bool)

    var text: String {
        switch self {
        case .noTest: return "- Mbps"
        case .mbps(let v, _): return mbpsText(v)
        case .failed: return "failed"
        }
    }

    /// Resolved when the bar draws, so it agrees with a light or a dark bar.
    var color: NSColor {
        switch self {
        case .noTest, .mbps(_, stale: true), .failed(stale: true): return .secondaryLabelColor
        case .mbps: return .labelColor
        case .failed: return .systemRed
        }
    }
}

/// A download speed as text. A speed above 0 that rounds to 0 is "<1 Mbps".
func mbpsText(_ v: Double) -> String {
    v > 0 && v < 0.5 ? "<1 Mbps" : "\(whole(v)) Mbps"
}

/// What the bar shows: the graph, the city code, the newest small test, and the
/// speed (`nil`: no speed to draw, for example with the VPN off; its slot stays
/// empty). `label` says the same in words, with the age of the full test, for
/// the tooltip and VoiceOver.
struct BarContent {
    var graph: [Bucket]
    var top: String
    /// After `top`, smaller: "watch only", or the relay that a watch-only job
    /// would switch to. `urgent` draws it in orange.
    var note: (text: String, urgent: Bool)? = nil
    var bottom: String
    var speed: Speed?
    var label: String
}

/// The picture in the menu bar: the graph, then two short lines of text. On the
/// bottom line, the small test is in a slot as wide as "999 ms" at least, and
/// the speed after it in a slot as wide as "999 Mbps" at least. Both slots are
/// there in every state, and the speed slot is empty with no speed ("VPN off",
/// "VPN ?"), so the width of the item, and the place of the speed, do not
/// change with the values or the state. Wider text, such as "no answer", makes
/// its slot wider.
func barImage(_ content: BarContent) -> NSImage {
    let graph = content.graph, top = content.top, bottom = content.bottom
    let barWidth = 2.0, gap = 1.0, graphHeight = 14.0, floorY = 4.0, speedGap = 5.0
    let graphWidth = Double(graph.count) * (barWidth + gap) - gap
    let topInk: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: 9, weight: .semibold), .foregroundColor: NSColor.labelColor]
    let noteFont = NSFont.systemFont(ofSize: 9, weight: .regular)
    let topWidth = (top as NSString).size(withAttributes: topInk).width
    let noteGap = 4.0
    let noteWidth = content.note.map { noteGap + ($0.text as NSString).size(withAttributes: [.font: noteFont]).width } ?? 0
    let bottomFont = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .regular)
    let bottomInk: [NSAttributedString.Key: Any] = [.font: bottomFont, .foregroundColor: NSColor.labelColor]
    let width = { (text: String) in (text as NSString).size(withAttributes: [.font: bottomFont]).width }
    let bottomWidth = max(width("999 ms"), width(bottom))
    let speedWidth = speedGap + max(width("999 Mbps"), content.speed.map { width($0.text) } ?? 0)
    let textWidth = ceil(max(topWidth + noteWidth, bottomWidth + speedWidth))
    let size = NSSize(width: graphWidth + 5 + textWidth, height: 22)
    // The handler runs when the bar draws the picture, so the colors agree with a light or a dark bar.
    return NSImage(size: size, flipped: false) { _ in
        var highest = 1.0
        for case .ms(let v) in graph { highest = max(highest, v) }
        for (i, bucket) in graph.enumerated() {
            let x = Double(i) * (barWidth + gap)
            var height = 1.0
            switch bucket {
            case .empty: NSColor.tertiaryLabelColor.setFill()
            case .ms(let v): NSColor.labelColor.setFill(); height = max(2, (v / highest * graphHeight).rounded())
            case .lost: NSColor.systemRed.setFill(); height = graphHeight
            }
            NSRect(x: x, y: floorY, width: barWidth, height: height).fill()
        }
        (top as NSString).draw(at: NSPoint(x: graphWidth + 5, y: 10.5), withAttributes: topInk)
        if let note = content.note {
            let color: NSColor = note.urgent ? .systemOrange : .secondaryLabelColor
            (note.text as NSString).draw(at: NSPoint(x: graphWidth + 5 + topWidth + noteGap, y: 10.5),
                                         withAttributes: [.font: noteFont, .foregroundColor: color])
        }
        (bottom as NSString).draw(at: NSPoint(x: graphWidth + 5, y: 0.5), withAttributes: bottomInk)
        if let speed = content.speed {
            (speed.text as NSString).draw(at: NSPoint(x: graphWidth + 5 + bottomWidth + speedGap, y: 0.5),
                                          withAttributes: [.font: bottomFont, .foregroundColor: speed.color])
        }
        return true
    }
}

/// The top of the menu: a status dot, the relay, and its newest small-test time in large digits.
final class HeaderView: NSView {
    var relay = ""
    var detail = ""
    var connected = false
    /// The newest small test: the time, or `nil` with `lost` for no handshake.
    var value: String?
    var lost = false

    override func draw(_ dirtyRect: NSRect) {
        (connected ? NSColor.systemGreen : NSColor.tertiaryLabelColor).setFill()
        NSBezierPath(ovalIn: NSRect(x: 16, y: 28, width: 9, height: 9)).fill()
        styled(relay, size: 15, weight: .semibold).draw(at: NSPoint(x: 31, y: 23))
        styled(detail, size: 11, dim: true).draw(at: NSPoint(x: 16, y: 6))
        if lost {
            let text = NSAttributedString(string: "no answer", attributes: [.font: NSFont.systemFont(ofSize: 12, weight: .semibold), .foregroundColor: NSColor.systemRed])
            text.draw(at: NSPoint(x: bounds.width - 16 - text.size().width, y: 24))
        } else if let value = value {
            let unit = styled("ms", size: 11, dim: true)
            let digits = styled(value, size: 26, weight: .light, digits: true)
            let unitX = bounds.width - 16 - unit.size().width
            unit.draw(at: NSPoint(x: unitX, y: 18))
            digits.draw(at: NSPoint(x: unitX - 3 - digits.size().width, y: 13))
        }
    }
}

/// The best relays, one row each: the name, a bar for the score, the score, and the download speed.
/// A shorter bar is a better score. The current relay is bold and has a blue bar.
final class RankView: NSView {
    static let rowHeight: CGFloat = 19
    var rows: [(relay: String, score: Double, mbps: Double, current: Bool)] = []

    override func draw(_ dirtyRect: NSRect) {
        let longest = max(rows.map { $0.score }.max() ?? 1, 1)
        let track = NSRect(x: 122, y: 0, width: bounds.width - 122 - 126, height: 6)
        for (i, row) in rows.enumerated() {
            let y = bounds.height - CGFloat(i + 1) * RankView.rowHeight
            let name = NSAttributedString(string: row.relay, attributes: [
                .font: NSFont.monospacedSystemFont(ofSize: 11, weight: row.current ? .bold : .regular), .foregroundColor: NSColor.labelColor])
            name.draw(at: NSPoint(x: 16, y: y + 3))
            let slot = track.offsetBy(dx: 0, dy: y + 6.5)
            NSColor.quaternaryLabelColor.setFill()
            NSBezierPath(roundedRect: slot, xRadius: 3, yRadius: 3).fill()
            var bar = slot
            bar.size.width = max(6, slot.width * row.score / longest)
            (row.current ? NSColor.systemBlue : NSColor.secondaryLabelColor).setFill()
            NSBezierPath(roundedRect: bar, xRadius: 3, yRadius: 3).fill()
            let score = styled("\(whole(row.score)) ms", size: 11, weight: row.current ? .semibold : .regular, digits: true)
            score.draw(at: NSPoint(x: bounds.width - 74 - score.size().width, y: y + 3))
            let mbps = styled(mbpsText(row.mbps), size: 10, dim: true, digits: true)
            mbps.draw(at: NSPoint(x: bounds.width - 16 - mbps.size().width, y: y + 3.5))
        }
    }
}

func viewRow(_ view: NSView) -> NSMenuItem {
    let item = NSMenuItem()
    item.view = view
    return item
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

// MARK: - The picker job

/// The mullvad-relay-picker program in the app bundle. `nil` in a build that has no program in it.
let pickerPath: String? = {
    let path = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/mullvad-relay-picker").path
    return FileManager.default.isExecutableFile(atPath: path) ? path : nil
}()
/// The exit code of `setup --no-new-key` when setup would add a device to the Mullvad
/// account (`ASK_FIRST` in src/main.rs): it made no change, and the app asks the user.
/// widget/build.sh checks that the two are the same.
let askFirst: Int32 = 3
let logPath = NSHomeDirectory() + "/Library/Logs/MullvadRelayPicker.log"
/// An app that Finder starts has a short PATH. The `mullvad` command is in /usr/local/bin.
let toolPath = "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
/// Seconds before a job that stopped, or a setup that failed, starts again.
let retrySeconds = 60.0

func lastLine(_ text: String) -> String {
    text.split(separator: "\n").last { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.map(String.init) ?? "It gave no message."
}

/// A dialog of an app that has no Dock icon and no window. Returns true for the first button.
func ask(_ title: String, _ text: String, buttons: [String]) -> Bool {
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = text
    buttons.forEach { alert.addButton(withTitle: $0) }
    NSApp.activate(ignoringOtherApps: true)
    return alert.runModal() == .alertFirstButtonReturn
}

/// The `mullvad-relay-picker run` process of this app. All functions run on the main thread.
final class Job {
    let picker: String
    /// `--dry-run` at the next launch of the test process: see `restart`.
    var dryRun: Bool
    /// Called after each change of `problem`.
    var onChange: () -> Void = {}
    /// The reason that the job does not run. `nil` if it runs or is in its start.
    private(set) var problem: String?
    private var process: Process?
    private var starting = false
    private var stopping = false
    private var restarting = false
    /// The question about a new device is open. Blocks on the main queue still run
    /// then, such as a retry of `fail`: no start runs until the answer.
    private var asking = false
    /// The question of "Uninstall…" is open: see `confirm`.
    private(set) var confirming = false
    /// Counts the failures and starts: a retry that `fail` set up runs only if no
    /// later failure, start or failed uninstall came after it.
    private var failures = 0
    /// `fail` set up a retry, and no start has come since. A failed uninstall or a
    /// failed setup that added a device has no retry: see `confirm`.
    private var retryArmed = false
    /// An uninstall runs: no start until it fails, and no second uninstall.
    private(set) var uninstalling = false

    init(picker: String, dryRun: Bool) {
        self.picker = picker
        self.dryRun = dryRun
    }

    private var environment: [String: String] {
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = toolPath
        return env
    }

    /// `setup`, then `run`. `setup` runs at each start because Mullvad excludes a program
    /// by its path: if the app was moved, the new path must go in the split tunnel list.
    func start() {
        guard canStart else { return }
        // A retry that is still to come does not run: this start replaces it.
        failures += 1
        retryArmed = false
        let hasMullvad = toolPath.split(separator: ":").contains { FileManager.default.isExecutableFile(atPath: "\($0)/mullvad") }
        guard hasMullvad else {
            return fail("The mullvad command is not found. Install the Mullvad VPN app and log in to it.")
        }
        setup(addDevice: false)
    }

    /// `setup --no-new-key`: with no key that the program can load, it makes no change and
    /// exits with `askFirst`, and the user is asked. After "Add the Device", plain `setup`
    /// with `addDevice`: the yes is for that one setup. If that setup fails, the job stays
    /// stopped with its error and no retry: a retry would ask again each minute, and hide
    /// the error. "Try again" in the menu starts it, and asks again.
    private func setup(addDevice: Bool) {
        starting = true
        problem = nil
        onChange()
        DispatchQueue.global().async {
            let setup = Process()
            let pipe = Pipe()
            setup.executableURL = URL(fileURLWithPath: self.picker)
            setup.arguments = addDevice ? ["setup"] : ["setup", "--no-new-key"]
            setup.environment = self.environment
            setup.standardOutput = pipe
            setup.standardError = pipe
            var output = "It did not start."
            var status: Int32? = nil
            if (try? setup.run()) != nil {
                output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                setup.waitUntilExit()
                if setup.terminationReason == .exit { status = setup.terminationStatus }
            }
            DispatchQueue.main.async {
                self.starting = false
                if status == 0 {
                    self.launch()
                } else if status == askFirst && !addDevice {
                    self.askForDevice()
                } else if addDevice {
                    self.stayStopped("The setup failed. " + lastLine(output))
                } else {
                    self.fail("The setup failed. " + lastLine(output))
                }
            }
        }
    }

    /// Ask before the setup that adds a device. "Quit" quits the app.
    private func askForDevice() {
        // A stop or an uninstall can have begun while `setup --no-new-key` ran.
        guard canStart else { return }
        let text = "MullvadRelayPicker tests relays in WireGuard tunnels of its own, and they need a key of their own. The key is one device on your Mullvad account. An account has five device slots.\n\nMullvadRelayPicker also adds its test program to the split tunnel list of Mullvad, so that the tests go around the VPN. Mullvad knows the program by its path: a program that replaces the app there goes around the VPN too (see docs/setup.md).\n\nIn watch only, it tests the relays and shows in the menu bar which one it would switch to, but leaves Mullvad's relay as it is. Try it for a few days, then turn \"Watch only\" off in the menu to let it switch."
        let alert = NSAlert()
        alert.messageText = "Add one device to your Mullvad account?"
        alert.informativeText = text
        let watch = NSButton(checkboxWithTitle: "Start in watch only", target: nil, action: nil)
        // A new user gets it checked. After an uninstall, or a key that is gone, it
        // keeps the choice of the menu.
        watch.state = savedWatchOnly || UserDefaults.standard.object(forKey: watchOnlyKey) == nil ? .on : .off
        alert.accessoryView = watch
        alert.addButton(withTitle: "Add the Device")
        alert.addButton(withTitle: "Quit")
        asking = true
        NSApp.activate(ignoringOtherApps: true)
        let yes = alert.runModal() == .alertFirstButtonReturn
        asking = false
        guard yes else {
            NSApp.terminate(nil)
            return
        }
        savedWatchOnly = watch.state == .on
        dryRun = savedWatchOnly
        onChange()
        // While the question was open, something else can have begun.
        guard canStart else { return }
        setup(addDevice: true)
    }

    /// No setup, test process, stop, uninstall or question runs: a start can begin.
    private var canStart: Bool {
        process == nil && !starting && !stopping && !uninstalling && !asking && !confirming
    }

    /// Show the question of "Uninstall…" (`question`, true for yes) with no start under
    /// it: a retry that comes meanwhile would begin a setup, or ask about a new device
    /// over it. A retry that is still to come is dropped. After "Cancel", a job that has
    /// failed gets a new retry if it had one, and a start that the question held back
    /// (a setup that needed to ask about a new device) begins again.
    func confirm(_ question: () -> Bool) -> Bool {
        confirming = true
        failures += 1
        let yes = question()
        confirming = false
        if !yes {
            if let problem = problem {
                if retryArmed { fail(problem) }
            } else {
                start()
            }
        }
        return yes
    }

    private func launch() {
        guard !stopping else { return }
        // The log grows by about 50 kB each day. Above 1 MB it starts again.
        let size = (try? FileManager.default.attributesOfItem(atPath: logPath)[.size] as? Int) ?? 0
        if size == 0 || size > 1_000_000 { FileManager.default.createFile(atPath: logPath, contents: nil) }
        let log = FileHandle(forWritingAtPath: logPath)
        log?.seekToEndOfFile()
        let run = Process()
        run.executableURL = URL(fileURLWithPath: picker)
        let countries = savedCountries
        run.arguments = ["run", "--with-parent"] + (dryRun ? ["--dry-run"] : [])
            + (countries.isEmpty ? [] : ["--countries", countries.joined(separator: ",")])
        run.environment = environment
        run.standardOutput = log ?? FileHandle.nullDevice
        run.standardError = log ?? FileHandle.nullDevice
        run.terminationHandler = { ended in
            DispatchQueue.main.async {
                self.process = nil
                // Only the SIGTERM of `restart` starts the job again. A job that
                // exited or crashed by itself during a restart is reported.
                let restart = self.restarting && ended.terminationReason == .uncaughtSignal
                    && ended.terminationStatus == SIGTERM
                self.restarting = false
                if restart { return self.launch() }
                let text = (try? String(contentsOfFile: logPath, encoding: .utf8)) ?? ""
                if !self.stopping { self.fail("The test job stopped. " + lastLine(text)) }
            }
        }
        do { try run.run() } catch { return fail("The test job did not start. \(error.localizedDescription)") }
        process = run
        onChange()
    }

    /// Stop with the problem `text`, and start again after `retrySeconds`.
    private func fail(_ text: String) {
        problem = text
        failures += 1
        retryArmed = true
        let failure = failures
        onChange()
        DispatchQueue.main.asyncAfter(deadline: .now() + retrySeconds) {
            if self.problem != nil && self.failures == failure { self.start() }
        }
    }

    /// Stop with the problem `text` and no retry: only "Try again" in the menu, or the
    /// next start of the app, starts the job. A retry that is still to come does not run.
    private func stayStopped(_ text: String) {
        problem = text
        failures += 1
        retryArmed = false
        onChange()
    }

    func stop() {
        stopping = true
        process?.terminate()
    }

    /// Stop the job, then `mullvad-relay-picker uninstall` (with `--remove-device`
    /// if `removeDevice`), once a setup that runs has ended and the test process has
    /// exited. `done` gets true if it passed, and its output. After a failure the job
    /// stays stopped, with the failure as its problem: "Try again" in the menu starts
    /// it, and asks before a new device if the key is gone.
    func uninstall(removeDevice: Bool, done: @escaping (Bool, String) -> Void) {
        guard !uninstalling else { return }
        uninstalling = true
        onChange()
        stop()
        whenIdle {
            DispatchQueue.global().async {
                let (passed, output) = self.runUninstall(removeDevice: removeDevice)
                DispatchQueue.main.async {
                    // Cleared before `done`, which can quit the app (see `applicationShouldTerminate`).
                    self.uninstalling = false
                    if !passed {
                        self.stopping = false
                        self.stayStopped("The uninstall failed: " + lastLine(output))
                    }
                    done(passed, output)
                }
            }
        }
    }

    /// Call `then` when no setup runs and no test process is left. Looks again every
    /// 0.2 seconds: both end on the main thread.
    private func whenIdle(_ then: @escaping () -> Void) {
        guard !starting, process == nil else {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { self.whenIdle(then) }
            return
        }
        then()
    }

    /// `mullvad-relay-picker uninstall`, off the main thread: true if it passed, and its output.
    private func runUninstall(removeDevice: Bool) -> (Bool, String) {
        let uninstall = Process()
        let pipe = Pipe()
        uninstall.executableURL = URL(fileURLWithPath: picker)
        uninstall.arguments = ["uninstall", "--from-app"] + (removeDevice ? ["--remove-device"] : [])
        uninstall.environment = environment
        uninstall.standardOutput = pipe
        uninstall.standardError = pipe
        guard (try? uninstall.run()) != nil else { return (false, "It did not start.") }
        let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        uninstall.waitUntilExit()
        let passed = uninstall.terminationReason == .exit && uninstall.terminationStatus == 0
        return (passed, output.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// Start the job again, with the countries saved now and `dryRun`. A job that does not run
    /// reads them at its next start. A job that has ended, but whose end is not
    /// handled yet, is left to its termination handler, which reports it.
    func restart() {
        guard let process = process, process.isRunning, !stopping else { return }
        restarting = true
        process.terminate()
    }
}

// MARK: - App

/// The text in the bar and the graph next to it. With `watchOnly`, the top line
/// says so, or names the relay that the job would switch to.
func barContent(_ history: History?, problem: String?, watchOnly: Bool, now: Double = nowSeconds()) -> BarContent {
    var content = barContent(history, problem: problem, now: now)
    guard watchOnly else { return content }
    if problem == nil, let shown = history?.wouldChange {
        content.note = ("would switch to \(shortName(shown.relay))", true)
        content.label += ", watch only: would switch to \(shown.relay)"
    } else {
        content.note = ("watch only", false)
        content.label += ", watch only"
    }
    return content
}

func barContent(_ history: History?, problem: String?, now: Double) -> BarContent {
    let none = [Bucket](repeating: .empty, count: barBuckets)
    guard problem == nil, let h = history else { return BarContent(graph: none, top: "VPN", bottom: "?", speed: nil, label: "VPN ?") }
    guard let relay = h.connected else { return BarContent(graph: none, top: "VPN", bottom: "off", speed: nil, label: "VPN off") }
    let graph = buckets(h.smallTests(of: relay, since: now - chartSeconds), from: now - chartSeconds, to: now, count: barBuckets)
    let newest = h.smallTests(of: relay, since: 0).last
    let bottom = newest.map { $0.ms.map { "\(whole($0)) ms" } ?? "no answer" } ?? "-"
    let full = h.newestFullTest(of: relay)
    let speed: Speed
    let said: String
    if let full = full, full.failed {
        speed = .failed(stale: now - full.at > staleSpeedSeconds)
        said = "full test \(ago(full.at, now: now)): failed"
    } else if let full = full {
        let mbps = h.barSpeed(of: relay) ?? full.mbps
        speed = .mbps(mbps, stale: now - full.at > staleSpeedSeconds)
        let newest = mbpsText(full.mbps)
        said = newest == speed.text
            ? "full test \(ago(full.at, now: now)): \(speed.text)"
            : "\(speed.text), \(h.barSpeedSource(of: relay)); full test \(ago(full.at, now: now)): \(newest)"
    } else {
        speed = .noTest
        said = "no full test yet"
    }
    return BarContent(graph: graph, top: cityCode(relay), bottom: bottom, speed: speed, label: "\(cityCode(relay)) \(bottom), \(said)")
}

/// The newest full test of a relay as text, failed or not, as the bar shows it.
/// After a failed test, the line under it is the newest test before it with a
/// result. When the bar shows the relay with a speed that is not the speed of
/// that test (only a faster one: see `History.barSpeed`), the line under it
/// says where the speed in the bar comes from. Empty if the relay has no full
/// test.
func fullTestLines(_ h: History, of relay: String, now: Double) -> [String] {
    guard let newest = h.newestFullTest(of: relay) else { return [] }
    let result = { (t: FullTest) in "score \(whole(t.score)) ms, \(mbpsText(t.mbps)), \(ago(t.at, now: now))" }
    if !newest.failed {
        let last = "Last full test: " + result(newest)
        guard relay == h.connected, let bar = h.barSpeed(of: relay), mbpsText(bar) != mbpsText(newest.mbps) else { return [last] }
        return [last, "In the bar: \(mbpsText(bar)), \(h.barSpeedSource(of: relay))"]
    }
    let failed = "Last full test failed, \(ago(newest.at, now: now))"
    guard let before = h.tests.filter({ $0.relay == relay && !$0.failed }).max(by: { $0.at < $1.at }) else { return [failed] }
    return [failed, "Before: " + result(before)]
}

/// The rows of the menu above "Open the full history".
func menuRows(_ history: History?, problem: String?, watchOnly: Bool, width: CGFloat) -> [NSMenuItem] {
    guard let h = history, problem == nil else {
        return [
            textRow(styled("No data from the test job.", weight: .semibold), width: width),
            textRow(styled(problem ?? "The first read is not complete.", size: 11, dim: true), width: width),
        ]
    }
    var rows: [NSMenuItem] = []
    let now = nowSeconds()

    // The current relay, its newest small test, and its newest full test.
    let relay = h.current
    let city = relay.flatMap { h.cities[$0] }.flatMap { $0 == "-" ? nil : $0 }
    let header = HeaderView(frame: NSRect(x: 0, y: 0, width: width, height: 46))
    header.relay = relay ?? "No relay is selected"
    header.connected = h.connected != nil
    header.detail = [city, h.connected != nil ? "Mullvad is connected" : "Mullvad is not connected"].compactMap { $0 }.joined(separator: " - ")
    if let relay = h.connected, let newest = h.smallTests(of: relay, since: 0).last {
        header.value = newest.ms.map(whole)
        header.lost = newest.ms == nil
    }
    rows.append(viewRow(header))
    if let relay = relay {
        let lines = fullTestLines(h, of: relay, now: now)
        if !lines.isEmpty { rows.append(textRow(styled(lines.joined(separator: "\n"), size: 11, dim: true, digits: true), width: width)) }
    }

    // The small tests of the current relay.
    if let relay = relay {
        rows.append(.separator())
        rows.append(textRow(styled("Small tests of this relay, ms, last 2 hours", size: 11, dim: true), width: width))
        let chart = ChartView(frame: NSRect(x: 0, y: 0, width: width, height: 96))
        chart.from = now - chartSeconds
        chart.to = now
        chart.points = h.smallTests(of: relay, since: now - chartSeconds)
        rows.append(viewRow(chart))
        let lost = chart.points.filter { $0.ms == nil }.count
        if lost > 0 {
            rows.append(textRow(styled("\(lost) of \(chart.points.count) tests had no handshake.", size: 11, dim: true), width: width))
        }
    }

    // The best relays.
    let ranking = h.ranking()
    if !ranking.isEmpty {
        rows.append(.separator())
        rows.append(textRow(styled("Best relays of the countries in the pool: median score of the full tests. A shorter bar is better. Bold is the current relay.", size: 11, dim: true), width: width))
        let shown = ranking.prefix(bestRows)
        let rank = RankView(frame: NSRect(x: 0, y: 0, width: width, height: CGFloat(shown.count) * RankView.rowHeight + 2))
        rank.rows = shown.map { ($0.relay, $0.score, $0.mbps, $0.relay == relay) }
        rows.append(viewRow(rank))
        if ranking.count > bestRows {
            rows.append(textRow(styled("and \(ranking.count - bestRows) more in the full history", size: 11, dim: true), width: width))
        }
    }

    // The last relay change, and in watch only, the change the job would make.
    rows.append(.separator())
    if watchOnly {
        var line = "Watch only: Mullvad's relay is not changed."
        if let shown = h.wouldChange {
            let city = h.cities[shown.relay].flatMap { $0 == "-" ? nil : " (\($0))" } ?? ""
            line += " \(ago(shown.at, now: now).capitalizedFirst) it would have switched to \(shown.relay)\(city)."
        }
        rows.append(textRow(styled(line, size: 11, weight: .semibold), width: width))
    }
    if let change = h.events.last(where: { $0.kind == "change" }) {
        let line = "Last change: \(change.from ?? "?") to \(change.relay), by \(change.by ?? "?"), \(ago(change.at))"
        rows.append(textRow(styled(line, size: 11, dim: true), width: width))
    } else {
        rows.append(textRow(styled("No relay change is in the history.", size: 11, dim: true), width: width))
    }
    return rows
}

final class Bar: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let width: CGFloat = 320
    var item: NSStatusItem!
    var history: History?
    var problem: String?
    var job: Job?

    func applicationDidFinishLaunching(_ note: Notification) {
        // macOS runs an app that was downloaded and not moved from a random read-only
        // path. Mullvad excludes the test program by its path, so that path is of no use.
        if Bundle.main.bundlePath.contains("/AppTranslocation/") {
            _ = ask("Move MullvadRelayPicker to the Applications folder", "Then open it again. MullvadRelayPicker must stay in one place, because Mullvad knows its test program by its path.", buttons: ["Quit"])
            NSApp.terminate(nil)
            return
        }
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        // With a saved name, macOS keeps the place that the user gives the item (Cmd-drag).
        item.autosaveName = "io.github.shyal.MullvadRelayPicker"
        item.button?.imagePosition = .imageOnly
        showBar()
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        let timer = Timer(timeInterval: refreshSeconds, repeats: true) { [weak self] _ in self?.load() }
        RunLoop.main.add(timer, forMode: .common)
        load()
        if let picker = pickerPath, !CommandLine.arguments.contains("--data") {
            let job = Job(picker: picker, dryRun: savedWatchOnly || CommandLine.arguments.contains("--dry-run"))
            self.job = job
            showBar()
            // The page of a new job needs a moment before it answers.
            job.onChange = { [weak self] in
                DispatchQueue.main.asyncAfter(deadline: .now() + 2) { self?.load() }
            }
            job.start()
        }
    }

    /// No quit while an uninstall runs: its output pipe would close, the uninstall
    /// would stop part way, and the device and the login item could stay.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        job?.uninstalling == true ? .terminateCancel : .terminateNow
    }

    func applicationWillTerminate(_ note: Notification) {
        job?.stop()
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let command = { (title: String, action: Selector) -> NSMenuItem in
            let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
            item.target = self
            return item
        }
        let uninstalling = job?.uninstalling == true
        if let text = job?.problem {
            menu.addItem(textRow(styled("The relays are not tested.", weight: .semibold), width: width))
            menu.addItem(textRow(styled(text, size: 11, dim: true), width: width))
            if !uninstalling { menu.addItem(command("Try again", #selector(startJob))) }
            menu.addItem(.separator())
        }
        menuRows(history, problem: problem, watchOnly: job?.dryRun == true, width: width).forEach { menu.addItem($0) }
        menu.addItem(.separator())
        if job != nil, let h = history, !h.countries.isEmpty {
            menu.addItem(countriesItem(h))
        }
        menu.addItem(command("Open the full history", #selector(openPage)))
        if job != nil {
            menu.addItem(command("Show the log", #selector(openLog)))
            if uninstalling {
                // No action: the menu shows it dimmed. "Start at login" is left out: the
                // uninstall turns it off at its end.
                menu.addItem(NSMenuItem(title: "Uninstalling…", action: nil, keyEquivalent: ""))
            } else {
                let watch = command("Watch only", #selector(toggleWatchOnly))
                watch.state = job?.dryRun == true ? .on : .off
                menu.addItem(watch)
                let login = command("Start at login", #selector(toggleLogin))
                login.state = SMAppService.mainApp.status == .enabled ? .on : .off
                menu.addItem(login)
                menu.addItem(command("Uninstall…", #selector(uninstall)))
            }
        }
        if !uninstalling {
            menu.addItem(NSMenuItem(title: "Quit", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
        }
        load()
    }

    func load() {
        URLSession.shared.dataTask(with: dataRequest()) { data, _, error in
            let parsed = data.flatMap { try? JSONSerialization.jsonObject(with: $0) }.flatMap { History(json: $0) }
            DispatchQueue.main.async {
                if let parsed = parsed {
                    self.history = parsed
                    self.problem = nil
                } else {
                    self.problem = error?.localizedDescription ?? "The data is not valid."
                }
                self.showBar()
            }
        }.resume()
    }

    /// The picture in the bar. VoiceOver and the tooltip get the same data as text.
    func showBar() {
        let content = barContent(history, problem: problem, watchOnly: job?.dryRun == true)
        item.button?.image = barImage(content)
        item.button?.toolTip = content.label
        item.button?.setAccessibilityLabel(content.label)
    }

    @objc func openPage() {
        NSWorkspace.shared.open(pageURL)
    }

    @objc func openLog() {
        NSWorkspace.shared.open(URL(fileURLWithPath: logPath))
    }

    /// "Countries", with a submenu: the country set in Mullvad, all countries, or the
    /// countries with a check mark.
    func countriesItem(_ h: History) -> NSMenuItem {
        let saved = h.knownSavedCountries
        let checked = h.checkedCountries
        let item = NSMenuItem(title: countriesTitle(h, saved: saved), action: nil, keyEquivalent: "")
        let sub = NSMenu()
        // The last country with a check mark cannot be removed: the pool is never empty.
        sub.autoenablesItems = false
        let choice = { (title: String, action: Selector, on: Bool) -> NSMenuItem in
            let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
            item.target = self
            item.state = on ? .on : .off
            return item
        }
        sub.addItem(choice("Only the country set in Mullvad", #selector(followMullvad), saved.isEmpty))
        sub.addItem(choice("All countries", #selector(allCountries), saved == ["all"]))
        sub.addItem(.separator())
        let note = NSMenuItem(title: "A relay change can go to each country with a check mark:", action: nil, keyEquivalent: "")
        note.isEnabled = false
        sub.addItem(note)
        for country in h.countries {
            let on = checked.contains(country.code)
            let row = choice(country.name, #selector(toggleCountry(_:)), on)
            row.representedObject = country.code
            row.isEnabled = !(on && checked.count == 1)
            sub.addItem(row)
        }
        item.submenu = sub
        return item
    }

    func setCountries(_ countries: [String]) {
        guard countries != savedCountries else { return }
        savedCountries = countries
        job?.restart()
    }

    @objc func followMullvad() {
        setCountries([])
    }

    @objc func allCountries() {
        setCountries(["all"])
    }

    /// Add or remove one country. The first change from "Only the country set in
    /// Mullvad" keeps Mullvad's countries; the first change from "All countries"
    /// keeps the others. The last country is not removed. The saved countries with
    /// no relay right now aren't in the menu, so a toggle keeps them saved in their
    /// place, and a country checked for the first time goes at the end. When the
    /// countries with a check mark are Mullvad's countries again, though, the menu
    /// goes back to "Only the country set in Mullvad", which saves no country at
    /// all, so the countries with no relay are dropped too: one saved list can't
    /// mean both Mullvad's country and a country that the menu doesn't show.
    @objc func toggleCountry(_ sender: NSMenuItem) {
        guard let code = sender.representedObject as? String, let h = history else { return }
        var checked = h.checkedCountries
        if let i = checked.firstIndex(of: code) { checked.remove(at: i) } else { checked.append(code) }
        guard !checked.isEmpty else { return }
        let saved = savedCountries
        let unknown = h.unknownSavedCountries
        let countries = saved.filter { checked.contains($0) || unknown.contains($0) }
            + checked.filter { !saved.contains($0) }
        let mullvad = h.mullvadCountries
        setCountries(!mullvad.isEmpty && Set(checked) == Set(mullvad) ? [] : countries)
    }

    @objc func startJob() {
        job?.start()
    }

    /// Undo the setup of the test program, after a question: it leaves the split
    /// tunnel list of Mullvad, and with the check box its device leaves the account.
    /// The user then moves the app to the Trash.
    @objc func uninstall() {
        guard let job = job, !job.uninstalling, !job.confirming else { return }
        let alert = NSAlert()
        alert.messageText = "Uninstall MullvadRelayPicker?"
        alert.informativeText = "MullvadRelayPicker stops its tests and removes its test program from the split tunnel list of Mullvad. Then you move MullvadRelayPicker to the Trash."
        let removeDevice = NSButton(checkboxWithTitle: "Also remove its device from my Mullvad account", target: nil, action: nil)
        removeDevice.state = .off
        alert.accessoryView = removeDevice
        alert.addButton(withTitle: "Uninstall")
        alert.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        guard job.confirm({ alert.runModal() == .alertFirstButtonReturn }) else { return }
        job.uninstall(removeDevice: removeDevice.state == .on) { passed, output in
            // With --from-app the program words its lines for the app. All of them show:
            // after a failure too, the lines before the error say what was done, and which
            // copies stay in the split tunnel list.
            let said = output.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            guard passed else {
                _ = ask("The uninstall failed", said.isEmpty ? lastLine(output) : said.joined(separator: "\n\n"), buttons: ["OK"])
                return
            }
            try? SMAppService.mainApp.unregister()
            // The advice to delete the app is below.
            let advice = "Now move MullvadRelayPicker to the Trash. If you open it again, it sets itself up again."
            _ = ask("MullvadRelayPicker is uninstalled", (said + [advice]).joined(separator: "\n\n"), buttons: ["Quit"])
            NSApp.terminate(nil)
        }
    }

    /// Turn watch only on or off, save it, and start the job again with or without
    /// `--dry-run`. A job that does not run takes it at its next start.
    @objc func toggleWatchOnly() {
        guard let job = job else { return }
        job.dryRun.toggle()
        savedWatchOnly = job.dryRun
        job.restart()
        showBar()
    }

    @objc func toggleLogin() {
        do {
            if SMAppService.mainApp.status == .enabled { try SMAppService.mainApp.unregister() } else { try SMAppService.mainApp.register() }
        } catch {
            _ = ask("The login setting did not change", error.localizedDescription, buttons: ["OK"])
        }
    }
}

/// The title of "Countries". `saved`: the countries saved in the menu that have a relay.
func countriesTitle(_ h: History, saved: [String]) -> String {
    let name = { (code: String) in h.countries.first { $0.code == code }?.name ?? code.uppercased() }
    if saved.isEmpty {
        let mullvad = h.mullvadLocation.map { $0 == "all" ? "all" : name($0) }
        let source = h.mullvadLocationLost ? ", the country of the relay of the earlier version" : ", as set in Mullvad"
        return "Countries: " + (mullvad.map { $0 + source } ?? "as set in Mullvad")
    }
    if saved == ["all"] { return "Countries: all" }
    return "Countries: " + saved.map(name).joined(separator: ", ")
}

/// The data, read once. It runs before the run loop starts: it waits here for the
/// reply, which comes on a queue of URLSession.
func readHistory() -> History {
    var body: Data?
    let done = DispatchSemaphore(value: 0)
    URLSession.shared.dataTask(with: dataRequest()) { data, _, _ in
        body = data
        done.signal()
    }.resume()
    done.wait()
    guard let data = body, let json = try? JSONSerialization.jsonObject(with: data),
          let h = History(json: json) else {
        print("no data from \(dataURL)")
        exit(1)
    }
    return h
}

func writePNG(_ rep: NSBitmapImageRep, to path: String) {
    guard let png = rep.representation(using: .png, properties: [:]), (try? png.write(to: URL(fileURLWithPath: path))) != nil else {
        print("cannot write \(path)")
        exit(1)
    }
    print("wrote \(path)")
}

// `--dump` prints the data that the bar and the menu show, as text, and stops.
// It makes no menu bar item.
if CommandLine.arguments.contains("--dump") {
    let h = readHistory()
    let now = nowSeconds()
    print("current: \(h.current ?? "none") | connected: \(h.connected != nil)")
    print("bar: \(barContent(h, problem: nil, watchOnly: CommandLine.arguments.contains("--dry-run"), now: now).label)")
    if let relay = h.current {
        let small = h.smallTests(of: relay, since: now - chartSeconds)
        print("small tests, last 2 h: \(small.count), no handshake: \(small.filter { $0.ms == nil }.count), newest: \(small.last?.ms.map(whole) ?? "-") ms")
        for line in fullTestLines(h, of: relay, now: now) { print(line) }
    }
    for row in h.ranking().prefix(bestRows) {
        print("\(row.relay) score \(whole(row.score)) ms, \(mbpsText(row.mbps)), tests \(row.count)")
    }
    print("relays in the ranking: \(h.ranking().count) | failed tests: \(h.tests.filter { $0.failed && $0.relay != "direct" }.count)")
    print("last change: \(h.events.last(where: { $0.kind == "change" }).map { "\($0.from ?? "?") to \($0.relay)" } ?? "none")")
    exit(0)
}

// `--snapshot <directory> [--countries sg,my] [--now <Unix time>]` draws widget.png
// and stops. It makes no menu bar item. `--now` is the time of the picture (see `fixedNow`).
// The picture is the top right corner of an invented macOS desktop, at 2x and in the
// dark appearance: a wallpaper of colors, a menu bar with the item in it, and the open menu.
if let flag = CommandLine.arguments.firstIndex(of: "--snapshot"), flag + 1 < CommandLine.arguments.count {
    let directory = CommandLine.arguments[flag + 1]
    let h = readHistory()
    _ = NSApplication.shared
    let width: CGFloat = 320
    let dark = NSAppearance(named: .darkAqua)!
    let bitmap = { (size: NSSize) -> NSBitmapImageRep in
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width * 2), pixelsHigh: Int(size.height * 2), bitsPerSample: 8,
                                   samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        rep.size = size
        return rep
    }
    dark.performAsCurrentDrawingAppearance {
        // The rows of the menu from the top down, on no background. A separator is a line.
        var rows = menuRows(h, problem: nil, watchOnly: CommandLine.arguments.contains("--dry-run"), width: width)
        // "Countries" with the countries of `--countries`, as the menu saves them, not
        // the countries saved on this computer. The arrow is the one of a submenu.
        let saved = CommandLine.arguments.firstIndex(of: "--countries").flatMap { i in
            i + 1 < CommandLine.arguments.count ? CommandLine.arguments[i + 1].split(separator: ",").map(String.init) : nil
        } ?? []
        let countries = NSMutableAttributedString(attributedString: styled(countriesTitle(h, saved: saved) + "\t›"))
        let tab = NSMutableParagraphStyle()
        tab.tabStops = [NSTextTab(textAlignment: .right, location: width - 36)]
        countries.addAttribute(.paragraphStyle, value: tab, range: NSRange(location: 0, length: countries.length))
        rows += [.separator(), textRow(countries, width: width), textRow(styled("Open the full history"), width: width),
                 textRow(styled("Quit"), width: width)]
        let views: [NSView] = rows.map { row in
            if let view = row.view { return view }
            let line = NSBox(frame: NSRect(x: 0, y: 0, width: width, height: 11))
            line.boxType = .separator
            return line
        }
        let page = NSView(frame: NSRect(x: 0, y: 0, width: width, height: views.reduce(10) { $0 + $1.frame.height }))
        var top = page.frame.height - 5
        for view in views {
            top -= view.frame.height
            view.frame.origin = NSPoint(x: view is NSBox ? 10 : 0, y: top)
            if view is NSBox { view.frame.size.width = width - 20 }
            page.addSubview(view)
        }
        let window = NSWindow(contentRect: page.frame, styleMask: .borderless, backing: .buffered, defer: false)
        window.appearance = dark
        window.backgroundColor = .clear
        window.isOpaque = false
        window.contentView = page
        let pageRep = bitmap(page.frame.size)
        page.cacheDisplay(in: page.bounds, to: pageRep)

        let content = barContent(h, problem: nil, watchOnly: CommandLine.arguments.contains("--dry-run"))
        let picture = barImage(content)
        let barHeight: CGFloat = 24
        let size = NSSize(width: 470, height: barHeight + 6 + page.frame.height + 44)
        let rep = bitmap(size)
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        let all = NSRect(origin: .zero, size: size)

        // The wallpaper: a slope of colors with three soft lights. It is not a picture from macOS.
        let rgb = { (r: CGFloat, g: CGFloat, b: CGFloat, a: CGFloat) in NSColor(srgbRed: r, green: g, blue: b, alpha: a) }
        NSGradient(colors: [rgb(0.10, 0.07, 0.30, 1), rgb(0.36, 0.14, 0.52, 1), rgb(0.86, 0.33, 0.42, 1), rgb(0.98, 0.66, 0.36, 1)])?.draw(in: all, angle: 35)
        for (x, y, radius, color) in [(0.15, 0.25, 330.0, rgb(0.10, 0.45, 0.85, 0.55)), (0.95, 0.35, 300.0, rgb(1.0, 0.80, 0.45, 0.45)), (0.55, 0.95, 280.0, rgb(0.75, 0.25, 0.75, 0.40))] {
            let center = NSPoint(x: size.width * x, y: size.height * y)
            NSGradient(starting: color, ending: color.withAlphaComponent(0))?.draw(fromCenter: center, radius: 0, toCenter: center, radius: radius, options: [])
        }

        // The menu bar, from the right: the clock, three invented status marks, then the item.
        let barY = size.height - barHeight
        NSColor(white: 0, alpha: 0.38).setFill()
        NSRect(x: 0, y: barY, width: size.width, height: barHeight).fill(using: .sourceOver)
        let white = NSColor(white: 1, alpha: 0.92)
        let clock = DateFormatter()
        clock.dateFormat = "EEE d MMM  HH:mm"
        let time = NSAttributedString(string: clock.string(from: Date(timeIntervalSince1970: nowSeconds())), attributes: [.font: NSFont.systemFont(ofSize: 13, weight: .medium), .foregroundColor: white])
        var x = size.width - 14 - time.size().width
        time.draw(at: NSPoint(x: x, y: barY + (barHeight - time.size().height) / 2))
        let midY = barY + barHeight / 2
        white.set()
        // Two switches.
        x -= 34
        for (row, knob) in [(3.5, 4.0), (-3.5, 12.0)] {
            let pill = NSBezierPath(roundedRect: NSRect(x: x, y: midY + row - 2.75, width: 16, height: 5.5), xRadius: 2.75, yRadius: 2.75)
            pill.lineWidth = 1.2
            pill.stroke()
            NSBezierPath(ovalIn: NSRect(x: x + knob - 2.75, y: midY + row - 2.75, width: 5.5, height: 5.5)).fill()
        }
        // A battery.
        x -= 44
        NSColor(white: 1, alpha: 0.5).setStroke()
        let shell = NSBezierPath(roundedRect: NSRect(x: x, y: midY - 5.5, width: 23, height: 11), xRadius: 3.2, yRadius: 3.2)
        shell.lineWidth = 1
        shell.stroke()
        NSColor(white: 1, alpha: 0.5).setFill()
        NSBezierPath(roundedRect: NSRect(x: x + 24.2, y: midY - 2, width: 1.6, height: 4), xRadius: 0.8, yRadius: 0.8).fill()
        white.set()
        NSBezierPath(roundedRect: NSRect(x: x + 2, y: midY - 3.5, width: 15, height: 7), xRadius: 1.6, yRadius: 1.6).fill()
        // Radio waves.
        x -= 36
        for radius in [5.0, 9.0, 13.0] {
            let wave = NSBezierPath()
            wave.appendArc(withCenter: NSPoint(x: x + 9, y: midY - 6), radius: radius, startAngle: 48, endAngle: 132)
            wave.lineWidth = 2
            wave.lineCapStyle = .round
            wave.stroke()
        }
        NSBezierPath(ovalIn: NSRect(x: x + 7.2, y: midY - 7.5, width: 3.6, height: 3.6)).fill()
        // The item, with the light background of an item that has its menu open.
        x -= 26 + picture.size.width
        NSColor(white: 1, alpha: 0.2).setFill()
        NSBezierPath(roundedRect: NSRect(x: x - 8, y: barY + 1, width: picture.size.width + 16, height: barHeight - 2), xRadius: 5, yRadius: 5).fill()
        picture.draw(at: NSPoint(x: x, y: barY + 1), from: .zero, operation: .sourceOver, fraction: 1)

        // The open menu below the item: a dark panel with a shadow, then the rows.
        let panel = NSRect(x: x - 8, y: barY - 6 - page.frame.height, width: width, height: page.frame.height)
        let shape = NSBezierPath(roundedRect: panel, xRadius: 9, yRadius: 9)
        NSGraphicsContext.saveGraphicsState()
        let shadow = NSShadow()
        shadow.shadowColor = NSColor(white: 0, alpha: 0.5)
        shadow.shadowBlurRadius = 24
        shadow.shadowOffset = NSSize(width: 0, height: -10)
        shadow.set()
        NSColor(srgbRed: 0.15, green: 0.14, blue: 0.17, alpha: 0.96).setFill()
        shape.fill()
        NSGraphicsContext.restoreGraphicsState()
        NSColor(white: 1, alpha: 0.16).setStroke()
        shape.lineWidth = 1
        shape.stroke()
        pageRep.draw(in: panel, from: .zero, operation: .sourceOver, fraction: 1, respectFlipped: false, hints: nil)
        NSGraphicsContext.current = nil
        writePNG(rep, to: directory + "/widget.png")
    }
    exit(0)
}

let app = NSApplication.shared
let bar = Bar()
app.delegate = bar
app.setActivationPolicy(.accessory)
app.run()
