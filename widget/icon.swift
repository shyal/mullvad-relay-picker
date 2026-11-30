// Draws the app icon and writes it as an iconset directory:
//   swiftc -o /tmp/icon widget/icon.swift && /tmp/icon <directory>.iconset
// widget/build.sh does not run this. The result, widget/MullvadRelayPicker.icns, is in the repo.
// To make it again:  sh widget/build.sh --icon

import AppKit

/// The icon at one size: a dark rounded square with the bar graph of the menu
/// bar item. One bar is amber, as the picked relay in the pictures of the README.
func icon(pixels: Int) -> NSBitmapImageRep {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels, bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let unit = CGFloat(pixels) / 1024
    // The shape of a macOS app icon: 824 of 1024 points, with a margin for the shadow.
    let tile = NSRect(x: 100 * unit, y: 100 * unit, width: 824 * unit, height: 824 * unit)
    let shape = NSBezierPath(roundedRect: tile, xRadius: 185 * unit, yRadius: 185 * unit)
    let rgb = { (r: CGFloat, g: CGFloat, b: CGFloat) in NSColor(srgbRed: r, green: g, blue: b, alpha: 1) }
    NSGradient(starting: rgb(0.16, 0.20, 0.33), ending: rgb(0.06, 0.08, 0.15))?.draw(in: shape, angle: -90)
    let heights: [CGFloat] = [0.42, 0.58, 0.36, 0.74, 0.50, 0.28, 0.46]
    let best = 5
    let width = 62 * unit, gap = 30 * unit
    let total = CGFloat(heights.count) * (width + gap) - gap
    for (i, h) in heights.enumerated() {
        let bar = NSRect(x: tile.midX - total / 2 + CGFloat(i) * (width + gap), y: tile.minY + 210 * unit, width: width, height: h * 500 * unit)
        (i == best ? rgb(1.0, 0.72, 0.20) : NSColor(white: 1, alpha: 0.88)).setFill()
        NSBezierPath(roundedRect: bar, xRadius: width / 2, yRadius: width / 2).fill()
    }
    NSGraphicsContext.current = nil
    return rep
}

let directory = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "MullvadRelayPicker.iconset"
try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
for (points, scale) in [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)] {
    let name = "icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"
    let png = icon(pixels: points * scale).representation(using: .png, properties: [:])!
    try png.write(to: URL(fileURLWithPath: directory + "/" + name))
}
