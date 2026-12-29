// render_iconset.swift -- draw a picture (fitted, centred) on a transparent square canvas at every size an .iconset needs
// (iconutil builds the .icns from the folder).  The picture's white studio background is made transparent first: a flood
// fill from the borders over near-white pixels, so white parts inside the picture (labels, highlights) stay.
//   swift render_iconset.swift <source.jpg|png> <folder.iconset>
import Foundation
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

let args = CommandLine.arguments
guard args.count == 3 else { fputs("usage: render_iconset.swift source.png out.iconset\n", stderr); exit(2) }
guard let src = CGImageSourceCreateWithURL(URL(fileURLWithPath: args[1]) as CFURL, nil),
      let img = CGImageSourceCreateImageAtIndex(src, 0, nil) else { fputs("cannot read \(args[1])\n", stderr); exit(1) }

let space = CGColorSpace(name: CGColorSpace.sRGB)!
let iw = img.width, ih = img.height
let info = CGImageAlphaInfo.premultipliedLast.rawValue
guard let pctx = CGContext(data: nil, width: iw, height: ih, bitsPerComponent: 8, bytesPerRow: iw * 4, space: space, bitmapInfo: info) else { exit(1) }
pctx.draw(img, in: CGRect(x: 0, y: 0, width: iw, height: ih))
let px = pctx.data!.bindMemory(to: UInt8.self, capacity: iw * ih * 4)

// Flood fill (4-connected) from every border pixel over near-white; those pixels become transparent.  Pixels next to
// the fill that are almost white get a partial alpha so the edge is not a hard white fringe.
func nearWhite(_ i: Int, _ t: Int) -> Bool { Int(px[i * 4]) >= t && Int(px[i * 4 + 1]) >= t && Int(px[i * 4 + 2]) >= t }
var seen = [Bool](repeating: false, count: iw * ih)
var stack: [Int] = []
func push(_ x: Int, _ y: Int) {
    let i = y * iw + x
    if !seen[i] && nearWhite(i, 246) { seen[i] = true; stack.append(i) }
}
for x in 0..<iw { push(x, 0); push(x, ih - 1) }
for y in 0..<ih { push(0, y); push(iw - 1, y) }
while let i = stack.popLast() {
    let x = i % iw, y = i / iw
    if x > 0 { push(x - 1, y) }
    if x < iw - 1 { push(x + 1, y) }
    if y > 0 { push(x, y - 1) }
    if y < ih - 1 { push(x, y + 1) }
}
for i in 0..<(iw * ih) where seen[i] {
    px[i * 4] = 0; px[i * 4 + 1] = 0; px[i * 4 + 2] = 0; px[i * 4 + 3] = 0
}
// feather: a kept pixel that touches the fill and is lighter than 232 fades with its lightness
for y in 1..<(ih - 1) { for x in 1..<(iw - 1) {
    let i = y * iw + x
    if seen[i] { continue }
    if seen[i - 1] || seen[i + 1] || seen[i - iw] || seen[i + iw] {
        let m = min(Int(px[i * 4]), Int(px[i * 4 + 1]), Int(px[i * 4 + 2]))
        if m > 215 {
            let a = max(0, min(255, (246 - m) * 255 / 31))
            px[i * 4] = UInt8(Int(px[i * 4]) * a / 255); px[i * 4 + 1] = UInt8(Int(px[i * 4 + 1]) * a / 255)
            px[i * 4 + 2] = UInt8(Int(px[i * 4 + 2]) * a / 255); px[i * 4 + 3] = UInt8(a)
        }
    }
} }
guard let picture = pctx.makeImage() else { exit(1) }

let sizes: [(String, Int)] = [("16x16", 16), ("16x16@2x", 32), ("32x32", 32), ("32x32@2x", 64),
                              ("128x128", 128), ("128x128@2x", 256), ("256x256", 256), ("256x256@2x", 512),
                              ("512x512", 512), ("512x512@2x", 1024)]
for (name, size) in sizes {
    guard let ctx = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8, bytesPerRow: 0, space: space,
                              bitmapInfo: info) else { exit(1) }
    ctx.interpolationQuality = .high
    let margin = Double(size) * 0.04
    let box = Double(size) - 2 * margin                  // the picture is fitted inside the square, whatever its shape
    let scale = min(box / Double(picture.width), box / Double(picture.height))
    let w = Double(picture.width) * scale, h = Double(picture.height) * scale
    ctx.draw(picture, in: CGRect(x: (Double(size) - w) / 2, y: (Double(size) - h) / 2, width: w, height: h))
    guard let out = ctx.makeImage() else { exit(1) }
    let url = URL(fileURLWithPath: args[2]).appendingPathComponent("icon_\(name).png")
    guard let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else { exit(1) }
    CGImageDestinationAddImage(dest, out, nil)
    if !CGImageDestinationFinalize(dest) { exit(1) }
}
