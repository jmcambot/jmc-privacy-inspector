import AppKit

// Vector master. All icon resolutions are drawn locally at build time.
let folder = URL(fileURLWithPath: CommandLine.arguments[1])
func rgb(_ n: Int) -> NSColor {
    NSColor(srgbRed: CGFloat(n>>16)/255, green: CGFloat((n>>8)&255)/255,
            blue: CGFloat(n&255)/255, alpha: 1)
}
for pt in [16, 32, 128, 256, 512] {
    for scale in [1,2] {
        let n = pt*scale
        let image = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: n, pixelsHigh: n, bitsPerSample: 8,
            samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: image)!
        let t = NSAffineTransform()
        t.scale(by:CGFloat(n)/1024)
        t.concat()
        let box=NSBezierPath(roundedRect:NSRect(x:100,y:100,width:824,height:824),xRadius:192,yRadius:192)
        NSGradient(starting:rgb(0x13415D),ending:rgb(0x071F35))!.draw(in:box,angle:-75)
        let shield=NSBezierPath()
        shield.move(to: NSPoint(x:512,y:808))
        shield.curve(to:NSPoint(x:778,y:708),controlPoint1:NSPoint(x:606,y:765),controlPoint2:NSPoint(x:676,y:725))
        shield.line(to:NSPoint(x:778,y:530))
        shield.curve(to:NSPoint(x:512,y:213),controlPoint1:NSPoint(x:778,y:364),controlPoint2:NSPoint(x:652,y:266))
        shield.curve(to:NSPoint(x:246,y:530),controlPoint1:NSPoint(x:372,y:266),controlPoint2:NSPoint(x:246,y:364))
        shield.line(to:NSPoint(x:246,y:708))
        shield.curve(to:NSPoint(x:512,y:808),controlPoint1:NSPoint(x:348,y:725),controlPoint2:NSPoint(x:418,y:765))
        shield.close()
        NSGradient(starting:rgb(0x53F0CE),ending:rgb(0x0C948D))!.draw(in:shield,angle:-88)
        let glass=NSBezierPath(ovalIn:NSRect(x:368,y:445,width:222,height:222))
        rgb(0x103B52).setFill();glass.fill()
        glass.move(to:NSPoint(x:562,y:472));glass.line(to:NSPoint(x:656,y:378))
        NSColor.white.setStroke();glass.lineWidth=52;glass.lineCapStyle = .round;glass.stroke()
        NSGraphicsContext.restoreGraphicsState()
        let fn="icon_\(pt)x\(pt)"+(scale==2 ? "@2x" : "")+".png"
        try image.representation(using:.png,properties:[:])!.write(to:folder.appendingPathComponent(fn))
    }
}
