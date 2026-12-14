import CoreImage
import Foundation
import UIKit

// MARK: - Link builders

enum LinkBuilder {
    static func m3uURL(base: HostParts, username: String, password: String, output: String) -> String {
        base.url(path: "/get.php", queryItems: [
            URLQueryItem(name: "username", value: username),
            URLQueryItem(name: "password", value: password),
            URLQueryItem(name: "type", value: "m3u_plus"),
            URLQueryItem(name: "output", value: output)
        ])?.absoluteString ?? ""
    }

    static func epgURL(base: HostParts, username: String, password: String) -> String {
        base.url(path: "/xmltv.php", queryItems: [
            URLQueryItem(name: "username", value: username),
            URLQueryItem(name: "password", value: password)
        ])?.absoluteString ?? ""
    }

    static func xtreamSummary(base: HostParts, username: String, password: String) -> String {
        """
        الهوست: \(base.baseURLString)
        اسم المستخدم: \(username)
        كلمة المرور: \(password)
        """
    }
}

// MARK: - Encrypted DNS profile (.mobileconfig)

enum DoHProfile {
    struct Provider {
        var key: String
        var displayName: String
        var serverURL: String
        var serverAddresses: [String]
    }

    static let cloudflare = Provider(
        key: "cloudflare",
        displayName: "Cloudflare",
        serverURL: "https://cloudflare-dns.com/dns-query",
        serverAddresses: ["1.1.1.1", "1.0.0.1"]
    )

    static let google = Provider(
        key: "google",
        displayName: "Google",
        serverURL: "https://dns.google/dns-query",
        serverAddresses: ["8.8.8.8", "8.8.4.4"]
    )

    /// Builds a valid unsigned iOS configuration profile that enables
    /// system-wide DNS-over-HTTPS, writes it to a temporary file,
    /// and returns the file URL for sharing.
    static func makeProfileFile(provider: Provider) -> URL? {
        let addressesXML = provider.serverAddresses
            .map { "                    <string>\($0)</string>" }
            .joined(separator: "\n")
        let profile = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>PayloadContent</key>
            <array>
                <dict>
                    <key>DNSSettings</key>
                    <dict>
                        <key>DNSProtocol</key>
                        <string>HTTPS</string>
                        <key>ServerAddresses</key>
                        <array>
        \(addressesXML)
                        </array>
                        <key>ServerURL</key>
                        <string>\(provider.serverURL)</string>
                    </dict>
                    <key>PayloadDescription</key>
                    <string>DNS مشفّر عبر HTTPS من \(provider.displayName) — أنشأه تطبيق وصلة</string>
                    <key>PayloadDisplayName</key>
                    <string>DNS مشفّر \(provider.displayName)</string>
                    <key>PayloadIdentifier</key>
                    <string>com.wasla.dns.\(provider.key)</string>
                    <key>PayloadType</key>
                    <string>com.apple.dnsSettings.managed</string>
                    <key>PayloadUUID</key>
                    <string>\(UUID().uuidString)</string>
                    <key>PayloadVersion</key>
                    <integer>1</integer>
                </dict>
            </array>
            <key>PayloadDescription</key>
            <string>يُفعّل DNS مشفّراً على مستوى النظام لتجاوز حجب DNS من مزوّد الإنترنت. يمكنك حذفه في أي وقت من الإعدادات.</string>
            <key>PayloadDisplayName</key>
            <string>وصلة — DNS مشفّر \(provider.displayName)</string>
            <key>PayloadIdentifier</key>
            <string>com.wasla.dns.profile.\(provider.key)</string>
            <key>PayloadRemovalDisallowed</key>
            <false/>
            <key>PayloadType</key>
            <string>Configuration</string>
            <key>PayloadUUID</key>
            <string>\(UUID().uuidString)</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
        </plist>
        """
        let fileURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("Wasla-DNS-\(provider.displayName).mobileconfig")
        do {
            try profile.write(to: fileURL, atomically: true, encoding: .utf8)
            return fileURL
        } catch {
            return nil
        }
    }
}

// MARK: - QR code

func makeQRCodeImage(text: String) -> UIImage? {
    guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
    filter.setValue(Data(text.utf8), forKey: "inputMessage")
    filter.setValue("M", forKey: "inputCorrectionLevel")
    guard let output = filter.outputImage else { return nil }
    let scaled = output.transformed(by: CGAffineTransform(scaleX: 12, y: 12))
    let context = CIContext()
    guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
    return UIImage(cgImage: cgImage)
}

// MARK: - Redacted report

func makeRedactedReport(input: DiagnosticInput, steps: [DiagnosticStep], verdict: Verdict?, report: DiagnosticReport) -> String {
    var lines: [String] = []
    lines.append("تقرير تشخيص وصلة")
    lines.append("التاريخ: \(DateFormatter.localizedString(from: Date(), dateStyle: .medium, timeStyle: .short))")
    switch input.mode {
    case .xtream:
        if let parts = HostParts.parse(input.host) {
            lines.append("الهوست: \(parts.baseURLString)")
        }
        lines.append("اسم المستخدم: \(input.username)")
        lines.append("كلمة المرور: •••••••• (مخفية)")
    case .m3u:
        if let url = URL(string: input.m3uURL), let host = url.host {
            lines.append("هوست قائمة M3U: \(host)")
        }
        lines.append("رابط القائمة الكامل: مخفي لأنه يحتوي بيانات الاشتراك")
    }
    if !report.systemIPs.isEmpty {
        lines.append("DNS النظام: \(report.systemIPs.joined(separator: ", "))")
    }
    if !report.dohIPs.isEmpty {
        lines.append("DNS المشفّر (\(report.dohProvider)): \(report.dohIPs.joined(separator: ", "))")
    }
    if let latency = report.tcpLatencyMs {
        lines.append("زمن اتصال TCP: \(latency)ms")
    }
    if let status = report.accountStatus {
        lines.append("حالة الحساب: \(status)")
    }
    if let expiry = report.expiryText {
        lines.append("انتهاء الاشتراك: \(expiry)")
    }
    if let channels = report.channelCount {
        lines.append("عدد عناصر القائمة: \(channels)")
    }
    if let mbps = report.streamMbps {
        lines.append("سرعة البث المقاسة: \(formatMbps(mbps)) Mbps")
    }
    if let ttfb = report.streamTTFBms {
        lines.append("زمن أول بايت: \(ttfb)ms")
    }
    lines.append("")
    lines.append("خطوات الفحص:")
    for step in steps {
        lines.append("- \(step.title): \(step.detail)")
    }
    if let verdict = verdict {
        lines.append("")
        lines.append("الحكم: \(verdict.title)")
        lines.append(verdict.explanation)
    }
    return lines.joined(separator: "\n")
}

// MARK: - Solution assembly

func buildSolutions(input: DiagnosticInput, steps: [DiagnosticStep], verdict: Verdict?, report: DiagnosticReport) -> [SolutionItem] {
    var solutions: [SolutionItem] = []
    let kind = verdict?.kind

    if input.mode == .xtream, let parts = HostParts.parse(input.host) {
        // Best alternative host first, when one works.
        if let best = report.bestAlternative,
           let altParts = HostParts.parse(best.baseURLString),
           altParts.host != parts.host || altParts.port != parts.port {
            solutions.append(SolutionItem(
                title: "الهوست البديل الذي يعمل: \(best.baseURLString)",
                body: "هذا البديل ردّ من شبكتك\(best.apiOK == true ? " وقبل حسابك" : "")\(best.latencyMs.map { " خلال \($0)ms" } ?? ""). استبدل الهوست في مشغّلك بهذه البيانات، أو استخدم رابط M3U الجاهز أدناه.",
                copyText: LinkBuilder.xtreamSummary(base: altParts, username: input.username, password: input.password)
            ))
            solutions.append(SolutionItem(
                title: "رابط M3U على الهوست البديل",
                body: "رابط قائمة جاهز على الهوست البديل بصيغة TS. الصقه في أي مشغّل يدعم M3U.",
                copyText: LinkBuilder.m3uURL(base: altParts, username: input.username, password: input.password, output: "ts")
            ))
        }

        // DNS-block specific fixes.
        if kind == .dnsBlocked {
            if let file = DoHProfile.makeProfileFile(provider: DoHProfile.cloudflare) {
                solutions.append(SolutionItem(
                    title: "ملف تعريف DNS مشفّر — Cloudflare",
                    body: "شارك الملف إلى جهازك ثم ثبّته: الإعدادات ← عام ← VPN وإدارة الجهاز ← ملف التعريف ← تثبيت. بعدها أعد الفحص. لحذفه لاحقاً من نفس المكان. ملاحظة: بعض شبكات العمل/المدرسة قد تمنع DNS الخارجي.",
                    fileURL: file
                ))
            }
            if let file = DoHProfile.makeProfileFile(provider: DoHProfile.google) {
                solutions.append(SolutionItem(
                    title: "ملف تعريف DNS مشفّر — Google",
                    body: "بديل إن لم يعمل Cloudflare على شبكتك. نفس خطوات التثبيت: الإعدادات ← عام ← VPN وإدارة الجهاز ← تثبيت. ثبّت واحداً فقط من الملفين.",
                    fileURL: file
                ))
            }
            if let ip = report.dohIPs.first(where: { $0.contains(".") }) {
                let ipParts = HostParts(scheme: parts.scheme, host: ip, port: parts.port)
                solutions.append(SolutionItem(
                    title: "نسخة الهوست بالـIP المباشر",
                    body: "تجاوز اسم الدومين المحجوب باستخدام الـIP الذي وجده DNS المشفّر. قد لا يعمل إن كان السيرفر يفرّق بين الدومينات أو يستخدم HTTPS بشهادة للدومين، لكنه يستحق التجربة فوراً.",
                    copyText: LinkBuilder.xtreamSummary(base: ipParts, username: input.username, password: input.password)
                ))
                solutions.append(SolutionItem(
                    title: "رابط M3U بالـIP المباشر",
                    body: "قائمة جاهزة على الـIP المباشر بصيغة TS.",
                    copyText: LinkBuilder.m3uURL(base: ipParts, username: input.username, password: input.password, output: "ts")
                ))
            }
        }

        // Ready-made player links (always useful).
        solutions.append(SolutionItem(
            title: "رابط M3U بصيغة TS",
            body: "الصيغة التقليدية، تعمل في أغلب المشغّلات. انسخه أو اعرض QR لمسحه من التلفزيون.",
            copyText: LinkBuilder.m3uURL(base: parts, username: input.username, password: input.password, output: "ts")
        ))
        solutions.append(SolutionItem(
            title: "رابط M3U بصيغة HLS",
            body: "إن كان بث TS محجوباً أو مخنوقاً جرّب HLS؛ بعض الشبكات تعامل الصيغتين بشكل مختلف، وبعض المشغّلات تفضّل HLS.",
            copyText: LinkBuilder.m3uURL(base: parts, username: input.username, password: input.password, output: "hls")
        ))
        solutions.append(SolutionItem(
            title: "رابط الدليل EPG ‏(XMLTV)‏",
            body: "دليل البرامج لربطه في مشغّلك إن طلب رابط EPG منفصلاً.",
            copyText: LinkBuilder.epgURL(base: parts, username: input.username, password: input.password)
        ))
        solutions.append(SolutionItem(
            title: "ملخص بيانات Xtream",
            body: "بياناتك مرتبة للنسخ واللصق في أي مشغّل. انتبه: يحتوي كلمة المرور، فلا تشاركه إلا مع نفسك.",
            copyText: LinkBuilder.xtreamSummary(base: parts, username: input.username, password: input.password)
        ))
    }

    if input.mode == .m3u {
        solutions.append(SolutionItem(
            title: "رابط M3U الأصلي",
            body: "رابطك كما أدخلته، للنسخ أو QR. يحتوي غالباً بيانات اشتراكك فلا تشاركه علناً.",
            copyText: input.m3uURL.trimmingCharacters(in: .whitespacesAndNewlines)
        ))
        if kind == .dnsBlocked {
            if let file = DoHProfile.makeProfileFile(provider: DoHProfile.cloudflare) {
                solutions.append(SolutionItem(
                    title: "ملف تعريف DNS مشفّر — Cloudflare",
                    body: "ثبّته من: الإعدادات ← عام ← VPN وإدارة الجهاز ← ملف التعريف ← تثبيت، ثم أعد الفحص.",
                    fileURL: file
                ))
            }
            if let file = DoHProfile.makeProfileFile(provider: DoHProfile.google) {
                solutions.append(SolutionItem(
                    title: "ملف تعريف DNS مشفّر — Google",
                    body: "بديل إن لم يعمل Cloudflare. ثبّت واحداً فقط من الملفين.",
                    fileURL: file
                ))
            }
        }
    }

    // Tunnel guidance for IP block / throttling / stream block.
    if kind == .ipBlockedOrServerDown || kind == .throttled || kind == .streamBlocked || kind == .slow {
        solutions.append(SolutionItem(
            title: "نفق WARP/VPN — الحل الأقوى لهذه الحالة",
            body: "عند حجب الـIP أو خنق البث لا يكفي تغيير DNS؛ لازم يخرج اتصالك من نقطة أخرى. أبسط بداية مجانية: تطبيق 1.1.1.1 من Cloudflare (وضع WARP). فعّله ثم أعد الفحص داخل وصلة وقارن السرعة. إن تحسّنت فالحجب من شبكتك مؤكد. بديل آخر: VPN موثوق بسيرفر قريب منك. تنبيه: بعض مزوّدي IPTV يرفضون عناوين VPN، فجرّب أكثر من موقع.",
            linkURL: URL(string: "https://apps.apple.com/app/1-1-1-1-faster-internet/id1423538627"),
            linkTitle: "تطبيق 1.1.1.1 في App Store"
        ))
    }

    // Redacted report, always last.
    solutions.append(SolutionItem(
        title: "تقرير التشخيص للمشاركة",
        body: "ملخص آمن للمشاركة مع مزوّدك أو من يساعدك: كلمة المرور ورابط القائمة الكامل مخفيان.",
        copyText: makeRedactedReport(input: input, steps: steps, verdict: verdict, report: report)
    ))

    return solutions
}
