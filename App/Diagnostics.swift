import Darwin
import Foundation
import Network

// MARK: - Small helpers

/// Ensures a checked continuation is resumed exactly once,
/// even when several callbacks race (timeout vs. success vs. failure).
private final class ResumeGate: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if claimed { return false }
        claimed = true
        return true
    }
}

private func stringValue(_ value: Any?) -> String? {
    switch value {
    case let text as String:
        return text.isEmpty ? nil : text
    case let number as NSNumber:
        return number.stringValue
    default:
        return nil
    }
}

private func intValue(_ value: Any?) -> Int? {
    switch value {
    case let number as NSNumber:
        return number.intValue
    case let text as String:
        return Int(text)
    default:
        return nil
    }
}

func formatMbps(_ mbps: Double) -> String {
    if mbps >= 10 {
        return String(format: "%.0f", mbps)
    }
    return String(format: "%.1f", mbps)
}

// MARK: - DNS

enum DNSResolver {
    /// Resolution through the system resolver (the ISP's DNS in practice).
    static func systemResolve(host: String) async -> [String] {
        await Task.detached(priority: .userInitiated) {
            var hints = addrinfo()
            hints.ai_family = AF_UNSPEC
            hints.ai_socktype = SOCK_STREAM
            var result: UnsafeMutablePointer<addrinfo>? = nil
            let status = getaddrinfo(host, nil, &hints, &result)
            guard status == 0, let first = result else { return [String]() }
            defer { freeaddrinfo(first) }

            var ips: [String] = []
            var pointer: UnsafeMutablePointer<addrinfo>? = first
            while let current = pointer {
                if let address = current.pointee.ai_addr {
                    var buffer = [CChar](repeating: 0, count: 1025)
                    let code = getnameinfo(
                        address,
                        current.pointee.ai_addrlen,
                        &buffer,
                        socklen_t(buffer.count),
                        nil,
                        0,
                        NI_NUMERICHOST
                    )
                    if code == 0 {
                        let ip = String(cString: buffer)
                        if !ip.isEmpty && !ips.contains(ip) {
                            ips.append(ip)
                        }
                    }
                }
                pointer = current.pointee.ai_next
            }
            return ips
        }.value
    }

    private struct DoHResponse: Decodable {
        struct Answer: Decodable {
            let type: Int
            let data: String
        }
        let Answer: [Answer]?
    }

    /// Resolution through encrypted DNS-over-HTTPS, bypassing the ISP resolver.
    /// Cloudflare first, Google as fallback. Returns IPs and provider name.
    static func dohResolve(host: String) async -> (ips: [String], provider: String) {
        let providers: [(name: String, base: String)] = [
            ("Cloudflare", "https://cloudflare-dns.com/dns-query"),
            ("Google", "https://dns.google/resolve")
        ]
        for provider in providers {
            var ips: [String] = []
            for recordType in ["A", "AAAA"] {
                guard var components = URLComponents(string: provider.base) else { continue }
                components.queryItems = [
                    URLQueryItem(name: "name", value: host),
                    URLQueryItem(name: "type", value: recordType)
                ]
                guard let url = components.url else { continue }
                var request = URLRequest(url: url, timeoutInterval: 8)
                request.setValue("application/dns-json", forHTTPHeaderField: "Accept")
                do {
                    let (data, response) = try await URLSession.shared.data(for: request)
                    guard let http = response as? HTTPURLResponse, http.statusCode == 200 else { continue }
                    let decoded = try JSONDecoder().decode(DoHResponse.self, from: data)
                    for answer in decoded.Answer ?? [] where answer.type == 1 || answer.type == 28 {
                        if !ips.contains(answer.data) {
                            ips.append(answer.data)
                        }
                    }
                } catch {
                    continue
                }
            }
            if !ips.isEmpty {
                return (ips, provider.name)
            }
        }
        return ([], "")
    }
}

// MARK: - TCP

struct TCPResult {
    var reachable: Bool
    var latencyMs: Int?
    var errorText: String?
}

enum TCPTester {
    static func test(host: String, port: Int, timeoutSeconds: Double = 6) async -> TCPResult {
        guard port >= 1, port <= 65535, let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            return TCPResult(reachable: false, latencyMs: nil, errorText: "منفذ غير صالح")
        }
        let start = Date()
        return await withCheckedContinuation { (continuation: CheckedContinuation<TCPResult, Never>) in
            let gate = ResumeGate()
            let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)

            func finish(_ result: TCPResult) {
                guard gate.claim() else { return }
                connection.stateUpdateHandler = nil
                connection.cancel()
                continuation.resume(returning: result)
            }

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let ms = Int(Date().timeIntervalSince(start) * 1000)
                    finish(TCPResult(reachable: true, latencyMs: ms, errorText: nil))
                case .failed(let error):
                    finish(TCPResult(reachable: false, latencyMs: nil, errorText: error.localizedDescription))
                case .cancelled:
                    finish(TCPResult(reachable: false, latencyMs: nil, errorText: "أُلغي الاتصال"))
                default:
                    break
                }
            }
            connection.start(queue: DispatchQueue.global(qos: .userInitiated))
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + timeoutSeconds) {
                finish(TCPResult(reachable: false, latencyMs: nil, errorText: "انتهت المهلة"))
            }
        }
    }
}

// MARK: - Limited download (speed test + playlist fetch)

struct DownloadResult {
    var bytes: Int = 0
    var data: Data = Data()
    var httpStatus: Int?
    var ttfbMs: Int?
    var mbps: Double?
    var errorText: String?
    var timedOut: Bool = false
}

/// Downloads at most `maxBytes` or for at most `maxSeconds`, whichever
/// comes first, measuring time-to-first-byte and throughput.
/// Optionally collects the body (used for the M3U playlist fetch).
private final class LimitedDownloader: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let maxBytes: Int
    private let maxSeconds: Double
    private let collectData: Bool
    private let gate = ResumeGate()

    private var continuation: CheckedContinuation<DownloadResult, Never>?
    private var session: URLSession?
    private var task: URLSessionDataTask?
    private var startDate = Date()
    private var firstByteDate: Date?
    private var received = 0
    private var collected = Data()
    private var httpStatus: Int?

    init(maxBytes: Int, maxSeconds: Double, collectData: Bool) {
        self.maxBytes = maxBytes
        self.maxSeconds = maxSeconds
        self.collectData = collectData
        super.init()
    }

    func run(url: URL) async -> DownloadResult {
        await withCheckedContinuation { (continuation: CheckedContinuation<DownloadResult, Never>) in
            self.continuation = continuation
            self.startDate = Date()
            let configuration = URLSessionConfiguration.ephemeral
            configuration.timeoutIntervalForRequest = maxSeconds + 5
            configuration.timeoutIntervalForResource = maxSeconds + 10
            configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
            let session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
            self.session = session
            var request = URLRequest(url: url)
            request.setValue("Wasla/1.0", forHTTPHeaderField: "User-Agent")
            let task = session.dataTask(with: request)
            self.task = task
            task.resume()
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + maxSeconds) { [weak self] in
                self?.finish(errorText: nil, timedOut: true)
            }
        }
    }

    private func finish(errorText: String?, timedOut: Bool) {
        guard gate.claim() else { return }
        task?.cancel()
        session?.invalidateAndCancel()
        let now = Date()
        var result = DownloadResult()
        result.bytes = received
        result.data = collected
        result.httpStatus = httpStatus
        result.errorText = errorText
        result.timedOut = timedOut
        if let first = firstByteDate {
            result.ttfbMs = Int(first.timeIntervalSince(startDate) * 1000)
            let activeSeconds = max(now.timeIntervalSince(first), 0.001)
            if received > 0 {
                result.mbps = Double(received) * 8.0 / activeSeconds / 1_000_000.0
            }
        }
        continuation?.resume(returning: result)
        continuation = nil
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        if let http = response as? HTTPURLResponse {
            httpStatus = http.statusCode
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        if firstByteDate == nil {
            firstByteDate = Date()
        }
        received += data.count
        if collectData && collected.count < maxBytes {
            collected.append(data.prefix(maxBytes - collected.count))
        }
        if received >= maxBytes {
            finish(errorText: nil, timedOut: false)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error = error as NSError?, error.code == NSURLErrorCancelled {
            finish(errorText: nil, timedOut: false)
        } else {
            finish(errorText: error?.localizedDescription, timedOut: false)
        }
    }
}

func limitedDownload(url: URL, maxBytes: Int, maxSeconds: Double, collectData: Bool) async -> DownloadResult {
    let downloader = LimitedDownloader(maxBytes: maxBytes, maxSeconds: maxSeconds, collectData: collectData)
    return await downloader.run(url: url)
}

// MARK: - HTTP JSON helper

struct JSONResult {
    var object: Any?
    var httpStatus: Int?
    var latencyMs: Int?
    var errorText: String?
}

func fetchJSON(url: URL, timeoutSeconds: Double = 12) async -> JSONResult {
    let start = Date()
    var request = URLRequest(url: url, timeoutInterval: timeoutSeconds)
    request.setValue("Wasla/1.0", forHTTPHeaderField: "User-Agent")
    do {
        let (data, response) = try await URLSession.shared.data(for: request)
        let ms = Int(Date().timeIntervalSince(start) * 1000)
        let status = (response as? HTTPURLResponse)?.statusCode
        let object = try? JSONSerialization.jsonObject(with: data)
        return JSONResult(object: object, httpStatus: status, latencyMs: ms, errorText: nil)
    } catch {
        return JSONResult(object: nil, httpStatus: nil, latencyMs: nil, errorText: error.localizedDescription)
    }
}

// MARK: - Engine

@MainActor
final class DiagnosticEngine: ObservableObject {
    @Published var steps: [DiagnosticStep] = []
    @Published var isRunning: Bool = false
    @Published var verdict: Verdict?
    @Published var report = DiagnosticReport()
    @Published var lastInput: DiagnosticInput?

    private func beginStep(_ title: String) -> UUID {
        let step = DiagnosticStep(title: title)
        steps.append(step)
        return step.id
    }

    private func finishStep(_ id: UUID, status: StepStatus, detail: String) {
        if let index = steps.firstIndex(where: { $0.id == id }) {
            steps[index].status = status
            steps[index].detail = detail
        }
    }

    func run(input: DiagnosticInput) async {
        guard !isRunning else { return }
        isRunning = true
        steps = []
        verdict = nil
        report = DiagnosticReport()
        lastInput = input
        defer { isRunning = false }

        switch input.mode {
        case .xtream:
            await runXtream(input: input)
        case .m3u:
            await runM3U(input: input)
        }

        if !input.alternativeHosts.isEmpty && input.mode == .xtream {
            await testAlternatives(input: input)
        }

        verdict = makeVerdict(input: input)
    }

    // MARK: Xtream flow

    private func runXtream(input: DiagnosticInput) async {
        guard let parts = HostParts.parse(input.host) else {
            let id = beginStep("التحقق من الهوست")
            finishStep(id, status: .failure, detail: "صيغة الهوست غير مفهومة. مثال صحيح: example.com:8080")
            return
        }

        await dnsAndTCP(parts: parts)
        guard report.tcpReachable else { return }

        // player_api.php
        let apiStep = beginStep("فحص حساب Xtream ‏(player_api)‏")
        guard let apiURL = parts.url(path: "/player_api.php", queryItems: [
            URLQueryItem(name: "username", value: input.username),
            URLQueryItem(name: "password", value: input.password)
        ]) else {
            finishStep(apiStep, status: .failure, detail: "تعذّر بناء رابط الفحص")
            return
        }
        let api = await fetchJSON(url: apiURL)
        guard let dict = api.object as? [String: Any],
              let userInfo = dict["user_info"] as? [String: Any] else {
            report.apiReachable = false
            let detail = api.errorText ?? "رد غير متوقع من السيرفر (HTTP \(api.httpStatus.map(String.init) ?? "؟"))"
            finishStep(apiStep, status: .failure, detail: "المنفذ مفتوح لكن واجهة Xtream لا ترد بشكل صحيح: \(detail)")
            return
        }
        report.apiReachable = true
        let auth = intValue(userInfo["auth"]) ?? 0
        report.authOK = auth == 1
        report.accountStatus = stringValue(userInfo["status"])
        report.maxConnections = stringValue(userInfo["max_connections"])
        if let expRaw = stringValue(userInfo["exp_date"]), let exp = Double(expRaw), exp > 0 {
            let date = Date(timeIntervalSince1970: exp)
            let formatter = DateFormatter()
            formatter.dateStyle = .medium
            formatter.locale = Locale(identifier: "ar")
            report.expiryText = formatter.string(from: date)
        }
        let latency = api.latencyMs.map { " خلال \($0)ms" } ?? ""
        if auth == 1 {
            var detail = "الحساب مقبول\(latency)"
            if let status = report.accountStatus { detail += " — الحالة: \(status)" }
            if let expiry = report.expiryText { detail += " — الانتهاء: \(expiry)" }
            if let maxConn = report.maxConnections { detail += " — الاتصالات المسموحة: \(maxConn)" }
            finishStep(apiStep, status: .success, detail: detail)
        } else {
            finishStep(apiStep, status: .failure, detail: "السيرفر رد\(latency) لكنه رفض بيانات الدخول (auth=0). تأكد من اسم المستخدم وكلمة المرور وأن الاشتراك لم ينتهِ.")
            return
        }

        // Find one live stream and measure real throughput.
        let streamStep = beginStep("قياس سرعة بث فعلي")
        guard let streamURL = await firstLiveStreamURL(parts: parts, input: input) else {
            finishStep(streamStep, status: .warning, detail: "تعذّر العثور على قناة مباشرة للقياس (قد لا توجد فئات بث مباشر في الاشتراك).")
            return
        }
        report.firstStreamURL = streamURL.absoluteString
        await measureStream(url: streamURL, stepID: streamStep)
    }

    private func firstLiveStreamURL(parts: HostParts, input: DiagnosticInput) async -> URL? {
        let baseQuery = [
            URLQueryItem(name: "username", value: input.username),
            URLQueryItem(name: "password", value: input.password)
        ]
        guard let categoriesURL = parts.url(
            path: "/player_api.php",
            queryItems: baseQuery + [URLQueryItem(name: "action", value: "get_live_categories")]
        ) else { return nil }
        let categoriesResult = await fetchJSON(url: categoriesURL)
        guard let categories = categoriesResult.object as? [[String: Any]],
              let firstCategory = categories.first,
              let categoryID = stringValue(firstCategory["category_id"]) else {
            return nil
        }
        guard let streamsURL = parts.url(
            path: "/player_api.php",
            queryItems: baseQuery + [
                URLQueryItem(name: "action", value: "get_live_streams"),
                URLQueryItem(name: "category_id", value: categoryID)
            ]
        ) else { return nil }
        let streamsResult = await fetchJSON(url: streamsURL)
        guard let streams = streamsResult.object as? [[String: Any]],
              let firstStream = streams.first,
              let streamID = stringValue(firstStream["stream_id"]) else {
            return nil
        }
        // Built as a string so already-encoded credentials are not encoded twice.
        let urlString = "\(parts.baseURLString)/live/\(encodePathSegment(input.username))/\(encodePathSegment(input.password))/\(streamID).ts"
        return URL(string: urlString)
    }

    // MARK: M3U flow

    private func runM3U(input: DiagnosticInput) async {
        let trimmed = input.m3uURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), let host = url.host else {
            let id = beginStep("التحقق من رابط M3U")
            finishStep(id, status: .failure, detail: "الرابط غير صالح. الصقه كاملاً كما وصلك من المزوّد.")
            return
        }
        let scheme = (url.scheme ?? "http").lowercased()
        let port = url.port ?? (scheme == "https" ? 443 : 80)
        let parts = HostParts(scheme: scheme, host: host, port: port)

        await dnsAndTCP(parts: parts)
        guard report.tcpReachable else { return }

        let fetchStep = beginStep("جلب قائمة M3U")
        let download = await limitedDownload(
            url: url,
            maxBytes: 8 * 1024 * 1024,
            maxSeconds: 20,
            collectData: true
        )
        let text = String(data: download.data, encoding: .utf8)
            ?? String(data: download.data, encoding: .isoLatin1)
            ?? ""
        let channelCount = text.components(separatedBy: "#EXTINF").count - 1
        report.channelCount = max(channelCount, 0)
        let firstStream = text
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .first(where: { $0.hasPrefix("http://") || $0.hasPrefix("https://") })
        report.firstStreamURL = firstStream
        report.apiReachable = download.bytes > 0 && channelCount > 0
        report.authOK = report.apiReachable

        if channelCount > 0 {
            finishStep(fetchStep, status: .success,
                       detail: "تم جلب القائمة: \(channelCount) قناة/عنصر (HTTP \(download.httpStatus.map(String.init) ?? "؟")).")
        } else {
            let detail = download.errorText ?? "الرد لا يحتوي قنوات (HTTP \(download.httpStatus.map(String.init) ?? "؟")). قد يكون الرابط منتهياً أو البيانات خاطئة."
            finishStep(fetchStep, status: .failure, detail: detail)
            return
        }

        let streamStep = beginStep("قياس سرعة بث فعلي")
        guard let firstStream = firstStream, let streamURL = URL(string: firstStream) else {
            finishStep(streamStep, status: .warning, detail: "لم أجد رابط بث داخل القائمة للقياس.")
            return
        }
        await measureStream(url: streamURL, stepID: streamStep)
    }

    // MARK: Shared steps

    private func dnsAndTCP(parts: HostParts) async {
        let dnsStep = beginStep("فحص DNS: النظام مقابل DNS مشفّر")
        async let systemIPs = DNSResolver.systemResolve(host: parts.host)
        async let doh = DNSResolver.dohResolve(host: parts.host)
        report.systemIPs = await systemIPs
        let dohResult = await doh
        report.dohIPs = dohResult.ips
        report.dohProvider = dohResult.provider

        if !report.systemIPs.isEmpty && !report.dohIPs.isEmpty {
            finishStep(dnsStep, status: .success,
                       detail: "النظام: \(report.systemIPs.joined(separator: "، ")) — المشفّر (\(report.dohProvider)): \(report.dohIPs.joined(separator: "، "))")
        } else if report.systemIPs.isEmpty && !report.dohIPs.isEmpty {
            finishStep(dnsStep, status: .failure,
                       detail: "DNS النظام لم يحلّ الهوست إطلاقاً، بينما DNS المشفّر (\(report.dohProvider)) أعطى: \(report.dohIPs.joined(separator: "، ")). هذه علامة قوية على حجب DNS من مزوّد الإنترنت.")
        } else if !report.systemIPs.isEmpty && report.dohIPs.isEmpty {
            finishStep(dnsStep, status: .warning,
                       detail: "النظام حلّ الهوست: \(report.systemIPs.joined(separator: "، "))، لكن DNS المشفّر لم يرد. قد يكون اتصالك الحالي مقيّداً جزئياً.")
        } else {
            finishStep(dnsStep, status: .failure,
                       detail: "لا النظام ولا DNS المشفّر استطاع حلّ الهوست. إما أن الدومين متوقف/خاطئ، أو الحجب شامل.")
        }

        let tcpStep = beginStep("اختبار الاتصال بالسيرفر ‏(\(parts.displayName))‏")
        let tcp = await TCPTester.test(host: parts.host, port: parts.port)
        report.tcpReachable = tcp.reachable
        report.tcpLatencyMs = tcp.latencyMs
        if tcp.reachable {
            finishStep(tcpStep, status: .success,
                       detail: "الاتصال نجح خلال \(tcp.latencyMs ?? 0)ms.")
        } else {
            finishStep(tcpStep, status: .failure,
                       detail: "تعذّر فتح اتصال TCP: \(tcp.errorText ?? "خطأ غير معروف").")
        }
    }

    private func measureStream(url: URL, stepID: UUID) async {
        report.streamAttempted = true
        let result = await limitedDownload(
            url: url,
            maxBytes: 6 * 1024 * 1024,
            maxSeconds: 8,
            collectData: false
        )
        report.streamBytes = result.bytes
        report.streamMbps = result.mbps
        report.streamTTFBms = result.ttfbMs
        report.streamHTTPStatus = result.httpStatus

        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(result.bytes), countStyle: .file)
        if result.bytes >= 200_000, let mbps = result.mbps {
            let status: StepStatus = mbps >= 6 ? .success : (mbps >= 2.5 ? .warning : .failure)
            finishStep(stepID, status: status,
                       detail: "تم تنزيل \(sizeText) من البث بسرعة \(formatMbps(mbps)) Mbps — أول بايت بعد \(result.ttfbMs ?? 0)ms (HTTP \(result.httpStatus.map(String.init) ?? "؟")). استخدم الفحص اتصالاً واحداً من اشتراكك مؤقتاً ثم أغلقه.")
        } else if result.bytes > 0 {
            finishStep(stepID, status: .failure,
                       detail: "وصل \(sizeText) فقط من البث ثم توقف (HTTP \(result.httpStatus.map(String.init) ?? "؟"))\(result.errorText.map { " — \($0)" } ?? "").")
        } else {
            finishStep(stepID, status: .failure,
                       detail: "لم يصل أي بايت من البث (HTTP \(result.httpStatus.map(String.init) ?? "؟"))\(result.errorText.map { " — \($0)" } ?? "").")
        }
    }

    private func testAlternatives(input: DiagnosticInput) async {
        let step = beginStep("اختبار الهوستات البديلة")
        var results: [AlternativeResult] = []
        for raw in input.alternativeHosts {
            guard let parts = HostParts.parse(raw) else {
                results.append(AlternativeResult(
                    hostInput: raw, baseURLString: raw, tcpReachable: false,
                    apiOK: nil, latencyMs: nil, note: "صيغة غير مفهومة"
                ))
                continue
            }
            let tcp = await TCPTester.test(host: parts.host, port: parts.port, timeoutSeconds: 5)
            var apiOK: Bool? = nil
            var note = tcp.reachable ? "المنفذ يرد" : "لا يرد: \(tcp.errorText ?? "")"
            if tcp.reachable,
               let apiURL = parts.url(path: "/player_api.php", queryItems: [
                   URLQueryItem(name: "username", value: input.username),
                   URLQueryItem(name: "password", value: input.password)
               ]) {
                let api = await fetchJSON(url: apiURL, timeoutSeconds: 8)
                if let dict = api.object as? [String: Any],
                   let userInfo = dict["user_info"] as? [String: Any] {
                    apiOK = (intValue(userInfo["auth"]) ?? 0) == 1
                    note = apiOK == true ? "يعمل والحساب مقبول" : "يرد لكن الحساب مرفوض"
                } else {
                    apiOK = false
                    note = "المنفذ يرد لكن واجهة Xtream لا ترد"
                }
            }
            results.append(AlternativeResult(
                hostInput: raw,
                baseURLString: parts.baseURLString,
                tcpReachable: tcp.reachable,
                apiOK: apiOK,
                latencyMs: tcp.latencyMs,
                note: note
            ))
        }
        results.sort {
            let leftScore = ($0.apiOK == true ? 2 : 0) + ($0.tcpReachable ? 1 : 0)
            let rightScore = ($1.apiOK == true ? 2 : 0) + ($1.tcpReachable ? 1 : 0)
            if leftScore != rightScore { return leftScore > rightScore }
            return ($0.latencyMs ?? Int.max) < ($1.latencyMs ?? Int.max)
        }
        report.alternatives = results
        let working = results.filter { $0.apiOK == true }
        if let best = working.first {
            finishStep(step, status: .success,
                       detail: "أفضل بديل يعمل: \(best.baseURLString) (\(best.latencyMs.map { "\($0)ms" } ?? "بدون قياس")). جرّبه في مشغّلك بدل الهوست الحالي.")
        } else if results.contains(where: { $0.tcpReachable }) {
            finishStep(step, status: .warning,
                       detail: "بعض البدائل ترد على المنفذ لكن الحساب لم يُقبل عليها. التفاصيل في قسم الحلول.")
        } else {
            finishStep(step, status: .failure,
                       detail: "لا واحد من الهوستات البديلة يرد من شبكتك الحالية.")
        }
    }

    // MARK: Verdict

    private func makeVerdict(input: DiagnosticInput) -> Verdict {
        let dnsBlocked = report.systemIPs.isEmpty && !report.dohIPs.isEmpty

        if dnsBlocked && !report.tcpReachable {
            return Verdict(
                kind: .dnsBlocked,
                title: "حجب DNS من مزوّد الإنترنت",
                explanation: "الهوست موجود فعلياً (DNS المشفّر وجده)، لكن DNS شبكتك يمنع الوصول إليه بالاسم. الحل الأسرع: ثبّت ملف تعريف DNS المشفّر من قسم الحلول، أو جرّب نسخة الهوست بالـIP المباشر، أو هوستاً بديلاً يعمل."
            )
        }

        if !report.tcpReachable {
            if report.systemIPs.isEmpty && report.dohIPs.isEmpty {
                return Verdict(
                    kind: .ipBlockedOrServerDown,
                    title: "الهوست لا يُحلّ ولا يرد",
                    explanation: "حتى DNS المشفّر لم يجد الهوست، فالأرجح أن الدومين متوقف أو مكتوب خطأ، وليس حجباً من شبكتك وحدها. تأكد من الهوست من مزوّد اشتراكك، واطلب منه هوستاً بديلاً حديثاً."
                )
            }
            return Verdict(
                kind: .ipBlockedOrServerDown,
                title: "حجب IP/منفذ أو السيرفر متوقف",
                explanation: "الاسم يُحلّ إلى IP لكن الاتصال بالسيرفر نفسه لا يكتمل. هذا يعني حجباً على مستوى الـIP أو المنفذ من شبكتك، أو أن سيرفر المزوّد متوقف. جرّب من شبكة أخرى للتأكد: إن عمل هناك فالحجب من شبكتك، وحلّه نفق VPN/WARP أو هوست بديل يعمل."
            )
        }

        if input.mode == .xtream && !report.apiReachable {
            return Verdict(
                kind: .ipBlockedOrServerDown,
                title: "المنفذ مفتوح لكن خدمة Xtream لا ترد",
                explanation: "الاتصال بالسيرفر ينجح، لكن واجهة Xtream لا تعطي رداً صحيحاً. قد يكون الحجب/الخنق على مستوى HTTP، أو لوحة المزوّد متعطلة. جرّب هوستاً بديلاً، وإن تكرر على كل الهوستات فجرّب نفق WARP/VPN."
            )
        }

        if report.authOK == false {
            if input.mode == .m3u {
                return Verdict(
                    kind: .badCredentials,
                    title: "القائمة لا تحتوي قنوات",
                    explanation: "الرابط ردّ لكن بدون قنوات صالحة. الأرجح أن الرابط منتهٍ أو بياناته تغيّرت عند المزوّد. اطلب رابطاً جديداً وتأكد أن الاشتراك سارٍ."
                )
            }
            return Verdict(
                kind: .badCredentials,
                title: "بيانات الدخول مرفوضة",
                explanation: "السيرفر يرد لكنه رفض الحساب: اسم مستخدم أو كلمة مرور خاطئة، أو اشتراك منتهٍ/موقوف. هذه ليست مشكلة حجب؛ راجع بياناتك مع المزوّد."
            )
        }

        if let status = report.accountStatus,
           ["Expired", "Banned", "Disabled"].contains(status) {
            return Verdict(
                kind: .badCredentials,
                title: "حالة الحساب: \(status)",
                explanation: "الحساب موجود لكن حالته عند المزوّد تمنع التشغيل. تواصل مع المزوّد لتجديد الاشتراك أو رفع الإيقاف."
            )
        }

        if report.streamAttempted && report.streamBytes < 200_000 {
            return Verdict(
                kind: .streamBlocked,
                title: "الحساب يعمل لكن البث نفسه لا يصل",
                explanation: "واجهة الحساب ترد والقائمة تعمل، لكن بيانات البث لا تصل أو تتوقف فوراً. هذا نمط حجب/خنق يستهدف البث، أو أن اتصالات اشتراكك مستخدمة بالكامل في مكان آخر. أغلق أي تشغيل آخر، جرّب رابط HLS بدل TS من الحلول، وإن استمر فالحل نفق WARP/VPN."
            )
        }

        if let mbps = report.streamMbps, report.streamAttempted {
            if mbps < 2.5 {
                return Verdict(
                    kind: .throttled,
                    title: "خنق أو بطء شديد في سرعة البث",
                    explanation: "سرعة البث المقاسة \(formatMbps(mbps)) Mbps فقط، وهي أقل من حاجة قناة HD ‏(نحو 5–8 Mbps)‏. إن كانت سرعتك العامة جيدة فهذا خنق يستهدف البث أو سيرفر مزوّد مزدحم. جرّب وقتاً آخر وهوستاً بديلاً، والحل الأقوى نفق WARP/VPN أو جودة أقل."
                )
            }
            if mbps < 6 {
                return Verdict(
                    kind: .slow,
                    title: "السرعة حدّية وقد تقطّع",
                    explanation: "سرعة البث المقاسة \(formatMbps(mbps)) Mbps: تكفي SD وبعض HD لكنها ستقطّع وقت الذروة والمباريات. جرّب هوستاً بديلاً أسرع، أو رابط HLS، أو نفق WARP/VPN وقارن."
                )
            }
            return Verdict(
                kind: .ok,
                title: "لا مشكلة ظاهرة الآن",
                explanation: "الهوست يُحلّ، الحساب مقبول، والبث وصل بسرعة \(formatMbps(mbps)) Mbps. إن كانت المشكلة تظهر وقت المباريات فقط فأعد الفحص في ذلك الوقت بالذات، فالخنق غالباً موسمي."
            )
        }

        return Verdict(
            kind: .unknown,
            title: "اكتمل الفحص دون قياس بث",
            explanation: "لم نتمكن من قياس بث فعلي هذه المرة، لكن خطوات الفحص أعلاه توضح ما نجح وما فشل. أعد المحاولة، أو جرّب الحلول الجاهزة في الأسفل."
        )
    }
}
