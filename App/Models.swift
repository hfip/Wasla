import Foundation

// MARK: - Input

enum InputMode: String, CaseIterable, Identifiable {
    case xtream
    case m3u

    var id: String { rawValue }

    var title: String {
        switch self {
        case .xtream: return "Xtream"
        case .m3u: return "رابط M3U"
        }
    }
}

struct DiagnosticInput {
    var mode: InputMode
    var host: String
    var username: String
    var password: String
    var m3uURL: String
    var alternativeHosts: [String]
}

/// Parsed pieces of a user-entered host such as `example.com:8080`,
/// `http://example.com:8080/` or `https://example.com`.
struct HostParts {
    var scheme: String
    var host: String
    var port: Int

    var baseURLString: String {
        let isDefaultPort = (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
        if isDefaultPort {
            return "\(scheme)://\(host)"
        }
        return "\(scheme)://\(host):\(port)"
    }

    var displayName: String {
        "\(host):\(port)"
    }

    static func parse(_ raw: String) -> HostParts? {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return nil }
        if !text.contains("://") {
            text = "http://" + text
        }
        guard let components = URLComponents(string: text),
              let host = components.host, !host.isEmpty else {
            return nil
        }
        let scheme = (components.scheme ?? "http").lowercased()
        let port = components.port ?? (scheme == "https" ? 443 : 80)
        guard (1...65535).contains(port) else { return nil }
        return HostParts(scheme: scheme, host: host, port: port)
    }

    /// Builds a URL on this host with the given path and query items.
    func url(path: String, queryItems: [URLQueryItem] = []) -> URL? {
        var components = URLComponents()
        components.scheme = scheme
        components.host = host
        let isDefaultPort = (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
        components.port = isDefaultPort ? nil : port
        components.path = path.hasPrefix("/") ? path : "/" + path
        if !queryItems.isEmpty {
            components.queryItems = queryItems
        }
        return components.url
    }
}

func encodePathSegment(_ value: String) -> String {
    var allowed = CharacterSet.alphanumerics
    allowed.insert(charactersIn: "-._~")
    return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
}

// MARK: - Diagnostic steps

enum StepStatus {
    case running
    case success
    case warning
    case failure
    case info

    var symbolName: String {
        switch self {
        case .running: return "hourglass"
        case .success: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .failure: return "xmark.octagon.fill"
        case .info: return "info.circle.fill"
        }
    }
}

struct DiagnosticStep: Identifiable {
    let id: UUID
    var title: String
    var detail: String
    var status: StepStatus

    init(title: String, detail: String = "", status: StepStatus = .running) {
        self.id = UUID()
        self.title = title
        self.detail = detail
        self.status = status
    }
}

// MARK: - Verdict

enum VerdictKind {
    case dnsBlocked
    case ipBlockedOrServerDown
    case badCredentials
    case streamBlocked
    case throttled
    case slow
    case ok
    case unknown
}

struct Verdict {
    var kind: VerdictKind
    var title: String
    var explanation: String

    var symbolName: String {
        switch kind {
        case .ok: return "checkmark.seal.fill"
        case .slow: return "tortoise.fill"
        case .throttled: return "speedometer"
        case .dnsBlocked: return "wifi.slash"
        case .ipBlockedOrServerDown: return "server.rack"
        case .badCredentials: return "person.crop.circle.badge.xmark"
        case .streamBlocked: return "hand.raised.fill"
        case .unknown: return "questionmark.circle.fill"
        }
    }
}

// MARK: - Report

struct AlternativeResult: Identifiable {
    var id: String { hostInput }
    var hostInput: String
    var baseURLString: String
    var tcpReachable: Bool
    var apiOK: Bool?
    var latencyMs: Int?
    var note: String
}

struct DiagnosticReport {
    var systemIPs: [String] = []
    var dohIPs: [String] = []
    var dohProvider: String = ""
    var tcpReachable: Bool = false
    var tcpLatencyMs: Int?
    var apiReachable: Bool = false
    var authOK: Bool?
    var accountStatus: String?
    var expiryText: String?
    var maxConnections: String?
    var channelCount: Int?
    var firstStreamURL: String?
    var streamAttempted: Bool = false
    var streamBytes: Int = 0
    var streamMbps: Double?
    var streamTTFBms: Int?
    var streamHTTPStatus: Int?
    var alternatives: [AlternativeResult] = []

    var bestAlternative: AlternativeResult? {
        alternatives.first(where: { $0.apiOK == true })
            ?? alternatives.first(where: { $0.tcpReachable })
    }
}

// MARK: - Solutions

struct SolutionItem: Identifiable {
    let id = UUID()
    var title: String
    var body: String
    /// Text the user can copy / share / turn into a QR code.
    var copyText: String?
    /// External link (for example the 1.1.1.1 app page).
    var linkURL: URL?
    var linkTitle: String?
    /// A generated file to share (for example a .mobileconfig profile).
    var fileURL: URL?
}
