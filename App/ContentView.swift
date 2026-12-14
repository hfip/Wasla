import SwiftUI
import UIKit

private struct QRItem: Identifiable {
    let id = UUID()
    let title: String
    let text: String
}

struct ContentView: View {
    @AppStorage("wasla.mode") private var modeRaw: String = InputMode.xtream.rawValue
    @AppStorage("wasla.host") private var host: String = ""
    @AppStorage("wasla.username") private var username: String = ""
    @AppStorage("wasla.m3uURL") private var m3uURL: String = ""
    @AppStorage("wasla.alternatives") private var alternativesText: String = ""

    @State private var password: String = ""
    @State private var solutions: [SolutionItem] = []
    @State private var qrItem: QRItem?
    @State private var copiedID: UUID?

    @StateObject private var engine = DiagnosticEngine()

    private var mode: InputMode {
        InputMode(rawValue: modeRaw) ?? .xtream
    }

    private var canRun: Bool {
        guard !engine.isRunning else { return false }
        switch mode {
        case .xtream:
            return HostParts.parse(host) != nil
                && !username.trimmingCharacters(in: .whitespaces).isEmpty
                && !password.isEmpty
        case .m3u:
            let trimmed = m3uURL.trimmingCharacters(in: .whitespacesAndNewlines)
            return URL(string: trimmed)?.host != nil
        }
    }

    var body: some View {
        ZStack {
            LinearGradient(
                colors: [
                    Color(red: 0.05, green: 0.07, blue: 0.16),
                    Color(red: 0.10, green: 0.05, blue: 0.22),
                    Color(red: 0.03, green: 0.03, blue: 0.08)
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            .ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    header
                    inputCard
                    privacyNote
                    runButton
                    if !engine.steps.isEmpty {
                        stepsCard
                    }
                    if let verdict = engine.verdict {
                        verdictCard(verdict)
                    }
                    if !solutions.isEmpty {
                        solutionsSection
                    }
                    footerNote
                }
                .padding(20)
            }
        }
        .sheet(item: $qrItem) { item in
            QRSheetView(title: item.title, text: item.text)
        }
        .onAppear {
            if password.isEmpty, let saved = KeychainStore.load(account: username) {
                password = saved
            }
        }
        .onChange(of: username) { newValue in
            if let saved = KeychainStore.load(account: newValue) {
                password = saved
            }
        }
        .onChange(of: password) { newValue in
            if !username.isEmpty {
                KeychainStore.save(password: newValue, account: username)
            }
        }
    }

    // MARK: - Header

    private var header: some View {
        HStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(LinearGradient(
                        colors: [Color.blue, Color.purple],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ))
                    .frame(width: 58, height: 58)
                Image(systemName: "antenna.radiowaves.left.and.right")
                    .font(.system(size: 26, weight: .semibold))
                    .foregroundColor(.white)
            }
            VStack(alignment: .leading, spacing: 4) {
                Text("وصلة")
                    .font(.system(size: 32, weight: .bold))
                    .foregroundColor(.white)
                Text("تشخيص وحل حجب وخنق IPTV — بدون تشغيل فيديو")
                    .font(.subheadline)
                    .foregroundColor(.white.opacity(0.7))
            }
            Spacer()
        }
        .padding(.top, 8)
    }

    // MARK: - Input

    private var inputCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            Picker("طريقة الإدخال", selection: $modeRaw) {
                ForEach(InputMode.allCases) { item in
                    Text(item.title).tag(item.rawValue)
                }
            }
            .pickerStyle(.segmented)

            if mode == .xtream {
                fieldLabel("الهوست")
                textField("مثال: example.com:8080", text: $host)
                fieldLabel("اسم المستخدم")
                textField("اسم المستخدم", text: $username)
                fieldLabel("كلمة المرور")
                SecureField("كلمة المرور", text: $password)
                    .textFieldStyle(.plain)
                    .padding(12)
                    .background(Color.white.opacity(0.08))
                    .cornerRadius(12)
                    .foregroundColor(.white)
                    .environment(\.layoutDirection, .leftToRight)
                fieldLabel("هوستات بديلة (اختياري — سطر لكل هوست)")
                TextEditor(text: $alternativesText)
                    .frame(minHeight: 64)
                    .padding(6)
                    .background(Color.white.opacity(0.08))
                    .cornerRadius(12)
                    .foregroundColor(.white)
                    .scrollContentBackground(.hidden)
                    .environment(\.layoutDirection, .leftToRight)
                    .autocapitalization(.none)
                    .autocorrectionDisabled(true)
            } else {
                fieldLabel("رابط M3U الكامل")
                textField("http://example.com/get.php?...", text: $m3uURL)
                Text("الصق الرابط كما وصلك من المزوّد، وسيستخرج وصلة الهوست والقنوات منه للفحص.")
                    .font(.footnote)
                    .foregroundColor(.white.opacity(0.6))
            }
        }
        .cardStyle()
    }

    private func fieldLabel(_ text: String) -> some View {
        Text(text)
            .font(.subheadline.weight(.semibold))
            .foregroundColor(.white.opacity(0.85))
    }

    private func textField(_ placeholder: String, text: Binding<String>) -> some View {
        TextField(placeholder, text: text)
            .textFieldStyle(.plain)
            .keyboardType(.URL)
            .autocapitalization(.none)
            .autocorrectionDisabled(true)
            .padding(12)
            .background(Color.white.opacity(0.08))
            .cornerRadius(12)
            .foregroundColor(.white)
            .environment(\.layoutDirection, .leftToRight)
    }

    private var privacyNote: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "lock.shield.fill")
                .foregroundColor(.green)
            Text("بياناتك تبقى على جهازك فقط: كلمة المرور في Keychain، ولا يُرسل شيء لأي سيرفر تابع لنا. الفحص يتصل بسيرفر اشتراكك مباشرة، ويستخدم اتصالاً واحداً من اشتراكك مؤقتاً لقياس سرعة البث ثم يغلقه — فلا تشغّل قناة في نفس اللحظة إن كان اشتراكك باتصال واحد.")
                .font(.footnote)
                .foregroundColor(.white.opacity(0.75))
        }
        .cardStyle()
    }

    private var runButton: some View {
        Button {
            runDiagnostics()
        } label: {
            HStack(spacing: 10) {
                if engine.isRunning {
                    ProgressView()
                        .tint(.white)
                    Text("جارٍ الفحص…")
                } else {
                    Image(systemName: "stethoscope")
                    Text("افحص وأصلح")
                }
            }
            .font(.headline)
            .foregroundColor(.white)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 16)
            .background(
                LinearGradient(colors: [Color.blue, Color.purple],
                               startPoint: .leading, endPoint: .trailing)
            )
            .cornerRadius(16)
            .opacity(canRun || engine.isRunning ? 1 : 0.45)
        }
        .disabled(!canRun)
    }

    private func runDiagnostics() {
        solutions = []
        copiedID = nil
        if mode == .xtream {
            KeychainStore.save(password: password, account: username)
        }
        let alternatives = alternativesText
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let input = DiagnosticInput(
            mode: mode,
            host: host.trimmingCharacters(in: .whitespacesAndNewlines),
            username: username.trimmingCharacters(in: .whitespaces),
            password: password,
            m3uURL: m3uURL.trimmingCharacters(in: .whitespacesAndNewlines),
            alternativeHosts: mode == .xtream ? alternatives : []
        )
        Task {
            await engine.run(input: input)
            solutions = buildSolutions(
                input: input,
                steps: engine.steps,
                verdict: engine.verdict,
                report: engine.report
            )
        }
    }

    // MARK: - Steps

    private var stepsCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("خطوات الفحص")
                .font(.headline)
                .foregroundColor(.white)
            ForEach(engine.steps) { step in
                HStack(alignment: .top, spacing: 10) {
                    if step.status == .running {
                        ProgressView()
                            .tint(.white)
                            .frame(width: 22, height: 22)
                    } else {
                        Image(systemName: step.status.symbolName)
                            .foregroundColor(color(for: step.status))
                            .frame(width: 22, height: 22)
                    }
                    VStack(alignment: .leading, spacing: 3) {
                        Text(step.title)
                            .font(.subheadline.weight(.semibold))
                            .foregroundColor(.white)
                        if !step.detail.isEmpty {
                            Text(step.detail)
                                .font(.footnote)
                                .foregroundColor(.white.opacity(0.7))
                        }
                    }
                    Spacer()
                }
            }
        }
        .cardStyle()
    }

    private func color(for status: StepStatus) -> Color {
        switch status {
        case .running: return .white
        case .success: return .green
        case .warning: return .orange
        case .failure: return .red
        case .info: return .blue
        }
    }

    // MARK: - Verdict

    private func verdictCard(_ verdict: Verdict) -> some View {
        let tint: Color = verdict.kind == .ok ? .green
            : (verdict.kind == .slow || verdict.kind == .unknown) ? .orange : .red
        return HStack(alignment: .top, spacing: 12) {
            Image(systemName: verdict.symbolName)
                .font(.system(size: 30))
                .foregroundColor(tint)
            VStack(alignment: .leading, spacing: 6) {
                Text(verdict.title)
                    .font(.title3.weight(.bold))
                    .foregroundColor(.white)
                Text(verdict.explanation)
                    .font(.subheadline)
                    .foregroundColor(.white.opacity(0.8))
            }
            Spacer()
        }
        .padding(18)
        .background(tint.opacity(0.14))
        .cornerRadius(20)
        .overlay(
            RoundedRectangle(cornerRadius: 20)
                .stroke(tint.opacity(0.45), lineWidth: 1)
        )
    }

    // MARK: - Solutions

    private var solutionsSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("الحلول الجاهزة")
                .font(.headline)
                .foregroundColor(.white)
            ForEach(solutions) { solution in
                solutionCard(solution)
            }
        }
    }

    private func solutionCard(_ solution: SolutionItem) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(solution.title)
                .font(.subheadline.weight(.bold))
                .foregroundColor(.white)
            Text(solution.body)
                .font(.footnote)
                .foregroundColor(.white.opacity(0.75))

            if let copyText = solution.copyText {
                Text(copyText)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundColor(.white.opacity(0.85))
                    .lineLimit(3)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.black.opacity(0.35))
                    .cornerRadius(10)
                    .environment(\.layoutDirection, .leftToRight)
            }

            HStack(spacing: 10) {
                if let copyText = solution.copyText {
                    Button {
                        UIPasteboard.general.string = copyText
                        copiedID = solution.id
                    } label: {
                        Label(copiedID == solution.id ? "تم النسخ" : "نسخ",
                              systemImage: copiedID == solution.id ? "checkmark" : "doc.on.doc")
                    }
                    ShareLink(item: copyText) {
                        Label("مشاركة", systemImage: "square.and.arrow.up")
                    }
                    Button {
                        qrItem = QRItem(title: solution.title, text: copyText)
                    } label: {
                        Label("QR", systemImage: "qrcode")
                    }
                }
                if let fileURL = solution.fileURL {
                    ShareLink(item: fileURL) {
                        Label("مشاركة الملف", systemImage: "doc.badge.gearshape")
                    }
                }
                if let linkURL = solution.linkURL {
                    Link(destination: linkURL) {
                        Label(solution.linkTitle ?? "فتح الرابط", systemImage: "arrow.up.left.square")
                    }
                }
                Spacer()
            }
            .font(.footnote.weight(.semibold))
            .buttonStyle(.bordered)
            .tint(.white)
        }
        .cardStyle()
    }

    private var footerNote: some View {
        Text("حدود صريحة: وصلة يشخّص ويجهّز الحل، لكنه لا يشغّل القنوات ولا يمرّر البث عبره. عند حجب الـIP أو الخنق الشديد يبقى النفق (WARP/VPN) أو هوست بديل هو الحل الفعلي، ودور وصلة أن يثبت لك أي حالة أنت فيها بدل التخمين.")
            .font(.footnote)
            .foregroundColor(.white.opacity(0.5))
            .padding(.bottom, 12)
    }
}

// MARK: - QR sheet

private struct QRSheetView: View {
    let title: String
    let text: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 18) {
            Text(title)
                .font(.headline)
                .multilineTextAlignment(.center)
            if let image = makeQRCodeImage(text: text) {
                Image(uiImage: image)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 260, height: 260)
                    .padding(16)
                    .background(Color.white)
                    .cornerRadius(16)
            } else {
                Text("تعذّر توليد رمز QR لهذا النص (قد يكون طويلاً جداً). استخدم النسخ بدلاً منه.")
                    .font(.subheadline)
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
            }
            Text(text)
                .font(.system(.caption, design: .monospaced))
                .lineLimit(4)
                .environment(\.layoutDirection, .leftToRight)
            Button("إغلاق") {
                dismiss()
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(24)
        .presentationDetents([.medium, .large])
    }
}

// MARK: - Card style

private extension View {
    func cardStyle() -> some View {
        self
            .padding(18)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.white.opacity(0.06))
            .cornerRadius(20)
            .overlay(
                RoundedRectangle(cornerRadius: 20)
                    .stroke(Color.white.opacity(0.09), lineWidth: 1)
            )
    }
}
