import Foundation
import CryptoKit

// MARK: - 数据模型

struct LimitWindow {
    let usedPercent: Double   // API 返回的已用百分比
    let nextReset: Date
}

struct ToolQuota {
    let total: Int
    let used: Int
    var remaining: Int { max(0, total - used) }
}

struct QuotaSnapshot {
    var fiveHour: LimitWindow?
    var weekly: LimitWindow?
    var tool: ToolQuota?
    var resets5h: Int?
    var resetsWeek: Int?
    var localTokens5h: Int64?
    var localTokensWeek: Int64?
    var updatedAt = Date()
    var quotaOK = false       // quota/limit 是否成功
    var resetOK = false       // reset/status 是否成功
    var localOK = false
    var quotaDiag: String?    // 失败时的具体环节（凭证采集/解密/鉴权候选/接口结构）
    var resetDiag: String?

    /// 菜单栏数字：两个窗口中更紧张的剩余百分比
    var tightestRemaining: Int? {
        var worst: Double?
        if let f = fiveHour { worst = f.usedPercent }
        if let w = weekly { worst = max(worst ?? -1, w.usedPercent) }
        guard let worst else { return nil }
        return max(0, Int((100 - worst).rounded()))
    }
}

// MARK: - 自适应凭证层
//
// 设计目标：ZCode 客户端更新（改键名 / 换加密格式版本 / 把 token 挪进别的 JSON）时无需改代码。
// 历史教训：2026-10-19 键名随计划类型变、2026-11-11 加密 v1→v2（密钥进钥匙串+keyId 段）、
// 2026-11-28 独立 oauth 键挪进 linked_bigmodel 聚合 JSON——三次全是凭证层坏，额度接口本身未动。
//
// 三层自适应：
//   ① 通用解密：凡 "enc:…" 值，取最后一个冒号后的 "iv.tag.ct" 尾段（无冒号则整段），
//      用全部候选密钥逐个试 AES-GCM，tag 校验通过即解出——不检查格式版本/段数/keyId。
//      未知加密算法或全新密钥来源是本方案的边界（外部工具无从得知，README 已说明）。
//   ② 深度采集：解密结果若是 JSON 则递归收集全部字符串值；按形态分类——
//      JWT = eyJ 开头三段式；api-key = 键名含 api-key 的非 JWT；其余 oauth/token 类字符串留作候选。
//      采集时保留键名路径，候选按路径偏好排序（individual/coding-plan/bigmodel 优先）。
//   ③ 探测协商：候选拿真实接口逐个顺序试打（裸值/Bearer 两种形态），200+结构合法即胜出并缓存；
//      后续刷新直接用缓存，遇 401/403 作废缓存重新协商。

enum Credentials {
    /// 测试钩子：仿真测试时可指向改写过的凭证文件副本；App 运行时恒为 nil
    static var storePathOverride: String?
    static var storePath: String {
        storePathOverride ?? NSString(string: "~/.zcode/v2/credentials.json").expandingTildeInPath
    }

    struct Harvest {
        var jwtTagged: [(path: String, value: String)] = []      // 形态像 JWT 的字符串
        var extraTagged: [(path: String, value: String)] = []    // oauth/token 类键名下的非 JWT（旧格式兜底）
        var apiKeyTagged: [(path: String, value: String)] = []   // 键名含 api-key 的
        var apiKeyShapeTagged: [(path: String, value: String)] = [] // 形态兜底（键名彻底变了的情况）
        var zcodeJwt: String?
        var decryptFailed = 0
        var totalValues = 0

        var hasAuthMaterial: Bool { !jwtTagged.isEmpty || !extraTagged.isEmpty || zcodeJwt != nil }

        func contains(_ v: String) -> Bool {
            jwtTagged.contains { $0.value == v } || extraTagged.contains { $0.value == v } ||
            apiKeyTagged.contains { $0.value == v } || apiKeyShapeTagged.contains { $0.value == v }
        }

        private static func byPath(_ a: (path: String, value: String), _ b: (path: String, value: String),
                                   prefer: [String]) -> Bool {
            func score(_ p: String) -> Int {
                var s = Int.max
                for (i, kw) in prefer.enumerated() where p.lowercased().contains(kw) { s = min(s, i) }
                return s
            }
            return score(a.path) < score(b.path)
        }

        /// JWT 候选：bigmodel 键名路径优先
        var jwtCandidates: [String] {
            jwtTagged.sorted { Self.byPath($0, $1, prefer: ["bigmodel", "linked", "oauth"]) }.map(\.value)
        }
        /// api-key 候选：键名匹配在前（individual/coding-plan 再优先），形态兜底在后
        var apiKeyCandidates: [String] {
            let named = apiKeyTagged.sorted { Self.byPath($0, $1, prefer: ["individual", "coding-plan", "provider"]) }
            let shaped = apiKeyShapeTagged.sorted { Self.byPath($0, $1, prefer: ["coding-plan", "provider", "token"]) }
            return (named + shaped).map(\.value)
        }
        /// 旧格式 oauth 候选：bigmodel 优先
        var extraAuthCandidates: [String] {
            extraTagged.sorted { Self.byPath($0, $1, prefer: ["bigmodel", "oauth"]) }.map(\.value)
        }
    }

    // MARK: 采集入口

    static func harvest() -> Harvest? {
        guard let data = FileManager.default.contents(atPath: storePath),
              let root = try? JSONSerialization.jsonObject(with: data) else { return nil }
        var h = Harvest()
        var flat: [(path: String, value: String)] = []
        collectStrings(root, path: "", into: &flat)
        h.totalValues = flat.count

        for (path, raw) in flat {
            guard let plain = decryptAny(raw) else { h.decryptFailed += 1; continue }
            var pieces: [(path: String, value: String)] = [(path, plain)]   // 字符串本身 + 若为 JSON 则内部字段
            if let obj = try? JSONSerialization.jsonObject(with: Data(plain.utf8)) {
                collectStrings(obj, path: path, into: &pieces)
            }
            for piece in pieces {
                classify(path: piece.path, value: piece.value, into: &h)
            }
        }
        if h.zcodeJwt == nil { h.zcodeJwt = h.jwtCandidates.first }
        return h
    }

    private static func classify(path: String, value: String, into h: inout Harvest) {
        let p = path.lowercased()
        let v = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !v.isEmpty, v.count >= 8, !h.contains(v) else { return }
        if p.contains("zcodejwttoken") { if h.zcodeJwt == nil { h.zcodeJwt = v } }
        if isJWT(v) {
            h.jwtTagged.append((path, v))
        } else if p.contains("api-key") {
            h.apiKeyTagged.append((path, v))
        } else if p.contains("oauth") || p.contains("access_token") || p.contains("accesstoken") {
            h.extraTagged.append((path, v))   // 旧格式独立 oauth 键兜底（探测时裸值/Bearer 都试）
        } else if v.count >= 20, v.count <= 200, !v.contains(" "), !v.contains("\n") {
            h.apiKeyShapeTagged.append((path, v))   // api-key 键名彻底消失时的兜底
        }
    }

    private static func isJWT(_ s: String) -> Bool {
        s.hasPrefix("eyJ") && s.components(separatedBy: ".").count == 3 && s.count > 60
    }

    private static func collectStrings(_ obj: Any, path: String, into out: inout [(path: String, value: String)]) {
        switch obj {
        case let s as String:
            out.append((path, s))
        case let d as [String: Any]:
            for (k, v) in d { collectStrings(v, path: path.isEmpty ? k : path + "." + k, into: &out) }
        case let a as [Any]:
            for (i, v) in a.enumerated() { collectStrings(v, path: "\(path)[\(i)]", into: &out) }
        default:
            break
        }
    }

    // MARK: ① 通用解密

    /// enc:vN:<任意元数据>:<iv>.<tag>.<ct>（v1 无中间段）→ 试解；非 enc 前缀原样返回
    static func decryptAny(_ s: String) -> String? {
        guard s.hasPrefix("enc:") else { return s }
        let body = String(s.dropFirst("enc:".count))
        if let lastColon = body.lastIndex(of: ":"),
           let plain = openCombined(String(body[body.index(after: lastColon)...])) {
            return plain
        }
        return openCombined(body)   // 无元数据段时整段就是 iv.tag.ct
    }

    private static func openCombined(_ seg: String) -> String? {
        let parts = seg.components(separatedBy: ".")
        guard parts.count == 3,
              let iv = b64url(parts[0]), let tag = b64url(parts[1]), let ct = b64url(parts[2]),
              iv.count == 12, tag.count == 16 else { return nil }
        for key in candidateKeys() {
            if let box = try? AES.GCM.SealedBox(combined: iv + ct + tag),
               let plain = try? AES.GCM.open(box, using: SymmetricKey(data: key)) {
                return String(data: plain, encoding: .utf8)
            }
        }
        return nil
    }

    private static func b64url(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }

    // MARK: 候选密钥（进程内缓存；security 子进程并发多次会偶发卡死，钥匙串只读一次）

    private static let keychainKeyCache = OnceCache { keychainKey() }

    // 进程内只读一次：security 子进程并发多次触发会偶发卡死（ACL 竞争），且每 60s 刷新一轮没必要反复读
    private final class OnceCache {
        private let loader: () -> Data?
        private var value: Data?
        private var loaded = false
        private let lock = NSLock()
        init(_ loader: @escaping () -> Data?) { self.loader = loader }
        func get() -> Data? {
            lock.lock(); defer { lock.unlock() }
            if !loaded { value = loader(); loaded = true }
            return value
        }
    }

    static func candidateKeys() -> [Data] {
        var keys: [Data] = []
        if let k = keychainKeyCache.get() { keys.append(k) }           // v2 os：钥匙串原始 32 字节
        let env = ProcessInfo.processInfo.environment
        let secretFile = NSString(string: "~/.zcode/v2/credential-secret").expandingTildeInPath
        let fallback = "zcode-credential-fallback:darwin:\(NSHomeDirectory()):\(NSUserName())"
        for secret in [env["ZCODE_CREDENTIAL_SECRET"],
                       try? String(contentsOfFile: secretFile, encoding: .utf8).trimmed(),
                       fallback] {                                     // env/secret 文件/v1 派生 → sha256
            guard let secret, !secret.isEmpty else { continue }
            keys.append(Data(SHA256.hash(data: Data(secret.utf8))))
        }
        return keys
    }

    // 钥匙串条目由 ZCode 客户端写入：service="ZCode Credential Encryption"，account=sha256hex(凭证路径)
    // 走 /usr/bin/security 命令行读取（直连 SecItemCopyMatching 会弹授权框）；account 对不上时退服务名整搜
    private static func keychainKey() -> Data? {
        let account = SHA256.hash(data: Data(storePath.utf8)).map { String(format: "%02x", $0) }.joined()
        for args in [["find-generic-password", "-s", "ZCode Credential Encryption", "-a", account, "-w"],
                     ["find-generic-password", "-s", "ZCode Credential Encryption", "-w"]] {
            guard let pw = runSecurity(args), !pw.isEmpty, let key = b64url(pw), key.count == 32 else { continue }
            return key
        }
        return nil
    }

    private static func runSecurity(_ args: [String]) -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        p.arguments = args
        let out = Pipe()
        p.standardOutput = out
        p.standardError = Pipe()
        do { try p.run() } catch { return nil }
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { return nil }
        return String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?.trimmed()
    }
}

private extension String {
    func trimmed() -> String {
        trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

// MARK: - 探测协商（缓存胜出的鉴权头，401/403 作废重探）

final class CredentialNegotiator {
    static let shared = CredentialNegotiator()
    private let lock = NSLock()
    private var quotaAuth: String?      // authorization 头的胜出值
    private var resetAuth: String?      // X-Bigmodel-Authorization 头的胜出值

    func cachedQuotaAuth() -> String? { lock.lock(); defer { lock.unlock() }; return quotaAuth }
    func cachedResetAuth() -> String? { lock.lock(); defer { lock.unlock() }; return resetAuth }
    func invalidate() { lock.lock(); quotaAuth = nil; resetAuth = nil; lock.unlock() }
    func saveQuota(_ v: String) { lock.lock(); quotaAuth = v; lock.unlock() }
    func saveReset(_ v: String) { lock.lock(); resetAuth = v; lock.unlock() }
}

// MARK: - 额度服务

final class QuotaService {
    static let shared = QuotaService()
    private let session = URLSession(configuration: .ephemeral)

    private let quotaURL = "https://bigmodel.cn/api/monitor/usage/quota/limit"
    private let resetURL = "https://zcode.z.ai/api/v1/coding-plan/reset/status"

    func refresh(_ done: @escaping (QuotaSnapshot) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            var snap = QuotaSnapshot()
            let group = DispatchGroup()

            group.enter()
            self.fetchQuotaLimit { ok, diag, parsed in
                snap.quotaOK = ok; snap.quotaDiag = diag
                snap.fiveHour = parsed?.0; snap.weekly = parsed?.1; snap.tool = parsed?.2
                group.leave()
            }

            group.enter()
            self.fetchResetStatus { ok, diag, counts in
                snap.resetOK = ok; snap.resetDiag = diag
                snap.resets5h = counts?.0; snap.resetsWeek = counts?.1
                group.leave()
            }

            group.enter()
            self.fetchLocal { snap.localOK = $0; snap.localTokens5h = $1?.0; snap.localTokensWeek = $1?.1; group.leave() }

            group.wait()

            DispatchQueue.main.async { done(snap) }
        }
    }

    // MARK: HTTP

    private func get(_ url: String, headers: [String: String], timeout: TimeInterval = 15,
                     _ done: @escaping (Int, Data?) -> Void) {
        var req = URLRequest(url: URL(string: url)!)
        req.timeoutInterval = timeout
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        session.dataTask(with: req) { d, r, _ in
            done((r as? HTTPURLResponse)?.statusCode ?? -1, d)
        }.resume()
    }

    // MARK: 接口 1：quota/limit

    private func fetchQuotaLimit(_ done: @escaping (Bool, String?, (LimitWindow, LimitWindow, ToolQuota?)?) -> Void) {
        guard let h = Credentials.harvest() else { done(false, "凭证文件读取失败", nil); return }
        guard !h.apiKeyCandidates.isEmpty else {
            done(false, h.decryptFailed == h.totalValues && h.totalValues > 0
                        ? "凭证解密全部失败（客户端换了加密方式？）" : "未发现 api-key 候选", nil)
            return
        }

        let nego = CredentialNegotiator.shared
        if let cached = nego.cachedQuotaAuth() {
            attemptQuota(cached, timeout: 15, success: { f, w, t in
                done(true, nil, (f, w, t))
            }, failure: { code in
                guard code == 401 || code == 403 else {
                    done(false, code == 200 ? "额度接口返回结构已变" : "额度接口失败(HTTP \(code))", nil)
                    return
                }
                nego.invalidate()   // 鉴权失效 → 本轮直接重探
                self.probeQuota(h, done: done)
            })
        } else {
            probeQuota(h, done: done)
        }
    }

    /// 顺序探测：候选 × (裸值/Bearer) 逐个试，首个 200+结构合法即缓存胜出；只回调一次 done
    private func probeQuota(_ h: Credentials.Harvest, done: @escaping (Bool, String?, (LimitWindow, LimitWindow, ToolQuota?)?) -> Void) {
        let nego = CredentialNegotiator.shared
        let forms: [String] = h.apiKeyCandidates.prefix(6).flatMap { [$0, "Bearer " + $0] }
        probeQuotaStep(forms, index: 0, tried: 0, done: done) { form, next in
            self.attemptQuota(form, timeout: 8, success: { f, w, t in
                nego.saveQuota(form)
                next(nil, (f, w, t))
            }, failure: { code in
                next(code, nil)
            })
        }
    }

    private func probeQuotaStep(_ forms: [String], index: Int, tried: Int,
                                done: @escaping (Bool, String?, (LimitWindow, LimitWindow, ToolQuota?)?) -> Void,
                                _ attempt: @escaping (String, @escaping (Int?, (LimitWindow, LimitWindow, ToolQuota?)?) -> Void) -> Void) {
        guard index < forms.count else {
            done(false, "额度接口鉴权失败（试完 \(tried) 个候选）", nil)
            return
        }
        attempt(forms[index]) { code, parsed in
            if let parsed {
                done(true, nil, parsed)
            } else if code == 200 {
                done(false, "额度接口返回结构已变", nil)   // 200 但结构不合法，候选再多也没意义
            } else {
                self.probeQuotaStep(forms, index: index + 1, tried: tried + 1, done: done, attempt)
            }
        }
    }

    private func attemptQuota(_ auth: String, timeout: TimeInterval,
                              success: @escaping (LimitWindow, LimitWindow, ToolQuota?) -> Void,
                              failure: @escaping (Int) -> Void) {
        get(quotaURL, headers: ["authorization": auth], timeout: timeout) { code, data in
            guard code == 200, let data else { failure(code); return }
            if let (f, w, t) = QuotaService.parseQuota(data) { success(f, w, t) } else { failure(200) }
        }
    }

    /// quota/limit 响应解析：窗口按 (unit,number) 精确识别（unit=3+number=5 → 5h，unit=6 → 周），
    /// percentage 是已用百分比；结构变动时按重置时间远近兜底
    static func parseQuota(_ data: Data) -> (LimitWindow, LimitWindow, ToolQuota?)? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              ((obj["code"] as? Int) == 200 || (obj["code"] as? Int) == 0),
              let limits = (obj["data"] as? [String: Any])?["limits"] as? [[String: Any]] else { return nil }
        var fiveHour: (pct: Double, reset: Date)?
        var weekly: (pct: Double, reset: Date)?
        var fallback: [(pct: Double, reset: Date)] = []
        var tool: ToolQuota?
        for l in limits {
            let type = l["type"] as? String ?? ""
            let resetMs = (l["nextResetTime"] as? Double) ?? 0
            let reset = Date(timeIntervalSince1970: resetMs / 1000)
            guard let raw = l["percentage"] as? Double ?? (l["percentage"] as? Int).map(Double.init) else { continue }
            if type == "TOKENS_LIMIT" {
                let unit = (l["unit"] as? Int) ?? (l["unit"] as? Double).map(Int.init) ?? -1
                let number = (l["number"] as? Int) ?? (l["number"] as? Double).map(Int.init) ?? -1
                let w = (pct: raw, reset: reset)
                if unit == 3 && number == 5 { fiveHour = w }
                else if unit == 6 { weekly = w }
                else { fallback.append(w) }
            } else if type == "TIME_LIMIT",
                      let total = (l["usage"] as? Int) ?? (l["usage"] as? Double).map(Int.init) {
                let used = (l["currentValue"] as? Int) ?? (l["currentValue"] as? Double).map(Int.init) ?? 0
                tool = ToolQuota(total: total, used: used)
            }
        }
        if fiveHour == nil || weekly == nil {
            let all = fallback + [fiveHour, weekly].compactMap { $0 }
            if fiveHour == nil, let near = all.min(by: { $0.reset < $1.reset }) { fiveHour = near }
            if weekly == nil {
                let rest = all.filter { $0.reset != fiveHour?.reset }
                if let far = rest.max(by: { $0.reset < $1.reset }) { weekly = far }
            }
        }
        guard let f = fiveHour, let w = weekly else { return nil }
        return (LimitWindow(usedPercent: f.pct, nextReset: f.reset),
                LimitWindow(usedPercent: w.pct, nextReset: w.reset),
                tool)
    }

    // MARK: 接口 2：reset/status

    private func fetchResetStatus(_ done: @escaping (Bool, String?, (Int, Int)?) -> Void) {
        guard let h = Credentials.harvest() else { done(false, "凭证文件读取失败", nil); return }
        guard h.hasAuthMaterial, let jwt = h.zcodeJwt else {
            done(false, "未找到 JWT 候选（客户端凭证结构变化？）", nil)
            return
        }
        var forms: [String] = h.jwtCandidates.prefix(8).flatMap { [$0, "Bearer " + $0] }
        forms.append(contentsOf: h.extraAuthCandidates.prefix(4).flatMap { ["Bearer " + $0, $0] })

        let nego = CredentialNegotiator.shared
        if let cached = nego.cachedResetAuth() {
            attemptReset(jwt, cached, timeout: 15, success: { n5, nw in
                done(true, nil, (n5, nw))
            }, failure: { code in
                guard code == 401 || code == 403 else {
                    done(false, code == 200 ? "重置接口返回结构已变" : "重置接口失败(HTTP \(code))", nil)
                    return
                }
                nego.invalidate()
                self.probeReset(jwt, forms, done: done)
            })
        } else {
            probeReset(jwt, forms, done: done)
        }
    }

    private func probeReset(_ jwt: String, _ forms: [String], done: @escaping (Bool, String?, (Int, Int)?) -> Void) {
        probeResetStep(jwt, forms, index: 0, tried: 0, done: done)
    }

    private func probeResetStep(_ jwt: String, _ forms: [String], index: Int, tried: Int,
                                done: @escaping (Bool, String?, (Int, Int)?) -> Void) {
        let nego = CredentialNegotiator.shared
        guard index < forms.count else {
            done(false, "重置接口鉴权失败（试完 \(tried) 个候选）", nil)
            return
        }
        attemptReset(jwt, forms[index], timeout: 8, success: { n5, nw in
            nego.saveReset(forms[index])
            done(true, nil, (n5, nw))
        }, failure: { code in
            if code == 200 {
                done(false, "重置接口返回结构已变", nil)
            } else {
                self.probeResetStep(jwt, forms, index: index + 1, tried: tried + 1, done: done)
            }
        })
    }

    private func attemptReset(_ jwt: String, _ oauthHeader: String, timeout: TimeInterval,
                              success: @escaping (Int, Int) -> Void,
                              failure: @escaping (Int) -> Void) {
        get(resetURL, headers: [
            "Authorization": "Bearer " + jwt,
            "X-Bigmodel-Authorization": oauthHeader,
            "Bigmodel-Target-Type": "PERSONAL",
        ], timeout: timeout) { code, data in
            guard code == 200, let data else { failure(code); return }
            if let (n5, nw) = QuotaService.parseReset(data) { success(n5, nw) } else { failure(200) }
        }
    }

    static func parseReset(_ data: Data) -> (Int, Int)? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              (obj["code"] as? Int) == 0,
              let d = obj["data"] as? [String: Any] else { return nil }
        let n5 = (d["available_five_hour_resets"] as? [[String: Any]])?.count
        let nw = (d["available_week_resets"] as? [[String: Any]])?.count
        guard let n5, let nw else { return nil }
        return (n5, nw)
    }

    // MARK: 接口 3：本地底账

    private func fetchLocal(_ done: @escaping (Bool, (Int64, Int64)?) -> Void) {
        DispatchQueue.global(qos: .utility).async {
            let now = Date()
            let since5hMs = Int64(now.addingTimeInterval(-5 * 3600).timeIntervalSince1970 * 1000)
            var cal = Calendar(identifier: .iso8601)
            cal.firstWeekday = 2 // 周一为一周起点
            cal.timeZone = TimeZone(identifier: "Asia/Shanghai")!
            let weekStart = cal.startOfDay(for: cal.date(from: cal.dateComponents([.yearForWeekOfYear, .weekOfYear], from: now))!)
            let t5 = LocalUsage.tokens(sinceEpochMs: since5hMs)
            let tw = LocalUsage.tokens(sinceEpochMs: Int64(weekStart.timeIntervalSince1970 * 1000))
            guard let t5, let tw else { done(false, nil); return }
            done(true, (t5, tw))
        }
    }
}
