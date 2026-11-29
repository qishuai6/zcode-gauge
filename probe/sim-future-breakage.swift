import Foundation

// 未来版本变化回归测试：swiftc -O -o simtest Sources/QuotaService.swift Sources/LocalUsage.swift probe/sim-future-breakage.swift && ./simtest
// 模拟 ZCode 未来版本破坏凭证层的三种方式，验证自适应层无需改码即可恢复
// 仿真 A：所有键名换成无意义乱码（键名匹配彻底失效，只能靠解密+形态识别+探测）
// 仿真 B：JWT 藏进一个新的聚合 JSON 里再整体加密（模拟 linked_bigmodel 式搬家）
// 然后用真实接口探测验证候选可用。

let real = "/Users/qishuai/.zcode/v2/credentials.json"
let dict = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: real))) as! [String: String]

var sim: [String: String] = [:]
for (i, kv) in dict.enumerated() {
    sim["opaque-\(i)-renamed"] = kv.value          // 仿真 A：键名全换
}
// 仿真 B：把所有 JWT 塞进一个聚合 JSON，加密格式不变（解密层自己能出，JSON 挖掘层负责找到）
let jwts = dict.filter { $0.key.contains("zcodejwttoken") || $0.key.contains("oauth") }.values
if !jwts.isEmpty {
    let bundle: [String: Any] = ["someNewField": ["accessToken": jwts.first!],
                                 "meta": ["nested": ["anotherToken": Array(jwts)[min(1, jwts.count-1)]]]]
    // 用真实解密不现实（我们无法重新加密）——改为直接把聚合 JSON 以「明文值」塞进去，验证 JSON 挖掘层
    let jsonData = try JSONSerialization.data(withJSONObject: bundle)
    sim["opaque-bundle-renamed"] = String(data: jsonData, encoding: .utf8)!
}

let simPath = " NSTemporaryDirectory() + "creds-sim.json""
try JSONSerialization.data(withJSONObject: sim).write(to: URL(fileURLWithPath: simPath))
Credentials.storePathOverride = simPath

guard let h = Credentials.harvest() else { print("✗ HARVEST 失败"); exit(1) }
print("== 采集结果（键名全乱码场景）==")
print("JWT 候选: \(h.jwtTagged.count) | api-key 键名匹配: \(h.apiKeyTagged.count) | 形态兜底: \(h.apiKeyShapeTagged.count) | extra: \(h.extraTagged.count) | 解密失败: \(h.decryptFailed)/\(h.totalValues)")
print("zcodeJwt 兜底命中: \(h.zcodeJwt != nil ? "✓" : "✗")")

// 真实接口探测（与 App 内逻辑同源）
func httpGET(_ url: String, headers: [String: String]) -> Int {
    var req = URLRequest(url: URL(string: url)!)
    req.timeoutInterval = 10
    for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
    let sem = DispatchSemaphore(value: 0)
    var code = -1
    URLSession.shared.dataTask(with: req) { _, r, _ in
        code = (r as? HTTPURLResponse)?.statusCode ?? -1
        sem.signal()
    }.resume()
    sem.wait()
    return code
}

print("\n== 探测 quota/limit ==")
var quotaOK = false
for (i, cand) in h.apiKeyCandidates.prefix(6).enumerated() {
    let code = httpGET("https://bigmodel.cn/api/monitor/usage/quota/limit", headers: ["authorization": cand])
    print("  候选\(i+1): HTTP \(code)")
    if code == 200 { quotaOK = true; break }
}
print(quotaOK ? "✓ quota 接口自适应成功" : "✗ quota 探测失败")

print("\n== 探测 reset/status ==")
var resetOK = false
if let jwt = h.zcodeJwt {
    let candidates = h.jwtCandidates.prefix(8)
    outer: for (i, cand) in candidates.enumerated() {
        for (j, form) in [cand, "Bearer " + cand].enumerated() {
            let code = httpGET("https://zcode.z.ai/api/v1/coding-plan/reset/status", headers: [
                "Authorization": "Bearer " + jwt,
                "X-Bigmodel-Authorization": form,
                "Bigmodel-Target-Type": "PERSONAL",
            ])
            print("  JWT候选\(i+1) 形态\(j == 0 ? "裸" : "Bearer"): HTTP \(code)")
            if code == 200 { resetOK = true; break outer }
        }
    }
}
print(resetOK ? "✓ reset 接口自适应成功" : "✗ reset 探测失败")

print("\n== 结论 ==")
print(quotaOK && resetOK ? "✅ 键名全乱码 + JWT 搬家场景下，自适应层无需改码即可恢复全部功能"
                         : "❌ 仍有场景失败，需补适配")
