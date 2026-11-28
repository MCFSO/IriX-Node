// 配对与自动发现测试（docs/mode-split.md）：
//   - 配对码生成/规范化/摘要；
//   - 配对码一次性 + 失败限速 + 令牌校验 + 撤销；
//   - 公开探测端点（/api/pair/verify）与管理员端点（status/code/revoke）；
//   - 配对门禁：非内网来源的管理员登录必须携带配对令牌；auth 包装器同样放行；
//   - UDP 自动发现：探测包 → 应答 → 地址修正；
//   - 模式解析优先级与交互选择。

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newPairingTestDaemon 构造启用配对的测试节点（不启动 UDP 发现，避免端口冲突）。
func newPairingTestDaemon(t *testing.T, requireToken bool) *Daemon {
	t.Helper()
	d, _ := newTestDaemon(t)
	if err := d.initPairing(true, false, defaultDiscoveryPort, 15, requireToken, ""); err != nil {
		t.Fatalf("初始化配对失败: %v", err)
	}
	t.Cleanup(d.stopPairing)
	return d
}

// jsonRequest 构造带自定义来源地址/请求头的 JSON 请求并交给 handler。
func jsonRequest(t *testing.T, h http.Handler, method, path string, body any, remote string, hdr map[string]string) (int, map[string]any) {
	t.Helper()
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("序列化请求体失败: %v", err)
		}
		reader = bytes.NewReader(data)
	}
	req := httptest.NewRequest(method, path, reader)
	if remote != "" {
		req.RemoteAddr = remote
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var env struct {
		Status int             `json:"status"`
		Data   json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	out := map[string]any{}
	if len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, &out); err != nil {
			// writeError 的 data 是字符串消息：统一放进 data 字段便于断言。
			var msg string
			if json.Unmarshal(env.Data, &msg) == nil {
				out["data"] = msg
			}
		}
	}
	return rec.Code, out
}

// TestModeSwitchEndpoint 管理员切换模式：写入 mode.json 且重启后解析生效。
func TestModeSwitchEndpoint(t *testing.T) {
	prev := modePromptable
	modePromptable = func() bool { return false }
	t.Cleanup(func() { modePromptable = prev })

	d, dir := newTestDaemon(t)
	mux := http.NewServeMux()
	d.RegisterRoutes(mux)

	// 非法模式
	if code, _ := jsonRequest(t, mux, http.MethodPost, "/api/mode/switch", map[string]string{"mode": "server"},
		"127.0.0.1:1234", map[string]string{"X-Auth-Token": qaTestToken()}); code != http.StatusBadRequest {
		t.Fatalf("非法模式应 400，实际 %d", code)
	}
	// 未认证
	if code, _ := jsonRequest(t, mux, http.MethodPost, "/api/mode/switch", map[string]string{"mode": "backend"},
		"127.0.0.1:1234", nil); code != http.StatusForbidden {
		t.Fatalf("未认证应 403，实际 %d", code)
	}
	// 管理员切换为 backend
	code, data := jsonRequest(t, mux, http.MethodPost, "/api/mode/switch", map[string]string{"mode": "backend"},
		"127.0.0.1:1234", map[string]string{"X-Auth-Token": qaTestToken()})
	if code != http.StatusOK || data["restartRequired"] != true {
		t.Fatalf("切换模式失败: %d（%v）", code, data)
	}
	if got := loadSavedMode(dir); got != modeBackend {
		t.Fatalf("mode.json 未写入 backend: %q", got)
	}
	// 再次启动解析应沿用该选择
	if m, _, err := resolveMode("", nil, dir); err != nil || m != modeBackend {
		t.Fatalf("重启后应解析为 backend: m=%q err=%v", m, err)
	}
}

// TestPairingCodeFormatAndHash 配对码格式、规范化与摘要。
func TestPairingCodeFormatAndHash(t *testing.T) {
	code, err := newPairingCode()
	if err != nil {
		t.Fatalf("生成配对码失败: %v", err)
	}
	if len(strings.ReplaceAll(code, "-", "")) != pairingCodeLen {
		t.Fatalf("配对码长度不符: %q", code)
	}
	if !strings.Contains(code, "-") {
		t.Fatalf("配对码缺少分组连字符: %q", code)
	}
	for _, r := range strings.ReplaceAll(code, "-", "") {
		if !strings.ContainsRune(pairingCodeAlphabet, r) {
			t.Fatalf("配对码含非字母表字符 %q（%q）", r, code)
		}
	}
	// 大小写、空格、连字符、易混字符（I/L/O）都不影响规范化结果。
	want := normalizePairingCode(code)
	for _, variant := range []string{
		strings.ToLower(code),
		" " + code + " ",
		strings.ReplaceAll(code, "-", " "),
	} {
		if got := normalizePairingCode(variant); got != want {
			t.Errorf("规范化不一致: %q → %q，期望 %q", variant, got, want)
		}
	}
	if normalizePairingCode("IIII-LLLL") != normalizePairingCode("1111-1111") {
		t.Errorf("I/L 未折算为 1")
	}
	if normalizePairingCode("OOOO") != normalizePairingCode("0000") {
		t.Errorf("O 未折算为 0")
	}
	if normalizePairingCode("ABVU") != normalizePairingCode("ABVV") {
		t.Errorf("U 未折算为 V")
	}
	if pairingCodeHash(code) == pairingCodeHash(code[:len(code)-1]+"0") {
		t.Errorf("不同配对码的摘要不应相同")
	}
}

// TestPairingClaimFlow 配对码一次性、令牌校验、撤销与状态快照。
func TestPairingClaimFlow(t *testing.T) {
	d := newPairingTestDaemon(t, true)
	p := d.pairing
	code, rec, err := p.rotateCode(1)
	if err != nil {
		t.Fatalf("轮换配对码失败: %v", err)
	}
	if rec.ExpiresAt <= rec.IssuedAt {
		t.Fatalf("配对码有效期异常: %+v", rec)
	}
	// 错误配对码 → 统一错误（不泄露「码不存在/已过期」的区别）
	if _, _, err := p.claim("AAAAA-AAAAA", "be-1", "后端一", "1.0.0", "10.0.0.9"); err != errPairingCodeInvalid {
		t.Fatalf("错误配对码应返回 errPairingCodeInvalid，实际 %v", err)
	}
	be, token, err := p.claim(code, "be-1", "后端一", "1.0.0", "10.0.0.9")
	if err != nil {
		t.Fatalf("配对失败: %v", err)
	}
	if token == "" || be.ID != "be-1" || be.TokenHash == "" {
		t.Fatalf("配对结果异常: be=%+v token=%q", be, token)
	}
	if be.TokenHash == token {
		t.Fatalf("磁盘摘要不应等于令牌明文")
	}
	// 令牌校验
	got := p.backendByToken(token)
	if got == nil || got.ID != "be-1" {
		t.Fatalf("配对令牌校验失败: %+v", got)
	}
	if p.backendByToken("不存在的令牌") != nil {
		t.Fatalf("无效令牌不应通过校验")
	}
	// 一次性：同一配对码再次使用必须失败
	if _, _, err := p.claim(code, "be-2", "后端二", "1.0.0", "10.0.0.9"); err != errPairingCodeInvalid {
		t.Fatalf("配对码复用应失败，实际 %v", err)
	}
	if len(p.backendsSnapshot()) != 1 {
		t.Fatalf("已登记后端数量应为 1，实际 %d", len(p.backendsSnapshot()))
	}
	// 撤销后令牌立即失效
	if !p.revoke("be-1") {
		t.Fatalf("撤销应成功")
	}
	if p.backendByToken(token) != nil {
		t.Fatalf("撤销后令牌仍然可用")
	}
	// 持久化状态：重新加载后仍为空
	p2 := newPairingState(d, true, false, defaultDiscoveryPort, time.Minute, true, "")
	if err := p2.load(); err != nil {
		t.Fatalf("重新加载配对状态失败: %v", err)
	}
	if len(p2.backendsSnapshot()) != 0 {
		t.Fatalf("撤销应已落盘，重新加载后仍有 %d 条记录", len(p2.backendsSnapshot()))
	}
}

// TestPairingCodeExpiry 过期配对码不可用。
func TestPairingCodeExpiry(t *testing.T) {
	d := newPairingTestDaemon(t, true)
	p := d.pairing
	code, _, err := p.rotateCode(1)
	if err != nil {
		t.Fatalf("轮换配对码失败: %v", err)
	}
	// 直接改状态模拟过期（不等待真实的 15 分钟）。
	p.mu.Lock()
	p.code.ExpiresAt = time.Now().Add(-time.Second).UnixMilli()
	p.mu.Unlock()
	if _, _, err := p.claim(code, "be-x", "后端", "1.0.0", "10.0.0.9"); err != errPairingCodeInvalid {
		t.Fatalf("过期配对码应失败，实际 %v", err)
	}
}

// TestPairingFailureLimiter 失败限速：同一来源 5 次失败后锁定。
func TestPairingFailureLimiter(t *testing.T) {
	l := newPairFailureLimiter()
	ip := "192.0.2.10"
	if !l.allow(ip) {
		t.Fatalf("初始状态应允许尝试")
	}
	for i := 0; i < pairFailMaxPerIP; i++ {
		l.fail(ip)
	}
	if l.allow(ip) {
		t.Fatalf("达到阈值后应锁定该来源")
	}
	if !l.allow("192.0.2.11") {
		t.Fatalf("锁定只应影响触发来源")
	}
	l.reset(ip)
	if !l.allow(ip) {
		t.Fatalf("reset 后应恢复允许")
	}
}

// TestPairingHTTPEndpoints 管理员端点（status/code/revoke）与公开探测端点。
func TestPairingHTTPEndpoints(t *testing.T) {
	d := newPairingTestDaemon(t, true)
	mux := http.NewServeMux()
	d.RegisterRoutes(mux)
	token := qaTestToken()

	// 公开探测：无需认证
	code, data := jsonRequest(t, mux, http.MethodGet, "/api/pair/verify", nil, "127.0.0.1:1234", nil)
	if code != http.StatusOK {
		t.Fatalf("verify 应返回 200，实际 %d（%v）", code, data)
	}
	if data["proto"] != discoveryProto || data["id"] != d.UUID {
		t.Fatalf("verify 响应异常: %v", data)
	}
	if data["pairing"] != true {
		t.Fatalf("verify 应报告 pairing=true: %v", data)
	}

	// 未认证访问管理员端点
	code, _ = jsonRequest(t, mux, http.MethodGet, "/api/pair/status", nil, "127.0.0.1:1234", nil)
	if code != http.StatusForbidden {
		t.Fatalf("未认证访问 status 应 403，实际 %d", code)
	}

	// 管理员轮换配对码
	code, data = jsonRequest(t, mux, http.MethodPost, "/api/pair/code", nil, "127.0.0.1:1234",
		map[string]string{"X-Auth-Token": token})
	if code != http.StatusOK {
		t.Fatalf("轮换配对码失败: %d（%v）", code, data)
	}
	newCode, _ := data["code"].(string)
	if newCode == "" {
		t.Fatalf("轮换响应缺少配对码: %v", data)
	}

	// 公开 claim：用新码登记后端
	code, data = jsonRequest(t, mux, http.MethodPost, "/api/pair/claim", map[string]string{
		"code": newCode, "backendId": "backend-http", "backendName": "HTTP 后端", "backendVersion": "9.9.9",
	}, "192.0.2.20:5555", nil)
	if code != http.StatusOK {
		t.Fatalf("claim 失败: %d（%v）", code, data)
	}
	issued, _ := data["pairToken"].(string)
	if issued == "" {
		t.Fatalf("claim 响应缺少配对令牌: %v", data)
	}
	if data["accountAuthRequired"] != true {
		t.Fatalf("claim 应声明仍需管理员账户认证: %v", data)
	}

	// 管理员查看状态：应列出后端，且不含令牌明文
	code, data = jsonRequest(t, mux, http.MethodGet, "/api/pair/status", nil, "127.0.0.1:1234",
		map[string]string{"X-Auth-Token": token})
	if code != http.StatusOK {
		t.Fatalf("status 失败: %d（%v）", code, data)
	}
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), issued) {
		t.Fatalf("status 不应返回配对令牌明文: %s", raw)
	}
	backends, _ := data["backends"].([]any)
	if len(backends) != 1 {
		t.Fatalf("status 应列出 1 个后端: %v", data)
	}

	// 撤销后端
	code, data = jsonRequest(t, mux, http.MethodDelete, "/api/pair/backends?backendId=backend-http", nil,
		"127.0.0.1:1234", map[string]string{"X-Auth-Token": token})
	if code != http.StatusOK || data["revoked"] != true {
		t.Fatalf("撤销后端失败: %d（%v）", code, data)
	}
	if d.pairing.backendByToken(issued) != nil {
		t.Fatalf("撤销后令牌仍然有效")
	}
}

// TestPairingLoginGate 非内网来源的管理员登录必须携带配对令牌。
func TestPairingLoginGate(t *testing.T) {
	d := newPairingTestDaemon(t, true)
	mux := http.NewServeMux()
	d.RegisterRoutes(mux)

	login := func(remote, pairToken string) (int, map[string]any) {
		return jsonRequest(t, mux, http.MethodPost, "/api/auth/login", map[string]string{
			"username": qaTestAdminUser, "password": qaTestAdminPass,
		}, remote, map[string]string{pairingTokenHeader: pairToken})
	}

	// 内网来源：不需要配对令牌（保持既有体验）
	if code, data := login("127.0.0.1:1234", ""); code != http.StatusOK {
		t.Fatalf("内网管理员登录应成功，实际 %d（%v）", code, data)
	}

	// 公网来源 + 无配对令牌 → 拒绝
	if code, data := login("203.0.113.7:5555", ""); code != http.StatusForbidden {
		t.Fatalf("公网管理员登录应被配对门禁拒绝，实际 %d（%v）", code, data)
	} else if msg, _ := data["data"].(string); !strings.Contains(msg, "配对") {
		t.Fatalf("拒绝消息应提示配对，实际 %v", data)
	}

	// 公网来源 + 伪造令牌 → 拒绝
	if code, _ := login("203.0.113.7:5555", "伪造令牌"); code != http.StatusForbidden {
		t.Fatalf("伪造配对令牌应被拒绝")
	}

	// 正常配对后 + 有效令牌 → 放行（双重凭据的第二半）
	code, _, err := d.pairing.rotateCode(1)
	if err != nil {
		t.Fatalf("轮换配对码失败: %v", err)
	}
	_, pairToken, err := d.pairing.claim(code, "be-login", "后端", Version, "203.0.113.7")
	if err != nil {
		t.Fatalf("配对失败: %v", err)
	}
	status, data := login("203.0.113.7:5555", pairToken)
	if status != http.StatusOK {
		t.Fatalf("携带有效配对令牌应允许公网管理员登录，实际 %d（%v）", status, data)
	}
	if data["isAdmin"] != true {
		t.Fatalf("登录响应应为管理员: %v", data)
	}
}

// TestAuthWrapperAcceptsPairedBackend auth 包装器：配对令牌放行非内网管理员会话。
func TestAuthWrapperAcceptsPairedBackend(t *testing.T) {
	d := newPairingTestDaemon(t, true)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /test/protected", d.auth(func(w http.ResponseWriter, r *http.Request) {
		writeOK(w, map[string]any{"ok": true})
	}))
	token := qaTestToken()

	// 公网来源 + 仅会话令牌 → 管理员内网限制拒绝
	code, _ := jsonRequest(t, mux, http.MethodGet, "/test/protected", nil, "198.51.100.9:4444",
		map[string]string{"X-Auth-Token": token})
	if code != http.StatusForbidden {
		t.Fatalf("公网管理员会话应被内网限制拒绝，实际 %d", code)
	}

	// 配对后可放行
	pc, _, err := d.pairing.rotateCode(1)
	if err != nil {
		t.Fatalf("轮换配对码失败: %v", err)
	}
	_, pairToken, err := d.pairing.claim(pc, "be-auth", "后端", Version, "198.51.100.9")
	if err != nil {
		t.Fatalf("配对失败: %v", err)
	}
	code, data := jsonRequest(t, mux, http.MethodGet, "/test/protected", nil, "198.51.100.9:4444",
		map[string]string{"X-Auth-Token": token, pairingTokenHeader: pairToken})
	if code != http.StatusOK || data["ok"] != true {
		t.Fatalf("携带配对令牌应放行，实际 %d（%v）", code, data)
	}
}

// TestPairingDisabledResponses 配对关闭时端点返回 503 且不影响节点主功能。
func TestPairingDisabledResponses(t *testing.T) {
	d, _ := newTestDaemon(t)
	if err := d.initPairing(false, false, defaultDiscoveryPort, 15, true, ""); err != nil {
		t.Fatalf("初始化配对失败: %v", err)
	}
	mux := http.NewServeMux()
	d.RegisterRoutes(mux)
	code, data := jsonRequest(t, mux, http.MethodGet, "/api/pair/verify", nil, "127.0.0.1:1234", nil)
	if code != http.StatusOK {
		t.Fatalf("verify 在配对关闭时也应可探测（用于排错），实际 %d（%v）", code, data)
	}
	if data["pairing"] != false {
		t.Fatalf("配对关闭时 pairing 应为 false: %v", data)
	}
	code, _ = jsonRequest(t, mux, http.MethodPost, "/api/pair/claim", map[string]string{
		"code": "AAAAA-AAAAA", "backendId": "be",
	}, "127.0.0.1:1234", nil)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("配对关闭时 claim 应 503，实际 %d", code)
	}
	// 主功能不受影响
	code, _ = jsonRequest(t, mux, http.MethodGet, "/api/mode", nil, "127.0.0.1:1234", nil)
	if code != http.StatusOK {
		t.Fatalf("/api/mode 应可用，实际 %d", code)
	}
}

// TestDiscoveryProbeAndScan 自动发现：探测包应答 + 来源地址修正。
func TestDiscoveryProbeAndScan(t *testing.T) {
	d, _ := newTestDaemon(t)
	d.Port = 12346
	d.BindHost = "0.0.0.0"
	if err := d.initPairing(true, false, defaultDiscoveryPort, 15, true, ""); err != nil {
		t.Fatalf("初始化配对失败: %v", err)
	}
	svc, err := d.startDiscovery("127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动发现服务失败: %v", err)
	}
	t.Cleanup(svc.stop)
	addr := svc.localAddr()
	if addr == "" {
		t.Fatalf("发现服务未监听")
	}

	found, err := scanDaemonsAt([]string{addr}, 1200*time.Millisecond)
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if len(found) != 1 {
		t.Fatalf("应发现 1 个节点，实际 %d", len(found))
	}
	got := found[0]
	if got.ID != d.UUID {
		t.Fatalf("节点 id 不符: %q != %q", got.ID, d.UUID)
	}
	if got.Proto != discoveryProto || got.Version != discoveryVersion {
		t.Fatalf("协议标识不符: %+v", got)
	}
	if !got.Pairing {
		t.Fatalf("应答应声明可配对: %+v", got)
	}
	// 自报地址可能是监听地址推导出的对外 IP；只要不是「不可达占位地址」就保留。
	// 用来源 IP 修正的逻辑单独由 TestFixAnnouncementAddress 覆盖。
	if got.Address == "" {
		t.Fatalf("应答缺少 API 地址: %+v", got)
	}
	if got.Source == "" {
		t.Fatalf("应答缺少来源: %+v", got)
	}

	// 非协议载荷不应答
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatalf("UDP 连接失败: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("HELLO")); err != nil {
		t.Fatalf("写 UDP 失败: %v", err)
	}
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := conn.Read(buf); err == nil && n > 0 {
		t.Fatalf("非协议载荷不应收到应答: %q", buf[:n])
	}
}

// TestModeResolution 模式解析优先级与交互选择。
func TestModeResolution(t *testing.T) {
	// 测试进程的标准输入可能是终端：固定为「不可交互」，避免真的去读 stdin。
	prev := modePromptable
	modePromptable = func() bool { return false }
	t.Cleanup(func() { modePromptable = prev })

	dir := t.TempDir()
	// 1) 命令行优先
	if m, _, err := resolveMode("backend", &Config{Mode: "daemon"}, dir); err != nil || m != modeBackend {
		t.Fatalf("命令行应优先: m=%q err=%v", m, err)
	}
	// 2) 配置文件
	if m, _, err := resolveMode("", &Config{Mode: "backend"}, dir); err != nil || m != modeBackend {
		t.Fatalf("配置文件应生效: m=%q err=%v", m, err)
	}
	// 3) 非法值直接报错
	if _, _, err := resolveMode("server", nil, dir); err == nil {
		t.Fatalf("非法模式应报错")
	}
	if _, _, err := resolveMode("", &Config{Mode: "server"}, dir); err == nil {
		t.Fatalf("非法配置模式应报错")
	}
	// 4) {data}/mode.json 记忆
	if err := saveModeChoice(dir, modeBackend); err != nil {
		t.Fatalf("保存模式失败: %v", err)
	}
	if m, _, err := resolveMode("", nil, dir); err != nil || m != modeBackend {
		t.Fatalf("已保存选择应生效: m=%q err=%v", m, err)
	}
	if got := loadSavedMode(dir); got != modeBackend {
		t.Fatalf("loadSavedMode = %q", got)
	}
	// 5) 无选择且非交互 → daemon
	empty := t.TempDir()
	if m, _, err := resolveMode("", nil, empty); err != nil || m != modeDaemon {
		t.Fatalf("默认应为 daemon: m=%q err=%v", m, err)
	}
}

// TestModePromptChoice 交互选择：读入 2 → backend；空输入 → daemon。
func TestModePromptChoice(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  string
	}{
		{"1\n", modeDaemon},
		{"2\n", modeBackend},
		{"backend\n", modeBackend},
		{"\n", modeDaemon},
	} {
		got, ok := promptModeChoice(io.Discard, strings.NewReader(tc.input), 2*time.Second)
		if !ok || got != tc.want {
			t.Errorf("输入 %q → (%q,%v)，期望 (%q,true)", tc.input, got, ok, tc.want)
		}
	}
	// 超时：按 daemon 继续，ok=false
	start := time.Now()
	got, ok := promptModeChoice(io.Discard, blockingReader{}, 100*time.Millisecond)
	if ok || got != modeDaemon {
		t.Fatalf("超时应回退 daemon：(%q,%v)", got, ok)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("超时等待过长: %v", elapsed)
	}
}

// TestFixAnnouncementAddress 应答地址修正：0.0.0.0/127.0.0.1/localhost
// 这类「对端连不上」的自报地址必须替换成回包来源 IP。
func TestFixAnnouncementAddress(t *testing.T) {
	src := &net.UDPAddr{IP: net.ParseIP("192.168.5.7"), Port: 5555}
	cases := []struct{ in, want string }{
		{"http://0.0.0.0:12346", "http://192.168.5.7:12346"},
		{"http://127.0.0.1:12346", "http://192.168.5.7:12346"},
		{"http://localhost:12346", "http://192.168.5.7:12346"},
		{"https://0.0.0.0:12346", "https://192.168.5.7:12346"},
		{"http://10.1.2.3:23456", "http://10.1.2.3:23456"},
	}
	for _, tc := range cases {
		ann := discoveryAnnouncement{Address: tc.in, Port: 12346, TLS: "off"}
		if strings.HasPrefix(tc.in, "https://") {
			ann.TLS = "auto"
		}
		fixAnnouncementAddress(&ann, src)
		if ann.Address != tc.want {
			t.Errorf("fixAnnouncementAddress(%q) = %q，期望 %q", tc.in, ann.Address, tc.want)
		}
	}
}

// blockingReader 永不返回数据的 reader（模拟无输入的终端）。
type blockingReader struct{}

// Read 阻塞直到进程退出。
func (blockingReader) Read(p []byte) (int, error) {
	select {}
}
