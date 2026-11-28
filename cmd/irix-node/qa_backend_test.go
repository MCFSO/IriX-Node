// 管理后端模式测试（docs/mode-split.md）：
//   - 登记流程：探测 → 配对码 claim → 管理员登录 → 落盘（凭据必须加密）；
//   - 非管理员账户禁止访问后端管理通道；
//   - 错误配对码 / 缺少管理员凭据时不写入登记表；
//   - 聚合视图（daemons/overview/instances）与反向代理；
//   - 移除登记时同步撤销 Daemon 侧配对；
//   - 两种模式的路由隔离与 /api/mode 探测。

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newBackendTestDaemon 构造后端模式的测试实例（数据面已初始化，管理员会话就绪）。
func newBackendTestDaemon(t *testing.T) *Daemon {
	t.Helper()
	d, _ := newTestDaemon(t)
	d.Mode = modeBackend
	ensureTestAuth(t, d)
	if err := d.initBackend(backendRuntimeConfig{Discovery: false, DiscoveryPort: defaultDiscoveryPort, TimeoutSeconds: 10}); err != nil {
		t.Fatalf("初始化后端数据面失败: %v", err)
	}
	t.Cleanup(d.backend.shutDown)
	return d
}

// newPairingDaemonServer 构造启用配对的节点并返回其测试服务器 + 一枚新配对码。
func newPairingDaemonServer(t *testing.T) (*Daemon, *httptest.Server, string) {
	t.Helper()
	d, _ := newTestDaemon(t)
	d.Port = 12346
	d.BindHost = "127.0.0.1"
	if err := d.initPairing(true, false, defaultDiscoveryPort, 15, true, ""); err != nil {
		t.Fatalf("初始化配对失败: %v", err)
	}
	t.Cleanup(d.stopPairing)
	srv := newTestServer(t, d)
	t.Cleanup(srv.Close)
	code, _, err := d.pairing.rotateCode(1)
	if err != nil {
		t.Fatalf("轮换配对码失败: %v", err)
	}
	return d, srv, code
}

// backendJSONRequest 带后端管理员会话调用后端路由，返回状态码与 data 原文。
func backendJSONRequest(t *testing.T, srv *httptest.Server, method, path, token string, body io.Reader) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, body)
	if err != nil {
		t.Fatalf("构造请求失败: %v", err)
	}
	req.Header.Set("X-Auth-Token", token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	resp, err := testClient.Do(req)
	if err != nil {
		t.Fatalf("请求 %s 失败: %v", path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

// TestBackendRegisterAndProxy 完整链路：配对登记 → 聚合 → 反代 → 移除。
func TestBackendRegisterAndProxy(t *testing.T) {
	d, daemonSrv, code := newPairingDaemonServer(t)
	bd := newBackendTestDaemon(t)
	b := bd.backend

	dm, err := b.add(backendAddRequest{
		Address:        daemonSrv.URL,
		PairingCode:    code,
		AdminUsername:  qaTestAdminUser,
		AdminPassword:  qaTestAdminPass,
		Name:           "测试节点",
		TLSFingerprint: "",
	})
	if err != nil {
		t.Fatalf("登记 Daemon 失败: %v", err)
	}
	if dm.ID != d.UUID {
		t.Fatalf("登记的 daemonId 应为节点 uuid：%q != %q", dm.ID, d.UUID)
	}
	if dm.Name != "测试节点" || dm.Address != daemonSrv.URL {
		t.Fatalf("登记记录异常: %+v", dm)
	}
	if len(d.pairingBackends()) != 1 {
		t.Fatalf("Daemon 侧应记录 1 个已配对后端，实际 %d", len(d.pairingBackends()))
	}

	// 凭据必须加密落盘：不能出现管理员密码 / 配对令牌明文。
	raw, err := os.ReadFile(filepath.Join(bd.DataDir, "backend", "daemons.json"))
	if err != nil {
		t.Fatalf("读取 daemons.json 失败: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, qaTestAdminPass) {
		t.Fatalf("daemons.json 泄漏了管理员密码明文: %s", text)
	}
	if !strings.Contains(text, "v1:") {
		t.Fatalf("daemons.json 中凭据应为 v1 密文: %s", text)
	}
	if token := d.pairingBackends()[0].TokenHash; token == "" || strings.Contains(text, token) {
		t.Fatalf("配对令牌摘要不应以裸摘要形式出现或缺失: %q", token)
	}

	// 后端 HTTP 通道
	mux := http.NewServeMux()
	bd.RegisterBackendRoutes(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	token := qaTestToken()

	// /api/mode 公开可探测
	if status, data := backendJSONRequest(t, srv, http.MethodGet, "/api/mode", "", nil); status != http.StatusOK ||
		!strings.Contains(string(data), `"backend"`) {
		t.Fatalf("/api/mode 应报告 backend: %d %s", status, data)
	}

	// 聚合概览
	status, data := backendJSONRequest(t, srv, http.MethodGet, "/api/backend/overview", token, nil)
	if status != http.StatusOK {
		t.Fatalf("后端概览失败: %d %s", status, data)
	}
	var overview struct {
		Status int `json:"status"`
		Data   struct {
			Backend struct {
				ID string `json:"id"`
			} `json:"backend"`
			Daemons struct {
				Total  int `json:"total"`
				Online int `json:"online"`
			} `json:"daemons"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &overview); err != nil {
		t.Fatalf("解析概览失败: %v（%s）", err, data)
	}
	if overview.Data.Backend.ID != b.id.ID {
		t.Fatalf("后端身份不一致: %+v", overview.Data.Backend)
	}
	if overview.Data.Daemons.Total != 1 || overview.Data.Daemons.Online != 1 {
		t.Fatalf("聚合计数异常: %+v", overview.Data.Daemons)
	}

	// 列表 + 详情 + 刷新
	status, data = backendJSONRequest(t, srv, http.MethodGet, "/api/backend/daemons", token, nil)
	if status != http.StatusOK || !strings.Contains(string(data), "测试节点") {
		t.Fatalf("Daemon 列表异常: %d %s", status, data)
	}
	status, data = backendJSONRequest(t, srv, http.MethodGet, "/api/backend/daemons/"+dm.ID, token, nil)
	if status != http.StatusOK || !strings.Contains(string(data), `"online":true`) {
		t.Fatalf("Daemon 详情异常: %d %s", status, data)
	}
	status, data = backendJSONRequest(t, srv, http.MethodPost, "/api/backend/daemons/refresh", token, nil)
	if status != http.StatusOK {
		t.Fatalf("刷新失败: %d %s", status, data)
	}

	// 聚合实例列表（节点上没有实例 → 0 条）
	status, data = backendJSONRequest(t, srv, http.MethodGet, "/api/backend/instances", token, nil)
	if status != http.StatusOK {
		t.Fatalf("聚合实例失败: %d %s", status, data)
	}
	var instAgg struct {
		Data struct {
			Items  []any `json:"items"`
			Errors []any `json:"errors"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &instAgg); err != nil {
		t.Fatalf("解析实例聚合失败: %v（%s）", err, data)
	}
	if len(instAgg.Data.Items) != 0 || len(instAgg.Data.Errors) != 0 {
		t.Fatalf("空节点的实例聚合应无条目/无错误: %s", data)
	}

	// 反代：/api/backend/proxy/{id}/api/overview 应返回节点的统一信封
	status, data = backendJSONRequest(t, srv, http.MethodGet,
		"/api/backend/proxy/"+dm.ID+"/api/overview?x=1", token, nil)
	if status != http.StatusOK {
		t.Fatalf("反代失败: %d %s", status, data)
	}
	var proxied struct {
		Status int `json:"status"`
		Data   struct {
			Version string `json:"version"`
			Remote  []any  `json:"remote"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &proxied); err != nil {
		t.Fatalf("反代响应不是节点信封: %v（%s）", err, data)
	}
	if proxied.Status != 200 || proxied.Data.Version == "" || len(proxied.Data.Remote) == 0 {
		t.Fatalf("反代响应内容异常: %s", data)
	}

	// 反代未登记的 daemonId → 404
	if status, _ = backendJSONRequest(t, srv, http.MethodGet, "/api/backend/proxy/nope/api/overview", token, nil); status != http.StatusNotFound {
		t.Fatalf("未知 daemonId 应 404，实际 %d", status)
	}

	// 单地址探测（发现接口的排错路径）：已登记标记应为 true
	status, data = backendJSONRequest(t, srv, http.MethodGet,
		"/api/backend/discover?address="+daemonSrv.URL, token, nil)
	if status != http.StatusOK || !strings.Contains(string(data), `"registered":true`) {
		t.Fatalf("单地址探测异常: %d %s", status, data)
	}

	// 移除登记：Daemon 侧配对记录也应被撤销
	status, data = backendJSONRequest(t, srv, http.MethodDelete, "/api/backend/daemons?daemonId="+dm.ID, token, nil)
	if status != http.StatusOK {
		t.Fatalf("移除登记失败: %d %s", status, data)
	}
	if !strings.Contains(string(data), `"revokedOnDaemon":true`) {
		t.Fatalf("移除时应撤销 Daemon 侧配对: %s", data)
	}
	if len(b.list()) != 0 {
		t.Fatalf("移除后登记表应为空: %+v", b.list())
	}
	if len(d.pairingBackends()) != 0 {
		t.Fatalf("Daemon 侧配对记录应被撤销: %+v", d.pairingBackends())
	}
}

// TestBackendRejectsNonAdmin 非管理员账户不能使用后端管理通道。
func TestBackendRejectsNonAdmin(t *testing.T) {
	bd := newBackendTestDaemon(t)
	if err := bd.accounts.createAccount("qa-viewer", "qa-viewer"+qaTestAdminPass, false); err != nil {
		t.Fatalf("创建普通账户失败: %v", err)
	}
	viewerToken := "viewer" + "-token"
	bd.accounts.putSession(viewerToken, accountSession{
		Username:  "qa-viewer",
		ExpiresAt: time.Now().Add(time.Hour).UnixMilli(),
	}, accountSessionTTL)

	mux := http.NewServeMux()
	bd.RegisterBackendRoutes(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	for _, path := range []string{
		"/api/backend/overview",
		"/api/backend/daemons",
		"/api/backend/discover",
		"/api/backend/instances",
		"/api/backend/proxy/x/api/overview",
	} {
		if status, data := backendJSONRequest(t, srv, http.MethodGet, path, viewerToken, nil); status != http.StatusForbidden {
			t.Errorf("普通账户访问 %s 应 403，实际 %d（%s）", path, status, data)
		}
	}
	// 未认证同样拒绝
	if status, _ := backendJSONRequest(t, srv, http.MethodGet, "/api/backend/overview", "", nil); status != http.StatusForbidden {
		t.Errorf("未认证访问应 403，实际 %d", status)
	}
	// 管理员可访问
	if status, data := backendJSONRequest(t, srv, http.MethodGet, "/api/backend/overview", qaTestToken(), nil); status != http.StatusOK {
		t.Errorf("管理员访问应 200，实际 %d（%s）", status, data)
	}
}

// TestBackendAddValidation 错误配对码 / 缺少管理员凭据 / 重复登记的处理。
func TestBackendAddValidation(t *testing.T) {
	d, daemonSrv, code := newPairingDaemonServer(t)
	bd := newBackendTestDaemon(t)
	b := bd.backend

	// 缺少管理员凭据
	if _, err := b.add(backendAddRequest{Address: daemonSrv.URL, PairingCode: code}); err == nil {
		t.Fatalf("缺少管理员凭据应失败")
	}
	// 缺少配对码
	if _, err := b.add(backendAddRequest{Address: daemonSrv.URL, AdminUsername: qaTestAdminUser, AdminPassword: qaTestAdminPass}); err == nil {
		t.Fatalf("缺少配对码应失败")
	}
	// 错误配对码
	if _, err := b.add(backendAddRequest{
		Address: daemonSrv.URL, PairingCode: "AAAAA-AAAAA",
		AdminUsername: qaTestAdminUser, AdminPassword: qaTestAdminPass,
	}); err == nil || !strings.Contains(err.Error(), "配对码") {
		t.Fatalf("错误配对码应失败并提示配对码，实际 %v", err)
	}
	// 无效地址 / 非 IriX 目标
	if _, err := b.add(backendAddRequest{
		Address: "ftp://example.invalid", PairingCode: code,
		AdminUsername: qaTestAdminUser, AdminPassword: qaTestAdminPass,
	}); err == nil {
		t.Fatalf("非 http(s) 地址应失败")
	}
	// 这些失败都不应留下登记记录
	if len(b.list()) != 0 {
		t.Fatalf("失败的登记不应写入登记表: %+v", b.list())
	}

	// 正常登记一次
	if _, err := b.add(backendAddRequest{
		Address: daemonSrv.URL, PairingCode: code,
		AdminUsername: qaTestAdminUser, AdminPassword: qaTestAdminPass,
	}); err != nil {
		t.Fatalf("正常登记失败: %v", err)
	}
	// 重复登记同一 daemonId：换一枚有效配对码再试，必须因「已登记」被拒绝，
	// 而不是留下第二条记录。
	newCode, _, rerr := d.pairing.rotateCode(1)
	if rerr != nil {
		t.Fatalf("轮换配对码失败: %v", rerr)
	}
	_, derr := b.add(backendAddRequest{
		Address: daemonSrv.URL, PairingCode: newCode,
		AdminUsername: qaTestAdminUser, AdminPassword: qaTestAdminPass,
	})
	if derr == nil || !strings.Contains(derr.Error(), "已登记") {
		t.Fatalf("重复登记应提示已登记，实际 %v", derr)
	}
	if len(b.list()) != 1 {
		t.Fatalf("重复登记不应产生第二条记录: %d", len(b.list()))
	}
}

// TestBackendAddressNormalization 地址规范化。
func TestBackendAddressNormalization(t *testing.T) {
	cases := []struct{ in, want string }{
		{"192.168.1.5:12346", "http://192.168.1.5:12346"},
		{"http://192.168.1.5:12346/", "http://192.168.1.5:12346"},
		{"https://node.example.com/irix/", "https://node.example.com/irix"},
		{"  http://127.0.0.1:1  ", "http://127.0.0.1:1"},
	}
	for _, tc := range cases {
		got, err := normalizeDaemonAddress(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("normalizeDaemonAddress(%q) = %q,%v；期望 %q", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "ftp://x", "http://"} {
		if _, err := normalizeDaemonAddress(bad); err == nil {
			t.Errorf("非法地址 %q 应报错", bad)
		}
	}
}

// TestBackendAndDaemonRouteIsolation 两种模式的路由表互不暴露。
func TestBackendAndDaemonRouteIsolation(t *testing.T) {
	bd := newBackendTestDaemon(t)
	bmux := http.NewServeMux()
	bd.RegisterBackendRoutes(bmux)
	bsrv := httptest.NewServer(bmux)
	t.Cleanup(bsrv.Close)
	// 后端模式没有节点侧接口
	for _, path := range []string{"/api/overview", "/api/instance", "/api/files/list"} {
		if status, _ := backendJSONRequest(t, bsrv, http.MethodGet, path, qaTestToken(), nil); status != http.StatusNotFound {
			t.Errorf("后端模式不应暴露 %s（实际 %d）", path, status)
		}
	}

	d, _ := newTestDaemon(t)
	dmux := http.NewServeMux()
	d.RegisterRoutes(dmux)
	dsrv := httptest.NewServer(dmux)
	t.Cleanup(dsrv.Close)
	// 节点模式没有后端管理通道
	for _, path := range []string{"/api/backend/overview", "/api/backend/daemons"} {
		if status, _ := backendJSONRequest(t, dsrv, http.MethodGet, path, qaTestToken(), nil); status != http.StatusNotFound {
			t.Errorf("节点模式不应暴露 %s（实际 %d）", path, status)
		}
	}
	// 节点模式的 /api/mode 报告 daemon
	if status, data := backendJSONRequest(t, dsrv, http.MethodGet, "/api/mode", "", nil); status != http.StatusOK ||
		!strings.Contains(string(data), `"daemon"`) {
		t.Errorf("/api/mode 应报告 daemon: %d %s", status, data)
	}
}
