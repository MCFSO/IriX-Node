// Daemon 侧配对与发现：初始化、HTTP 接口与「配对令牌」校验。
//
// 端点（docs/mode-split.md）：
//
//	GET    /api/pair/status       管理员：配对状态/已登记后端/当前配对码有效期
//	POST   /api/pair/code         管理员：轮换配对码（明文只返回一次）
//	DELETE /api/pair/backends     管理员：撤销某个后端（其配对令牌立即失效）
//	GET    /api/pair/verify       公开：身份与能力探测（自动发现/后端排错用）
//	POST   /api/pair/claim        公开：后端用配对码登记自己，换取配对令牌
//
// 配对码与配对令牌都只在日志/响应里出现一次，磁盘只保存摘要（pairing_store.go）。
// 配对成功后后端仍需用管理员账户登录：从非内网来源登录管理员时，
// 节点要求同时携带 X-Pair-Token（pairing.requirePairToken，默认 true）。
package main

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"irix/node/internal/timesys"
)

// pairingTokenHeader 配对令牌请求头名。
const pairingTokenHeader = "X-Pair-Token"

// initPairing 初始化配对子系统（仅 daemon 模式调用）。
//
// enabled=false 时只登记状态（接口返回「未启用」），不监听 UDP、不生成配对码。
// 发现服务监听失败只告警：配对仍可通过手填地址完成，不影响节点主功能。
func (d *Daemon) initPairing(enabled, discovery bool, port, codeTTLMinutes int, requirePairToken bool, publicAddress string) error {
	ttl := time.Duration(codeTTLMinutes) * time.Minute
	st := newPairingState(d, enabled, discovery, port, ttl, requirePairToken, publicAddress)
	if err := st.load(); err != nil {
		return err
	}
	d.pairing = st
	if !enabled {
		alog.Printf("配对与自动发现未启用（pairing.enabled=false）：后端无法登记本节点")
		return nil
	}
	if discovery {
		addr := d.pairingListenAddr()
		svc, err := d.startDiscovery(addr)
		if err != nil {
			alog.Printf("警告: 自动发现未启动：%v；后端仍可手填地址 + 配对码连接本节点", err)
		} else {
			st.mu.Lock()
			st.disc = svc
			st.mu.Unlock()
			alog.Printf("自动发现已启动：UDP %s 应答探测（信标间隔 %s），后端可自动扫描到本节点",
				svc.localAddr(), discoveryBeaconInterval)
		}
	}
	plain, issued, rec, err := st.ensureCode()
	if err != nil {
		return err
	}
	if issued {
		d.printPairingCode(plain, rec)
	} else {
		alog.Printf("配对码仍然有效（到期 %s；如需新码：POST /api/pair/code 或重启节点）",
			time.UnixMilli(rec.ExpiresAt).Format("2006-01-02 15:04:05"))
	}
	return nil
}

// pairingListenAddr 计算发现服务的 UDP 监听地址。
//
// 监听全部网卡（0.0.0.0）时才能收到广播探测；绑定到具体内网 IP 时
// 也照用户配置监听该地址（此时仅该网段可达）。
func (d *Daemon) pairingListenAddr() string {
	host := strings.TrimSpace(d.BindHost)
	switch host {
	case "", "localhost", "127.0.0.1", "::1", "[::1]":
		host = "0.0.0.0"
	case "::", "[::]":
		host = "0.0.0.0"
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "0.0.0.0" // 发现协议基于 IPv4 广播
	}
	port := defaultDiscoveryPort
	if d.pairing != nil && d.pairing.discoveryPort > 0 {
		port = d.pairing.discoveryPort
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// printPairingCode 在终端打印配对码（仅此一次；磁盘只留摘要）。
func (d *Daemon) printPairingCode(code string, rec pairingCodeRecord) {
	addr := ""
	if d.pairing != nil {
		addr = d.pairing.pairingAddress()
	}
	alog.Printf("======================================================")
	alog.Printf("配对码（仅此一次显示，用于让管理后端登记本节点）：")
	alog.Printf("")
	alog.Printf("  配对码: %s", code)
	alog.Printf("  有效期: %s（到期时间 %s）",
		d.pairing.codeTTL, time.UnixMilli(rec.ExpiresAt).Format("2006-01-02 15:04:05"))
	alog.Printf("  节点地址: %s", addr)
	alog.Printf("")
	alog.Printf("在后端执行：POST /api/backend/daemons")
	alog.Printf("  {\"address\":\"%s\",\"pairingCode\":\"%s\",\"adminUsername\":\"<本节点管理员>\",\"adminPassword\":\"<密码>\"}", addr, code)
	alog.Printf("注意: 配对只建立信任，管理仍需**本节点管理员账户**登录（双重凭据）")
	alog.Printf("======================================================")
}

// stopPairing 关闭发现服务（幂等；随节点优雅关停调用）。
// disc 字段与 handlePairStatus 的读取共享 p.mu：关停时可能在途请求正读它。
func (d *Daemon) stopPairing() {
	if d.pairing == nil {
		return
	}
	d.pairing.mu.Lock()
	svc := d.pairing.disc
	d.pairing.disc = nil
	d.pairing.mu.Unlock()
	if svc != nil {
		svc.stop()
	}
}

// pairedBackendRequest 解析请求携带的配对令牌；命中返回对应后端。
func (d *Daemon) pairedBackendRequest(r *http.Request) *pairedBackend {
	if d.pairing == nil {
		return nil
	}
	return d.pairing.backendByToken(r.Header.Get(pairingTokenHeader))
}

// pairingLoginError 判断本次管理员登录是否必须补配对令牌。
//
// 规则：仅当「节点启用配对 + requirePairToken 开启 + 来源不是内网」时要求
// 携带有效的 X-Pair-Token。内网来源保持原有体验（本机/LAN 面板直接密码登录），
// 跨网段/公网来源则必须先是「被配对码授权过的后端」。
// 返回空串表示放行；非空为拒绝原因。
func (d *Daemon) pairingLoginError(r *http.Request) string {
	if d.pairing == nil || !d.pairing.enabled || !d.pairing.requirePairToken {
		return ""
	}
	if adminIntranetAllowed(clientIP(r)) {
		return ""
	}
	if d.pairedBackendRequest(r) != nil {
		return ""
	}
	return "该节点要求先配对：管理员账户从非内网来源登录必须携带有效配对令牌（" +
		pairingTokenHeader + "），请在后端用配对码登记本节点后重试"
}

// registerPairingRoutes 注册配对相关路由（daemon 模式）。
//
// 路由始终注册：配对未启用时由处理器返回 503「未启用」，
// 这样端点权限目录（perm）与实际路由在任何配置下都保持一致。
func (d *Daemon) registerPairingRoutes(mux *http.ServeMux) {
	perm("配对", "GET /api/pair/status", "查看配对状态与已登记后端")
	mux.HandleFunc("GET /api/pair/status", d.auth(d.handlePairStatus))
	perm("配对", "POST /api/pair/code", "轮换配对码")
	mux.HandleFunc("POST /api/pair/code", d.auth(d.handlePairRotateCode))
	perm("配对", "DELETE /api/pair/backends", "撤销已配对后端")
	mux.HandleFunc("DELETE /api/pair/backends", d.auth(d.handlePairRevokeBackend))
	// 公开端点（免会话认证）：自动发现与后端配对握手入口，
	// 由配对码本身承担授权，不进入端点权限目录（qa_perms_test 豁免）。
	mux.HandleFunc("GET /api/pair/verify", d.handlePairVerify)
	mux.HandleFunc("POST /api/pair/claim", d.handlePairClaim)
}

// requirePairing 取出配对状态；未启用时写 503 并返回 nil。
func (d *Daemon) requirePairing(w http.ResponseWriter) *pairingState {
	if d.pairing == nil || !d.pairing.enabled {
		writeError(w, http.StatusServiceUnavailable, errPairingDisabled.Error())
		return nil
	}
	return d.pairing
}

// pairStatusResponse 配对状态响应（不含配对码明文）。
type pairStatusResponse struct {
	Enabled           bool             `json:"enabled"`
	Discovery         bool             `json:"discovery"`
	DiscoveryPort     int              `json:"discoveryPort,omitempty"`
	Address           string           `json:"address"`
	RequirePairToken  bool             `json:"requirePairToken"`
	CodeTTLSeconds    int              `json:"codeTTLSeconds"`
	Code              map[string]any   `json:"code"`
	Backends          []map[string]any `json:"backends"`
	AccountAuthNeeded bool             `json:"accountAuthRequired"`
}

// handlePairStatus 查看配对状态。
// GET /api/pair/status
func (d *Daemon) handlePairStatus(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	p := d.requirePairing(w)
	if p == nil {
		return
	}
	now := timesys.Now()
	p.mu.Lock()
	code := p.code
	ttl := p.codeTTL
	discoveryRunning := p.disc != nil
	p.mu.Unlock()
	valid := code.Hash != "" && code.Uses < code.MaxUses && now.UnixMilli() < code.ExpiresAt
	backends := p.backendsSnapshot()
	items := make([]map[string]any, 0, len(backends))
	for _, be := range backends {
		items = append(items, map[string]any{
			"id":         be.ID,
			"name":       be.Name,
			"version":    be.Version,
			"pairedAt":   be.PairedAt,
			"lastSeenAt": be.LastSeenAt,
			"lastIp":     be.LastIP,
		})
	}
	resp := pairStatusResponse{
		Enabled:           true,
		Discovery:         discoveryRunning,
		DiscoveryPort:     p.discoveryPort,
		Address:           p.pairingAddress(),
		RequirePairToken:  p.requirePairToken,
		CodeTTLSeconds:    int(ttl / time.Second),
		Code:              map[string]any{"valid": valid, "issuedAt": code.IssuedAt, "expiresAt": code.ExpiresAt, "uses": code.Uses, "maxUses": code.MaxUses},
		Backends:          items,
		AccountAuthNeeded: true,
	}
	writeOK(w, resp)
}

// handlePairRotateCode 轮换配对码（明文只返回一次）。
// POST /api/pair/code?maxUses=1
func (d *Daemon) handlePairRotateCode(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	p := d.requirePairing(w)
	if p == nil {
		return
	}
	maxUses := atoiDefault(queryParam(r, "maxUses"), defaultPairingMaxUses)
	if maxUses < 1 {
		maxUses = 1
	}
	if maxUses > 100 {
		maxUses = 100
	}
	code, rec, err := p.rotateCode(maxUses)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	d.auditLogf("配对 | 管理员 %s 轮换配对码（可用 %d 次，到期 %s）",
		identityName(r), maxUses, time.UnixMilli(rec.ExpiresAt).Format(time.RFC3339))
	writeOK(w, map[string]any{
		"code":      code,
		"expiresAt": rec.ExpiresAt,
		"maxUses":   rec.MaxUses,
		"address":   p.pairingAddress(),
		"message":   "配对码仅此一次显示；后端登记时还需要本节点的管理员账户",
	})
}

// handlePairRevokeBackend 撤销一个已配对后端。
// DELETE /api/pair/backends?backendId=xxx
func (d *Daemon) handlePairRevokeBackend(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	p := d.requirePairing(w)
	if p == nil {
		return
	}
	id := queryParam(r, "backendId")
	if id == "" {
		writeError(w, http.StatusBadRequest, "缺少 backendId 参数")
		return
	}
	if !p.revoke(id) {
		writeError(w, http.StatusNotFound, "未找到该后端: "+id)
		return
	}
	d.auditLogf("配对 | 管理员 %s 撤销后端 %s 的配对", identityName(r), id)
	writeOK(w, map[string]any{"revoked": true, "backendId": id})
}

// identityName 取当前请求的账户名（审计日志用；未认证返回 "-"）。
func identityName(r *http.Request) string {
	if id := identityOf(r); id != nil && id.username != "" {
		return id.username
	}
	return "-"
}

// pairClaimRequest 后端登记请求体。
type pairClaimRequest struct {
	Code           string `json:"code"`
	BackendID      string `json:"backendId"`
	BackendName    string `json:"backendName"`
	BackendVersion string `json:"backendVersion"`
}

// handlePairClaim 后端用配对码登记自己。
// POST /api/pair/claim body: {code, backendId, backendName, backendVersion}
func (d *Daemon) handlePairClaim(w http.ResponseWriter, r *http.Request) {
	p := d.requirePairing(w)
	if p == nil {
		return
	}
	ip := clientIP(r)
	// 配对码在线爆破防护：按来源 IP + 全局双维度限速。
	if !p.fails.allow(ip) {
		writeError(w, http.StatusTooManyRequests, "配对尝试过于频繁，请 10 分钟后再试")
		return
	}
	var req pairClaimRequest
	if err := parseJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式错误: "+err.Error())
		return
	}
	be, token, err := p.claim(req.Code, req.BackendID, req.BackendName, req.BackendVersion, ip)
	if err != nil {
		switch {
		case errors.Is(err, errPairingDisabled):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		case errors.Is(err, errPairingCodeInvalid):
			p.fails.fail(ip)
			d.auditLogf("配对 | 来源 %s 配对码校验失败（后端 id %q）", ip, req.BackendID)
			writeError(w, http.StatusForbidden, err.Error())
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	p.fails.reset(ip)
	d.auditLogf("配对 | 后端 %s（%s，%s）已登记，来源 %s", be.Name, be.ID, be.Version, ip)
	writeOK(w, map[string]any{
		"daemonId":            d.UUID,
		"daemonName":          d.discoveryAnnouncement().Name,
		"nodeVersion":         Version,
		"address":             p.pairingAddress(),
		"pairToken":           token,
		"tlsFingerprint":      d.tlsFingerprintValue(),
		"accountAuthRequired": true,
		"expiresAt":           0,
		"message":             "配对成功：请继续用本节点管理员账户调用 POST /api/auth/login（携带 X-Pair-Token）",
	})
}

// pairVerifyResponse 公开探测响应（发现应答 + 配对/登录要求）。
type pairVerifyResponse struct {
	discoveryAnnouncement
	Paired              bool `json:"paired"`
	AccountAuthRequired bool `json:"accountAuthRequired"`
}

// handlePairVerify 公开身份探测：后端/前端据此确认「这是一个可配对的 IriX Daemon」。
// GET /api/pair/verify
func (d *Daemon) handlePairVerify(w http.ResponseWriter, r *http.Request) {
	ann := d.discoveryAnnouncement()
	writeOK(w, pairVerifyResponse{
		discoveryAnnouncement: ann,
		Paired:                len(d.pairingBackends()) > 0,
		AccountAuthRequired:   true,
	})
}

// pairingBackends 已登记后端的快照（未启用时为空）。
func (d *Daemon) pairingBackends() []pairedBackend {
	if d.pairing == nil {
		return nil
	}
	return d.pairing.backendsSnapshot()
}
