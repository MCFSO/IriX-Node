// 管理后端模式（-mode backend）：路由、聚合视图与 Daemon 登记管理。
//
// 后端不运行任何实例，只做三件事：
//  1. **发现**：UDP 扫描局域网里的 Daemon（GET /api/backend/discover）；
//  2. **登记**：用 Daemon 的配对码 + Daemon 管理员账户把它纳入管理
//     （POST /api/backend/daemons），凭据加密落盘（backend_store.go）；
//  3. **转发/聚合**：把前端请求按 daemonId 反代到对应 Daemon
//     （/api/backend/proxy/{daemonId}/...），并给出跨节点聚合视图。
//
// 鉴权模型（硬约束）：后端自身必须用管理员账户登录（POST /api/auth/login），
// 所有 /api/backend/* 端点都只允许管理员账户；连接 Daemon 时同样必须使用
// Daemon 的管理员账户 —— 普通账户即使持有配对令牌也会被 Daemon 拒绝。
package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"irix/node/internal/timesys"
)

// backendRuntimeConfig 后端模式运行参数（来自 config.backend / 命令行）。
type backendRuntimeConfig struct {
	Discovery      bool // 是否允许扫描局域网 Daemon
	DiscoveryPort  int  // 发现 UDP 端口
	TimeoutSeconds int  // 单次 Daemon 请求超时
}

// initBackend 初始化后端数据面（登记表、主密钥、身份）。
func (d *Daemon) initBackend(cfg backendRuntimeConfig) error {
	st, err := newBackendState(d, cfg.Discovery, cfg.DiscoveryPort, cfg.TimeoutSeconds)
	if err != nil {
		return err
	}
	d.backend = st
	return nil
}

// adminAuth 后端管理通道包装器：必须是管理员账户，且遵守管理员内网限制。
//
// 后端端点**不进入**端点权限目录（perm()）：它们是后端自身的控制通道，
// 语义是「管理员专属」，而不是「可按账户逐端点开关」。这样也避免把后端
// 路由混进节点（daemon）的权限目录，让 qa_perms_test 的正反向校验保持干净。
func (d *Daemon) adminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.accounts == nil {
			writeError(w, http.StatusServiceUnavailable, "账户系统未启用")
			return
		}
		id := d.authenticate(r)
		if id == nil {
			writeError(w, http.StatusForbidden, "未认证或会话已过期（请先登录 POST /api/auth/login）")
			return
		}
		if !id.isAdmin {
			writeError(w, http.StatusForbidden, "管理后端只允许管理员账户访问")
			return
		}
		if d.AdminIntranetOnly && !adminIntranetAllowed(clientIP(r)) {
			writeError(w, http.StatusForbidden, "管理员账户仅允许从内网地址（RFC 1918）访问，当前来源不在允许范围内")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next(w, withIdentity(r, id))
	}
}

// RegisterBackendRoutes 注册后端模式路由。
//
// 与 daemon 模式共用账户子系统（登录/账户管理）与 /api/mode 探测端点；
// 实例、文件、容器、保险库、兼容层等节点侧能力在后端模式下不存在。
func (d *Daemon) RegisterBackendRoutes(mux *http.ServeMux) {
	// 公开：模式探测（前端据此决定展示「节点」还是「后端」界面）
	mux.HandleFunc("GET /api/mode", d.handleModeInfo)
	// 切换模式（管理员）：写入 {data}/mode.json，重启后生效
	mux.HandleFunc("POST /api/mode/switch", d.adminAuth(d.handleModeSwitch))
	// 账户路由（含公开登录入口 POST /api/auth/login、自身信息/改密/账户 CRUD）
	d.registerAccountRoutes(mux)
	// 设备绑定（与节点同一套协议）：后端管理员也可要求 TOTP 之外的设备密钥登录。
	d.registerDeviceRoutes(mux)

	// 后端管理通道（仅管理员）
	mux.HandleFunc("GET /api/backend/overview", d.adminAuth(d.handleBackendOverview))
	mux.HandleFunc("GET /api/backend/daemons", d.adminAuth(d.handleBackendDaemonsList))
	mux.HandleFunc("POST /api/backend/daemons", d.adminAuth(d.handleBackendDaemonAdd))
	mux.HandleFunc("DELETE /api/backend/daemons", d.adminAuth(d.handleBackendDaemonDelete))
	mux.HandleFunc("POST /api/backend/daemons/refresh", d.adminAuth(d.handleBackendDaemonsRefresh))
	mux.HandleFunc("GET /api/backend/daemons/{id}", d.adminAuth(d.handleBackendDaemonDetail))
	mux.HandleFunc("GET /api/backend/discover", d.adminAuth(d.handleBackendDiscover))
	mux.HandleFunc("GET /api/backend/instances", d.adminAuth(d.handleBackendInstances))
	// 反代通道：任意方法、任意子路径
	mux.HandleFunc("/api/backend/proxy/{daemonId}/{path...}", d.adminAuth(d.handleBackendProxy))
}

// handleModeInfo 返回当前运行模式（公开端点，不含任何敏感信息）。
// GET /api/mode
func (d *Daemon) handleModeInfo(w http.ResponseWriter, r *http.Request) {
	mode := d.Mode
	if mode == "" {
		mode = modeDaemon
	}
	hostname, _ := os.Hostname()
	info := map[string]any{
		"mode":     mode,
		"version":  Version,
		"hostname": hostname,
		"time":     timesys.Now().UnixMilli(),
	}
	if d.pairing != nil {
		info["pairing"] = d.pairing.enabled
		info["pairingRequired"] = d.pairing.requirePairToken
	}
	if d.backend != nil {
		info["daemons"] = len(d.backend.list())
	}
	writeOK(w, info)
}

// requireBackend 取得后端数据面；未初始化时写 503 并返回 nil。
func (d *Daemon) requireBackend(w http.ResponseWriter) *backendState {
	if d.backend == nil {
		writeError(w, http.StatusServiceUnavailable, "后端模式未启用（请用 -mode backend 启动）")
		return nil
	}
	return d.backend
}

// daemonPublic 把登记记录转成对外视图（绝不包含密码/配对令牌密文）。
func daemonPublic(dm *backendDaemon) map[string]any {
	if dm == nil {
		return nil
	}
	return map[string]any{
		"id":             dm.ID,
		"name":           dm.Name,
		"address":        dm.Address,
		"adminUsername":  dm.AdminUser,
		"tls":            dm.TLSFingerprint != "",
		"tlsFingerprint": dm.TLSFingerprint,
		"nodeVersion":    dm.NodeVersion,
		"nodeName":       dm.NodeName,
		"pairedAt":       dm.PairedAt,
		"lastSeenAt":     dm.LastSeenAt,
		"lastError":      dm.LastError,
		"hasCredentials": dm.AdminPassEnc != "" && dm.PairTokenEnc != "",
	}
}

// handleBackendOverview 后端自身概览。
// GET /api/backend/overview
func (d *Daemon) handleBackendOverview(w http.ResponseWriter, r *http.Request) {
	b := d.requireBackend(w)
	if b == nil {
		return
	}
	hostname, _ := os.Hostname()
	list := b.list()
	online := 0
	instances := 0
	for _, s := range b.summaries(list) {
		if s.Online {
			online++
			instances += s.Instances
		}
	}
	writeOK(w, map[string]any{
		"mode":    modeBackend,
		"version": Version,
		"backend": map[string]any{
			"id":        b.id.ID,
			"name":      b.id.Name,
			"createdAt": b.id.CreatedAt,
		},
		"host": map[string]any{
			"hostname": hostname,
			"os":       runtime.GOOS,
			"arch":     runtime.GOARCH,
			"go":       runtime.Version(),
			"pid":      os.Getpid(),
			"uptime":   int64(timesys.Since(d.StartedAt).Seconds()),
			"cwd":      d.DataDir,
		},
		"discovery": map[string]any{
			"enabled": b.discoveryEnabled,
			"port":    b.discoveryPort,
		},
		"daemons": map[string]any{
			"total":     len(list),
			"online":    online,
			"instances": instances,
		},
		"time": timesys.Now().UnixMilli(),
	})
}

// summaries 并行拉取每台 Daemon 的概览，生成聚合状态（最多 8 路并发）。
func (b *backendState) summaries(list []*backendDaemon) []daemonSummary {
	out := make([]daemonSummary, len(list))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, dm := range list {
		wg.Add(1)
		go func(i int, dm *backendDaemon) {
			defer wg.Done()
			defer recoverLog("后端聚合 Daemon 概览")
			sem <- struct{}{}
			defer func() { <-sem }()
			s := daemonSummary{
				ID:          dm.ID,
				Name:        dm.Name,
				Address:     dm.Address,
				NodeVersion: dm.NodeVersion,
				NodeName:    dm.NodeName,
				TLS:         dm.TLSFingerprint != "",
				PairedAt:    dm.PairedAt,
				LastSeenAt:  dm.LastSeenAt,
				LastError:   dm.LastError,
				Instances:   0,
				Running:     0,
				Hostname:    "",
			}
			ov, err := b.overview(dm)
			if err != nil {
				s.Online = false
				s.LastError = err.Error()
				out[i] = s
				return
			}
			s.Online = true
			if v, ok := ov["version"].(string); ok && v != "" {
				s.NodeVersion = v
			}
			if sys, ok := ov["system"].(map[string]any); ok {
				if hn, ok := sys["hostname"].(string); ok {
					s.Hostname = hn
				}
				if cpu, ok := sys["cpuUsage"]; ok {
					s.CPUUsage = cpu
				}
				if mem, ok := sys["memUsage"]; ok {
					s.MemUsage = mem
				}
			}
			if remote, ok := ov["remote"].([]any); ok && len(remote) > 0 {
				if first, ok := remote[0].(map[string]any); ok {
					if inst, ok := first["instance"].(map[string]any); ok {
						s.Running = intOf(inst["running"])
						s.Instances = intOf(inst["total"])
					}
				}
			}
			out[i] = s
		}(i, dm)
	}
	wg.Wait()
	return out
}

// intOf 把 JSON 数字（float64）安全转成 int。
func intOf(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}

// handleBackendDaemonsList 列出已登记 Daemon 及其在线状态。
// GET /api/backend/daemons
func (d *Daemon) handleBackendDaemonsList(w http.ResponseWriter, r *http.Request) {
	b := d.requireBackend(w)
	if b == nil {
		return
	}
	list := b.list()
	writeOK(w, map[string]any{
		"items": b.summaries(list),
		"total": len(list),
	})
}

// handleBackendDaemonDetail 单台 Daemon 详情（含最近错误）。
// GET /api/backend/daemons/{id}
func (d *Daemon) handleBackendDaemonDetail(w http.ResponseWriter, r *http.Request) {
	b := d.requireBackend(w)
	if b == nil {
		return
	}
	dm := b.find(r.PathValue("id"))
	if dm == nil {
		writeError(w, http.StatusNotFound, "未登记的 Daemon: "+r.PathValue("id"))
		return
	}
	item := map[string]any{"daemon": daemonPublic(dm)}
	if ov, err := b.overview(dm); err != nil {
		item["online"] = false
		item["error"] = err.Error()
	} else {
		item["online"] = true
		item["overview"] = ov
	}
	writeOK(w, item)
}

// handleBackendDaemonAdd 登记一台 Daemon（配对码 + Daemon 管理员账户）。
// POST /api/backend/daemons body:
//
//	{address, pairingCode, adminUsername, adminPassword, name?, tlsFingerprint?}
func (d *Daemon) handleBackendDaemonAdd(w http.ResponseWriter, r *http.Request) {
	b := d.requireBackend(w)
	if b == nil {
		return
	}
	var req backendAddRequest
	if err := parseJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式错误: "+err.Error())
		return
	}
	dm, err := b.add(req)
	if err != nil {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, errDaemonUnreachable):
			status = http.StatusBadGateway
		case strings.Contains(err.Error(), "已登记"):
			status = http.StatusConflict
		case strings.Contains(err.Error(), "配对码"):
			status = http.StatusForbidden
		case strings.Contains(err.Error(), "管理员"):
			status = http.StatusUnauthorized
		}
		writeError(w, status, err.Error())
		return
	}
	d.auditLogf("后端 | 已登记 Daemon %s（%s，配对码登记 + 管理员 %s 登录成功）", dm.Name, dm.Address, dm.AdminUser)
	writeOK(w, map[string]any{
		"daemon":  daemonPublic(dm),
		"message": "Daemon 登记成功：后续请求使用本后端的 /api/backend/proxy/" + dm.ID + "/ 转发",
	})
}

// handleBackendDaemonDelete 移除登记（并尽力在 Daemon 侧撤销配对令牌）。
// DELETE /api/backend/daemons?daemonId=xxx
func (d *Daemon) handleBackendDaemonDelete(w http.ResponseWriter, r *http.Request) {
	b := d.requireBackend(w)
	if b == nil {
		return
	}
	id := queryParam(r, "daemonId")
	if id == "" {
		id = queryParam(r, "id")
	}
	dm := b.find(id)
	if dm == nil {
		writeError(w, http.StatusNotFound, "未登记的 Daemon: "+id)
		return
	}
	// 尽力通知 Daemon 撤销本后端的配对记录：失败不影响本地移除
	// （Daemon 侧仍可通过 DELETE /api/pair/backends 手工清理）。
	revoked := false
	if err := b.requestWithSession(dm, http.MethodDelete,
		"/api/pair/backends?backendId="+url.QueryEscape(b.id.ID), nil, nil); err == nil {
		revoked = true
	}
	b.remove(id)
	d.auditLogf("后端 | 已移除 Daemon %s（%s），Daemon 侧配对撤销=%v", dm.Name, dm.Address, revoked)
	writeOK(w, map[string]any{"removed": true, "daemonId": id, "revokedOnDaemon": revoked})
}

// handleBackendDaemonsRefresh 重新登录并刷新全部（或指定）Daemon 的状态。
// POST /api/backend/daemons/refresh?daemonId=
func (d *Daemon) handleBackendDaemonsRefresh(w http.ResponseWriter, r *http.Request) {
	b := d.requireBackend(w)
	if b == nil {
		return
	}
	id := queryParam(r, "daemonId")
	list := b.list()
	if id != "" {
		dm := b.find(id)
		if dm == nil {
			writeError(w, http.StatusNotFound, "未登记的 Daemon: "+id)
			return
		}
		list = []*backendDaemon{dm}
	}
	for _, dm := range list {
		b.dropSession(dm.ID)
	}
	writeOK(w, map[string]any{"items": b.summaries(list), "total": len(list)})
}

// discoveredItem 发现列表条目。
type discoveredItem struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Hostname          string `json:"hostname"`
	Address           string `json:"address"`
	Source            string `json:"source"`
	NodeVersion       string `json:"nodeVersion"`
	TLS               string `json:"tls"`
	Pairing           bool   `json:"pairing"`
	RequiresPairToken bool   `json:"requiresPairToken"`
	Registered        bool   `json:"registered"`
	RegisteredName    string `json:"registeredName,omitempty"`
}

// handleBackendDiscover 扫描局域网 Daemon（或用 ?address= 直接探测单个地址）。
// GET /api/backend/discover?timeoutMs=1500&address=host:port
func (d *Daemon) handleBackendDiscover(w http.ResponseWriter, r *http.Request) {
	b := d.requireBackend(w)
	if b == nil {
		return
	}
	known := map[string]*backendDaemon{}
	for _, dm := range b.list() {
		known[dm.ID] = dm
	}
	// 单地址探测：把手填地址也走同一套探测逻辑（便于排错）。
	if addr := queryParam(r, "address"); addr != "" {
		normalized, err := normalizeDaemonAddress(addr)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		v, err := b.verifyDaemon(normalized, queryParam(r, "tlsFingerprint"))
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		item := discoveredItem{
			ID: v.ID, Name: v.Name, Hostname: v.Hostname, Address: normalized, Source: normalized,
			NodeVersion: v.NodeVersion, TLS: v.TLS, Pairing: v.Pairing, RequiresPairToken: v.RequiresPairToken,
		}
		if dm, ok := known[v.ID]; ok {
			item.Registered, item.RegisteredName = true, dm.Name
		}
		writeOK(w, map[string]any{"items": []discoveredItem{item}, "total": 1})
		return
	}
	if !b.discoveryEnabled {
		writeError(w, http.StatusForbidden, "自动发现已关闭（配置 backend.discovery=false 或 -backend-discovery=false）")
		return
	}
	timeoutMs := atoiDefault(queryParam(r, "timeoutMs"), int(discoveryDefaultTimeout/time.Millisecond))
	if timeoutMs < 200 {
		timeoutMs = 200
	}
	if timeoutMs > 15000 {
		timeoutMs = 15000
	}
	found, err := scanDaemons(b.discoveryPort, time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "扫描失败: "+err.Error())
		return
	}
	items := make([]discoveredItem, 0, len(found))
	for _, f := range found {
		item := discoveredItem{
			ID: f.ID, Name: f.Name, Hostname: f.Hostname, Address: f.Address, Source: f.Source,
			NodeVersion: f.NodeVersion, TLS: f.TLS, Pairing: f.Pairing, RequiresPairToken: f.RequiresPairToken,
		}
		if dm, ok := known[f.ID]; ok {
			item.Registered, item.RegisteredName = true, dm.Name
		}
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	writeOK(w, map[string]any{
		"items":     items,
		"total":     len(items),
		"port":      b.discoveryPort,
		"timeoutMs": timeoutMs,
		"hint":      "拿到 id/address 后调用 POST /api/backend/daemons（address + pairingCode + adminUsername + adminPassword）完成登记",
	})
}

// handleBackendInstances 跨 Daemon 聚合实例列表。
// GET /api/backend/instances?daemonId=（可选，只看某台）
func (d *Daemon) handleBackendInstances(w http.ResponseWriter, r *http.Request) {
	b := d.requireBackend(w)
	if b == nil {
		return
	}
	list := b.list()
	if id := queryParam(r, "daemonId"); id != "" {
		dm := b.find(id)
		if dm == nil {
			writeError(w, http.StatusNotFound, "未登记的 Daemon: "+id)
			return
		}
		list = []*backendDaemon{dm}
	}
	type result struct {
		items []map[string]any
		err   error
		id    string
		name  string
	}
	results := make([]result, len(list))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, dm := range list {
		wg.Add(1)
		go func(i int, dm *backendDaemon) {
			defer wg.Done()
			defer recoverLog("后端聚合实例列表")
			sem <- struct{}{}
			defer func() { <-sem }()
			items, err := b.listInstances(dm)
			results[i] = result{items: items, err: err, id: dm.ID, name: dm.Name}
		}(i, dm)
	}
	wg.Wait()
	all := make([]map[string]any, 0, 32)
	errs := make([]map[string]any, 0)
	for _, res := range results {
		all = append(all, res.items...)
		if res.err != nil {
			errs = append(errs, map[string]any{"daemonId": res.id, "daemonName": res.name, "error": res.err.Error()})
		}
	}
	writeOK(w, map[string]any{
		"items":  all,
		"total":  len(all),
		"errors": errs,
	})
}
