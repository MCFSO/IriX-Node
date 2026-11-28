package main

import (
	"net/http"
	"time"
)

// newHTTPServer 集中组装路由、中间件和传输限制，供入口与集成测试共用。
//
// 路由表按运行模式二选一：daemon 模式暴露节点/实例/文件/容器/保险库等全部
// 能力，backend 模式只暴露后端管理通道（/api/backend/*）与账户登录
// （docs/mode-split.md）。中间件链两种模式共用。
func (d *Daemon) newHTTPServer(addr string) *http.Server {
	mux := http.NewServeMux()
	if d.isBackendMode() {
		d.RegisterBackendRoutes(mux)
	} else {
		d.RegisterRoutes(mux)
	}
	return &http.Server{
		Addr: addr,
		// 中间件链顺序：时间系统 Date 头（最外层，被拒绝的请求也带节点时间）
		// → 在途登记 → 恒开 DDoS/CC 防御（封禁/头部规范/限频）
		// → 审计 → CORS → 保险库门禁 → API body 限额
		// → 请求体读空闲超时 → 路由。
		// 防御必须在业务之前：被拦截的攻击流量不写审计、不进业务，拒绝响应自带 CORS 头。
		Handler: clockDateMiddleware(d.trackRequests(d.defenseMiddleware(d.auditMiddleware(d.corsMiddleware(d.vaultGate(limitAPIBody(idleBodyTimeout(mux)))))))),
		// 只限制请求头与空闲连接，保留大文件流式上传/下载的能力。
		// 请求体另由 idleBodyTimeout 做「读空闲」超时（见 httpidle.go）：
		// 不使用 ReadTimeout/WriteTimeout，否则会按整请求计时切断大文件传输。
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// trackRequests 不包装 ResponseWriter，保留控制台所需的 Hijacker/Flusher。
// 请求计数涵盖业务处理与审计写入；关停返回前日志落盘器仍然可用。
func (d *Daemon) trackRequests(next http.Handler) http.Handler {
	// 被关停门禁拒绝的请求保留统一响应与 CORS，避免客户端误报网络错误。
	unavailable := d.corsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusServiceUnavailable, "节点正在关停，请稍后重试")
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !d.httpRequests.enter() {
			unavailable.ServeHTTP(w, r)
			return
		}
		defer d.httpRequests.leave()
		next.ServeHTTP(w, r)
	})
}

// registerConsole 登记已劫持的控制台连接。关停与登记使用同一把锁，
// 防止 Shutdown 关闭快照后又出现未被关闭的新连接。
func (d *Daemon) registerConsole(conn *wsConn) bool {
	d.consoleMu.Lock()
	defer d.consoleMu.Unlock()
	if d.consoleClosed {
		return false
	}
	d.consoles[conn] = struct{}{}
	return true
}

func (d *Daemon) unregisterConsole(conn *wsConn) {
	d.consoleMu.Lock()
	delete(d.consoles, conn)
	d.consoleMu.Unlock()
}

// closeConsoles 显式关闭 HTTP 已劫持的连接；http.Server.Shutdown 不处理它们。
func (d *Daemon) closeConsoles() {
	d.consoleMu.Lock()
	d.consoleClosed = true
	conns := make([]*wsConn, 0, len(d.consoles))
	for conn := range d.consoles {
		conns = append(conns, conn)
	}
	d.consoleMu.Unlock()
	for _, conn := range conns {
		// 直接解除读写阻塞，避免等待慢客户端接收关闭帧。
		_ = conn.Close()
	}
}
