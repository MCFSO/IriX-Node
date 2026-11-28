// 后端 → Daemon 反向代理：/api/backend/proxy/{daemonId}/{path...}
//
// 目的：前端只需要认识一个地址（后端），就能管理任意数量 Daemon；
// 后端在这里补上「管理员会话 token + 配对令牌」，前端从不接触 Daemon 凭据。
//
// 实现使用标准库 httputil.ReverseProxy：
//   - 流式传输（FlushInterval=-1），下载/上传大文件不会被整段缓存到内存；
//   - 内置协议升级（Upgrade）处理，控制台 WebSocket 也能透传；
//   - Rewrite 阶段重写目标地址并注入凭据；不写 X-Forwarded-*，避免被
//     Daemon 的头部规范校验（defense_headers.go）拒绝。
//
// 调用方（前端）仍使用后端自己的管理员会话 token（X-Auth-Token），
// 代理会把它替换成目标 Daemon 的会话 token —— 两套凭据互不复用。
package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

// handleBackendProxy 转发任意路径到指定 Daemon。
//
// 路由模式：/api/backend/proxy/{daemonId}/{path...}（任意方法）。
// 查询串原样透传（Daemon 侧会话 token 只能用头，不会出现在查询串里）。
func (d *Daemon) handleBackendProxy(w http.ResponseWriter, r *http.Request) {
	b := d.requireBackend(w)
	if b == nil {
		return
	}
	id := r.PathValue("daemonId")
	dm := b.find(id)
	if dm == nil {
		writeError(w, http.StatusNotFound, "未登记的 Daemon: "+id)
		return
	}
	base, err := url.Parse(dm.Address)
	if err != nil || base.Host == "" {
		writeError(w, http.StatusInternalServerError, "Daemon 地址无效: "+dm.Address)
		return
	}
	// 取会话（失效会自动重新登录）；登录失败直接告诉调用方，而不是转发一个 403。
	token, err := b.session(dm)
	if err != nil {
		writeError(w, http.StatusBadGateway, "Daemon 会话不可用: "+err.Error())
		return
	}
	pairToken, err := b.open(dm.PairTokenEnc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "配对令牌解密失败: "+err.Error())
		return
	}
	sub := strings.TrimPrefix(r.PathValue("path"), "/")
	targetPath := strings.TrimSuffix(base.Path, "/") + "/" + sub

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = base.Scheme
			pr.Out.URL.Host = base.Host
			pr.Out.URL.Path = targetPath
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = r.URL.RawQuery
			pr.Out.Host = base.Host
			// 凭据只走请求头；同时清掉前端可能带来的 Authorization，
			// 避免把后端的 Basic/Bearer 误导给 Daemon。
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Set("X-Auth-Token", token)
			if pairToken != "" {
				pr.Out.Header.Set("X-Pair-Token", pairToken)
			}
			pr.Out.Header.Set("User-Agent", backendUserAgent())
		},
		Transport:     b.transport(dm.TLSFingerprint),
		FlushInterval: -1,
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, perr error) {
			b.markError(dm.ID, perr)
			writeError(rw, http.StatusBadGateway, "转发到 Daemon 失败: "+perr.Error())
		},
		ModifyResponse: func(resp *http.Response) error {
			invalidateIfSessionDead(b, dm, resp)
			return nil
		},
	}
	proxy.ServeHTTP(w, r)
}

// invalidateIfSessionDead 在 Daemon 判定会话失效时丢弃本地会话，
// 使下一次请求自动重新登录；响应体原样送回调用方。
//
// 只读取最多 4 KiB 做判定，随后把已读部分与剩余流拼回去：
// 大响应（下载/控制台）依然流式转发，长度语义保持不变。
func invalidateIfSessionDead(b *backendState, dm *backendDaemon, resp *http.Response) {
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusUnauthorized {
		return
	}
	if resp.Body == nil {
		return
	}
	head, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	rest := resp.Body
	if err != nil {
		_ = rest.Close()
		resp.Body = io.NopCloser(bytes.NewReader(head))
		return
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{Reader: io.MultiReader(bytes.NewReader(head), rest), Closer: rest}
	if containsAuthFailure(string(head)) {
		b.dropSession(dm.ID)
	}
}
