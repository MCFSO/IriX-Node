// 管理后端的数据面：Daemon 登记表、凭据加密存储、会话与登录。
//
// 目录布局（后端模式）：
//
//	{data}/backend/
//	  backend.json   后端自身身份（id/名称/创建时间）——配对时告诉 Daemon 的是这里的 id
//	  backend.key    凭据加密主密钥（32 字节，0600；丢失后已存凭据无法解密，需重新配对）
//	  daemons.json   已登记的 Daemon 列表（管理员密码与配对令牌均为 AES-256-GCM 密文）
//
// 双凭据模型（docs/mode-split.md）：
//   - 配对令牌（X-Pair-Token）：证明「这台后端被该 Daemon 用配对码授权过」；
//   - 管理员账户（username/password）：证明「这台后端有权管理该 Daemon」。
//     Daemon 要求两者同时成立才放行非内网来源的管理请求；因此后端必须把
//     Daemon 的管理员账户与配对令牌一并保存，二者都加密落盘、都不写日志。
//
// 会话（会话 token，30 天）只在内存中保存：进程重启后按需重新登录，
// 避免长期凭据以明文形式落在磁盘上（重启即失效的内存令牌泄露面更小）。
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"irix/node/internal/timesys"
)

const (
	// backendDirName 后端数据子目录名。
	backendDirName = "backend"
	// backendKeyFile 凭据加密主密钥文件名。
	backendKeyFile = "backend.key"
	// backendIdentityFile 后端身份文件名。
	backendIdentityFile = "backend.json"
	// backendDaemonsFile Daemon 登记表文件名。
	backendDaemonsFile = "daemons.json"
	// backendKeyBytes 主密钥长度（AES-256）。
	backendKeyBytes = 32
	// defaultBackendDaemonTimeout 单次 Daemon 请求默认超时。
	defaultBackendDaemonTimeout = 15 * time.Second
	// backendSessionRefreshMargin 会话剩余寿命低于该值时提前重新登录。
	backendSessionRefreshMargin = 5 * time.Minute
)

// errDaemonUnreachable 表示无法连接目标 Daemon（地址错误/未启动/被防火墙拦）。
var errDaemonUnreachable = errors.New("无法连接 Daemon")

// backendDaemon 一台已登记 Daemon 的持久化记录。
type backendDaemon struct {
	ID             string `json:"id"`             // Daemon uuid（配对握手返回）
	Name           string `json:"name"`           // 展示名（用户可改，默认用 Daemon 名）
	Address        string `json:"address"`        // API 基址（http(s)://host:port[/base]）
	AdminUser      string `json:"adminUser"`      // Daemon 侧管理员账户名
	AdminPassEnc   string `json:"adminPass"`      // 管理员密码（AES-GCM 密文）
	PairTokenEnc   string `json:"pairToken"`      // 配对令牌（AES-GCM 密文）
	TLSFingerprint string `json:"tlsFingerprint"` // Daemon 证书 SHA-256（TOFU 固定，空 = 明文 HTTP）
	NodeVersion    string `json:"nodeVersion"`    // Daemon 版本号（配对时记录）
	NodeName       string `json:"nodeName"`       // Daemon 主机名
	PairedAt       int64  `json:"pairedAt"`       // 配对完成时间（毫秒）
	LastSeenAt     int64  `json:"lastSeenAt"`     // 最近一次成功请求时间（毫秒）
	LastError      string `json:"lastError"`      // 最近一次失败原因（成功即清空）
}

// copy 返回记录副本（避免把内部指针暴露给网络调用路径）。
func (dm *backendDaemon) copy() *backendDaemon {
	if dm == nil {
		return nil
	}
	cp := *dm
	return &cp
}

// backendIdentity 后端自身身份（长期稳定，配对记录引用这个 id）。
type backendIdentity struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedAt int64  `json:"createdAt"`
}

// backendDaemonsFile daemons.json 结构。
type backendDaemonList struct {
	Daemons []*backendDaemon `json:"daemons"`
}

// backendSession 内存中的 Daemon 会话（不落盘）。
type backendSession struct {
	Token     string `json:"-"`
	ExpiresAt int64  `json:"-"` // 毫秒
}

// pinnedClient 按证书指纹固定的 HTTP 客户端。
type pinnedClient struct {
	pin    string
	client *http.Client
}

// backendState 后端数据面。
type backendState struct {
	d   *Daemon
	dir string
	key []byte

	discoveryEnabled bool
	discoveryPort    int
	timeout          time.Duration

	saveMu  sync.Mutex
	mu      sync.RWMutex
	id      backendIdentity
	daemons []*backendDaemon

	sessMu   sync.Mutex
	sessions map[string]*backendSession

	clientMu sync.Mutex
	clients  map[string]*pinnedClient
}

// newBackendState 初始化后端数据面：建目录、读取/生成主密钥与身份、加载登记表。
func newBackendState(d *Daemon, enabled bool, discoveryPort, timeoutSeconds int) (*backendState, error) {
	dir := filepath.Join(d.DataDir, backendDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("创建后端数据目录失败: %w", err)
	}
	st := &backendState{
		d:                d,
		dir:              dir,
		discoveryEnabled: enabled,
		discoveryPort:    discoveryPort,
		timeout:          time.Duration(timeoutSeconds) * time.Second,
		sessions:         map[string]*backendSession{},
		clients:          map[string]*pinnedClient{},
	}
	if st.discoveryPort <= 0 || st.discoveryPort > 65535 {
		st.discoveryPort = defaultDiscoveryPort
	}
	if st.timeout <= 0 {
		st.timeout = defaultBackendDaemonTimeout
	}
	key, err := loadOrCreateBackendKey(filepath.Join(dir, backendKeyFile))
	if err != nil {
		return nil, err
	}
	st.key = key
	if err := st.load(); err != nil {
		return nil, err
	}
	return st, nil
}

// loadOrCreateBackendKey 读取主密钥；不存在则生成 32 字节随机密钥并 0600 落盘。
func loadOrCreateBackendKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		key, derr := hex.DecodeString(strings.TrimSpace(string(data)))
		if derr != nil || len(key) != backendKeyBytes {
			return nil, fmt.Errorf("后端主密钥文件 %s 内容非法（应为 %d 字节密钥的十六进制），请恢复备份或删除后重新配对",
				path, backendKeyBytes)
		}
		return key, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("读取后端主密钥失败: %w", err)
	}
	key := make([]byte, backendKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("生成后端主密钥失败: %w", err)
	}
	if err := writeFileAtomic(path, []byte(hex.EncodeToString(key)), 0o600); err != nil {
		return nil, fmt.Errorf("保存后端主密钥失败: %w", err)
	}
	return key, nil
}

// load 读取后端身份与 Daemon 登记表（身份/登记表缺失时自动创建）。
func (b *backendState) load() error {
	idPath := filepath.Join(b.dir, backendIdentityFile)
	if data, err := os.ReadFile(idPath); err == nil {
		var id backendIdentity
		if err := json.Unmarshal(data, &id); err != nil {
			return fmt.Errorf("后端身份文件 %s 损坏: %w", idPath, err)
		}
		b.id = id
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("读取后端身份失败: %w", err)
	}
	if b.id.ID == "" {
		name := "IriX 后端"
		if hn, err := os.Hostname(); err == nil && strings.TrimSpace(hn) != "" {
			name = "IriX 后端（" + strings.TrimSpace(hn) + "）"
		}
		b.id = backendIdentity{ID: newUUID(), Name: name, CreatedAt: timesys.Now().UnixMilli()}
		if err := b.saveIdentity(); err != nil {
			return err
		}
	}
	data, err := os.ReadFile(filepath.Join(b.dir, backendDaemonsFile))
	if err != nil {
		if os.IsNotExist(err) {
			b.daemons = []*backendDaemon{}
			return nil
		}
		return fmt.Errorf("读取 Daemon 登记表失败: %w", err)
	}
	var f backendDaemonList
	if err := json.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("Daemon 登记表 %s 损坏: %w", filepath.Join(b.dir, backendDaemonsFile), err)
	}
	if f.Daemons == nil {
		f.Daemons = []*backendDaemon{}
	}
	b.daemons = f.Daemons
	return nil
}

// saveIdentity 原子写后端身份。
func (b *backendState) saveIdentity() error {
	data, err := json.MarshalIndent(b.id, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(b.dir, backendIdentityFile), data, 0o600); err != nil {
		return fmt.Errorf("保存后端身份失败: %w", err)
	}
	return nil
}

// saveLocked 原子写 Daemon 登记表（调用方持有 b.saveMu）。
func (b *backendState) saveLocked() error {
	b.mu.RLock()
	list := make([]*backendDaemon, 0, len(b.daemons))
	for _, dm := range b.daemons {
		list = append(list, dm.copy())
	}
	b.mu.RUnlock()
	data, err := json.MarshalIndent(backendDaemonList{Daemons: list}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(b.dir, backendDaemonsFile), data, 0o600); err != nil {
		return fmt.Errorf("保存 Daemon 登记表失败: %w", err)
	}
	return nil
}

// save 串行化落盘（网络路径调用）。
func (b *backendState) save() error {
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	return b.saveLocked()
}

// seal 用主密钥加密敏感字段（AES-256-GCM，随机 nonce）。
// 输出格式 "v1:" + base64url(nonce||ciphertext)，便于后续轮换算法。
func (b *backendState) seal(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return "v1:" + base64.RawURLEncoding.EncodeToString(out), nil
}

// open 解密敏感字段。
func (b *backendState) open(sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	raw := strings.TrimPrefix(sealed, "v1:")
	blob, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return "", fmt.Errorf("凭据密文格式错误: %w", err)
	}
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(blob) < gcm.NonceSize() {
		return "", errors.New("凭据密文长度不足")
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", errors.New("凭据解密失败（backend.key 可能已被替换）")
	}
	return string(plain), nil
}

// identitySnapshot 返回后端身份副本。
func (b *backendState) identitySnapshot() backendIdentity {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.id
}

// list 返回全部 Daemon 记录副本。
func (b *backendState) list() []*backendDaemon {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]*backendDaemon, 0, len(b.daemons))
	for _, dm := range b.daemons {
		out = append(out, dm.copy())
	}
	return out
}

// find 按 daemonId 查找记录副本。
func (b *backendState) find(id string) *backendDaemon {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, dm := range b.daemons {
		if dm.ID == id {
			return dm.copy()
		}
	}
	return nil
}

// markSeen 记录一次成功调用（节流写盘：30 秒内不重复落盘）。
func (b *backendState) markSeen(id string) {
	now := timesys.Now().UnixMilli()
	b.mu.Lock()
	dirty := false
	for _, dm := range b.daemons {
		if dm.ID != id {
			continue
		}
		if dm.LastError != "" {
			dm.LastError = ""
			dirty = true
		}
		if now-dm.LastSeenAt > 30_000 {
			dm.LastSeenAt = now
			dirty = true
		}
		break
	}
	b.mu.Unlock()
	if dirty {
		if err := b.save(); err != nil {
			alog.Printf("Daemon 登记表落盘失败（lastSeen 更新）: %v", err)
		}
	}
}

// markError 记录一次失败原因（供列表展示；不改变登记关系）。
func (b *backendState) markError(id string, cause error) {
	msg := ""
	if cause != nil {
		msg = cause.Error()
	}
	b.mu.Lock()
	for _, dm := range b.daemons {
		if dm.ID == id {
			dm.LastError = msg
			break
		}
	}
	b.mu.Unlock()
}

// remove 删除登记记录（该 Daemon 的会话同时失效）。
func (b *backendState) remove(id string) bool {
	b.mu.Lock()
	idx := -1
	for i, dm := range b.daemons {
		if dm.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		b.mu.Unlock()
		return false
	}
	b.daemons = append(b.daemons[:idx], b.daemons[idx+1:]...)
	b.mu.Unlock()
	b.dropSession(id)
	if err := b.save(); err != nil {
		alog.Printf("Daemon 登记表落盘失败（删除）: %v", err)
	}
	return true
}

// 地址规范化与拼接 -----------------------------------------------------------

// normalizeDaemonAddress 规范化用户输入的 Daemon 地址：
//   - 省略 scheme 时按 http:// 处理（Daemon 默认 tls-mode=off）；
//   - 只接受 http/https；
//   - 保留反代部署的基路径，去掉末尾斜杠。
func normalizeDaemonAddress(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("缺少 Daemon 地址")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("Daemon 地址无效: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("Daemon 地址只支持 http/https: %s", raw)
	}
	if u.Host == "" {
		return "", fmt.Errorf("Daemon 地址缺少主机名: %s", raw)
	}
	path := strings.TrimSuffix(u.Path, "/")
	return u.Scheme + "://" + u.Host + path, nil
}

// joinDaemonURL 拼接 Daemon API 路径（path 必须以 / 开头）。
func joinDaemonURL(base, path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return strings.TrimSuffix(base, "/") + path
}

// 客户端与会话 ---------------------------------------------------------------

// normalizeFingerprint 规范化证书指纹（去掉冒号/空格、转小写）。
func normalizeFingerprint(fp string) string {
	fp = strings.ToLower(strings.TrimSpace(fp))
	fp = strings.ReplaceAll(fp, ":", "")
	fp = strings.ReplaceAll(fp, " ", "")
	return fp
}

// fingerprintVerifier 生成证书指纹固定校验器：
// pin 为空时不做校验（首次配对采用 TOFU，配对完立刻记录实际指纹）。
func fingerprintVerifier(pin string) func(rawCerts [][]byte, chains [][]*x509.Certificate) error {
	want := normalizeFingerprint(pin)
	if want == "" {
		return nil
	}
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("TLS 对端未提供证书")
		}
		sum := sha256.Sum256(rawCerts[0])
		got := hex.EncodeToString(sum[:])
		if !hmac.Equal([]byte(got), []byte(want)) {
			return fmt.Errorf("Daemon 证书指纹不匹配（期望 %s，实际 %s）", want, got)
		}
		return nil
	}
}

// certFingerprint 计算 TLS 连接对端证书指纹（SHA-256 十六进制）。
func certFingerprint(state *tls.ConnectionState) string {
	if state == nil || len(state.PeerCertificates) == 0 {
		return ""
	}
	sum := sha256.Sum256(state.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:])
}

// clientFor 取得（并缓存）指定指纹固定的 HTTP 客户端。
func (b *backendState) clientFor(pin string) *http.Client {
	pin = normalizeFingerprint(pin)
	b.clientMu.Lock()
	defer b.clientMu.Unlock()
	if c, ok := b.clients[pin]; ok {
		return c.client
	}
	tr := &http.Transport{
		// 后端与 Daemon 多为局域网直连：不继承系统代理，避免代理把内网地址
		// 送到外部（也避免 HTTP_PROXY 环境变量在服务器上造成误连）。
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		// 自签证书（tls-mode=auto）靠指纹固定，而不是公共 CA 链：
		// 因此必须关闭默认链校验，仅保留 VerifyPeerCertificate 的指纹比较。
		TLSClientConfig: &tls.Config{
			MinVersion:            tls.VersionTLS12,
			InsecureSkipVerify:    true,
			VerifyPeerCertificate: fingerprintVerifier(pin),
		},
	}
	c := &http.Client{Transport: tr, Timeout: b.timeout}
	b.clients[pin] = &pinnedClient{pin: pin, client: c}
	return c
}

// transport 返回 Daemon 请求使用的传输层（反向代理复用，共享连接池）。
func (b *backendState) transport(pin string) http.RoundTripper {
	return b.clientFor(pin).Transport
}

// decodeEnvelope 解析 Daemon 的统一响应 {status, data, time}。
// data 为字符串时视为错误消息（与 writeError 一致）。
func decodeEnvelope(resp *http.Response, out any) error {
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("读取 Daemon 响应失败: %w", err)
	}
	var env struct {
		Status int             `json:"status"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		if resp.StatusCode >= 400 {
			return fmt.Errorf("Daemon 返回 HTTP %d: %s", resp.StatusCode, truncateText(string(body), 300))
		}
		return fmt.Errorf("Daemon 响应不是合法 JSON（HTTP %d）", resp.StatusCode)
	}
	if env.Status != 200 {
		msg := truncateText(string(env.Data), 300)
		var s string
		if err := json.Unmarshal(env.Data, &s); err == nil {
			msg = s
		}
		return fmt.Errorf("Daemon 返回 %d: %s", env.Status, msg)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("解析 Daemon 响应失败: %w", err)
	}
	return nil
}

// truncateText 截断文本用于错误消息（避免把大段 HTML 塞进响应）。
func truncateText(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// doJSON 向 Daemon 发送 JSON 请求并解析 data（extraHdr 用于 X-Pair-Token 等）。
func (b *backendState) doJSON(dm *backendDaemon, method, path string, body any, out any, extraHdr map[string]string) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, joinDaemonURL(dm.Address, path), reader)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", backendUserAgent())
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range extraHdr {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := b.clientFor(dm.TLSFingerprint).Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", errDaemonUnreachable, err)
	}
	if err := decodeEnvelope(resp, out); err != nil {
		return err
	}
	b.markSeen(dm.ID)
	return nil
}

// backendUserAgent 后端调用 Daemon 时使用的固定 User-Agent。
// 固定 UA 便于 Daemon 侧防御按 UA 统计与封禁；同时避免带上浏览器特征。
func backendUserAgent() string {
	return "irix-backend/" + Version
}

// login 用已存的管理员账户 + 配对令牌登录 Daemon，换取会话 token（仅内存）。
func (b *backendState) login(dm *backendDaemon) (string, int64, error) {
	pass, err := b.open(dm.AdminPassEnc)
	if err != nil {
		return "", 0, fmt.Errorf("解密 Daemon 管理员密码失败: %w", err)
	}
	if pass == "" {
		return "", 0, errors.New("Daemon 管理员密码缺失，请重新登记该 Daemon")
	}
	pairToken, err := b.open(dm.PairTokenEnc)
	if err != nil {
		return "", 0, fmt.Errorf("解密配对令牌失败: %w", err)
	}
	var res struct {
		Token     string `json:"token"`
		Username  string `json:"username"`
		IsAdmin   bool   `json:"isAdmin"`
		ExpiresAt int64  `json:"expiresAt"`
	}
	hdr := map[string]string{"X-Pair-Token": pairToken}
	err = b.doJSON(dm, http.MethodPost, "/api/auth/login", map[string]string{
		"username": dm.AdminUser,
		"password": pass,
	}, &res, hdr)
	if err != nil {
		return "", 0, fmt.Errorf("Daemon 管理员登录失败: %w", err)
	}
	if !res.IsAdmin {
		// 后端只能以管理员身份管理 Daemon：普通账户即使拿到配对令牌也不放行。
		return "", 0, errors.New("该账户不是 Daemon 管理员账户，管理后端必须使用管理员账户连接")
	}
	if res.Token == "" {
		return "", 0, errors.New("Daemon 登录响应缺少会话 token")
	}
	expires := res.ExpiresAt
	if expires <= 0 {
		expires = timesys.Now().Add(accountSessionTTL).UnixMilli()
	}
	b.sessMu.Lock()
	b.sessions[dm.ID] = &backendSession{Token: res.Token, ExpiresAt: expires}
	b.sessMu.Unlock()
	return res.Token, expires, nil
}

// dropSession 丢弃某 Daemon 的内存会话（下次请求重新登录）。
func (b *backendState) dropSession(id string) {
	b.sessMu.Lock()
	delete(b.sessions, id)
	b.sessMu.Unlock()
}

// session 取得有效会话 token；剩余寿命不足时提前重新登录。
func (b *backendState) session(dm *backendDaemon) (string, error) {
	now := timesys.Now().UnixMilli()
	b.sessMu.Lock()
	s := b.sessions[dm.ID]
	b.sessMu.Unlock()
	if s != nil && s.Token != "" && s.ExpiresAt-now > backendSessionRefreshMargin.Milliseconds() {
		return s.Token, nil
	}
	token, _, err := b.login(dm)
	if err != nil {
		b.markError(dm.ID, err)
		return "", err
	}
	return token, nil
}

// 登记（配对 + 管理员登录）---------------------------------------------------

// backendAddRequest 登记 Daemon 的请求体。
type backendAddRequest struct {
	Address        string `json:"address"`        // Daemon 地址（host:port 或 http(s)://host:port[/base]）
	PairingCode    string `json:"pairingCode"`    // Daemon 侧配对码（ABC12-DEF34）
	AdminUsername  string `json:"adminUsername"`  // Daemon 侧管理员账户名
	AdminPassword  string `json:"adminPassword"`  // Daemon 侧管理员密码
	Name           string `json:"name"`           // 展示名（可空）
	TLSFingerprint string `json:"tlsFingerprint"` // 可选：手工指定证书指纹（自签部署可预先固定）
}

// pairClaimResult Daemon POST /api/pair/claim 的 data。
type pairClaimResult struct {
	DaemonID            string `json:"daemonId"`
	DaemonName          string `json:"daemonName"`
	NodeVersion         string `json:"nodeVersion"`
	Address             string `json:"address"`
	PairToken           string `json:"pairToken"`
	TLSFingerprint      string `json:"tlsFingerprint"`
	AccountAuthRequired bool   `json:"accountAuthRequired"`
	ExpiresAt           int64  `json:"expiresAt"`
}

// daemonVerify Daemon GET /api/pair/verify 的 data（发现应答 + 配对状态）。
type daemonVerify struct {
	discoveryAnnouncement
	Paired bool `json:"paired"`
}

// verifyDaemon 探测目标地址是否为本项目 Daemon，并返回其公开信息。
func (b *backendState) verifyDaemon(address, pin string) (*daemonVerify, error) {
	dm := &backendDaemon{Address: address, TLSFingerprint: pin}
	var v daemonVerify
	if err := b.doJSON(dm, http.MethodGet, "/api/pair/verify", nil, &v, nil); err != nil {
		if errors.Is(err, errDaemonUnreachable) {
			return nil, fmt.Errorf("%w: %s（Daemon 是否已启动？地址/端口是否正确？）", errDaemonUnreachable, address)
		}
		return nil, fmt.Errorf("目标不是可用的 IriX Daemon: %w", err)
	}
	if v.Proto != discoveryProto || v.Version != discoveryVersion {
		return nil, fmt.Errorf("目标不是 IriX Daemon（proto=%q ver=%d）", v.Proto, v.Version)
	}
	if v.ID == "" {
		return nil, errors.New("Daemon 身份响应缺少 id")
	}
	return &v, nil
}

// claimPairing 用配对码登记本后端，返回配对令牌与（服务端实际证书）指纹。
func (b *backendState) claimPairing(address, pin, code string) (*pairClaimResult, string, error) {
	var out pairClaimResult
	body := map[string]string{
		"code":           code,
		"backendId":      b.id.ID,
		"backendName":    b.id.Name,
		"backendVersion": Version,
	}
	// 单独发一次请求以便从 TLS 连接状态读出真实证书指纹（TOFU 固定用）。
	data, err := json.Marshal(body)
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequest(http.MethodPost, joinDaemonURL(address, "/api/pair/claim"), bytes.NewReader(data))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", backendUserAgent())
	resp, err := b.clientFor(pin).Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", errDaemonUnreachable, err)
	}
	fingerprint := ""
	if resp.TLS != nil {
		fingerprint = certFingerprint(resp.TLS)
	}
	if err := decodeEnvelope(resp, &out); err != nil {
		return nil, "", fmt.Errorf("配对失败: %w", err)
	}
	if out.PairToken == "" {
		return nil, "", errors.New("配对响应缺少配对令牌")
	}
	if out.DaemonID == "" {
		return nil, "", errors.New("配对响应缺少 Daemon id")
	}
	return &out, fingerprint, nil
}

// add 完成登记：探测 → 配对 → 管理员登录 → 落盘。
//
// 任何一步失败都不写入登记表（不会留下半成品记录）。
func (b *backendState) add(req backendAddRequest) (*backendDaemon, error) {
	address, err := normalizeDaemonAddress(req.Address)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.PairingCode) == "" {
		return nil, errors.New("缺少配对码（请在 Daemon 启动日志或 Daemon 管理员接口获取）")
	}
	if strings.TrimSpace(req.AdminUsername) == "" || req.AdminPassword == "" {
		return nil, errors.New("缺少 Daemon 管理员账户（管理后端必须使用管理员账户连接）")
	}
	pin := normalizeFingerprint(req.TLSFingerprint)

	verify, err := b.verifyDaemon(address, pin)
	if err != nil {
		return nil, err
	}
	if !verify.Pairing {
		return nil, errors.New("该 Daemon 未启用配对（请在其配置 pairing.enabled 或 -pairing 开启后重启）")
	}
	// 重复登记必须在**消耗配对码之前**拦下：配对码一经 claim 即失效，且 Daemon
	// 会为该后端 id 重新签发令牌 —— 若等到 claim 之后再报冲突，已登记记录的
	// 令牌就被轮换掉了，等于把现有管理通道弄断。
	if exist := b.find(verify.ID); exist != nil {
		return nil, fmt.Errorf("该 Daemon 已登记（daemonId=%s，名称 %s）；如需换凭据请先移除登记再重新配对",
			exist.ID, exist.Name)
	}
	claim, fingerprint, err := b.claimPairing(address, pin, req.PairingCode)
	if err != nil {
		return nil, err
	}
	if pin == "" {
		// 首次配对采用 TOFU：把这次实际连到的证书指纹固定下来，
		// 之后的每次调用都会校验它，避免中间人替换证书。
		pin = fingerprint
	}
	passEnc, err := b.seal(req.AdminPassword)
	if err != nil {
		return nil, fmt.Errorf("加密管理员密码失败: %w", err)
	}
	tokenEnc, err := b.seal(claim.PairToken)
	if err != nil {
		return nil, fmt.Errorf("加密配对令牌失败: %w", err)
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.TrimSpace(claim.DaemonName)
	}
	if name == "" {
		name = strings.TrimSpace(verify.Name)
	}
	if name == "" {
		name = claim.DaemonID
	}
	rec := &backendDaemon{
		ID:             claim.DaemonID,
		Name:           name,
		Address:        address,
		AdminUser:      strings.TrimSpace(req.AdminUsername),
		AdminPassEnc:   passEnc,
		PairTokenEnc:   tokenEnc,
		TLSFingerprint: pin,
		NodeVersion:    claim.NodeVersion,
		NodeName:       verify.Hostname,
		PairedAt:       timesys.Now().UnixMilli(),
	}
	if rec.NodeVersion == "" {
		rec.NodeVersion = verify.NodeVersion
	}
	// 先确认管理员登录成功，再写入登记表（避免登记了一个连不上的节点）。
	if _, _, err := b.login(rec); err != nil {
		return nil, err
	}
	b.mu.Lock()
	existing := -1
	for i, dm := range b.daemons {
		if dm.ID == rec.ID {
			existing = i
			break
		}
	}
	if existing >= 0 {
		// 并发登记的竞态路径：claim 已经让 Daemon 侧令牌轮换，此时保留旧记录
		// 会让管理通道失效。以本次配对结果覆盖旧记录，保证「登记表与 Daemon 一致」。
		b.daemons[existing] = rec
	} else {
		b.daemons = append(b.daemons, rec)
	}
	b.mu.Unlock()
	if err := b.save(); err != nil {
		// 落盘失败时回滚内存变更，保持内存与磁盘一致。
		if existing < 0 {
			b.remove(rec.ID)
		}
		return nil, err
	}
	b.markSeen(rec.ID)
	return rec.copy(), nil
}

// requestWithSession 带会话调用 Daemon API（供聚合接口使用）。
// 会话失效（403/401）时自动重新登录一次再重试。
func (b *backendState) requestWithSession(dm *backendDaemon, method, path string, body any, out any) error {
	token, err := b.session(dm)
	if err != nil {
		return err
	}
	pairToken, _ := b.open(dm.PairTokenEnc)
	hdr := map[string]string{"X-Auth-Token": token, "X-Pair-Token": pairToken}
	err = b.doJSON(dm, method, path, body, out, hdr)
	if err == nil {
		return nil
	}
	if !isAuthFailure(err) {
		b.markError(dm.ID, err)
		return err
	}
	// 会话被撤销/过期：丢弃本地会话并重登一次。
	b.dropSession(dm.ID)
	token, lerr := b.session(dm)
	if lerr != nil {
		return lerr
	}
	hdr["X-Auth-Token"] = token
	err = b.doJSON(dm, method, path, body, out, hdr)
	if err != nil {
		b.markError(dm.ID, err)
		return err
	}
	return nil
}

// isAuthFailure 判断错误是否属于「会话不可用」。
func isAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	return containsAuthFailure(err.Error())
}

// containsAuthFailure 判断一段响应文本是否表示会话失效/权限不足。
// Daemon 侧这些场景统一用 403 + 中文错误消息，这里按消息特征识别，
// 命中后后端会丢弃本地会话并在下次请求时重新登录。
func containsAuthFailure(msg string) bool {
	for _, marker := range []string{
		"未认证或会话已过期",
		"设备凭据校验失败",
		"需要管理员权限",
		"权限不足",
		"返回 401",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// daemonSummary 聚合视图里的单台 Daemon 状态。
type daemonSummary struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Address     string `json:"address"`
	Online      bool   `json:"online"`
	NodeVersion string `json:"nodeVersion"`
	NodeName    string `json:"nodeName"`
	Hostname    string `json:"hostname,omitempty"`
	TLS         bool   `json:"tls"`
	Instances   int    `json:"instances"`
	Running     int    `json:"running"`
	CPUUsage    any    `json:"cpuUsage,omitempty"`
	MemUsage    any    `json:"memUsage,omitempty"`
	PairedAt    int64  `json:"pairedAt"`
	LastSeenAt  int64  `json:"lastSeenAt"`
	LastError   string `json:"lastError,omitempty"`
}

// overview 拉取单台 Daemon 的概览（GET /api/overview）。
func (b *backendState) overview(dm *backendDaemon) (map[string]any, error) {
	var out map[string]any
	if err := b.requestWithSession(dm, http.MethodGet, "/api/overview", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// listInstances 拉取单台 Daemon 的实例列表（GET /api/service/remote_service_instances）。
// 返回带 daemonId/daemonName 标注的实例数组。
func (b *backendState) listInstances(dm *backendDaemon) ([]map[string]any, error) {
	var out struct {
		Data  []map[string]any `json:"data"`
		Total int              `json:"total"`
	}
	if err := b.requestWithSession(dm, http.MethodGet, "/api/service/remote_service_instances?page=1&page_size=10000", nil, &out); err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(out.Data))
	for _, inst := range out.Data {
		cp := make(map[string]any, len(inst)+3)
		for k, v := range inst {
			cp[k] = v
		}
		cp["daemonId"] = dm.ID
		cp["daemonName"] = dm.Name
		items = append(items, cp)
	}
	return items, nil
}

// shutDown 释放后端持有的连接池（关停时调用）。
func (b *backendState) shutDown() {
	b.clientMu.Lock()
	clients := b.clients
	b.clients = map[string]*pinnedClient{}
	b.clientMu.Unlock()
	for _, c := range clients {
		if tr, ok := c.client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}
