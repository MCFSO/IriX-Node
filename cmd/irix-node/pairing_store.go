// Daemon 侧配对状态与持久化（docs/mode-split.md）。
//
// 配对模型（一对多）：
//   - 节点在启动时生成一枚**配对码**（10 位 Crockford Base32，形如 ABCDE-FGHJK），
//     只在终端与管理员接口里显示一次；磁盘只保存它的 SHA-256 摘要。
//   - 管理后端拿配对码调用 POST /api/pair/claim 登记自己，节点据此记下
//     后端 id/名称/来源 IP，并签发**配对令牌**（32 字节随机数，磁盘只存摘要）。
//   - 配对成功不代表拿到权限：后端还必须用本节点的**管理员账户**登录
//     （POST /api/auth/login 携带 X-Pair-Token）才能调用管理接口。
//     配对令牌与管理员会话缺一不可 —— 见 docs/mode-split.md 「双重凭据」。
//
// 落盘文件 {data}/pairing.json（0600、原子写）：
//
//	{"code":{"hash":"…","issuedAt":…,"expiresAt":…,"uses":0,"maxUses":1},
//	 "backends":[{"id":"…","name":"…","tokenHash":"…","pairedAt":…}]}
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"irix/node/internal/timesys"
)

const (
	// pairingCodeAlphabet Crockford Base32：去掉易混淆的 I、L、O、U。
	pairingCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	// pairingCodeLen 配对码有效字符数（50 bit 熵；配合一次性使用 + 失败限速）。
	pairingCodeLen = 10
	// pairingCodeGroup 展示分组长度（每 5 位插一个连字符，便于口头转述）。
	pairingCodeGroup = 5
	// pairingTokenBytes 配对令牌随机字节数（256 bit）。
	pairingTokenBytes = 32
	// defaultPairingCodeTTL 配对码默认有效期。
	defaultPairingCodeTTL = 15 * time.Minute
	// defaultPairingMaxUses 配对码默认可用次数（一次性）。
	defaultPairingMaxUses = 1
	// pairingStateFileName 配对状态文件名（位于数据目录）。
	pairingStateFileName = "pairing.json"
)

var (
	// errPairingDisabled 节点未启用配对。
	errPairingDisabled = fmt.Errorf("本节点未启用配对（请在配置 pairing.enabled 或 -pairing 开启）")
	// errPairingCodeInvalid 配对码无效/已过期/已用完（对外统一话术，不区分原因）。
	errPairingCodeInvalid = fmt.Errorf("配对码无效、已过期或已被使用")
)

// pairedBackend 一个已登记的管理后端。
type pairedBackend struct {
	ID         string `json:"id"`         // 后端 id（后端首次启动生成，长期稳定）
	Name       string `json:"name"`       // 后端展示名
	Version    string `json:"version"`    // 后端版本号
	TokenHash  string `json:"tokenHash"`  // 配对令牌 SHA-256（十六进制）
	PairedAt   int64  `json:"pairedAt"`   // 配对时间（毫秒）
	LastSeenAt int64  `json:"lastSeenAt"` // 最近一次携带令牌的请求时间（毫秒）
	LastIP     string `json:"lastIp"`     // 最近一次来源 IP
}

// pairingCodeRecord 当前有效配对码的摘要记录（不保存明文）。
type pairingCodeRecord struct {
	Hash      string `json:"hash"`      // 规范化后配对码的 SHA-256（十六进制）
	IssuedAt  int64  `json:"issuedAt"`  // 签发时间（毫秒）
	ExpiresAt int64  `json:"expiresAt"` // 过期时间（毫秒）
	Uses      int    `json:"uses"`      // 已使用次数
	MaxUses   int    `json:"maxUses"`   // 允许使用次数（默认 1）
}

// pairingFile {data}/pairing.json 的磁盘结构。
type pairingFile struct {
	Code     pairingCodeRecord `json:"code"`
	Backends []pairedBackend   `json:"backends"`
}

// pairingState 节点侧配对子系统。
//
// 除配置项外全部由 mu 保护；网络发现服务 disc 由 initPairing/stopPairing
// 单独管理（生命周期跟随进程）。
type pairingState struct {
	mu sync.Mutex

	d    *Daemon
	path string

	enabled          bool
	discovery        bool
	discoveryPort    int
	codeTTL          time.Duration
	requirePairToken bool
	publicAddress    string

	code     pairingCodeRecord
	backends []pairedBackend

	fails *pairFailureLimiter
	disc  *discoveryService
}

// newPairingState 依据配置构造配对状态（不读写磁盘、不启动网络）。
func newPairingState(d *Daemon, enabled, discovery bool, port int, ttl time.Duration, requirePairToken bool, publicAddress string) *pairingState {
	if ttl <= 0 {
		ttl = defaultPairingCodeTTL
	}
	if port <= 0 || port > 65535 {
		port = defaultDiscoveryPort
	}
	return &pairingState{
		d:                d,
		path:             filepath.Join(d.DataDir, pairingStateFileName),
		enabled:          enabled,
		discovery:        discovery,
		discoveryPort:    port,
		codeTTL:          ttl,
		requirePairToken: requirePairToken,
		publicAddress:    strings.TrimSpace(publicAddress),
		fails:            newPairFailureLimiter(),
	}
}

// newPairingCode 生成一枚新配对码（形如 ABCDE-FGHJK）。
// 用 crypto/rand + big.Int 取值，避免取模偏差。
func newPairingCode() (string, error) {
	plain, err := randomString(pairingCodeLen, pairingCodeAlphabet)
	if err != nil {
		return "", err
	}
	return groupPairingCode(plain), nil
}

// groupPairingCode 给配对码插入展示用连字符。
func groupPairingCode(plain string) string {
	var b strings.Builder
	for i, r := range plain {
		if i > 0 && i%pairingCodeGroup == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// normalizePairingCode 规范化用户输入的配对码：
// 转大写、去掉空格与连字符，并按 Crockford 规则把易混字符折算回去
// （I/L → 1，O → 0，U → V）。
func normalizePairingCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		switch {
		case r >= '0' && r <= '9', r >= 'A' && r <= 'Z':
		default:
			continue // 跳过空白、连字符等分隔符
		}
		switch r {
		case 'I', 'L':
			r = '1'
		case 'O':
			r = '0'
		case 'U':
			r = 'V'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// pairingCodeHash 计算规范化配对码的 SHA-256（十六进制）。
// 磁盘只保存该摘要：拿到 pairing.json 也无法反推配对码。
func pairingCodeHash(code string) string {
	sum := sha256.Sum256([]byte(normalizePairingCode(code)))
	return hex.EncodeToString(sum[:])
}

// newPairingToken 生成一枚配对令牌（base64url，无填充）。
func newPairingToken() (string, error) {
	buf := make([]byte, pairingTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// pairingTokenHash 计算配对令牌摘要（与配对码同一算法，但输入不做规范化）。
func pairingTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// load 读取 {data}/pairing.json；文件不存在视为空状态。
func (p *pairingState) load() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	data, err := os.ReadFile(p.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("读取配对状态失败: %w", err)
	}
	var f pairingFile
	if err := json.Unmarshal(data, &f); err != nil {
		// 损坏文件不能阻断节点启动：备份后按空状态继续（配对可重新做）。
		backup := fmt.Sprintf("%s.corrupt-%d", p.path, timesys.Now().UnixMilli())
		_ = os.Rename(p.path, backup)
		alog.Printf("警告: 配对状态文件损坏（%v），已备份为 %s，配对关系需重新登记", err, backup)
		return nil
	}
	p.code = f.Code
	p.backends = f.Backends
	return nil
}

// saveLocked 原子落盘（调用方必须持有 p.mu）。
func (p *pairingState) saveLocked() error {
	f := pairingFile{Code: p.code, Backends: p.backends}
	if f.Backends == nil {
		f.Backends = []pairedBackend{}
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(p.path, data, 0o600); err != nil {
		return fmt.Errorf("保存配对状态失败: %w", err)
	}
	return nil
}

// codeValidLocked 判断当前配对码是否仍可使用。
func (p *pairingState) codeValidLocked(now time.Time) bool {
	if p.code.Hash == "" {
		return false
	}
	if p.code.Uses >= p.code.MaxUses {
		return false
	}
	return now.UnixMilli() < p.code.ExpiresAt
}

// rotateCodeLocked 签发新配对码并落盘，返回明文（仅此一次返回给调用方）。
func (p *pairingState) rotateCodeLocked(maxUses int) (string, pairingCodeRecord, error) {
	if maxUses <= 0 {
		maxUses = defaultPairingMaxUses
	}
	plain, err := newPairingCode()
	if err != nil {
		return "", pairingCodeRecord{}, err
	}
	now := timesys.Now()
	rec := pairingCodeRecord{
		Hash:      pairingCodeHash(plain),
		IssuedAt:  now.UnixMilli(),
		ExpiresAt: now.Add(p.codeTTL).UnixMilli(),
		MaxUses:   maxUses,
	}
	p.code = rec
	if err := p.saveLocked(); err != nil {
		return "", pairingCodeRecord{}, err
	}
	return plain, rec, nil
}

// ensureCode 确保存在一枚有效配对码（启动时调用）。
// 返回新签发的明文与是否为新签发；已有有效配对码时不重复签发、不重复打印。
func (p *pairingState) ensureCode() (plain string, issued bool, rec pairingCodeRecord, err error) {
	if !p.enabled {
		return "", false, pairingCodeRecord{}, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.codeValidLocked(timesys.Now()) {
		return "", false, p.code, nil
	}
	plain, rec, err = p.rotateCodeLocked(defaultPairingMaxUses)
	if err != nil {
		return "", false, pairingCodeRecord{}, err
	}
	return plain, true, rec, nil
}

// rotateCode 管理员主动轮换配对码。
func (p *pairingState) rotateCode(maxUses int) (string, pairingCodeRecord, error) {
	if p == nil || !p.enabled {
		return "", pairingCodeRecord{}, errPairingDisabled
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rotateCodeLocked(maxUses)
}

// claim 用配对码登记一个后端，成功后签发配对令牌（明文仅返回给该后端一次）。
//
// 失败原因对外统一为 errPairingCodeInvalid（不区分「码不对」与「已过期」，
// 避免成为枚举预言机）；失败计数由调用方（HTTP 处理器）按来源 IP 限速。
func (p *pairingState) claim(code, backendID, backendName, backendVersion, ip string) (*pairedBackend, string, error) {
	if p == nil || !p.enabled {
		return nil, "", errPairingDisabled
	}
	backendID = strings.TrimSpace(backendID)
	if backendID == "" {
		return nil, "", fmt.Errorf("缺少 backendId 参数")
	}
	if len(backendID) > 128 || len(backendName) > 128 || len(backendVersion) > 64 {
		return nil, "", fmt.Errorf("后端标识过长")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := timesys.Now()
	if !p.codeValidLocked(now) {
		return nil, "", errPairingCodeInvalid
	}
	sum := sha256.Sum256([]byte(normalizePairingCode(code)))
	want, err := hex.DecodeString(p.code.Hash)
	if err != nil || !hmac.Equal(sum[:], want) {
		return nil, "", errPairingCodeInvalid
	}
	// 配对码记账：达到次数上限即立刻失效，杜绝复用。
	p.code.Uses++
	if p.code.Uses >= p.code.MaxUses {
		p.code = pairingCodeRecord{}
	}
	token, err := newPairingToken()
	if err != nil {
		return nil, "", err
	}
	rec := pairedBackend{
		ID:         backendID,
		Name:       strings.TrimSpace(backendName),
		Version:    strings.TrimSpace(backendVersion),
		TokenHash:  pairingTokenHash(token),
		PairedAt:   now.UnixMilli(),
		LastSeenAt: now.UnixMilli(),
		LastIP:     ip,
	}
	replaced := false
	for i := range p.backends {
		if p.backends[i].ID == backendID {
			p.backends[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		p.backends = append(p.backends, rec)
	}
	if err := p.saveLocked(); err != nil {
		return nil, "", err
	}
	out := rec
	return &out, token, nil
}

// backendByToken 按配对令牌查找已登记后端；未命中返回 nil。
// 命中时顺带刷新 lastSeen（30 秒节流，避免每请求写盘）。
func (p *pairingState) backendByToken(token string) *pairedBackend {
	if p == nil || !p.enabled || strings.TrimSpace(token) == "" {
		return nil
	}
	hash := pairingTokenHash(token)
	want, err := hex.DecodeString(hash)
	if err != nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := timesys.Now().UnixMilli()
	for i := range p.backends {
		got, err := hex.DecodeString(p.backends[i].TokenHash)
		if err != nil || !hmac.Equal(want, got) {
			continue
		}
		if now-p.backends[i].LastSeenAt > 30_000 {
			p.backends[i].LastSeenAt = now
			if err := p.saveLocked(); err != nil {
				alog.Printf("配对状态落盘失败（lastSeen 更新）: %v", err)
			}
		}
		out := p.backends[i]
		return &out
	}
	return nil
}

// revoke 撤销一个已登记后端（其配对令牌立即失效）。
func (p *pairingState) revoke(backendID string) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.backends {
		if p.backends[i].ID == backendID {
			p.backends = append(p.backends[:i], p.backends[i+1:]...)
			if err := p.saveLocked(); err != nil {
				alog.Printf("配对状态落盘失败（撤销后端）: %v", err)
			}
			return true
		}
	}
	return false
}

// backendsSnapshot 返回已登记后端的浅拷贝（供状态接口/日志使用）。
func (p *pairingState) backendsSnapshot() []pairedBackend {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]pairedBackend, len(p.backends))
	copy(out, p.backends)
	return out
}

// pairingAddress 返回给后端使用的节点地址（含 scheme）。
// 优先 pairing.publicAddress（跨 NAT/反代部署时显式指定），否则按监听地址推导。
func (p *pairingState) pairingAddress() string {
	if p == nil || p.d == nil {
		return ""
	}
	scheme := "http"
	if p.d.tlsFingerprintValue() != "" {
		scheme = "https"
	}
	addr := strings.TrimSpace(p.publicAddress)
	if addr == "" {
		return scheme + "://" + p.d.publicAddr()
	}
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return strings.TrimSuffix(addr, "/")
	}
	return scheme + "://" + strings.TrimSuffix(addr, "/")
}

// pairFailureLimiter 配对失败限速（按来源 IP + 全局），防止配对码被在线爆破。
//
// 10 位 Crockford 码空间为 32^10 ≈ 2^50，理论上难以穷举；但节点可能被僵尸
// 网络分布式尝试，因此仍做双维度限速，并把失败窗口固定为 10 分钟。
type pairFailureLimiter struct {
	mu      sync.Mutex
	byIP    map[string]*pairFailureWindow
	global  pairFailureWindow
	lastGC  int64
	maxPer  int
	maxGlob int
	window  time.Duration
}

// pairFailureWindow 单个来源/全局的失败计数窗口。
type pairFailureWindow struct {
	count  int
	start  int64
	locked int64 // 锁定到期时间（毫秒）；0 = 未锁定
}

const (
	pairFailWindow     = 10 * time.Minute
	pairFailMaxPerIP   = 5
	pairFailMaxGlobal  = 50
	pairFailMaxEntries = 1024
)

// newPairFailureLimiter 创建限速器。
func newPairFailureLimiter() *pairFailureLimiter {
	return &pairFailureLimiter{
		byIP:    map[string]*pairFailureWindow{},
		maxPer:  pairFailMaxPerIP,
		maxGlob: pairFailMaxGlobal,
		window:  pairFailWindow,
	}
}

// allow 判断该来源当前是否允许尝试配对（未锁定且未超阈值）。
func (l *pairFailureLimiter) allow(ip string) bool {
	now := timesys.Now().UnixMilli()
	l.mu.Lock()
	defer l.mu.Unlock()
	if w := l.byIP[ip]; w != nil && w.locked > now {
		return false
	}
	if l.global.locked > now {
		return false
	}
	return true
}

// fail 记录一次失败；达到阈值后锁定到窗口结束。
func (l *pairFailureLimiter) fail(ip string) {
	now := timesys.Now().UnixMilli()
	windowMs := l.window.Milliseconds()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byIP[ip] == nil {
		l.byIP[ip] = &pairFailureWindow{start: now}
	}
	ipw := l.byIP[ip]
	if ipw.start == 0 || now-ipw.start > windowMs {
		ipw.start, ipw.count = now, 0
	}
	ipw.count++
	if ipw.count >= l.maxPer {
		ipw.locked = now + windowMs
	}
	if l.global.start == 0 || now-l.global.start > windowMs {
		l.global.start, l.global.count = now, 0
	}
	l.global.count++
	if l.global.count >= l.maxGlob {
		l.global.locked = now + windowMs
	}
	// 周期性清理过期条目，避免随机来源把 map 撑大。
	if now-l.lastGC > windowMs {
		l.lastGC = now
		for k, v := range l.byIP {
			if v.locked < now && now-v.start > windowMs {
				delete(l.byIP, k)
			}
		}
		if len(l.byIP) > pairFailMaxEntries {
			l.byIP = map[string]*pairFailureWindow{}
		}
	}
}

// reset 在成功配对后清空该来源的失败计数。
func (l *pairFailureLimiter) reset(ip string) {
	l.mu.Lock()
	delete(l.byIP, ip)
	l.mu.Unlock()
}
