// 守护进程核心：实例数据模型、持久化与实例注册表。

package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"irix/node/internal/timesys"
)

// InstanceStatus 实例运行状态（与 MCSM 一致）。
// -1 = 忙碌, 0 = 已关闭, 1 = 停止中, 2 = 启动中, 3 = 运行中
const (
	StatusBusy     = -1
	StatusStopped  = 0
	StatusStopping = 1
	StatusStarting = 2
	StatusRunning  = 3
)

// EventTask 事件任务配置。
type EventTask struct {
	AutoStart   bool `json:"autoStart"`
	AutoRestart bool `json:"autoRestart"`
	Ignore      bool `json:"ignore"`
}

// PingConfig 服务器状态探测配置。
type PingConfig struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
	Type int    `json:"type"`
}

// InstanceConfig 实例配置（与 MCSM InstanceConfig 字段对齐）。
type InstanceConfig struct {
	Nickname          string     `json:"nickname"`
	StartCommand      string     `json:"startCommand"`
	StopCommand       string     `json:"stopCommand"`
	Cwd               string     `json:"cwd"`
	IE                string     `json:"ie"`
	OE                string     `json:"oe"`
	CreateDatetime    int64      `json:"createDatetime"`
	LastDatetime      int64      `json:"lastDatetime"`
	Type              string     `json:"type"`
	Tag               []string   `json:"tag"`
	EndTime           int64      `json:"endTime"`
	FileCode          string     `json:"fileCode"`
	ProcessType       string     `json:"processType"`
	UpdateCommand     string     `json:"updateCommand"`
	ActionCommandList []string   `json:"actionCommandList"`
	Crlf              int        `json:"crlf"`
	EventTask         EventTask  `json:"eventTask"`
	PingConfig        PingConfig `json:"pingConfig"`
	// VaultFiles 文件区加密（docs/vault-design.md D8/D9）：true = 启停物化加密
	// （停止时整树加密入库，启动前物化到工作目录）；false = 明文（默认）。
	VaultFiles bool `json:"vaultFiles"`
}

// FillDefaults 补齐空字段的默认值。
func (c *InstanceConfig) FillDefaults() {
	if c.IE == "" {
		c.IE = "utf-8"
	}
	if c.OE == "" {
		c.OE = "utf-8"
	}
	if c.FileCode == "" {
		c.FileCode = "utf-8"
	}
	if c.Type == "" {
		c.Type = "universal"
	}
	if c.ProcessType == "" {
		c.ProcessType = "universal"
	}
	if c.StopCommand == "" {
		c.StopCommand = "stop"
	}
	if c.Crlf == 0 {
		c.Crlf = 2
	}
	if c.Tag == nil {
		c.Tag = []string{}
	}
	if c.ActionCommandList == nil {
		c.ActionCommandList = []string{}
	}
	if c.PingConfig.Port == 0 {
		c.PingConfig.Port = 25565
	}
	if c.EndTime == 0 {
		c.EndTime = timesys.Now().AddDate(0, 0, 365).UnixMilli()
	}
}

// PersistedInstance 持久化到磁盘的实例记录。
type PersistedInstance struct {
	InstanceUuid string         `json:"instanceUuid"`
	Config       InstanceConfig `json:"config"`
	Started      int            `json:"started"`
	// Owner 实例属主账户名（红队审计 高-3）：空串 = 公共实例（无属主约束，
	// 向后兼容既有 instances.json——老记录没有该字段）。
	Owner string `json:"owner,omitempty"`
}

// Instance 运行时的实例对象（含进程管理状态）。
type Instance struct {
	mu sync.Mutex

	Config       InstanceConfig
	InstanceUuid string
	Started      int
	// Owner 实例属主账户名（红队审计 高-3）。受 mu 保护；空串 = 公共实例。
	// 非管理员账户只能访问「自己拥有」或「无属主」的实例，管理员旁路。
	// 非管理员创建实例时自动归属自己；属主变更仅管理员可做。
	Owner string

	Status int        // 当前状态
	Proc   *Process   // 进程包装（可能为 nil）
	Stdin  *stdinPipe // 进程标准输入
	Busy   bool       // 忙碌标记（操作进行中）

	// 自动重启防抖（受 mu 保护）：10 秒窗口内最多自动重启 3 次，防止崩溃循环。
	arWindowStart time.Time
	arAttempts    int

	metricsMu sync.Mutex     // 指标采样环形缓冲互斥
	metrics   []metricSample // 最近 60 条采样（15 秒 × 60 = 15 分钟）
}

// OwnerOf 读取实例属主（加锁快照）。
func (i *Instance) OwnerOf() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.Owner
}

// SetOwner 设置实例属主（加锁）。
func (i *Instance) SetOwner(owner string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.Owner = owner
}

// NewInstance 由配置创建实例对象。
func NewInstance(uuid string, cfg InstanceConfig) *Instance {
	cfg.FillDefaults()
	if uuid == "" {
		uuid = newUUID()
	}
	return &Instance{
		Config:       cfg,
		InstanceUuid: uuid,
		Status:       StatusStopped,
	}
}

// SetStatus 设置状态并更新时间戳。
func (i *Instance) SetStatus(s int) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.Status = s
	i.Config.LastDatetime = timesys.Now().UnixMilli()
}

// Detail 返回 MCSM 风格的 InstanceDetail JSON 结构。
func (i *Instance) Detail() map[string]any {
	i.mu.Lock()
	defer i.mu.Unlock()

	procInfo := map[string]any{
		"cpu": 0, "memory": 0, "ppid": 0, "pid": 0, "ctime": 0, "elapsed": 0, "timestamp": 0,
	}
	space := int64(0)
	if i.Proc != nil {
		procInfo = i.Proc.Info()
		space = i.Proc.SpaceUsed()
	}
	return map[string]any{
		"config":       i.Config,
		"instanceUuid": i.InstanceUuid,
		"started":      i.Started,
		"status":       i.Status,
		"space":        space,
		// owner 为实例属主（空串 = 公共实例）；面板据此展示与分配属主。
		"owner": i.Owner,
		"info": map[string]any{
			"currentPlayers": -1,
			"maxPlayers":     -1,
			"playersChart":   []any{},
			"version":        "",
			"fileLock":       0,
		},
		"processInfo": procInfo,
	}
}

// Daemon 守护进程根对象。
type Daemon struct {
	mu     sync.Mutex
	saveMu sync.Mutex // 持久化写盘互斥：保证并发 Save 不互相覆盖
	// 注意：saveMu 必须始终先于 mu 获取，避免锁顺序反转。

	// 异步合并落盘（防抖）：Add/UpdateInstance/Remove 等热路径只改内存并置
	// dirty，由 saveLoop 按防抖窗口合并写盘，优雅关停时 FlushDirty 兜底。
	// 进程被强杀（非优雅关停/断电）时最多丢一个窗口内的配置变更。
	dirty        atomic.Bool   // 有未落盘的实例配置变更
	saveStop     chan struct{} // 关停信号（saveLoop 退出）
	saveLoopMu   sync.Mutex    // 串行化后台落盘的启动与停止
	saveDone     chan struct{} // nil 表示未启动；关闭表示循环已退出
	saveStopped  bool
	SaveDebounce time.Duration // 落盘防抖窗口（默认 500ms；≤0 = 不启用后台循环）

	workers         *backgroundWorkers // 周期清理、指标与负载采样的取消/等待边界
	httpRequests    operationGate      // 包含审计写入的在途 HTTP 请求
	processStarts   operationGate      // 实例/FRP 启动操作，关停前禁止新启动并等待
	processWatchers sync.WaitGroup     // 进程退出监听，所有启动完成后才允许等待
	consoleMu       sync.Mutex
	consoles        map[*wsConn]struct{} // HTTP 已劫持的控制台连接，需要显式关闭
	consoleClosed   bool

	DataDir   string
	Port      int
	BindHost  string // 实际监听主机（空 = 127.0.0.1），决定下载/上传直连地址
	UUID      string
	Instances []*Instance
	StartedAt time.Time

	// Mode 运行模式：daemon（默认）或 backend（docs/mode-split.md）。
	// 零值按 daemon 处理（测试与旧代码路径无需显式赋值）。
	Mode string

	// pairing Daemon 侧配对与自动发现子系统（pairing.go/pairing_store.go）。
	// nil = 未初始化（仅 backend 模式或测试构造的 Daemon）。
	pairing *pairingState

	// backend 管理后端数据面（backend.go/backend_store.go）。
	// nil = 未初始化（daemon 模式）。
	backend *backendState

	// AdminIntranetOnly 管理员账户是否只允许环回/RFC1918 来源登录与访问。
	// 默认 true（安全默认）；可用 -admin-intranet-only=false 或配置文件
	// adminIntranetOnly=false 关闭，关闭后管理员可从公网登录，需自行评估风险。
	AdminIntranetOnly bool

	LogDir      string         // 实例日志落盘目录（空 = 不落盘）
	LogMaxBytes int64          // 单实例日志文件轮转上限（字节）
	AuditLog    *fileLogger    // 审计日志落盘器（nil = 未启用 -audit-log=false）
	accounts    *accountSystem // 账户子系统（docs/accounts-design.md；nil = 未启用）

	jobs  *jobStore  // 容器长任务注册表（container.go）
	tasks *taskStore // 通用异步任务表（JDK 安装 / 核心下载 / 备份恢复等）

	trashMu sync.Mutex // 回收站元数据读写互斥（{data}/trash/<uuid>.json）

	frpMu      sync.Mutex   // FRP 隧道列表与进程状态互斥
	frpTunnels []*frpTunnel // 隧道列表（持久化 {data}/frp/tunnels.json）

	metricsOnce     sync.Once     // 实例指标采样循环惰性启动
	metricsInterval time.Duration // 指标采样间隔（默认 15s；测试可单独缩短）

	// 每实例内存缓冲上限（嵌入式档位自动调小，命令行/配置文件可覆盖）：
	// LogBufferKB：内存日志环形缓冲上限（KB）；LogLines：断线重连补发行缓冲上限（行）。
	LogBufferKB int
	LogLines    int

	// 集群协调状态（P2，见 docs/cluster-node-api.md），受 clusterMu 保护
	clusterMu        sync.Mutex
	clusterMonitor   string                  // 监控节点 id（空 = 尚无监控者）
	clusterRole      string                  // 自身角色：monitor | worker
	clusterPeers     []map[string]any        // 已登记的对等节点列表
	clusterEvents    []map[string]any        // 最近事件（保留 100 条）
	clusterHeartbeat map[string]any          // 最近一次心跳快照
	transfers        map[string]*transferJob // 节点间数据拉取任务

	// transferAllowLoopback 仅测试用：放行集群拉取访问环回地址。
	// 生产必须保持 false —— 集群拉取由节点间直传使用，目标应为对等节点
	// 的公网/LAN 地址；放行环回会让认证后的 /api/cluster/transfer 变成
	// 全功能 SSRF（自我回打 / 探测本机服务），审计报告 #5。
	transferAllowLoopback bool

	// transferAllowCIDR -transfer-allow-cidr 原始配置（逗号分隔 CIDR，如
	// "192.168.0.0/16,10.0.0.0/8"）：显式放行 RFC1918 内网地址的集群拉取
	// （集群 LAN 直传所需）。默认空 = 拒绝全部内网地址。
	// 解析结果存 transferAllowNets（启动时解析一次，之后只读）。
	transferAllowCIDR string
	transferAllowNets []*net.IPNet

	// corsOrigins 额外放行的跨源来源白名单（小写 "scheme://host[:port]"）。
	// 由 -cors-origins / 配置文件 corsOrigins 解析（见 setCorsOrigins）；
	// 默认空表示仅放行环回来源与同主机名来源（见 corsOriginAllowed）。
	corsOrigins map[string]bool

	// vault 加密保险库状态（vault.go/vault_handlers.go；enabled=false 时
	// 全部 vault 路由返回未启用、数据面门禁放行）。
	vault *vaultState

	// defense 恒开的 DDoS/CC 防御状态（defense.go）。没有任何关闭路径：
	// NewDaemon 创建、newHTTPServer 无条件挂载，配置只能调阈值。
	defense *defenseState

	// TLSFingerprint 服务端证书 SHA-256（tls-mode auto/manual 时由 main 设置）。
	// 设备挑战把它返回给客户端用于固定校验，防止中间人终止 TLS（见 device-binding.md）。
	// 运行时可能因证书按节点时间自动续签而变化，读写请走 tlsFingerprintValue/
	// setTLSFingerprint（tlsMu 保护）。
	TLSFingerprint string

	// 时间系统（docs/time-system.md）：Roughtime + 漂移补偿 + 时钟纪律。
	// time 为 nil 表示尚未初始化（此时 timesys.Now() 回退到进程当前时间源）。
	time        *timesys.System
	timeRestore func() // 安装全局时间源前的恢复函数（测试用）
	// TLS 证书状态：证书按节点时间校验，自签模式失效时自动续签。
	tlsMu             sync.RWMutex
	tlsMode           string
	tlsDir            string
	tlsCertFile       string
	tlsKeyFile        string
	tlsCert           atomic.Pointer[tls.Certificate]
	tlsRequireTrusted bool
	tlsNoticeDay      string // 证书到期提示的去重日期（每天最多一次）

	// 第三方 Daemon 协议兼容层（compat 块，见 compat.go）：
	// 各自在独立端口监听，nil 表示该层未启用；两层可同时启用。
	compatMC      *mcsmCompat       // MCSManager Daemon 兼容
	compatMSLX    *mslxCompat       // MSLX Daemon 兼容
	compatMu      sync.Mutex        // 保护 compatServers
	compatServers []*compatListener // 已启动的兼容层监听器（随节点优雅关停）
}

// NewDaemon 创建守护进程实例。
func NewDaemon(dataDir string) *Daemon {
	d := &Daemon{
		DataDir:         dataDir,
		Port:            12346,
		UUID:            newUUID(),
		Mode:            modeDaemon,
		Instances:       []*Instance{},
		StartedAt:       timesys.Now(),
		LogMaxBytes:     64 << 20, // 默认 64MB
		metricsInterval: defaultMetricsInterval,
		// 管理员内网限制默认开启（安全默认）；main 按命令行/配置文件覆盖。
		AdminIntranetOnly: true,
		// 每实例内存缓冲上限默认值：嵌入式档位自动调小，否则按惯例 2MB / 1000 行。
		// 启动后由 main 用 opts（命令行/配置文件/嵌入式预设合并后的值）覆盖。
		LogBufferKB:   defaultLogBufferKB,
		LogLines:      defaultLogLines,
		clusterRole:   "worker",
		clusterPeers:  []map[string]any{},
		clusterEvents: []map[string]any{},
		transfers:     map[string]*transferJob{},
		tasks:         newTaskStore(),
		SaveDebounce:  500 * time.Millisecond,
		saveStop:      make(chan struct{}),
		workers:       newBackgroundWorkers(),
		consoles:      make(map[*wsConn]struct{}),
	}
	// 嵌入式档位下进一步下调指标环形保留条数（降低每实例常驻内存）。
	if embedded.isEmbedded() {
		metricsRingSize = embeddedMetricsRing
	}
	d.vault = newVaultState(d)
	d.defense = newDefenseState(d)
	// 未经过 main 初始化时提供一套「未启用」的时间系统：API 状态可读，
	// 全局时间源（timesys.Now）仍可用（未锁定 = 系统时钟）。
	if sys, err := timesys.New(timesys.Config{Enabled: false}); err == nil {
		d.time = sys
	}
	return d
}

// logConfig 返回实例日志落盘配置；LogDir 为空时返回 nil（不落盘）。
// 与本地 Rust logger 对齐：轮转保留 5 份（.1 … .5），每 7 天或超上限轮转。
func (d *Daemon) logConfig() *logConfig {
	if d.LogDir == "" {
		return nil
	}
	return &logConfig{
		dir:      d.LogDir,
		maxSize:  d.LogMaxBytes,
		keep:     5,
		interval: 7 * 24 * time.Hour,
		bufferKB: d.LogBufferKB, // 内存环形缓冲上限（KB）；<=0 时 NewLogBuffer 回退默认
		logLines: d.LogLines,    // 断线补发行缓冲上限；<=0 时 newLogLines 回退默认
	}
}

// instanceFile 实例配置持久化文件路径。
func (d *Daemon) instanceFile() string {
	return filepath.Join(d.DataDir, "instances.json")
}

// Load 从磁盘加载实例配置。
// 若 instances.json 损坏（崩溃中断写盘等），将损坏文件备份为
// instances.json.corrupt-<时间戳> 后按空列表继续启动，保证守护进程可用。
func (d *Daemon) Load() error {
	// 保险库模式：实例列表已加密迁移，启动时跳过明文加载（解锁后从加密对象加载）
	if d.vault != nil && d.vault.enabled && d.vault.initialized && d.vault.instancesMigrated() {
		alog.Printf("保险库模式：实例列表加密存储，解锁后加载")
		return nil
	}
	data, err := os.ReadFile(d.instanceFile())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var list []PersistedInstance
	if err := json.Unmarshal(data, &list); err != nil {
		backup := d.instanceFile() + ".corrupt-" + fmt.Sprintf("%d", timesys.Now().UnixMilli())
		if rerr := os.Rename(d.instanceFile(), backup); rerr != nil {
			return fmt.Errorf("解析 instances.json 失败: %w（备份损坏文件也失败: %v）", err, rerr)
		}
		alog.Printf("警告: instances.json 损坏（%v），已备份到 %s，按空列表继续启动", err, backup)
		return nil
	}
	d.mu.Lock()
	changed := false
	for _, p := range list {
		// 持久化信任边界校验（红队审计 严重-3）：instances.json 可能来自旧版本
		// 或被直接篡改，uuid 与 cwd 必须重新过白名单/系统目录/数据目录校验，
		// 非法条目跳过加载并告警（避免文件 API 经恶意 cwd 读写数据目录）。
		if !safePathSegment(p.InstanceUuid) {
			alog.Printf("警告: 跳过非法实例 uuid %q（不满足路径段白名单）", p.InstanceUuid)
			changed = true
			continue
		}
		// 旧数据迁移：此前相对路径 cwd 被原样入库，同一实例的 cwd 会随
		// 节点启动目录漂移（systemd 下为 /）；加载时统一转绝对路径。
		// 空 cwd 保持不动——启动时会被明确拒绝并提示，而不是静默漂移。
		if cwd := strings.TrimSpace(p.Config.Cwd); cwd != "" {
			abs, err := filepath.Abs(cwd)
			if err != nil {
				alog.Printf("警告: 跳过实例 %s（cwd 无法解析: %v）", p.InstanceUuid, err)
				changed = true
				continue
			}
			if err := d.validateInstanceCwd(abs); err != nil {
				alog.Printf("警告: 跳过实例 %s（cwd 校验失败: %v）", p.InstanceUuid, err)
				changed = true
				continue
			}
			if abs != cwd {
				p.Config.Cwd = abs
				changed = true
			}
		}
		inst := NewInstance(p.InstanceUuid, p.Config)
		inst.Started = p.Started
		// 属主（红队审计 高-3）：仅接受合法用户名形态，非法值按「公共实例」
		// 处理并告警，避免被篡改的 instances.json 把实例挂到不存在的属主上
		//（不存在的属主会让实例对所有非管理员都不可见，等于自锁）。
		if p.Owner != "" {
			if validUsername(p.Owner) {
				inst.Owner = p.Owner
			} else {
				alog.Printf("警告: 实例 %s 的属主 %q 非法，按公共实例处理", p.InstanceUuid, p.Owner)
				changed = true
			}
		}
		d.Instances = append(d.Instances, inst)
	}
	d.mu.Unlock()
	if changed {
		// Save 需先 saveMu 后 mu，因此必须先释放 mu 再调用
		if err := d.Save(); err != nil {
			alog.Printf("警告: cwd 规范化后写回 instances.json 失败: %v", err)
		}
	}
	return nil
}

// Save 将实例配置持久化到磁盘。
// 原子写：先写临时文件、fsync 落盘，再 rename，避免崩溃产生半截 JSON；
// saveMu 串行化保证并发 Save 不会互相覆盖。
func (d *Daemon) Save() error {
	d.saveMu.Lock()
	defer d.saveMu.Unlock()

	d.mu.Lock()
	list := make([]PersistedInstance, 0, len(d.Instances))
	for _, inst := range d.Instances {
		inst.mu.Lock()
		list = append(list, PersistedInstance{
			InstanceUuid: inst.InstanceUuid,
			Config:       inst.Config,
			Started:      inst.Started,
			Owner:        inst.Owner,
		})
		inst.mu.Unlock()
	}
	d.mu.Unlock()

	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	// 保险库模式：实例列表写入加密对象（原子换对象 + 索引脏落盘）
	if d.vaultActive() {
		if err := d.vault.store.writeFile(d.vault, systemInstancesPath, data); err != nil {
			return fmt.Errorf("加密持久化实例列表失败: %w", err)
		}
		if err := d.vault.store.flush(); err != nil {
			return fmt.Errorf("加密实例索引落盘失败: %w", err)
		}
		return nil
	}
	// 已启用保险库且实例列表已迁移、但当前锁定：绝不明文落盘（审计 高-7）。
	// 返回哨兵错误由调用方按「预期跳过」处理（stopAll / FlushDirty）。
	if d.vaultLocked() {
		return errVaultLockedPlaintext
	}
	tmp := d.instanceFile() + ".tmp"
	// 不用 os.WriteFile：必须 fsync 后再 rename，
	// 否则崩溃/掉电时可能只有 rename 生效而数据仍在页缓存中丢失。
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, d.instanceFile())
}

// markDirty 标记实例配置有未落盘变更（热路径调用，无 I/O）。
func (d *Daemon) markDirty() { d.dirty.Store(true) }

// FlushDirty 若有未落盘的实例配置变更则立即同步写盘，无变更时为空操作。
// 优雅关停兜底与测试模拟重启前调用；写失败时保留脏标记，等下轮重试。
func (d *Daemon) FlushDirty() error {
	if d.vaultLocked() {
		// 锁定态无法加密落盘：保留脏标记，等解锁后的加密写入，
		// 绝不明文写 instances.json（审计 高-7）。不报错以免后台循环刷日志。
		return nil
	}
	if !d.dirty.CompareAndSwap(true, false) {
		return nil
	}
	if err := d.Save(); err != nil {
		d.dirty.Store(true)
		return err
	}
	return nil
}

// StartAutoSave 启动配置合并落盘循环。重复调用或停止后调用均为空操作；
// 防抖间隔在启动时固定，启动后修改 SaveDebounce 不影响本次循环。
func (d *Daemon) StartAutoSave() {
	d.saveLoopMu.Lock()
	defer d.saveLoopMu.Unlock()
	if d.saveStopped || d.saveDone != nil || d.SaveDebounce <= 0 {
		return
	}
	d.saveDone = make(chan struct{})
	go d.saveLoop(d.SaveDebounce, d.saveDone)
}

// saveLoop 后台合并落盘循环，由 StartAutoSave 登记后启动。
func (d *Daemon) saveLoop(interval time.Duration, done chan struct{}) {
	defer close(done)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			select {
			case <-d.saveStop:
				return
			default:
			}
			if err := d.FlushDirty(); err != nil {
				alog.Printf("实例配置异步落盘失败（保留脏标记，将重试）: %v", err)
			}
		case <-d.saveStop:
			return
		}
	}
}

// StopAutoSave 通知并等待后台落盘循环退出。未启动、重复调用和并发调用
// 均安全；返回后再 FlushDirty，保证最后一次写盘不与后台循环竞写。
func (d *Daemon) StopAutoSave() {
	d.saveLoopMu.Lock()
	if !d.saveStopped {
		d.saveStopped = true
		close(d.saveStop)
	}
	done := d.saveDone
	d.saveLoopMu.Unlock()
	if done != nil {
		<-done
	}
}

// Find 按 uuid 查找实例。
func (d *Daemon) Find(uuid string) *Instance {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, inst := range d.Instances {
		if inst.InstanceUuid == uuid {
			return inst
		}
	}
	return nil
}

// Add 添加实例。
// 变更只写入内存并标记待落盘，由后台 saveLoop 按防抖窗口合并写盘
// （异步落盘：请求路径不再承担全量序列化 + fsync 的延迟，1 万次创建
// 实测 234s → 0.6s）；优雅关停时 FlushDirty 兜底，强杀最多丢一个窗口内的变更。
func (d *Daemon) Add(inst *Instance) error {
	d.mu.Lock()
	d.Instances = append(d.Instances, inst)
	d.mu.Unlock()
	d.markDirty()
	return nil
}

// UpdateInstance 更新实例配置（异步落盘，注释见 Add）。
// 传入已解析的实例指针，避免「查找—使用」之间实例被并发删除。
func (d *Daemon) UpdateInstance(inst *Instance, cfg InstanceConfig) error {
	if inst == nil {
		return fmt.Errorf("实例不存在")
	}
	cfg.FillDefaults()
	inst.mu.Lock()
	// CreateDatetime 必须在锁内读取：与并发 Update/Save 竞争
	cfg.CreateDatetime = inst.Config.CreateDatetime
	cfg.LastDatetime = timesys.Now().UnixMilli()
	inst.Config = cfg
	inst.mu.Unlock()
	// 异步落盘：同 Add，由 saveLoop 合并写盘（注释见 Add）
	d.markDirty()
	return nil
}

// Remove 删除实例；deleteFiles 为 true 时同时删除工作目录。
func (d *Daemon) Remove(uuid string, deleteFiles bool) error {
	inst := d.Find(uuid)
	if inst == nil {
		return fmt.Errorf("实例不存在: %s", uuid)
	}
	// Proc/Status/Cwd 均须在锁内读取（AGENTS.md 约定）
	inst.mu.Lock()
	proc, status, cwd := inst.Proc, inst.Status, inst.Config.Cwd
	inst.mu.Unlock()
	if proc != nil && status != StatusStopped {
		if err := proc.Kill(); err != nil {
			return fmt.Errorf("终止进程失败: %w", err)
		}
		if err := d.forgetProcessFor(uuid, proc); err != nil {
			return fmt.Errorf("清理进程记录失败: %w", err)
		}
	}
	d.mu.Lock()
	for i, x := range d.Instances {
		if x.InstanceUuid == uuid {
			d.Instances = append(d.Instances[:i], d.Instances[i+1:]...)
			break
		}
	}
	d.mu.Unlock()

	if deleteFiles && cwd != "" {
		// 删除前强制校验（红队审计 严重-5）：cwd 来自实例配置，创建/更新时
		// 只过黑名单、旧版本/被篡改的 instances.json 可指向任意目录。
		// 校验不过时只摘除实例记录、不碰文件，防止主机级数据破坏。
		if err := d.validateInstanceCwd(cwd); err != nil {
			alog.Printf("拒绝删除实例 %s 的工作目录 %s：%v（实例记录已移除，文件保留）", uuid, cwd, err)
		} else {
			_ = os.RemoveAll(cwd)
		}
	}
	// vaultFiles：删除该实例在加密层的全部对象（D8/D9 清理）
	if d.vault != nil && d.vault.enabled && d.vaultActive() && inst.Config.VaultFiles {
		if err := d.vault.store.remove(d.vault, "/"+uuid); err != nil && !os.IsNotExist(err) {
			alog.Printf("删除实例 %s 加密对象失败: %v", uuid, err)
		}
	}
	// 异步落盘：同 Add（注释见彼处），删除也走防抖合并写盘
	d.markDirty()
	return nil
}

// List 返回全部实例详情（按创建时间排序）。
func (d *Daemon) List() []map[string]any {
	d.mu.Lock()
	insts := make([]*Instance, len(d.Instances))
	copy(insts, d.Instances)
	d.mu.Unlock()

	// 排序键在锁内取出：排序回调里直接读 Config 与并发 Update 竞争
	type pair struct {
		inst *Instance
		ct   int64
	}
	pairs := make([]pair, 0, len(insts))
	for _, inst := range insts {
		inst.mu.Lock()
		pairs = append(pairs, pair{inst, inst.Config.CreateDatetime})
		inst.mu.Unlock()
	}
	sort.Slice(pairs, func(a, b int) bool { return pairs[a].ct < pairs[b].ct })

	out := make([]map[string]any, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, p.inst.Detail())
	}
	return out
}

// CountRunning 统计运行中的实例数。
func (d *Daemon) CountRunning() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, inst := range d.Instances {
		inst.mu.Lock()
		if inst.Status == StatusRunning || inst.Status == StatusStarting {
			n++
		}
		inst.mu.Unlock()
	}
	return n
}

// CwdOf 返回实例的工作目录（文件管理器根目录）。
func (d *Daemon) CwdOf(uuid string) (string, error) {
	inst := d.Find(uuid)
	if inst == nil {
		return "", fmt.Errorf("实例不存在: %s", uuid)
	}
	inst.mu.Lock()
	cwd := inst.Config.Cwd
	inst.mu.Unlock()
	if cwd == "" {
		return "", fmt.Errorf("实例工作目录为空")
	}
	return cwd, nil
}

// newUUID 生成随机 UUID v4（crypto/rand，跨平台安全随机；
// 极低概率失败时回退到时间 + 线性同余，仅作兜底）。
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		now := timesys.Now().UnixNano()
		for i := 0; i < 8; i++ {
			b[i] = byte(now >> (i * 8))
		}
		seed := uint64(timesys.Now().UnixNano()) ^ uint64(os.Getpid())<<32
		for i := 8; i < 16; i++ {
			seed = seed*6364136223846793005 + 1442695040888963407
			b[i] = byte(seed >> 56)
		}
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return strings.ToLower(fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]))
}
