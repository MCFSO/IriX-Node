# AGENTS.md

## 项目概述

IriX Node —— 节点守护进程 / 管理后端双模式服务（Go 语言实现）。
同一份二进制用 `-mode daemon|backend` 选择角色（docs/mode-split.md）。
核心以标准库为主；账户管理引入少量经批准的第三方依赖（SQLite/MySQL/PostgreSQL
驱动、Redis 客户端与 x/crypto，见 `go.mod` 与 `docs/accounts-design.md`）。
提供与 MCSManager 面板一致风格的 HTTP API，使 IriX 客户端可用同一套代码管理 MCSM 节点与本节点。

## 常用命令

```powershell
go build -o bin/irix-node ./cmd/irix-node   # 构建
go vet ./...                  # 静态检查（CI 必跑）
go test ./...                 # 测试（CI 必跑）
go run ./cmd/irix-node -port 12346 -data <目录>   # 本地运行
go run ./cmd/irix-node -config config.json  # 用配置文件启动（全部启动参数可写入）
go run ./cmd/irix-node -bind 0.0.0.0 -port 23333  # 监听全部网卡（局域网访问）
go run ./cmd/irix-node -mode backend -port 12346   # 以管理后端身份启动（连接/发现 Daemon）
```

修改代码后必须通过 `go vet ./...` 与 `go build ./cmd/irix-node`。

## 目录结构

| 路径 | 职责 |
| --- | --- |
| `cmd/irix-node/` | 程序入口与核心（`package main`）：HTTP API、实例与进程管理、账户、保险库、集群等。`Daemon` 的所有方法必须与 `Daemon` 同包，故集中于此目录 |
| `internal/sysinfo/` | 系统与进程探测：主机指标（CPU/内存/网络/运行时间）、磁盘余量、数据目录选址、进程身份核对与资源占用（含 `_windows`/`_linux`/`_bsd` 平台实现） |
| `internal/platform/` | 进程级 OS 适配：OpenBSD pledge(2)/unveil(2) 权限自限制、RLIMIT_NOFILE 提升、平台信号装配 |
| `internal/vaultcrypto/` | 保险库密码学原语：PBKDF2 密钥派生、AES-GCM 包裹、TOTP、挑战签名校验、自签/手动 TLS（证书日期与链校验使用节点时间） |
| `internal/timesys/` | 节点自有时间系统：Roughtime（RFC 10049 + 部署版）客户端与签名/Merkle 校验、漂移补偿、slew/step 时钟纪律、保持与状态持久化、多源 quorum |
| `docs/` | 设计与接口文档（`api/` 为接口分册，`audit/` 为审计报告） |
| `scripts/` | 部署脚本（systemd 安装） |
| `bin/` | 本地构建产物（已被 `.gitignore` 忽略） |

`internal/` 各包不反向依赖主包；`internal/platform` 需要日志时由主包在启动时调用
`platform.SetLogf(alog.Printf)` 注入。

## 架构

下表文件均位于 `cmd/irix-node/`，`internal/` 下的包另见「目录结构」。

| 文件 | 职责 |
| --- | --- |
| `main.go` | 入口：flag 解析、配置文件加载与合并、运行模式解析（`resolveMode`）、首次启动管理员账户引导、路由注册、`NormalizePath`/`SplitCommand` 等通用工具 |
| `config.go` | 配置文件（`config.json`）加载：`Config` 结构（含 `mode`/`pairing`/`backend` 块）、`loadConfigFile`、`ensureConfigFile`（首次启动无配置时自动生成示例）、`nodeOptions` 命令行/配置文件合并（优先级：命令行显式参数 > 配置文件 > 默认值） |
| `modes.go` | 运行模式：`modeDaemon`/`modeBackend`、解析优先级（flag > 配置 > `{data}/mode.json` > 交互选择 > 默认）、交互菜单与 `isBackendMode` |
| `pairing.go` | Daemon 侧配对：初始化（配对码 + UDP 发现启动）、`/api/pair/*` 处理器、`X-Pair-Token` 校验、管理员登录门禁 `pairingLoginError` |
| `pairing_store.go` | 配对状态持久化：配对码生成/规范化/摘要、一次性记账、失败限速、配对令牌签发/校验/撤销（`{data}/pairing.json` 0600） |
| `discovery.go` | 局域网自动发现：UDP 探测应答 + 周期信标、后端扫描 `scanDaemons`、应答地址按回包来源修正 |
| `backend.go` | 管理后端：`initBackend`、`RegisterBackendRoutes`、`adminAuth`（管理员专属）、概览/登记/移除/刷新/发现/实例聚合处理器 |
| `backend_store.go` | 后端数据面：Daemon 登记表 `{data}/backend/daemons.json`、AES-256-GCM 凭据加密与主密钥、按需管理员登录（会话仅内存）、证书指纹固定、反代取会话 |
| `backend_proxy.go` | `/api/backend/proxy/{daemonId}/{path...}` 反向代理：凭据替换、流式转发、WebSocket 透传、会话失效自动重登 |
| `atomic_write.go` | 通用原子写（临时文件 + fsync + rename），供模式选择/配对状态/后端登记表使用 |
| `daemon.go` | 核心模型：`Daemon`/`Instance`/`InstanceConfig`、`instances.json` 持久化、增删改查 |
| `instance.go` | 实例相关 API 处理器、路由注册表 `RegisterRoutes`、认证包装器 `auth` |
| `process.go` | 进程管理：启动/停止/重启/强杀、环形日志缓冲 `LogBuffer`、stdin 命令下发 |
| `process_windows.go` / `process_other.go` | 按平台构建标签区分的 `sysProcAttr` |
| `files.go` | 文件管理 API：列表/读写/删除/移动/复制/压缩/解压/新建 |
| `download.go` | 带票据的下载/上传直连通道 `ticketStore` |
| `overview.go` | `GET /api/overview` 主机信息 |
| `auth.go` | 首次启动引导：`ensureAdminAccount` 在账户库无管理员时随机生成用户名（12 位）与密码（20 位）并 bcrypt 入库，仅显示一次 |
| `accounts.go` | 账户管理数据面：SQL 存储（sqlite/mysql/postgres，连接池）、会话、bcrypt、Redis 热缓存与降级 |
| `accounts_handlers.go` | 账户管理 API：登录/登出/改密/账户 CRUD/权限开关、`authenticate` 身份认证 |
| `perm_catalog.go` | 端点权限目录：`perm()` 织入、分组、`permAllowed` 逐端点判定 |
| `cors.go` | CORS 中间件：跨源响应头与预检终结（错误响应同样带 CORS 头） |
| `defense.go` | 恒开 DDoS/CC 防御中间件：封禁表、单 IP 限速/并发、全节点匿名预算、单 User-Agent 并发与频率（超限即封禁该 UA）、状态快照与人工封禁持久化 |
| `defense_headers.go` | HTTP 头部规范校验：请求走私形态、Via/Forwarded/X-Forwarded-* 等代理链标记、重复单例头、方法覆盖头、非法 Upgrade、超量头 |
| `defense_handlers.go` | 防御管理 API：`GET /api/defense/status`、`POST/DELETE /api/defense/ban` |
| `admin_access.go` | 管理员账户来源限制：默认仅环回 + RFC 1918（IPv6 为 ULA/链路本地），登录与会话逐请求校验；`-admin-intranet-only=false` / `adminIntranetOnly=false` 可关闭 |
| `device_auth.go` | 设备绑定协议：Ed25519/P-256 挑战签名、一次性挑战、会话逐请求 HMAC-SHA256 证明、序号窗口 |
| `device_store.go` | 设备公钥与账户设备策略的 SQL 持久化（`account_devices` 表、`device_policy` 列） |
| `device_handlers.go` | 设备管理 API：挑战、设备注册/列表/撤销、管理员设备与策略接口 |
| `time_system.go` | 时间系统启动编排：配置合并、全局时间源安装、TLS 证书签发/校验/续签、日志与 HTTP Date 接入 |
| `time_handlers.go` | 时间系统 API：`GET /api/time`、`POST /api/time/sync` |
| `compat.go` | 第三方 Daemon 协议兼容层的注册与共享件：`compat` 配置校验、**独立端口监听起停**（`startCompatServers`/`stopCompatServers`）、凭据自动生成、来源白名单、MCSM 实例视图字段映射 |
| `compat_mcsm_engine.go` | MCSManager 兼容层传输引擎（自有实现）：engine.io v4 轮询 + WebSocket 升级 + socket.io v4 包 |
| `compat_mcsm.go` | MCSManager 兼容层事件分发与实例/信息/控制台/票据/计划任务事件、实例状态推送 |
| `compat_mcsm_file.go` | MCSManager 兼容层文件事件与直连下载/分片上传通道、URL 下载任务 |
| `compat_mslx.go` | MSLX 兼容层 REST：JWT（HS256）认证、`{code,message,data}` 信封、实例与设置接口、整数 id 映射 |
| `compat_mslx_files.go` | MSLX 兼容层文件管理接口（列表/读写/新建/删除/重命名/复制/移动/上传/下载） |
| `compat_mslx_hub.go` | MSLX 兼容层 SignalR JSON 协议最小实现（控制台 `ReceiveLog`、系统监视 `ReceiveSystemStats`） |

## 约定

- **语言**：代码注释、README、错误消息一律使用中文。
- **依赖**：依赖最小化——核心仍是标准库；仅数据库驱动（`go-sql-driver/mysql`、
  `jackc/pgx`、`modernc.org/sqlite`）、`redis/go-redis` 与 `golang.org/x/crypto`
  允许（`go.mod` 直接依赖即这些）。新增依赖须先说明理由；系统相关能力仍应优先标准库。
- **账户权限**：新路由注册时必须相邻调用 `perm(组名, 路由模式, 中文描述)`
  纳入端点权限目录（`qa_perms_test.go` 会反向扫描源码校验漏标注）。
  规则见 `docs/accounts-design.md`。
- **时间**：一切**墙钟语义**（持久化时间戳、过期/封禁/审计/证书日期、API `time`
  字段）必须使用 `timesys.Now()/Since()/Until()`，禁止直接 `time.Now()`。
  例外仅限系统时间域与耗时测量：网络读写 deadline、`time.Since` 性能计时、
  进程启动时间/`fi.ModTime()`/uptime 等 OS 上报值、`crypto/tls` 内部票据轮换；
  这些位置保留 `time.Now()` 并加注释说明。详见 `docs/time-system.md`。
- **风格**：`gofmt` 排版；导出符号带中文注释；类型为 `*Daemon` 的方法。
- **平台差异**：系统相关代码拆成 `_windows`/`_linux`/`_bsd`/`_other` 后缀文件，
  用 `//go:build` 标签区分，新平台能力必须补齐对应文件（现主要位于 `internal/sysinfo`、
  `internal/platform` 与 `cmd/irix-node`）。
- **错误处理**：HTTP 处理器出错时用 `writeError` 返回；错误消息为中文。
- **并发**：`Daemon.mu` 保护实例列表，`Instance.mu` 保护单个实例；
  访问 `inst.Status`/`inst.Config` 前必须加锁。

## API 约定

- 响应体统一为 MCSM 风格 `{status, data, time}`（`writeJSON`）。
- 认证：先 `POST /api/auth/login` 用账户名+密码换会话 token（30 天有效），
  后续请求携带 `X-Auth-Token` 头 / `Authorization: Bearer` 头 / `?token=` 参数
  （WebSocket 只能走查询参数）。直连票据通道（`/download/`、`/upload/`）免会话认证。
  不存在 `-apikey` / `apiKey` 固定密钥（v1.1.0 及更早版本才有）。
  配对码**重新存在**，但只用于「管理后端 ↔ Daemon」登记（`/api/pair/*` +
  `X-Pair-Token`），不参与 MCSM 客户端认证；见 `docs/mode-split.md`。
- 路由用 Go 1.22+ 方法前缀模式注册（如 `"GET /api/instance"`），全部集中在 `RegisterRoutes`；
  backend 模式的 `/api/backend/*` 在 `RegisterBackendRoutes`（`backend.go`），两套路由互不注册。
- 文件路径操作必须经过 `NormalizePath` 防止 `..` 越界。
- 实例状态常量：`StatusBusy=-1, StatusStopped=0, StatusStopping=1, StatusStarting=2, StatusRunning=3`。

## 两种运行模式（`mode` / `pairing` / `backend` 块）

- **模式解析**：`-mode` > 配置文件 `mode` > `{data}/mode.json`（首启交互选择）>
  终端询问（20 秒超时按 daemon）> 默认 `daemon`。非法值直接拒绝启动。
- **daemon**：节点原有能力全保留；额外注册 `GET /api/mode`、`POST /api/mode/switch`、`/api/pair/*`，
  启动时打印一次性配对码并（默认）监听 UDP 12347 应答发现探测 + 每 5 秒广播信标。
- **backend**：不加载 `instances.json`、不恢复进程、不启兼容层/保险库；只注册
  `/api/mode`、账户/设备路由与 `/api/backend/*`（全部 `adminAuth`，仅管理员）。
  提供发现（`GET /api/backend/discover`）、登记（`POST /api/backend/daemons`）、
  聚合（`overview`/`daemons`/`instances`）与反代（`/api/backend/proxy/{daemonId}/…`）。
- **双重凭据**：后端先用 Daemon 一次性配对码 `POST /api/pair/claim` 换 32 字节
  配对令牌，再用 **Daemon 管理员账户** 登录（`X-Pair-Token` + 用户名/密码）。
  `pairing.requirePairToken`（默认 true）要求非内网来源的管理员登录必须带令牌；
  携带有效令牌的请求在 `auth` 中视为已授权管理后端（可跨网段）。内网来源行为不变。
- **落盘**：`{data}/pairing.json`（配对码/令牌摘要，0600）、
  `{data}/backend/{backend.json,backend.key,daemons.json}`（后端身份、AES-256-GCM
  主密钥与加密后的管理员密码/配对令牌，均 0600）。配对令牌与会话 token 不写日志。
- **代理与凭据隔离**：前端只用后端会话 token；反代补 `X-Auth-Token`+`X-Pair-Token`，
  不转发 `Authorization`/`X-Forwarded-*`（避免被 Daemon 头部规范校验拒绝）。
- **测试**：`qa_pairing_test.go`（配对/门禁/发现/模式解析）与
  `qa_backend_test.go`（登记/加密落盘/反代/路由隔离）；协议与部署见 `docs/mode-split.md`。

## 第三方 Daemon 兼容（`compat` 块）

- `config.json` 的 `compat.mcsm` / `compat.mslx` 各自独立开关，**可同时开启**，
  各占**独立监听端口**（默认 24444 / 7891；MCSManager 面板只支持地址+端口，
  不支持子路径），由 `d.startCompatServers()` 启动、随节点优雅关停
  （`app_runtime.go`）。未启用（nil）时不监听任何端口。协议见 `docs/compat-daemon.md`。
- **许可证边界（硬约束）**：兼容层只能对齐线上协议与字段语义，
  **不得复制、翻译或引入** MCSManager（Apache-2.0）与 MSLX 的源码；
  传输层（engine.io/socket.io、SignalR JSON 协议、JWT）必须基于标准库自行实现，
  不新增依赖。业务动作一律复用本节点既有能力（`startInstance`/`stopInstance`、
  `tickets`、`safeResolve`、`sysinfo`、`timesys`）。
- 兼容层不走节点账户权限体系（MCSM 用节点密钥、MSLX 用 JWT），因此
  **不要**为其路由调用 `perm()`；兼容层不在节点主 mux 上注册路由（独立
  `http.Server` + 独立端口），故也不在 `qa_perms_test.go` 的扫描清单内。
- 文件路径必须走 `safeResolve`/`NormalizePath`，不得放宽节点既有边界检查。
- 兼容层流量仍经过审计与防御中间件；新增能力时须补 `qa_compat_*_test.go` 用例。

## 数据目录

- `instances.json`：实例配置列表（`PersistedInstance`）。
- `accounts.db`：账户库（sqlite 默认，`-accounts-driver` 可换 mysql/postgres）；
  库中不存在管理员账户时首次启动随机生成一个并仅显示一次凭据。凭据丢失可删除
  账户库后重启重新生成。设备绑定使用其中的 `account_devices` 表与
  `accounts.device_policy` / `sessions.device_id` / `sessions.proof_key` 列
  （旧库启动时自动补列，见 `accounts.go` 的 `accountsSchemaMigrations`）。
- `defense.json`：人工封禁的 IP / User-Agent 列表（自动封禁只在运行期，到期自动解除）。
- `timesys.json`：时间系统状态（频率校正、上次同步、保持锚点；0600 原子写），
  重启后据此进入 holdover，见 `docs/time-system.md`。
- `compat-secrets.json`：兼容层自动生成的凭据（`mcsmKey` / `mslxPassword` /
  `mslxJwtSecret`；0600 原子写）。配置里对应字段留空时以此为准，生成后还会
  定点回写配置文件（即使 `enabled=false` 也生成，保证"配置里总有东西"）。
- `compat-mslx-ids.json`：MSLX 兼容层实例 uuid ↔ 整数 id 映射（重启后 id 不变）。
- `auth.hash`：v1.1.0 及更早版本的配对码哈希，已废弃、不再读写。
- `mode.json`：首启交互选择运行模式的结果（`{mode, chosenAt}`，0600）。
- `pairing.json`：Daemon 配对状态（当前配对码摘要/有效期/已用次数、已登记后端
  id/名称/来源 IP 与配对令牌摘要；0600 原子写）。明文配对码/令牌不落盘。
- `backend/`：仅 backend 模式。`backend.json` 后端身份、`backend.key` 32 字节
  AES-256-GCM 主密钥（0600）、`daemons.json` 登记表（管理员密码与配对令牌为密文）。

## 配置文件

- `config.json`：启动参数配置（JSON，可用 `-config` 指定路径；不存在时首次启动
  自动生成一份示例配置，生成失败仅告警不阻断启动）。
  字段见 `cmd/irix-node/config.example.json`；优先级为 **命令行显式参数 > 配置文件 > 默认值**。
  布尔/整数字段用指针区分「未设置」（回退默认值）与「显式 false/0」。
  `time` 块配置 Roughtime 服务器、同步间隔、slew/step 阈值与保持参数。
- Linux systemd 安装脚本生成 `/etc/irix-node/config.json` 并以 `-config` 启动。
