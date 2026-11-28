# IriX Node

IriX 客户端「节点」类型的本地节点服务，使用 Go 语言实现。同一份二进制支持两种
运行模式：`daemon`（节点守护进程：托管实例、提供节点 API）与 `backend`（管理后端：
发现/登记/转发一个或多个 Daemon），见[两种运行模式](docs/mode-split.md)。
核心仍以标准库为主；账户管理引入少量第三方依赖（SQLite/MySQL/PostgreSQL
驱动、Redis 客户端与 x/crypto，见 `go.mod` 与 `docs/accounts-design.md`）。

AI作品轻喷

它与 MCSM 面板提供同一风格的 HTTP API，因此 IriX 客户端可以用同一套代码同时管理
MCSM 节点与本节点。

## 文档导航

| 主题 | 说明 |
| --- | --- |
| [构建与运行](docs/getting-started.md) | 编译命令、启动参数表、JSON 配置文件、账户管理概述 |
| [两种运行模式](docs/mode-split.md) | Daemon / Backend 拆分：配对码登记、UDP 自动发现、后端反代与聚合 |
| [多平台部署](docs/platform-deploy.md) | Windows、Linux、macOS、FreeBSD、OpenBSD、NetBSD 的预编译产物，自行编译其他平台，以及首次启动的账户引导 |
| [功能与数据目录](docs/features.md) | 能力概览、`{data}` 目录结构 |
| [容器环境](docs/container.md) | Docker（Linux）/ Bastille（FreeBSD）支持与 PF 注意事项 |
| [高并发压测调优](docs/perf-tuning.md) | 百万级连接的 OS 资源上限与代码侧优化 |
| [加密保险库](docs/vault.md) | TOTP+密码+证书三重保护的数据加密存储 |
| [时间系统](docs/time-system.md) | Roughtime 可信时间、漂移补偿、时钟纪律、TLS 证书时间与保持模式 |
| [安全说明](docs/security.md) | 认证、设备绑定、路径越界防护、SSRF 防护与部署建议 |
| [第三方 Daemon 兼容](docs/compat-daemon.md) | 让 MCSManager / MSLX 面板把本节点当作它们自己的 Daemon 使用（compat 块，两层可同时开启） |
| [架构设计](docs/architecture.md) | 分层边界、请求生命周期、持久化一致性与优雅关停 |

### 设计文档（`docs/`）

- `docs/accounts-design.md` — 账户与权限模型（端点级权限开关、连接池、Redis 缓存）
- `docs/mode-split.md` — Daemon / Backend 两种运行模式（配对码、自动发现、后端反代）
- `docs/compat-daemon.md` — 第三方 Daemon 协议兼容（MCSManager socket.io / MSLX REST+SignalR，自有实现）
- `docs/device-binding.md` — 客户端设备绑定协议（挑战登录、逐请求证明、客户端交接）
- `docs/time-system.md` — 节点时间系统（Roughtime 校验、漂移补偿、slew/step、TLS 证书时间、holdover）
- `docs/vault-design.md` — 加密保险库设计（密钥包裹、迁移、物化加密）
- `docs/container-support.md` — 容器能力客户端契约（字段级）
- `docs/cluster-node-api.md` — 集群节点 API（LAN 直传、协调）
- `docs/compliance-l2.md` — 等保二级合规要点
- `docs/irix-node-local-parity.md` — 与 MCSM 节点的本地一致性说明
- `docs/backend-requirements.md` — 后端需求背景
- `docs/NODE_API.md` / `docs/api/` — HTTP API 接口文档

## 项目结构

```
cmd/irix-node/        程序入口与核心（HTTP API、实例与进程管理、账户、保险库、集群等）
internal/sysinfo/     系统与进程探测（主机指标、磁盘余量、数据目录选址、进程身份）
internal/platform/    进程级 OS 适配（OpenBSD pledge/unveil、RLIMIT_NOFILE、信号装配）
internal/vaultcrypto/ 保险库密码学原语（PBKDF2、AES-GCM、TOTP、证书校验与 TLS）
internal/timesys/     节点自有时间系统（Roughtime 校验、漂移补偿、时钟纪律、holdover）
docs/                 设计与接口文档（api/ 为分册，audit/ 为审计报告）
scripts/              部署脚本（systemd 安装）
bin/                  本地构建产物（已被 .gitignore 忽略）
```

`internal/` 下的包不反向依赖主包，可独立编译与测试。

节点自带一套时间系统：以 Roughtime（RFC 10049，兼容已部署旧格式）为唯一外部时间源，
校验签名与 Merkle 证明后做多源一致性判定，再用漂移补偿（ppm 频率校正）与时钟纪律
（slew/step）维护进程时间；会话、封禁、审计、实例时间戳与 TLS 证书签发/校验全部
使用该时间。断网时进入 holdover 并按漂移上界增长不确定度。详见
[时间系统](docs/time-system.md)。

`cmd/irix-node/` 内源码按职责命名：`accounts_*.go` 账户、`container_*.go` 容器、
`vault_*.go` 保险库、`process_*.go` 进程、`cluster.go`/`frp.go` 集群、`qa_*_test.go` 测试。
带平台后缀（`_windows`/`_linux`/`_bsd`…）的文件按构建标签区分平台实现。

## 快速开始

```bash
go build -o bin/irix-node ./cmd/irix-node
./bin/irix-node                  # 默认监听 127.0.0.1:12346，数据目录为当前目录
./bin/irix-node -config /etc/irix-node/config.json   # 用配置文件启动（推荐，全部参数可写入）
./bin/irix-node -bind 0.0.0.0 -port 23333   # 监听全部网卡（局域网可访问）
./bin/irix-node -mode backend   # 以管理后端身份启动（连接/自动发现 Daemon）
```

## 两种运行模式

同一份二进制有两种角色，首次启动若未指定会在终端里让你二选一（非交互环境按
`daemon` 继续，选择结果记在 `{data}/mode.json`）：

| 模式 | 作用 |
| --- | --- |
| `-mode daemon`（默认） | 节点守护进程：托管实例、提供节点 API；可被后端**自动发现**，并用**配对码**登记 |
| `-mode backend` | 管理后端：不跑实例，只负责发现/登记/转发一个或多个 Daemon；管理通道只允许**管理员账户** |

```bash
# 节点：启动日志里会打印一次性配对码与节点地址
./bin/irix-node -mode daemon -bind 0.0.0.0 -port 12346

# 后端：先用自己的管理员账户登录，再登记 Daemon
TOKEN=$(curl -s -X POST http://127.0.0.1:12346/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"<后端管理员>","password":"<密码>"}' | jq -r .data.token)
curl -H "X-Auth-Token: $TOKEN" "http://127.0.0.1:12346/api/backend/discover"
curl -X POST http://127.0.0.1:12346/api/backend/daemons \
  -H "X-Auth-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"address":"192.168.1.9:12346","pairingCode":"ABCDE-FGHJK",
       "adminUsername":"<节点管理员>","adminPassword":"<节点管理员密码>"}'
```

配对成功后，前端用后端的 `/api/backend/proxy/{daemonId}/...` 管理任意 Daemon，
凭据由后端补全（配对令牌 + Daemon 管理员会话），前端不接触 Daemon 密码。
完整协议、配置项、安全模型与部署示例见[两种运行模式](docs/mode-split.md)。

详细参数与多平台运行说明见上方文档导航。**首次启动**时节点会在启动日志中打印一组
随机生成的管理员用户名与密码（仅此一次，请立即记录），随后用它登录换取会话 token：

```bash
curl -X POST http://127.0.0.1:12346/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"<用户名>","password":"<密码>"}'      # 返回 data.token
curl "http://127.0.0.1:12346/api/overview?token=<token>"
```

在 IriX 客户端中添加「节点」时，地址填 `http://127.0.0.1:12346`，用户名与密码填上面
打印的凭据（详见[多平台部署](docs/platform-deploy.md)）。
