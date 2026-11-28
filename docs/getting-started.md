# 构建与运行

## 快速开始

```bash
go build -o bin/irix-node ./cmd/irix-node
./bin/irix-node                  # 首次启动会在终端询问运行模式（daemon / backend）
./bin/irix-node -mode daemon     # 节点守护进程：托管实例，打印一次性配对码供后端登记
./bin/irix-node -mode backend    # 管理后端：发现/登记/转发 Daemon（仅管理员可管理）
./bin/irix-node -config /etc/irix-node/config.json   # 用配置文件启动（推荐，全部参数可写入）
./bin/irix-node -port 23334 -data D:\irix-node-data
./bin/irix-node -bind 0.0.0.0 -port 23333   # 监听全部网卡（局域网可访问）
```

> 两种模式的完整说明（配对码、UDP 自动发现、后端反代、安全模型）见
> [两种运行模式](mode-split.md)。

Windows 提供 `amd64` / `arm64` 两个架构的 Release 产物（`irix-node-windows-*.exe`）。
其他架构可按[多平台部署](platform-deploy.md#其他平台自行编译)中的说明尝试自行编译。

## 启动参数

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-mode` | 运行模式：`daemon`（节点守护进程）/ `backend`（管理后端）；留空时依次读配置文件 `mode`、`{data}/mode.json`、终端询问，最后默认 `daemon` | 空 |
| `-config` | 配置文件路径（JSON，不存在则首次启动自动生成示例配置）；全部启动参数均可写入配置文件，字段见 `cmd/irix-node/config.example.json` | `config.json` |
| `-bind` | 监听地址（IP 或主机名，如 `127.0.0.1` / `0.0.0.0` / `192.168.1.5` / `::`）；留空时依次读配置文件 `bind`、`IRIX_NODE_BIND_ALL` 环境变量（=1 则 `0.0.0.0`） | `127.0.0.1` |
| `-port` | HTTP 监听端口（1-65535） | `12346` |
| `-data` | 数据目录（实例配置 instances.json 与账户库 accounts.db 存放于此） | 当前目录 |
| `-audit-log` | 将用户操作审计日志落盘到 `{data}/logs/audit.log` | 开启 |
| `-audit-log-max` | 审计日志单文件轮转上限（MB，超过后轮转为 `.1`） | `64` |
| `-transfer-allow-cidr` | 集群拉取（`POST /api/cluster/transfer`）放行的内网 CIDR 列表（逗号分隔）；默认拒绝全部 RFC1918 内网地址，集群 LAN 节点间直传需显式配置，如 `192.168.0.0/16,10.0.0.0/8` | 空 |
| `-accounts-driver` | 账户管理数据库驱动：`sqlite` / `mysql` / `postgres`（见 `docs/accounts-design.md`） | `sqlite` |
| `-accounts-dsn` | 账户管理数据库连接串（sqlite 为文件路径，空 = `{data}/accounts.db`） | 空 |
| `-redis-addr` | Redis 地址（空 = 不启用，账户会话与权限直接走数据库） | 空 |
| `-redis-password` | Redis 密码 | 空 |
| `-redis-db` | Redis 库号 | `0` |
| `-time-sync` | 启用节点自有时间系统（Roughtime + 漂移补偿 + 时钟纪律）；关闭后全部时间判定回退系统时钟 | 开启 |
| `-time-servers` | Roughtime 服务器列表（逗号分隔 `host:port@base64公钥`；空 = 配置文件 `time.servers` 或内置列表） | 空 |
| `-time-interval` | 周期同步间隔（秒，最小 5） | `300` |
| `-time-timeout-ms` | 单台服务器查询超时（毫秒） | `1500` |
| `-time-boot-wait-ms` | 启动等待首轮同步上限（毫秒，0 = 不等待） | `1500` |
| `-time-tls-require-trusted` | 时间不可信时拒绝 TLS 握手（默认关闭，避免离线节点把管理入口锁死） | 关闭 |
| `-pairing` | Daemon 模式：配对总开关，启动时打印一次性配对码（关闭后后端无法登记本节点） | 开启 |
| `-pairing-discovery` | Daemon 模式：UDP 自动发现（应答探测 + 每 5 秒信标） | 开启 |
| `-pairing-port` | Daemon 模式：发现 UDP 端口（须与后端 `-backend-discovery-port` 一致） | `12347` |
| `-pairing-code-ttl` | Daemon 模式：配对码有效期（分钟） | `15` |
| `-pairing-require-token` | Daemon 模式：非内网来源登录管理员必须携带配对令牌 `X-Pair-Token` | 开启 |
| `-pairing-public-address` | Daemon 模式：告知后端的节点地址（反代/NAT 部署时显式指定） | 空 |
| `-backend-discovery` | Backend 模式：允许扫描局域网自动发现 Daemon | 开启 |
| `-backend-discovery-port` | Backend 模式：发现 UDP 端口（须与 Daemon `-pairing-port` 一致） | `12347` |
| `-backend-timeout` | Backend 模式：单次 Daemon 请求超时（秒） | `15` |

> 时间系统会用 Roughtime 签名时间校准节点时钟，并让会话过期、封禁、审计、
> 实例时间戳与 TLS 证书签发/校验全部使用该时间；详见[时间系统](time-system.md)。
> 断网时按指数退避重试，已同步过的节点进入 holdover（不确定度随时长增长）。

## 账户管理

首次启动时若账户库中不存在任何管理员账户，节点会随机生成一个管理员账户
（12 位用户名 + 20 位密码，字符集 `[a-zA-Z0-9]`），并在启动日志中**仅显示一次**；
已存在管理员账户则跳过，不打印任何凭据。凭据不慎丢失时，删除账户库
（默认 `{data}/accounts.db`）后重启可重新生成。

用该账户调用 `POST /api/auth/login`（body `{"username":"...","password":"..."}`）
换取会话 token，之后的 API 请求携带 `X-Auth-Token: <token>` 头、
`Authorization: Bearer <token>` 头或 `?token=<token>` 查询参数
（WebSocket 与浏览器场景必须用查询参数，如 `GET /api/overview?token=<token>`）。

token 有效期 30 天，剩余不足一半时自动滑动续期。管理员可创建/删除账户，并对
**每个 API 端点**独立开关权限（按模块分组，支持整组开关），默认 SQLite 存储、
可选 MySQL/PostgreSQL（自带连接池）、Redis 可选缓存会话与权限热数据。
详见 `docs/accounts-design.md`。

> v1.2.0 起 MCSM 客户端认证用的配对码机制与 `-apikey` / `apiKey` 固定密钥已移除，
> `?apikey=` / `X-Api-Key` 不再被本节点接受（仅 v1.1.0 及更早版本支持）。
> v1.6.0 起新增的是**管理后端 ↔ Daemon** 的配对码（`/api/pair/*` + `X-Pair-Token`），
> 与 MCSM 客户端认证无关，见 [两种运行模式](mode-split.md)。

## 配置文件

全部启动参数均可写入 JSON 配置文件（默认 `./config.json`，可用 `-config` 指定路径，
字段说明见 `cmd/irix-node/config.example.json`）。**首次启动时若配置文件不存在，会自动落一份示例配置**
（内容与 `cmd/irix-node/config.example.json` 一致，含字段注释；生成失败仅告警，不阻断启动）。
优先级：**命令行显式参数 > 配置文件 > 默认值**；
未写的字段回退默认值。监听地址（`bind`）也支持配置文件，留空时仍读 `IRIX_NODE_BIND_ALL`
环境变量。

```json
{
  "bind": "0.0.0.0",
  "port": 23333,
  "data": "/var/lib/irix-node",
  "instanceLog": true,
  "instanceLogMax": 64,
  "auditLog": true,
  "auditLogMax": 64,
  "loadTune": true,
  "transferAllowCidr": "192.168.0.0/16,10.0.0.0/8"
}
```

Linux systemd 安装（`scripts/install-systemd.sh`）会生成 `/etc/irix-node/config.json`
并以 `-config` 启动；修改后 `systemctl restart irix-node` 生效。

## 第三方面板兼容（可选）

配置文件另有 `compat` 块，用于让现成的第三方面板把本节点当作它们自己的
Daemon 使用；`mcsm`（MCSManager 面板）与 `mslx`（MSLX WebPanel）两个开关
**可以同时开启**，各自挂在独立子路径下（默认 `/mcsm`、`/mslx`），默认全关：

```json
{
  "compat": {
    "mcsm": { "enabled": true, "port": 24444 },
    "mslx": { "enabled": true, "port": 7891, "username": "admin" }
  }
}
```

两层各占**独立监听端口**（MCSM 默认 `24444`、MSLX 默认 `7891`，与各自 Daemon 的默认
端口一致）——MCSManager 面板的「节点」只有地址和端口两栏，不支持路径前缀。`bind`
留空则沿用节点 `bind`。

`key` / `password` / `jwtSecret` **留空即可**：首次启动会随机生成、写入
`{data}/compat-secrets.json` 并回写到配置文件里（即使 `enabled=false` 也会先备好），
启动日志会打印可直接使用的端口与凭据，面板照抄即可。兼容层凭据等价于节点最高
权限（建实例、下发命令、读写实例文件），公网暴露时请配合 `allowPanelIps` 限制来源。
协议范围、面板填写方式与不支持清单见[第三方 Daemon 协议兼容](compat-daemon.md)。
