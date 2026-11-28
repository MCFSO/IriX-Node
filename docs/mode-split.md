# 两种运行模式：Daemon 与 Backend

> 同一份二进制（`irix-node`）现在有两种角色，由 `-mode`（或配置文件 `mode`）选择：
>
> - **daemon**：节点守护进程 —— 托管游戏服务器实例，提供节点 HTTP API；
>   可被管理后端**自动发现**，并用**配对码**登记。
> - **backend**：管理后端 —— 不跑任何实例，只负责**发现/登记/转发**一个或多个 Daemon；
>   所有管理操作都必须使用**管理员账户**。
>
> 两种模式的中间件（节点时间、恒开 DDoS/CC 防御、审计、CORS、TLS）完全一致，
> 账户子系统也是同一套（`accounts.db`），差别只在初始化流程与路由表。

---

## 1. 选择模式

### 1.1 优先级

```
命令行 -mode  >  配置文件 mode  >  {data}/mode.json（首启交互选择结果）  >  终端交互选择  >  默认 daemon
```

- `-mode daemon` / `-mode backend` 直接生效；非法值**直接拒绝启动**（不静默回退，
  避免「以为切了模式其实还在跑实例」）。
- 配置文件写 `"mode": "backend"` 与命令行等价。
- 首次启动若三个来源都没有：标准输入是终端时会打印菜单询问一次（20 秒无输入按
  `daemon` 继续），选择结果写入 `{data}/mode.json`（0600），下次自动沿用；
  systemd / 计划任务等非交互环境按 `daemon` 启动并在日志中说明来源。

### 1.2 菜单

```
==============================================================
 未检测到运行模式，请选择本程序要扮演的角色：
   1) daemon  节点守护进程 —— 托管实例、提供节点 API，可被后端发现/配对
   2) backend 管理后端   —— 连接一个或多个 Daemon（需 Daemon 管理员账户）
 请输入 1 或 2（回车默认 1；20 秒未选择自动按 1 继续）:
```

### 1.3 运行时切换（需重启）

管理员可以在界面/接口里预先选好下次启动的角色（不热切换：daemon 已加载实例与
兼容层、backend 未加载，热切换会状态半新半旧）：

```bash
curl -X POST http://127.0.0.1:12346/api/mode/switch \
  -H "X-Auth-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"mode":"backend"}'
# → {"mode":"backend","restartRequired":true,...}
```

等价于写入 `{data}/mode.json`，重启后生效。命令行 `-mode` 与配置文件 `mode`
的优先级更高，会覆盖这次选择。

### 1.4 建议的部署形态

| 场景 | 部署方式 |
| --- | --- |
| 单机自用 | 只跑 `-mode daemon`，直接用节点 API / IriX 客户端连 `http://127.0.0.1:12346` |
| 一台面板 + 多台节点 | 面板机器跑 `-mode backend`，各节点跑 `-mode daemon`（同网段可自动发现） |
| 跨网段/公网节点 | 节点开 `tls-mode=auto`，后端登记时固定证书指纹；节点保持 `admin-intranet-only` 默认开启 |

> 两种模式**建议使用不同的数据目录**（`-data`）。共用目录虽然能跑，但
> `instances.json`、`backend/`、`pairing.json` 会混在一起，备份与迁移都不方便。

---

## 2. 职责与路由表

### 2.1 daemon 模式

节点原有能力全部保留（实例/文件/容器/保险库/集群/FRP/兼容层/设备绑定……），
新增：

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| GET | `/api/mode` | 公开 | 返回 `{"mode":"daemon",...}`，供客户端区分角色 |
| POST | `/api/mode/switch` | 管理员 | 写入 `{data}/mode.json`，重启后切换模式 |
| GET | `/api/pair/verify` | 公开 | 身份/能力探测（发现应答 + 是否可配对） |
| POST | `/api/pair/claim` | 公开（配对码授权） | 后端用配对码登记自己，换取配对令牌 |
| GET | `/api/pair/status` | 管理员 | 配对状态、当前配对码有效期、已登记后端（不含令牌明文） |
| POST | `/api/pair/code` | 管理员 | 轮换配对码（明文只返回一次） |
| DELETE | `/api/pair/backends` | 管理员 | 撤销某个后端（令牌立即失效） |

### 2.2 backend 模式

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| GET | `/api/mode` | 公开 | 返回 `{"mode":"backend","daemons":N}` |
| POST | `/api/mode/switch` | 管理员 | 写入 `{data}/mode.json`，重启后切换模式 |
| POST | `/api/auth/login` | 公开 | 后端管理员登录（与节点同一套账户体系） |
| GET | `/api/backend/overview` | 管理员 | 后端自身信息 + 在线 Daemon/实例计数 |
| GET | `/api/backend/daemons` | 管理员 | 已登记 Daemon 列表 + 在线状态（并行探测） |
| POST | `/api/backend/daemons` | 管理员 | 登记 Daemon（地址 + 配对码 + Daemon 管理员账户） |
| DELETE | `/api/backend/daemons?daemonId=` | 管理员 | 移除登记（并尽力在 Daemon 侧撤销配对） |
| GET | `/api/backend/daemons/{id}` | 管理员 | 单台详情（含最近错误与概览原始数据） |
| POST | `/api/backend/daemons/refresh[?daemonId=]` | 管理员 | 强制重新登录并刷新状态 |
| GET | `/api/backend/discover[?timeoutMs=&address=]` | 管理员 | 扫描局域网；`address=` 时只探测单个地址 |
| GET | `/api/backend/instances[?daemonId=]` | 管理员 | 跨 Daemon 聚合实例列表 |
| ANY | `/api/backend/proxy/{daemonId}/{path...}` | 管理员 | 反代到对应 Daemon（含 WebSocket 升级） |

**路由隔离**：backend 模式不注册任何节点侧路由（`/api/overview`、`/api/instance`、
`/api/files/*` 等一律 404）；daemon 模式也不注册 `/api/backend/*`。
`qa_backend_test.go` 对两个方向都有断言。

**后端通道为什么不进端点权限目录**：`/api/backend/*` 是管理员专属控制面，
语义是「管理员才能用」，而不是「可以按账户逐端点开关」。因此这些路由不调用
`perm()`，`qa_perms_test.go` 的扫描清单也不包含 `backend.go`。

---

## 3. 配对：配对码 + 管理员账户（双重凭据）

### 3.1 时序

```
后端(backend)                                       节点(daemon)
   │                                                    │
   │  1. GET /api/pair/verify                            │  公开探测：id/名称/版本/地址/是否可配对
   │ ──────────────────────────────────────────────────▶ │
   │ ◀────────────────────────────────────────────────── │
   │                                                    │
   │  2. POST /api/pair/claim {code, backendId, ...}     │  ① 校验一次性配对码（摘要 + 时限 + 次数）
   │ ──────────────────────────────────────────────────▶ │  ② 登记后端 id/名称/来源 IP
   │ ◀────────────────────────────────────────────────── │  ③ 返回 pairToken（32 字节，只此一次）
   │                                                    │
   │  3. POST /api/auth/login {username,password}        │  ④ 校验 Daemon 管理员账户（bcrypt）
   │      Header: X-Pair-Token: <pairToken>              │     非内网来源必须有有效配对令牌
   │ ──────────────────────────────────────────────────▶ │
   │ ◀────────────────────────────────────────────────── │  ⑤ 返回会话 token（30 天）
   │                                                    │
   │  4. 之后每次调用：X-Auth-Token + X-Pair-Token        │
   │ ──────────────────────────────────────────────────▶ │
```

### 3.2 为什么是双重凭据

| 凭据 | 回答的问题 | 泄露影响 |
| --- | --- | --- |
| 配对码（10 位，一次性，15 分钟） | 「这台后端被授权登记吗」 | 只影响一次登记窗口；用后即失效 |
| 配对令牌（256 bit，长期） | 「这个请求来自已登记后端吗」 | 可撤销（`DELETE /api/pair/backends`） |
| 管理员账户（用户名/密码） | 「有没有管理权限」 | 与配对令牌同时缺失才拒绝跨网段访问 |

- 只有配对令牌：不能登录（`/api/auth/login` 仍要密码）。
- 只有管理员密码（公网来源）：被 `pairing.requirePairToken` 拒绝。
- 二者齐备：`auth` 包装器把该请求视作「已授权管理后端」，允许从非 RFC1918 来源使用管理员会话。

### 3.3 配对码规则

- 字母表 **Crockford Base32**（去掉 I/L/O/U），10 位 = 50 bit 熵，展示为 `ABCDE-FGHJK`。
- 输入规范化：大小写、空格、连字符无关；`I/L→1`、`O→0`、`U→V`。
- 磁盘只保存 **SHA-256 摘要**（`{data}/pairing.json`），终端/接口只显示一次明文。
- 默认 **一次性**（`maxUses=1`）、**15 分钟**有效；`POST /api/pair/code?maxUses=N` 可签发多次码。
- 失败限速：同一来源 IP 10 分钟内 5 次失败即锁定；全局 10 分钟 50 次失败锁定。
- 撤销后端：`DELETE /api/pair/backends?backendId=…`，令牌立即失效。

### 3.4 登录门禁矩阵（管理员账户，来源非内网时）

| `adminIntranetOnly` | `pairing.requirePairToken` | 携带有效配对令牌 | 结果 |
| --- | --- | --- | --- |
| true | true | 否 | 403（提示先用配对码登记） |
| true | true | 是 | 放行 |
| true | false | 否 | 403（内网限制） |
| true | false | 是 | 放行（配对被显式信任） |
| false | true | 否 | 403（要求配对） |
| false | true | 是 | 放行 |
| false | false | — | 放行（历史行为） |

内网来源（环回 / RFC1918 / IPv6 ULA·链路本地）始终不受配对门禁影响，
本机与局域网面板的用法完全不变。

---

## 4. 自动发现（UDP）

```
端口：默认 12347（daemon: pairing.port，backend: backend.discoveryPort，必须一致）
载荷：探测 = 精确字符串 "IRIX-DISCOVER/1"（长度或内容不符一律不应答）
     应答 = 一行 JSON（≤ 1 KiB），见下
信标：daemon 每 5 秒向 255.255.255.255 与各网卡定向广播地址发送同一 JSON
```

应答（`discoveryAnnouncement`）：

```json
{
  "proto": "irix-daemon", "ver": 1,
  "id": "0f6c…（节点 uuid）", "name": "LAPTOP-XXX", "hostname": "LAPTOP-XXX",
  "os": "windows", "nodeVersion": "1.5.0",
  "address": "http://192.168.1.9:12346", "port": 12346,
  "tls": "off", "pairing": true, "requiresPairToken": true,
  "discoveryPort": 12347
}
```

安全要点：

- 发现只用于**找到**节点，不承担鉴权：应答里没有配对码、没有令牌、没有凭据。
- 后端收到应答后会用**回包来源 IP** 修正「自报地址不可达」的情况
  （`0.0.0.0` / `127.0.0.1` / `localhost`）。
- `pairing.discovery=false` / `backend.discovery=false` 可完全关闭 UDP 面。
- 发现是局域网机制（IPv4 广播）；跨网段请直接用地址登记。

后端调用：

```bash
# 扫描（默认 1.5 秒，最多 15 秒）
curl -H "X-Auth-Token: $TOKEN" "http://127.0.0.1:12346/api/backend/discover?timeoutMs=2000"

# 只探测单个地址（排错用，不受 discovery 开关限制）
curl -H "X-Auth-Token: $TOKEN" "http://127.0.0.1:12346/api/backend/discover?address=192.168.1.9:12346"
```

---

## 5. 后端登记与凭据存储

### 5.1 登记

```bash
curl -X POST http://<后端>:12346/api/backend/daemons \
  -H "Content-Type: application/json" -H "X-Auth-Token: $BACKEND_TOKEN" \
  -d '{
        "address": "http://192.168.1.9:12346",
        "pairingCode": "ABCDE-FGHJK",
        "adminUsername": "<Daemon 管理员>",
        "adminPassword": "<Daemon 管理员密码>",
        "name": "节点 A",
        "tlsFingerprint": ""
      }'
```

后端在**内存里**按顺序完成：`GET /api/pair/verify` → `POST /api/pair/claim` →
`POST /api/auth/login`（校验 `isAdmin=true`）。任一步失败都不会写入登记表，
不会留下「登记了但连不上」的半成品。

### 5.2 文件布局（`{data}/backend/`）

```
backend.json   后端身份 {id,name,createdAt}（配对记录引用这个 id，必须保持稳定）
backend.key    32 字节主密钥（十六进制文本，0600）；丢失后已存凭据无法解密，需重新配对
daemons.json   登记表；管理员密码与配对令牌均为 AES-256-GCM 密文（"v1:" 前缀）
```

- 加密：AES-256-GCM，随机 12 字节 nonce，`v1:` + base64url(nonce‖ciphertext)。
- 会话 token **只在内存**：进程重启后按需重新登录，磁盘上没有长期会话凭据。
- 对外视图（`GET /api/backend/daemons`）绝不返回密码或配对令牌，连密文都不返回，
  只给 `hasCredentials: true`。

### 5.3 证书指纹固定（TOFU + 固定）

- Daemon `tls-mode=off`：明文 HTTP，`tlsFingerprint` 为空。
- Daemon `tls-mode=auto`（自签）：首次配对时后端**读到什么证书就固定什么指纹**
  （从 TLS 连接状态取 SHA-256，不信任响应体里自报的值），之后每次调用都校验；
  也支持登记时手工传 `tlsFingerprint` 预先固定。
- 证书被换掉（中间人 / 误重签）→ 请求失败并报「证书指纹不匹配」，需重新配对。

### 5.4 反代

`/api/backend/proxy/{daemonId}/{原路径}`：

```bash
# 与直连节点完全相同的响应信封 {status,data,time}
curl -H "X-Auth-Token: $BACKEND_TOKEN" \
  "http://<后端>:12346/api/backend/proxy/<daemonId>/api/overview"

# 控制台 WebSocket 也走这里（ReverseProxy 透传 Upgrade）
ws://<后端>:12346/api/backend/proxy/<daemonId>/api/instance/console/ws?uuid=...&token=...
```

- 代理会**替换凭据**：前端只带自己的后端会话 token，后端补上目标 Daemon 的
  `X-Auth-Token` 与 `X-Pair-Token`；前端永远看不到 Daemon 凭据。
- 不转发 `X-Forwarded-*`（Daemon 的头部规范校验会拒绝），不转发 `Authorization`。
- 会话失效（Daemon 返回 403「未认证或会话已过期」等）会自动重新登录并重试一次。
- 大文件下载/上传与 WebSocket 都是流式转发，不整段缓冲。
- `/api/` 路径的请求体上限仍是 16 MiB；超大文件请用节点直连票据通道
  （`/download/`、`/upload/`，需从 Daemon 申请票据，前端可经代理申请票据后直连）。

---

## 6. 配置与命令行

### 6.1 配置块

```json
{
  "mode": "",
  "pairing": {
    "enabled": true,
    "discovery": true,
    "port": 12347,
    "codeTTLMinutes": 15,
    "requirePairToken": true,
    "publicAddress": ""
  },
  "backend": {
    "discovery": true,
    "discoveryPort": 12347,
    "daemonTimeoutSeconds": 15
  }
}
```

### 6.2 命令行

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `-mode` | （空） | `daemon` / `backend` |
| `-pairing` | true | Daemon 配对总开关 |
| `-pairing-discovery` | true | UDP 自动发现 |
| `-pairing-port` | 12347 | 发现端口（与后端一致） |
| `-pairing-code-ttl` | 15 | 配对码有效期（分钟） |
| `-pairing-require-token` | true | 非内网管理员登录必须带配对令牌 |
| `-pairing-public-address` | （空） | 反代/NAT 时告知后端的节点地址 |
| `-backend-discovery` | true | 后端允许扫描 |
| `-backend-discovery-port` | 12347 | 后端发现端口 |
| `-backend-timeout` | 15 | 单次 Daemon 请求超时（秒） |

优先级仍是：命令行显式参数 > 配置文件 > 默认值。

---

## 7. 部署示例

### 7.1 节点（systemd）

```ini
[Service]
ExecStart=/usr/local/bin/irix-node -mode daemon -config /etc/irix-node/config.json
```

启动日志会打印：

```
运行模式: daemon（节点守护进程）（来源：命令行 -mode）
自动发现已启动：UDP 0.0.0.0:12347 应答探测（信标间隔 5s），后端可自动扫描到本节点
======================================================
配对码（仅此一次显示，用于让管理后端登记本节点）：

  配对码: ABCDE-FGHJK
  有效期: 15m0s（到期时间 2026-01-01 12:15:00）
  节点地址: http://192.168.1.9:12346

在后端执行：POST /api/backend/daemons
  {"address":"http://192.168.1.9:12346","pairingCode":"ABCDE-FGHJK","adminUsername":"<本节点管理员>","adminPassword":"<密码>"}
注意: 配对只建立信任，管理仍需**本节点管理员账户**登录（双重凭据）
======================================================
```

配对码丢了：管理员调用 `POST /api/pair/code` 重新签发，或直接重启节点（旧码过期时自动签发新码）。

### 7.2 后端

```ini
[Service]
ExecStart=/usr/local/bin/irix-node -mode backend -bind 0.0.0.0 -port 12346 \
          -config /etc/irix-backend/config.json -data /var/lib/irix-backend
```

首次启动同样打印后端自己的管理员账户（与节点一样的随机引导）。
之后：

```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:12346/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"...","password":"..."}' | jq -r .data.token)

curl -H "X-Auth-Token: $TOKEN" http://127.0.0.1:12346/api/backend/discover
```

### 7.3 跨网段 / 公网节点

1. 节点：`-tls-mode auto`（或 manual 正式证书），保持 `admin-intranet-only` 默认开启。
2. 节点：`pairing.publicAddress` 填后端可达地址（如 `https://node.example.com:12346`）。
3. 后端登记时用该地址；证书指纹自动固定（或手工指定）。
4. 之后后端每次请求都带 `X-Auth-Token` + `X-Pair-Token`，节点据此允许非内网管理员会话。

> 后端自身的管理员通道仍受 `admin-intranet-only` 约束：若运维要从公网访问**后端**，
> 需要显式 `-admin-intranet-only=false`，并务必开启 TLS + 强密码（或设备绑定）。

---

## 8. 迁移与兼容

- **默认行为不变**：没有 `-mode`、没有配置 `mode`、没有 `{data}/mode.json` 且非交互
  时按 `daemon` 启动，节点功能与旧版本一致。
- **配对默认开启**（`pairing.enabled=true`）：会额外监听 UDP 12347 并打印一次配对码。
  不想暴露发现面时设 `pairing.enabled=false`（或 `-pairing=false`），
  节点仍可被后端用地址 + 管理员账户直接连接（无需配对码，因为不需要令牌）。
- **登录门禁收紧**：`pairing.requirePairToken=true` 时，非内网来源的管理员登录必须
  先配对。若旧部署依赖「`-admin-intranet-only=false` + 公网管理员直接密码登录」，
  需把 `pairing.requirePairToken` 设为 false（或先配对）。
- `auth.hash` 时代的配对码（v1.1.0 及更早）与此无关，早已废弃；本配对机制是
  **后端 ↔ Daemon** 的新协议，不参与 MCSM 客户端认证。

---

## 9. 测试覆盖

| 文件 | 覆盖点 |
| --- | --- |
| `qa_pairing_test.go` | 配对码格式/规范化/摘要、一次性与过期、失败限速、令牌校验与撤销、HTTP 端点、登录门禁矩阵、`auth` 包装器放行、UDP 探测/扫描与地址修正、模式解析与交互选择 |
| `qa_backend_test.go` | 探测→配对→管理员登录→落盘（凭据加密断言）、非管理员拒绝、错误配对码/缺凭据不落盘、重复登记、聚合概览/列表/详情/刷新/实例、反代（含未登记 404）、移除时撤销 Daemon 配对、两模式路由隔离 |
| `qa_perms_test.go` | 配对端点的权限目录一致性（公开握手端点豁免） |

运行：

```bash
go test -run 'TestPairing|TestBackend|TestDiscovery|TestMode|TestFixAnnouncement' ./cmd/irix-node
go test ./...
```
