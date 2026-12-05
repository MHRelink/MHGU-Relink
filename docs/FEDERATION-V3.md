# MHGF v3 协议设计（定稿）

状态：**已定稿并实现；Go / Python / Rust 三端 v3.1 完成**。  
目标：把已经落地的跨服直连、传递直连、PEERS 自动组网正式收进 v3，同时补上**控制面 TLS**、
**带 origin 签名的广告**、**默认只允许 v3**。继续兼容 v2（显式开启），**彻底移除 v1**。

> `docs/FEDERATION.md` 是当前 MHGF v3 的规范化线格式；本文保留设计动机、版本策略、
> 迁移清单和安全边界。线格式细节以 `FEDERATION.md` 为准。

## 1. 版本策略

| 版本 | 握手 | 传输 | 状态 |
|---|---|---|---|
| v1 | 共享 token + HMAC | 明文 | **删除**，不再接受 |
| v2 | Ed25519 | 明文 | 兼容，仅在 `-federation-min-version 2` 时启用 |
| v3 | Ed25519 | 控制面 TLS 1.3 | **默认** |

- 服务端 `-federation-min-version` 默认 `3`；设为 `2` 才接受 v2 对端。
- 客户端优先 v3；对端不支持 v3 时，只有 `min-version 2` 才降级 v2。
- v3 对端之间禁止 v1。
- 日志和 `/api/hubs` 标注每条 peer 当前使用的版本与是否降级。

## 2. 传输层

### 2.1 控制面 TLS

v3 把**控制面**放到独立的 TLS 端口，默认 `:39514`（`-control-addr`）：

```
TLS 1.3
自签证书（CN = ed25519:<id>）
客户端不校验证书链，只用于加密
身份仍由 MHGF HELLO3/CHALLENGE3/AUTH3 的 Ed25519 签名证明
```

- 控制端口只接受 MHGF v3 帧；不承载游戏 TCP/UDP。
- 游戏端口（`-addr`）继续接受 v3 的 **JOIN / JOIN_EXT**（明文游戏数据面），
  以及 `min-version 2` 时的 v2 全部请求。
- 推荐仍在公网使用 WireGuard；TLS 保护列表、好友状态、打洞协商等控制数据，
  **不加密实际游戏链路**。这是本版明确的范围。
- `.well-known/mhgu-federation` 新增：

```json
{
  "server_id": "ed25519:...",
  "endpoint": "hub.example:39510",
  "control_endpoint": "hub.example:39514",
  "versions": [3, 2],
  "keys": [ ... ],
  "capabilities": ["list", "find", "join", "identity", "tls-control", "signed-ads"]
}
```

- PEERS 介绍项也携带 `control_endpoint`。没有 well-known 时，如果只给了
  `host:39510`，默认按同主机 `host:39514` 尝试控制端口。
- 启动参数：

| 参数 | 默认 | 说明 |
|---|---|---|
| `-control-addr` | `:39514` | TLS 控制端口（空：v3 关闭，只能跑 v2） |
| `-federation-min-version` | `3` | `3` = 只接受 v3；`2` = 允许 v2 降级 |
| `-advertise` | `-addr` | 游戏对外地址；控制地址按同一主机 + 控制端口推导 |

### 2.2 JOIN 数据面

JOIN/JOIN_EXT 仍在游戏端口上用 v3 身份握手（明文）。这样不需要在 Rust/Go/Python
里把 splice 泛化到 TLS 流，也保持现有客户端和中继行为。需要加密整条链路时：

- 两端服务器放在同一 WireGuard 网络；或
- 在游戏端口前放 TLS 隧道/反向代理（可选部署项）。

## 3. v3 握手

沿用 v2 的消息轮廓，版本号改为 3，transcript 加版本域：

```text
A -> B  HELLO3:     FED_MAGIC | u16 3 | u8 id_len | id | pk[32]
                    | u8 name_len | name | nonce[16]
                    | u8 endpoint_len | endpoint
                    | u8 control_len | control_endpoint

B -> A  CHALLENGE3: u8 id_len | id | pk[32] | nonce[16] | sig[64]
A -> B  AUTH3:      sig[64]
B -> A  OK
```

```
transcript = "MHGU federation auth v3"
           | pk_B | pk_A | nonce_A | nonce_B | id_B | id_A
```

- 控制端口上的连接必须是 v3；`min-version 2` 时游戏端口也接受 v2 的 HELLO2。
- 双方验 `id == fingerprint(pk)`；对端 id 必须在本服 allow 列表（`*` = 任意有效身份）。
- **v1 的 HELLO/CHALLENGE/AUTH 一律回 `ERR_VERSION`。**

## 4. 签名广告

v3 的 hub 列表和传递广告由 **origin** 逐个签名；中间服务器只能复制，不能改写。

### 4.1 单条 hub 广告

```text
HubAd:
  u8 origin_len | origin (ed25519:<id>)
  pk[32]                       // origin 公钥
  u8 hops                      // 到 origin 的额外中继跳数（不参与签名）
  room[16]
  u64 hub_id
  u16 link_proto
  code[8]
  NetworkInfo[0x480]
  u64 issued_at (unix 秒)
  sig[64]
```

签名内容：

```text
"MHGU federation hub ad v3"
| origin
| pk
| room
| u64 hub_id
| u16 link_proto
| code[8]
| NetworkInfo
| u64 issued_at
```

- 接收方验：`origin == fingerprint(pk)`、签名有效、`issued_at` 在 ±5 分钟内。
- **信任模型：**签名本身证明 origin 拥有该 id；只要 origin 在 allow 列表，或由已信任
  peer 通过签名 PEERS 介绍过，就接受。中间服务器无法伪造/篡改 hub 元数据。
- 传递链路只改 `hops`，签名不变；接收方仍拿到 origin 的原始签名。
- 时间窗口限制重放；列表缓存仍按 3 秒。

### 4.2 响应类型

| 值 | 名称 | 负载 |
|---:|---|---|
| 60 | `HUBS3` | `u32 count | count × HubAd` |
| 61 | `HUBS_EXT3` | `u32 count | count × HubAd`（`hops` 有意义） |
| 62 | `PEERS3` | 请求，空 payload |
| 63 | `PEERS3_SIG` | `u8 id_len|id | pk[32] | u64 issued_at | payload | sig[64]` |

v3 控制连接上 `LIST`/`FIND`/`LIST_EXT`/`FIND_EXT` 沿用 v2 的请求类型和负载，
响应改用 `HUBS3`/`HUBS_EXT3`；没有单独的 `LIST3` 类型。v2 连接继续用 39/46。

### 4.3 PEERS3

```text
PeerAd:
  u8 id_len | id
  pk[32]
  u8 addr_len | game_addr
  u8 control_len | control_endpoint
  u8 name_len | name
  u64 issued_at
```

整个 `PEERS3` 负载再由回答方签名（`PEERS3_SIG`）。签名信封没有 body 长度前缀：
`sig[64]` 之前的全部剩余字节就是 `payload`。接收方：

- 验回答方 id/公钥/签名；
- 介绍项进入候选表；
- `-federation-auto` 时自动加入 peer + allow；
- 记录 origin 公钥，供后续验证它的 hub 广告。

## 5. 直连与自动组网（v3 必需）

v3 要求所有实现支持：

- `PUNCH_ASK` / `PUNCH_ADDR`（直连 peer）
- `PUNCH_ASK_EXT` / `PUNCH_ADDR_EXT`（传递链路的 hops/back 预算）
- pair id 跨所有跳复用；origin host 服务器决定 dkey
- `PEERS3` 自动发现 + `-federation-auto` 自动组网
- HELLO3 携带 endpoint/control_endpoint，种子服可零预配置学习入站成员

线格式与 `docs/FEDERATION.md` 第 8、9 节相同，仅握手版本和广告签名变化。

## 6. 迁移与兼容

| 场景 | 行为 |
|---|---|
| v3 ↔ v3 | TLS 控制面 + 签名广告 + 直连/自动组网 |
| v3 ↔ v2（本服 min=3） | 拒绝，日志说明对端版本过旧 |
| v3 ↔ v2（本服 min=2） | 控制回退 v2 明文、广告无签名、直连仍可用；管理页标注 degraded |
| v2 ↔ v2 | 保持现状 |
| 任意 ↔ v1 | 拒绝 |

升级顺序：

1. 所有服先升级到带 v3 的版本，控制端口放行防火墙；
2. 先在一台上设 `-federation-min-version 2` 验证 v3/v2 混合；
3. 全部切换 v3 后改回默认 `3`；
4. 确认没有 v2 流量后删除 `-federation-token`。

## 7. 实现清单

三份实现按同一份线格式推进：

- [x] Go `server/federated/go`：控制端口 TLS、HELLO3、签名 HUBS3/FIND/PEERS3、JOIN v3、直连与自动组网
- [x] Python `server/federated/python`：同上
- [x] Rust `server/federated/rust`：tokio 大厅协议、TLS 控制面、HELLO3、签名 LIST/FIND/PEERS3、
      联邦 JOIN、直连/传递打洞、presence、web/well-known/admin、LAN 发现、状态持久化
- [x] Rust 种子：HELLO3 携带 game/control endpoint，`-federation-auto` 自动学习入站成员
- [x] PEERS3 线格式三端对齐：PeerAd 含公钥、签名信封无 body 长度前缀、
      请求类型 62 与旧的 55 都接受
- [x] 互操作矩阵：Go↔Python、Go↔Rust、Python↔Rust 的 v3 LIST/JOIN/跨服直连已实测；v2(min=2) 兼容保留
- [ ] `peer-probe` 增加 `-v3` / TLS 控制探测
- [x] 三端管理页显示 peer 版本/降级；Rust 也提供 web/admin/well-known

## 8. 安全边界

- TLS 只覆盖控制面；游戏链路仍需 WireGuard/VPN 或额外隧道。
- 自签证书不做 PKI；加密与身份分离：TLS 负责保密，Ed25519 握手指责身份。
- 签名广告防止中间服务器伪造 list/find/peer 元数据；不防止其拒绝服务或延迟。
- 自动组网仍是信任委托：已配置 peer 介绍的成员会被自动加入；只在可信网络开启。
- `issued_at` 窗口 + 缓存 TTL 限制重放；不引入长期可重放的广告。
