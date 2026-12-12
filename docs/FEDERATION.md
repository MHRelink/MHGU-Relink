# MHGU hub 联邦协议（MHGF v3 线格式）

本文是当前 **MHGF v3** 的线格式与行为规范，适用于：

- `server/federated/go/` — Go 参考实现
- `server/federated/python/` — Python/asyncio 实现
- `server/federated/rust/` — Rust/tokio 实现
- `server/original/` — 原版 Go 大厅，仅作为客户端协议基准，不含联邦

设计背景与迁移清单见 [FEDERATION-V3.md](FEDERATION-V3.md)。v3.0.0 的发布说明见
[RELEASE-V3.md](RELEASE-V3.md)；v3.1.0 补齐了 Rust 运维面、PEERS3 三端对齐与零配置种子。

协议版本：**v3 默认，v2 仅在 `-federation-min-version 2` 时兼容，v1 已删除。**
客户端协议、`HUBS4`、会话代码、房间和游戏链路完全不变；玩家始终只连接自己所在服务器。

## 1. 名词与信任模型

| 名词 | 含义 |
|---|---|
| 本服 | 玩家直接连接的服务器 |
| 对端 / peer | 通过 MHGF 连接的另一个服务器 |
| origin | 一个 hub 真正所属的服务器 id |
| alias | 本服为远程 hub 分配的 64 位本地 id，客户端只看到它 |
| 控制面 | TLS 1.3 的 MHGF 连接，默认端口 `39514/tcp` |
| 直连联邦 | A↔B 一跳 |
| 传递联邦 | A→B→C，`-federation-transitive N` 显式开启，最多 N 个额外跳 |

信任规则：

- 对端必须出现在本服 `-federation-allow` 中，或由已信任 peer 通过签名 `PEERS3` 介绍后
  在 `-federation-auto` 下自动加入；`*` 表示接受任意有效 Ed25519 身份。
- 所有 hub 广告由 **origin** 签名；中间服务器只能转发，不能改写。
- `PEERS3` 介绍由回答方签名；接收方验证回答方身份、签名和时间窗。
- `.well-known` 只用于发现 endpoint/控制端口/公钥，**不产生信任**。
- TLS 只保护控制面，不加密游戏数据面。公网部署仍建议 WireGuard/VPN 或额外隧道。
- `-federation-auto` 是传递信任：只应在可信联邦内开启，并限制
  `-federation-auto-max`（默认 64）。

## 2. 传输层

### 2.1 控制面 TLS

v3 把控制面放在独立 TLS 端口（`-control-addr`，默认 `:39514`）：

```text
TLS 1.3
自签证书（CN = ed25519:<id>）
客户端不校验证书链，只用于加密
身份仍由 HELLO3/CHALLENGE3/AUTH3 的 Ed25519 签名证明
```

- 控制端口只接受 MHGF v3 帧。
- LIST / FIND / PEERS3 / PUNCH / PRESENCE 都走控制端口。
- 游戏端口（`-addr`）继续接受 v3 的 `JOIN` / `JOIN_EXT`，游戏数据面保持明文。
- 没有 `control_endpoint` 时，默认按游戏地址同一主机 + `39514` 推导控制端口。

### 2.2 游戏数据面

JOIN/JOIN_EXT 在游戏端口上用 v3 身份握手（明文）。这样不需要把 TCP splice 泛化到 TLS 流。
需要加密整条游戏链路时，使用 WireGuard/VPN 或在游戏端口前放 TLS 隧道。

## 3. 帧与常量

所有 MHGF 帧与客户端控制帧相同：`u32 size`（小端，含类型字节和 payload）+ `u8 type` + payload。
单帧上限 `1 MiB`（`FED_MAX_FRAME`）。字符串/地址均为 UTF-8 字节，长度前缀为 `u8`。

```text
FED_MAGIC        "MHGF"
FED_VERSION3     3
FED_NONCE        16
FED_MAX_FRAME    1 << 20
FED_HUBS_MAX     64          // 一帧最多 64 个 hub
CODE_LEN         8
NETINFO_SIZE     0x480
FED_AUTH3_SALT   "MHGU federation auth v3"
FED_HUB_AD_SALT  "MHGU federation hub ad v3"
FED_PEER_AD_SALT "MHGU federation peer ad v3"
FED_AD_WINDOW    300 秒       // ±5 分钟
FED_ID_PREFIX    "ed25519:"
```

### 3.1 帧类型

| 值 | 名称 | 方向 | 用途 |
|---:|---|---|---|
| 32 | `HELLO3` | A→B | v3 握手开始（控制端口；JOIN 时在游戏端口） |
| 33 | `CHALLENGE3` | B→A | v3 身份挑战 |
| 34 | `AUTH3` | A→B | v3 签名 |
| 35 | `OK` | B→A | 认证成功 |
| 36 | `LIST` | A→B | 列出某房间的 hub（v3 控制连接） |
| 37 | `FIND` | A→B | 按会话代码查找 |
| 38 | `JOIN` | A→B | 代理加入 hub（游戏端口） |
| 39 | `HUBS` | B→A | 仅 v2 兼容使用 |
| 40 | `HELLO2` | A→B | 仅 `-federation-min-version 2` |
| 41 | `CHALLENGE2` | B→A | v2 兼容 |
| 42 | `AUTH2` | A→B | v2 兼容 |
| 43 | `PRESENCE` | 双向 | 好友在线流 |
| 44 | `PRESENCE_UPDATE` | 双向 | 好友在线增量 |
| 45 | `LIST_EXT` | A→B | 带跳数的列表 |
| 46 | `HUBS_EXT` | B→A | 仅 v2 兼容使用 |
| 47 | `JOIN_EXT` | A→B | 传递加入（游戏端口） |
| 48 | `FIND_EXT` | A→B | 带跳数的代码查找 |
| 49 | `PRESENCE_EXT` | 双向 | 可转发的在线流 |
| 50 | `PRESENCE_UPDATE_EXT` | 双向 | 带 origin/hops/tombstone 的增量 |
| 51 | `PUNCH_ASK` | A→B | 本端游戏已请求直连（不带地址） |
| 52 | `PUNCH_ADDR` | A→B | 本端游戏 UDP 地址与共享直连密钥 |
| 53 | `PUNCH_ASK_EXT` | A→B | 传递链路上的 `PUNCH_ASK`（带 hops/back） |
| 54 | `PUNCH_ADDR_EXT` | A→B | 传递链路上的 `PUNCH_ADDR`（带 hops/back） |
| 55 | `PEERS` | 双向 | 仅 v2 兼容的旧成员列表请求 |
| 60 | `HUBS3` | B→A | LIST/FIND 的签名广告答案 |
| 61 | `HUBS_EXT3` | B→A | 传递 LIST/FIND 的签名广告答案 |
| 62 | `PEERS3` | 双向 | 请求签名 peer 介绍列表（空 payload） |
| 63 | `PEERS3_SIG` | 双向 | 带回答方签名的 PEERS3 答案 |

- 新实现发送 `PEERS3`（62）。Go 同时接受旧的 `PEERS`（55），并在 v3 连接上仍回
  `PEERS3_SIG`（63）。
- `HUBS3`/`HUBS_EXT3` 是 v3 对 `LIST`/`FIND`/`LIST_EXT`/`FIND_EXT` 的回答。
- v1 的 HELLO/CHALLENGE/AUTH 在 v3 下回 `ERROR(4 VERSION)`；v1 已完全删除。

错误码沿用客户端协议：`1 NOT_FOUND`、`2 NO_ANSWER`、`3 BUSY`、`4 VERSION`、`5 BAD_REQ`、
`6 CODE_TAKEN`、`7 FED_AUTH`。错误帧为 `ERROR`（20）+ `u32 code`。

## 4. 身份

- 每台服务器首次启动生成 32 字节 Ed25519 seed，写入 `-identity`
  （默认 `mhgu-hub.identity`），Unix 权限 `0600`；`-identity ''` 使用临时身份。
- `public_key` = 32 字节公钥；well-known 中以 64 位小写十六进制发布。
- `server_id = "ed25519:" + base32(sha256(public_key)[0..16] % 32)`，字母表为
  `0123456789ABCDEFGHJKMNPQRSTVWXYZ`（Crockford base32，无 I/L/O/U）。
- 对端必须验证 `server_id == fingerprint(public_key)`，并核对配置里期望的 id（如果配置了）。

## 5. v3 握手

### 5.1 控制面

```text
A -> B  HELLO3:
        FED_MAGIC[4] | u16 3 | u8 id_len | id | pk_A[32]
        | u8 name_len | name | nonce_A[16]
        | u8 endpoint_len | endpoint_A
        | u8 control_len | control_A

B -> A  CHALLENGE3:
        u8 id_len | id_B | pk_B[32] | nonce_B[16] | sig_B[64]

A -> B  AUTH3: sig_A[64]
B -> A  OK
```

双方签名同一段 transcript：

```text
transcript = "MHGU federation auth v3"
           | pk_B | pk_A
           | nonce_A | nonce_B
           | id_B | id_A
```

- B 验 `id_A == fingerprint(pk_A)`，检查 allow/auto 信任；A 验 `id_B == fingerprint(pk_B)`。
- `endpoint` 是发送方游戏地址，`control` 是发送方 TLS 控制地址。
- v3.1 起两端都携带这两个字段；接收方应容忍旧 v3 实现省略它们。
- 任一步失败回 `ERROR(7 FED_AUTH)`；版本不符回 `ERROR(4 VERSION)`。

### 5.2 游戏端口上的 JOIN 握手

`JOIN` / `JOIN_EXT` 连接前，同样先在该游戏端口执行 HELLO3/CHALLENGE3/AUTH3。
认证通过后，该连接只承载一个加入请求，随后变成 TCP splice 链路。
控制面 TLS 与游戏端口握手使用同一身份和同一 transcript。

### 5.3 入站成员学习

开启 `-federation-auto` 的服务器在 HELLO3 认证成功后：

- 用 HELLO3 的 `endpoint` / `control` 把入站成员加入 peer 表与 allow；
- 写入 `-federation-state`；
- 该成员随后参与普通 gossip、列表、加入和打洞。

因此种子服务器可以零预配置：成员只需知道种子的 well-known 或地址+id。

### 5.4 v2 兼容

只有本服设置 `-federation-min-version 2` 时才接受 v2：

```text
HELLO2:     FED_MAGIC | u16 2 | u8 id_len | id | pk[32]
            | u8 name_len | name | nonce[16]
            | u8 endpoint_len | endpoint
CHALLENGE2: u8 id_len | id | pk[32] | nonce[16] | sig[64]
AUTH2:      sig[64]
transcript = "MHGU federation auth v2"
           | pk_B | pk_A | nonce_A | nonce_B | id_B | id_A
```

v2 使用明文控制连接、无签名广告、`HUBS`/`HUBS_EXT`（39/46）和 `PEERS`（55）。
v2 peer 在管理页标记为 `degraded`。v3 默认拒绝 v2。

## 6. 签名广告

### 6.1 HubAd 线格式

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

签名内容（小端整数）：

```text
"MHGU federation hub ad v3"
| origin
| pk
| room[16]
| u64 hub_id
| u16 link_proto
| code[8]
| NetworkInfo[0x480]
| u64 issued_at
```

接收方校验：

- `origin == fingerprint(pk)`；
- Ed25519 签名有效；
- `issued_at` 在本地时间 ±5 分钟内；
- `NetworkInfo`、code 和 hub 数量合法。

`hops` 不参与签名；传递链路只改 `hops`，签名保持不变。

### 6.2 响应

```text
HUBS3:      u32 count | count × HubAd
HUBS_EXT3:  u32 count | count × HubAd     // hops 有意义
```

- `count` 最大 64（`FED_HUBS_MAX`）。
- 只有 origin 签名有效的广告才能转发给 v3 peer；本服自己的 hub 在发送时现场签名。
- 中间服务器不能改写 room/hub/proto/code/NetworkInfo/issued_at，否则签名失效。
- 列表缓存按 `(peer, room)` 3 秒。

## 7. LIST / FIND / JOIN

### 7.1 LIST

```text
LIST:  room[16] | u16 link_proto
HUBS3: u32 count | count × HubAd
```

- `room` 是匹配键哈希的前 16 字节，全零为公开房。
- 只返回房间匹配、且 `min-proto/max-proto` 允许的 hub。
- 远程 hub id 在本地被替换为 alias；客户端永远看不到 origin 的原始 id。

### 7.2 FIND

```text
FIND:  code[8]
HUBS3: 0 或 1 个 HubAd
```

代码是邀请：即使房间不同也能命中。本地代码优先；本地没有才查询对端。

### 7.3 JOIN

```text
JOIN:  room[16] | u16 link_proto | u64 hub_id | u8 has_code | code[8]
```

- 对端按普通玩家流程处理：向 hub 主机发 `INCOMING`，主机 `ATTACH` 建第二条连接，
  回 `SPLICED(pair, secret)`，之后变成游戏链路。
- 发起方把对端当作“玩家”，收到 `SPLICED` 后给真实玩家发自己的 `SPLICED`，
  并在两条 TCP 腿之间原样转发。
- 远程 hub 的 UDP 使用两段独立 pair，详见第 9 节。
- 房间、链接协议池、代码邀请校验与本地 JOIN 相同。

### 7.4 传递列表 / 加入

```text
LIST_EXT:  room[16] | u16 link_proto | u8 depth | u8 path_len
           | path_len × (u8 len | server_id) | query_id[8]（可选）

HUBS_EXT3: u32 count | count × HubAd

JOIN_EXT:  room[16] | u16 link_proto | u8 hops | u8 origin_len | origin
           | u64 hub_id | u8 has_code | code[8]

FIND_EXT:  code[8] | u8 depth | u8 path_len | path_len × (u8 len | server_id)
           | query_id[8]（可选）
```

- `depth` 是还允许的额外跳数；中间服务器取 `min(depth, 本服 -federation-transitive)`。
- `path` 是已访问的服务器 id，用于防环。
- `query_id` 同一次查询的所有分支共用。节点在 10 秒内见过同一个 id 时只回本地 hub，不再
  向外扇出，所以全互联网格里同一个查询不会沿不同路径重复扩散。旧实现不带这 8 字节，
  收到时按随机 id 处理（仍兼容）。
- 中间服务器按 `(origin, hub_id)` 去重，保留更短路径，并缓存 30 秒，
  使后续 `JOIN_EXT` 能按 origin 找到下一跳。
- 中间服务器只向自己配置且不在 path 中的 peer 继续查询。
- 不支持 v3 的旧 peer 回 `ERROR(4)`；调用方按 `-federation-min-version` 决定是否降级 v2。

## 8. PEERS3 与自动组网

### 8.1 PeerAd

```text
PeerAd:
  u8 id_len | id
  pk[32]                       // 被介绍成员的公钥
  u8 addr_len | game_addr
  u8 control_len | control_endpoint
  u8 name_len | name
  u64 issued_at
```

请求与答案：

```text
PEERS3 (62, request): 空 payload
PEERS3_SIG (63, answer):
  u8 id_len | id | pk[32] | u64 issued_at
  | payload | sig[64]
payload = u32 count | count × PeerAd
```

`payload` 是签名信封里的成员列表；签名内容：

```text
"MHGU federation peer ad v3"
| id
| pk
| u64 issued_at
| payload
```

注意：**签名信封没有 body 长度前缀**；`payload` 是 `sig[64]` 之前的全部剩余字节。
这与 Go/Python/Rust v3.1 的实现一致，旧 Rust 实现在这里多写了一个 `u32`，已修正。

### 8.2 请求与响应

- 请求方在已认证的控制连接上发送空 `PEERS3`（62）。
- 回答方返回 `PEERS3_SIG`（63），列表通常是“我知道的、除请求方外的成员”。
- 接收方校验：回答方 id/公钥/签名、`issued_at` ±5 分钟、每个 PeerAd 的
  `id == fingerprint(pk)`。
- 旧实现发 `PEERS`（55）；Go 兼容接受，但 v3.1 起应统一发 62。

### 8.3 gossip 行为

- 启动后以及之后每 30 秒，向每个已认证 peer 请求一次 `PEERS3`。
- 新成员进入管理页候选表；`-federation-auto` 开启时自动写入 allow/peer 并持久化。
- 自动加入的成员下一轮也会被查询，因此这是**双向拉取 gossip**：
  你告诉我你知道的，我告诉你我知道的，最终全网收敛。
- 种子只负责引导；A 通过种子 B 认识 C 后，A 与 C 直接 gossip、列表、加入和打洞，
  不再依赖 B 中转。
- 入站 HELLO3 的 endpoint/control 让种子无需预配置即可学会新成员。
- 上限：`-federation-auto-max`，默认 64。
- 学习只增不减：成员下线只影响在线状态，不会从别人的 peer 表自动删除。

安全：介绍由回答方签名，信任来自“已认证的已配置/自动批准 peer”。自动模式只应在可信网络开启；
关闭时只显示候选，需管理员 Approve。

## 9. UDP 中继与跨服直连

### 9.1 中继桥

客户端协议不变：

```text
"MHGR" | u32 pair | u64 secret | 游戏 payload
```

跨服对局由两段 pair 组成：

```text
玩家 --(pairA, secretA)--> A --(pairB, secretB)--> B --> 主机
```

- 玩家→A：A 用 `(pairA, secretA)` 找到 bridge，改写前缀为 `(pairB, secretB)` 后发给 B。
- B→A：B 的 pair 标记为 `fed_player`，保留 `MHGR + (pairB, secretB)` 前缀发出。
- A→玩家：去掉前缀，把游戏 payload 原样发给玩家。
- 传递加入时每一跳都做同样的前缀改写；中间服务器的 `player_is_peer=true`。
- 建链后 A 向 B 的 UDP 地址发送一个空的 `MHGR + (pairB, secretB)`，注册玩家地址。

### 9.2 直连打洞

直连 peer（`hops=0`）之间支持把两个游戏直接连起来。中继 pair 始终保持，作为失败回退。

约束：路径上的服务器必须互相配置（或通过 auto 成为 peer）。只单向配置时列表/加入仍可用，
但无法交换打洞信息，游戏留在中继。

pair id：客户端的 `MHGP` 答案要求 `pair == 自己的 relay_pair`，所以两段必须使用同一个
pair id。A 在代理加入时优先复用 B 的 pair id（`pairA = pairB`）；若本服已有同号 pair/bridge，
则保留各自的 id，该对局只走中继。

直连密钥：

```text
dkey = LE64(SHA-256("MHGU federation direct:" || u32 pair (LE) || u64 player_secret (LE))[0..8])
       (0 -> 1)
```

控制消息（已认证控制连接上，一次一个请求）：

```text
PUNCH_ASK:  u32 pair | u64 player_secret
PUNCH_ADDR: u32 pair | u64 player_secret | IPv4[4] | u16 port (BE) | u64 dkey
```

流程：

1. 本地游戏 `S` 向本服发 `MHGQ`，本服记录 `S` 的公网 UDP 地址；
2. 本服向 peer 发 `PUNCH_ASK`（不带地址，只表示“本端已同意”）；
3. 对方游戏也发 `MHGQ` 后，双方互发 `PUNCH_ADDR`；
4. 收到 `PUNCH_ADDR` 后，本服给游戏回
   `MHGP | 本地 pair | 本地 secret | 对端游戏 IPv4 | 对端端口(BE) | 0,0 | dkey`；
5. 两个游戏用 `MHGR | pair | dkey | payload` 直接互发，中继并行保留；
6. 地址变化时游戏重发 `MHGQ`，服务器重发 `PUNCH_ADDR` 和 `MHGP`。

隐私：双方都发过 `MHGQ` 前不会发送任何地址；`PUNCH_ASK` 只暴露“对方开了 Direct”。

传递链路 A→B→C 使用：

```text
ASK_EXT:  u32 pair | u64 player_secret | u8 hops | u8 back
ADDR_EXT: u32 pair | u64 player_secret | IPv4[4] | u16 port (BE) | u64 dkey | u8 hops | u8 back
```

- 每一跳复用下一跳 pair id，使 A 的玩家侧和 C 的 host 侧拿到同一个 relay pair。
- `hops` 向 origin 方向递减，`back` 留给返回路径；中间服务器只按 bridge key 转发。
- **dkey 由 origin host 服务器决定**；玩家侧服务器收到 origin 的 `ADDR` 前不发自己的 `ADDR`，
  拿到后采用同一个 dkey 再回传。
- pair id 冲突或路径上有旧版服务器时回退中继。

## 10. 好友在线（PRESENCE）

```text
PRESENCE:      (空 payload) -> OK，随后该连接双向传输 PRESENCE_UPDATE
PRESENCE_EXT:  u8 depth | u8 requester_len | requester_id -> OK，随后传输 UPDATE_EXT
```

`PRESENCE_UPDATE`：

```text
u16 count | count × (
  friend_id[10] | u8 state | code[8]
  | u8 n | n × friend_id[10]
  | u8 m | m × friend_id[10]
  | u8 name_len | name
)
```

`PRESENCE_UPDATE_EXT` 在每条记录末尾追加：

```text
u8 origin_len | origin | u8 hops | u8 flags      // bit 0 = tombstone/离线
```

- `friend_id = SHA-256("MHGURecomp friend:" + 32 字节 install secret)[0..10]`。
- 建链时先发全量快照（每帧最多 128 条），然后增量；20 秒无数据发空帧心跳，
  120 秒无数据由对端关闭。
- 远端记录 90 秒无更新过期；连接断开立即清掉该连接带来的记录。
- 合并规则：互为好友才显示在线；单向列出成为好友请求；被删除进入移除列表。
- `state` 是游戏说的状态，服务器只按以下两条处理，其余原样转发：`3` Do Not Disturb（照样显示在线，无 hub code）、
  `0x80` 及以上为邀请好友进自己开的 hub（低 5 位 salt 左移 + hash，state 低位仍表示 hosting，hub code 随行）。
  客户端从 0.21.8 起会发 `4`（ini `FriendStatus = Offline`，显示成离线且不带 hub code）：服务器把这类玩家的记录
  从**别人的应答**里去掉（本服和联邦远端记录都一样），但它自己仍然看得到好友；离开隐身状态后按正常状态重新出现。
  这与上游 `server/original/server.go` 的 `stateHidden` 一致，Go/Python/Rust 三端都已实现。
- 扩展流可转发其他服务器记录，`hops+1 <= min(depth, 本服 N)`；断流/自然离线发 tombstone。
- `-federation-presence=false` 完全关闭。

## 11. 端点发现

### 11.1 `.well-known/mhgu-federation`

Web 端口（`-web`，默认 `:39511`）：

```json
{
  "server_id": "ed25519:ABCDEFGH12345678",
  "endpoint": "hub-b.example:39510",
  "control_endpoint": "hub-b.example:39514",
  "versions": [3, 2],
  "keys": [{"key_id": "ed25519:ABCDEFGH12345678", "public_key": "<64 hex>"}],
  "capabilities": ["list", "find", "join", "identity", "tls-control", "signed-ads", "peers3"]
}
```

- Go/Python `-federate 'http://hub-b.example:39511'` 会抓取该文档，得到 endpoint、
  control_endpoint 和公钥；Rust 当前使用 `-federate ADDR,ID[,NAME]`，控制端口默认同主机
  `:39514`。
- 只支持 `http://`；TLS 放在反向代理后。
- 地址迁移时只改 endpoint，对端刷新后自动跟随。
- well-known 不产生信任：仍须 allow 或 auto 介绍。

### 11.2 局域网候选

`-discover-lan`：

```text
"MHGFDISC" | u16 1
| u8 id_len | id | pk[32]
| u8 endpoint_len | endpoint
| u8 name_len | name
| sig[64]
```

- 每 30 秒向 `255.255.255.255:39513` 和 `127.0.0.1:39513` 广播。
- 收到后验签、忽略自己，按 id 存为候选，90 秒过期。
- **只出现在管理页/API 候选表，不会自动成为 peer、不会被列表、不会自动连接。**
- 要真正联邦，仍需 Approve 或 `-federate`。

### 11.3 批准文件

`-federation-state`（默认 `mhgu-hub.federation`）为纯文本，一行一条：

```text
allow ed25519:ABCDEFGH12345678
peer  ed25519:ABCDEFGH12345678 hub-b.example:39510 B
```

管理页 Approve 会同时写入 allow 和 peer，并原子替换文件（Unix `0600`）。
三端都兼容 `control:` 与 `control=` 字段。v1 token 永远不会写入该文件。

## 12. 行为与限制

- **列表缓存**：每个 `(peer, room)` 缓存 3 秒；过期后下一次搜索并行刷新，单 peer 超时 1.5 秒
  （传递查询按跳数放宽，最多 10 秒）。某个 peer 挂了只影响它的 hub。
- **别名稳定**：同一 `(origin, hub_id)` 在进程内保持同一 alias；alias 不写盘。
- **去重**：同一 hub（`NetworkInfo` 的 session id + BSSID）本地优先。
- **代码冲突**：代码跨服不保证全局唯一；本地优先，其后按 peer 顺序。
- **断线**：玩家 TCP 断开 → 关闭联邦连接并删除 bridge；对端连接关闭 → 删除 pair。
  peer 列表消失后，已有跨服对局仍可继续，直到链路本身断开。
- **上限**：所有对端数据都校验 `NetworkInfo`、版本、房间、hub 数/帧长；请求受每 IP 限速；
  连接/hub 数受配置限制。
- **自动组网**：30 秒 gossip，最终一致；只增不减；`-federation-auto-max` 限制规模。

## 13. 最小互通示例

B 监听 `hub-b.example:39510`，控制端口 `:39514`，Web `:39511`，身份稳定：

### Go

```sh
cd server/federated/go
go build -o mhgu-hub-go .

# 种子：接受任意有效身份，自动学习入站成员
./mhgu-hub-go -addr :39510 -control-addr :39514 -web :39511 \
  -identity /var/lib/mhgu/seed.identity \
  -federation-allow '*' -federation-auto

# 成员：只配置种子 well-known
./mhgu-hub-go -addr :39510 -control-addr :39514 -web :39511 \
  -identity /var/lib/mhgu/a.identity \
  -federation-allow '*' -federation-auto \
  -federate 'http://hub-b.example:39511'
```

### Python

```sh
cd server/federated/python
pip install -r requirements.txt

python3 -m mhgu_hub -addr :39510 -control-addr :39514 -web :39511 \
  -identity /var/lib/mhgu/a.identity \
  -federation-allow '*' -federation-auto \
  -federate 'http://hub-b.example:39511'
```

### Rust

```sh
cd server/federated/rust
cargo build --release

# 种子
./target/release/mhgu-hub -addr :39510 -control :39514 -web :39511 \
  -identity /var/lib/mhgu/seed.identity \
  -federation-allow '*' -federation-auto

# 成员：Rust 当前用 ADDR,ID[,NAME]；控制端口按同主机 :39514 推导
./target/release/mhgu-hub -addr :39510 -control :39514 -web :39511 \
  -identity /var/lib/mhgu/a.identity \
  -federation-allow '*' -federation-auto \
  -federate 'hub-b.example:39510,ed25519:ABCDEFGH12345678,B'
```

探针（从 `server/federated/go/` 运行）：

```sh
go run ./examples/peer-probe -peer http://hub-b.example:39511 -list
# 已从可信渠道获得服务端 ID 时，也可直接访问 TLS 控制端口：
go run ./examples/peer-probe -peer hub-b.example:39514 -peer-id 'ed25519:<ID>' -code ABCD-EFGH
```

将 `ed25519:<ID>` 换成实际服务端 ID。使用 well-known 时也可提供 `-peer-id` 核对发现结果。
探针每次生成临时身份，适合本地测试环境；不要为了运行探针而放宽公网服务器的白名单。

## 14. 实现对照

| 能力 | 原版 Go `server/original/` | Go 联邦 `server/federated/go/` | Python 联邦 `server/federated/python/` | Rust `server/federated/rust/` |
|---|---|---|---|---|
| 客户端协议 / HUBS4 / 代码 / 好友 | ✅ | ✅ | ✅ | ✅ |
| MHGF v3（TLS 控制面、HELLO3、签名广告） | — | ✅ | ✅ | ✅ |
| LIST / FIND / JOIN 代理 | — | ✅ | ✅ | ✅ |
| PEERS3 自动组网 / 零配置种子 | — | ✅ | ✅ | ✅ |
| 跨服 UDP 打洞（直连与传递） | — | ✅ | ✅ | ✅ |
| PRESENCE 同步 / 转发 | — | ✅ | ✅ | ✅ |
| 传递广告 / 传递加入 | — | ✅ | ✅ | ✅ |
| well-known / 管理页 / API | — | ✅ | ✅ | ✅ |
| LAN 候选发现 | — | ✅ | ✅ | ✅ |
| 批准文件持久化 | — | ✅ | ✅ | ✅ |
| MHGF v2 兼容 | — | `-federation-min-version 2` | 同左 | 不提供（v3-only） |

互操作矩阵：Go↔Python、Go↔Rust、Python↔Rust 的 v3 LIST/JOIN、TCP/UDP 直连、
三方传递直连、presence 和零配置种子传播均已实测。测试套件：Go 45（`go test -race`）、
Python 40（`unittest`）、Rust 23（`cargo test`）。
