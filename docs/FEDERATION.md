# MHGU hub 联邦协议（MHGF v2 线格式）

> **v3 设计已定稿：** [FEDERATION-V3.md](FEDERATION-V3.md)。v3 在 v2 基础上加入控制面 TLS、
> origin 签名广告、默认只允许 v3（v1 删除），并把直连/传递直连/PEERS 自动组网列为必需能力。
> Go 与 Python 实现已升级到 v3；v2 线格式仅在 `-federation-min-version 2` 下兼容保留。

本文是 `server/`（原版 Go 大厅）、`server/federated/go/`（Go 联邦版）和 `server/federated/rust/`（Rust 联邦版）
共同遵循的联邦协议规范。只要实现本文件中的线格式，就能与任意一个现有服务端互相加入联邦；
`server/federated/go/` 与 `server/federated/rust/` 都可以作为可运行的参考实现。

- **原版 Go 服务端** `server/`：基础大厅/中继，不含联邦，作为客户端协议和行为的基准。
- **Go 联邦版** `server/federated/go/`：在本仓库内、基于原版 Go 代码扩展联邦。
- **Rust 联邦版** `server/federated/rust/`：独立实现，与 Go 联邦版使用同一套 MHGF 线格式。

协议版本：**v2**（Ed25519 身份）；同时兼容 **v1**（共享 token）。客户端协议、`HUBS4`、
会话代码、房间和游戏链路完全不变，玩家始终只连接自己所在的那台服务器。

## 1. 名词与信任模型

| 名词 | 含义 |
|---|---|
| 本服 | 玩家直接连接的服务器 |
| 对端 / peer | 通过 MHGF 连接的另一个服务器 |
| origin | 一个 hub 真正所属的服务器 id |
| alias | 本服为远程 hub 分配的 64 位本地 id，客户端只看到它 |
| 直连联邦 | A↔B 一跳，默认模式 |
| 传递联邦 | A→B→C，`-federation-transitive N` 显式开启，最多 N 个额外跳 |

- v2 默认封闭：对端必须出现在本服 `-federation-allow` 中（或显式 `*`）；对端也配置本服，
  双方都批准后才能互相列表。
- `.well-known` 只用于发现 endpoint 和公钥，**不产生信任**。
- 认证只证明身份，**不加密**。跨公网请使用 WireGuard/VPN，或在前面放 TLS 终止代理；
  well-known 抓取只支持 `http://`。
- 广告内容没有 origin 签名：A 信任 B 转发的 C 的 hub。传递模式只应对可信服务器开启，
  跳数保持 1–2。

## 2. 帧与常量

所有 MHGF 帧与客户端控制帧相同：`u32 size`（小端，包含类型字节和 payload）+ `u8 type` + payload。
MHGF 单帧上限 `1 MiB`（`FED_MAX_FRAME`）。字符串一律为 UTF-8 字节，长度前缀为 `u8`。

```text
FED_MAGIC       "MHGF"
FED_VERSION     1
FED_VERSION2    2
FED_NONCE       16
FED_MAC         32
FED_MAX_FRAME   1 << 20
FED_HUBS_MAX    64          // 一帧最多 64 个 hub
CODE_LEN        8
NETINFO_SIZE    0x480
FED_AUTH_SALT   "MHGU federation auth v1"
FED_AUTH2_SALT  "MHGU federation auth v2"
FED_ID_PREFIX   "ed25519:"
```

帧类型：

| 值 | 名称 | 方向 | 用途 |
|---:|---|---|---|
| 32 | `HELLO` | A→B | v1 握手开始 |
| 33 | `CHALLENGE` | B→A | v1 服务器 nonce |
| 34 | `AUTH` | A→B | v1 HMAC |
| 35 | `OK` | B→A | 认证成功 |
| 36 | `LIST` | A→B | 列出某房间的 hub |
| 37 | `FIND` | A→B | 按会话代码查找 |
| 38 | `JOIN` | A→B | 代理加入 hub |
| 39 | `HUBS` | B→A | LIST/FIND 的答案 |
| 40 | `HELLO2` | A→B | v2 身份握手开始 |
| 41 | `CHALLENGE2` | B→A | v2 身份挑战 |
| 42 | `AUTH2` | A→B | v2 签名 |
| 43 | `PRESENCE` | 双向 | 好友在线流开始（v1 兼容） |
| 44 | `PRESENCE_UPDATE` | 双向 | 好友在线增量（v1 兼容） |
| 45 | `LIST_EXT` | A→B | 带跳数的列表 |
| 46 | `HUBS_EXT` | B→A | 带 origin/hops 的列表答案 |
| 47 | `JOIN_EXT` | A→B | 传递加入 |
| 48 | `FIND_EXT` | A→B | 带跳数的代码查找 |
| 49 | `PRESENCE_EXT` | 双向 | 可转发的在线流 |
| 50 | `PRESENCE_UPDATE_EXT` | 双向 | 带 origin/hops/tombstone 的增量 |
| 51 | `PUNCH_ASK` | A→B | 本端游戏已请求直连（不带地址） |
| 52 | `PUNCH_ADDR` | A→B | 本端游戏的 UDP 地址与共享直连密钥 |
| 53 | `PUNCH_ASK_EXT` | A→B | 传递链路上的 `PUNCH_ASK`（带 hops/back） |
| 54 | `PUNCH_ADDR_EXT` | A→B | 传递链路上的 `PUNCH_ADDR`（带 hops/back） |
| 55 | `PEERS` | 双向 | 对端知道的 peer 列表（成员发现） |

错误码沿用客户端协议：`1 NOT_FOUND`、`2 NO_ANSWER`、`3 BUSY`、`4 VERSION`、`5 BAD_REQ`、
`6 CODE_TAKEN`、`7 FED_AUTH`。错误帧为 `ERROR`（20）+ `u32 code`。

## 3. 身份

- 每台服务器首次启动生成 32 字节 Ed25519 seed，写入 `-identity`（默认 `mhgu-hub.identity`），
  Unix 权限 `0600`；`-identity ''` 使用临时身份。
- `public_key` = 32 字节公钥；well-known 中以 64 位小写十六进制发布。
- `server_id = "ed25519:" + base32(sha256(public_key)[0..16] % 32)`，字母表为
  `0123456789ABCDEFGHJKMNPQRSTVWXYZ`（Crockford base32，无 I/L/O/U）。
  因此 id 固定为 `ed25519:` + 16 个字符。
- 对端必须验证 `server_id == fingerprint(public_key)`，并核对配置里期望的 id（如果配置了）。

## 4. 握手

### 4.1 v2（Ed25519，推荐）

```text
A -> B  HELLO2 payload:
        FED_MAGIC[4] | u16 2 | u8 id_len | id | pk_A[32]
        | u8 name_len | name | client_nonce[16]
        | [, u8 len | endpoint]        // optional: the sender's hub address

B -> A  CHALLENGE2 payload:
        u8 id_len | id_B | pk_B[32] | server_nonce[16] | sig_B[64]

A -> B  AUTH2 payload: sig_A[64]
B -> A  OK
```

两边签名同一段 transcript（顺序固定）：

```text
transcript = FED_AUTH2_SALT
           | pk_B | pk_A
           | client_nonce | server_nonce
           | id_B | id_A
```

- B 验 `id_A == fingerprint(pk_A)`，并检查 id 在 `-federation-allow` 中（`*` = 任意有效身份）。
- A 验 `id_B == fingerprint(pk_B)` 且等于期望 id，再验 `sig_B`。
- B 验 `sig_A` 后回 `OK`。任一步失败回 `ERROR(7 FED_AUTH)`；版本不符回 `ERROR(4)`。

### 4.2 v1（共享 token，兼容旧版）

```text
A -> B  HELLO:   FED_MAGIC | u16 1 | u8 name_len | name | client_nonce[16]
                 [, u8 len | endpoint]
B -> A  CHALLENGE: server_nonce[16]
A -> B  AUTH:    HMAC-SHA256(token, FED_AUTH_SALT | client_nonce | server_nonce)[32]
B -> A  OK
```

B 的 `-federation-token` 为空时拒绝所有 v1 入站。

### 4.3 认证之后

同一条 TCP 连接上只处理一个请求（`PRESENCE` 除外，它会把连接变成双向长连接）。
请求超时、帧大小、hub 数量、`NetworkInfo` 都必须校验。对端 IP 的请求同样受每 IP 限速。

## 5. LIST / FIND / JOIN

### 5.1 LIST

```text
LIST:  room[16] | u16 link_proto
HUBS:  u32 count | count × (
         u64 hub_id | u16 link_proto | code[8] | NetworkInfo[0x480]
       )
```

- `room` 是匹配键哈希的前 16 字节，全零为公开房。
- 服端只返回自己房间匹配、且当前 `min-proto/max-proto` 允许的 hub。
- 客户端看到的远程 hub id 是本服分配的 **alias**，不是对端的原始 id。

### 5.2 FIND

```text
FIND:  code[8]
HUBS:  同上（0 或 1 个）
```

代码是邀请：即使房间不同也能命中。本地代码优先；本地没有才查询对端。

### 5.3 JOIN

```text
JOIN:  room[16] | u16 link_proto | u64 hub_id | u8 has_code | code[8]
```

- 服端收到后按普通玩家流程处理：向 hub 主机发 `INCOMING`，主机用 `ATTACH` 建第二条连接，
  然后回 `SPLICED(pair, secret)`，之后连接变为游戏链路。
- 通过联邦加入时，对端服务器把发起方当作“玩家”，并把自己的 `SPLICED` 沿联邦连接返回；
  发起方再给真实玩家发自己的 `SPLICED`，并在两条 TCP 腿之间原样转发。
- 远程 hub 的 UDP 使用两段独立 pair，详见第 6 节。
- 房间、链接协议池、代码邀请的校验规则与本地 JOIN 相同。

### 5.4 传递列表 / 加入

```text
LIST_EXT:  room[16] | u16 link_proto | u8 depth | u8 path_len
           | path_len × (u8 len | server_id)

HUBS_EXT:  u32 count | count × (
             u8 origin_len | origin | u8 hops
             | u64 hub_id | u16 link_proto | code[8] | NetworkInfo[0x480]
           )

JOIN_EXT:  room[16] | u16 link_proto | u8 hops | u8 origin_len | origin
           | u64 hub_id | u8 has_code | code[8]

FIND_EXT:  code[8] | u8 depth | u8 path_len | path_len × (u8 len | server_id)
```

- `depth` 是还允许的额外跳数；中间服务器取 `min(depth, 本服 -federation-transitive)`。
- `path` 是已访问的服务器 id，用于防环。
- 中间服务器把结果按 `(origin, hub_id)` 去重，保留更短路径，并缓存 30 秒，
  这样后续 `JOIN_EXT` 能按 origin 找到下一跳。
- 中间服务器只向自己配置且不在 path 中的 peer 继续查询。
- 不支持扩展的旧 peer 会回 `ERROR(5)` 或 `ERROR(4)`，调用方应退回普通 `LIST/FIND/JOIN`。

## 6. UDP 中继桥

客户端协议不变：玩家发往服务器的数据报为

```text
"MHGR" | u32 pair | u64 secret | 游戏 payload
```

跨服对局由两段 pair 组成：

```text
玩家 --(pairA, secretA)--> A --(pairB, secretB)--> B --> 主机
```

规则：

- 玩家→A：A 用 `(pairA, secretA)` 找到 bridge，改写前缀为 `(pairB, secretB)` 后发给 B 的 UDP 端口。
- B→A：B 的 pair 标记为 `fed_player`，因此 B 保留 `MHGR + (pairB, secretB)` 前缀发出。
- A→玩家：去掉前缀，把游戏 payload 原样发给玩家。
- 传递加入时每一跳都做同样的前缀改写；中间服务器的 `player_is_peer=true`，向下游保留自己的前缀。
- 建链后 A 向 B 的 UDP 地址发送一个空的 `MHGR + (pairB, secretB)`，用于注册玩家地址。
- 双方游戏都请求直连时，跨服腿可以打洞，见 6.1；否则始终走上面的中继。

### 6.1 跨服直连（UDP 打洞）

直连 peer（`hops=0`）之间支持把两个游戏直接连起来。中继 pair 始终保持，作为打洞失败时的回退。

**约束：** 两台服务器必须互相配置（A 的 `-federate` 指向 B，B 也指向 A）。只单向配置时
联邦列表/加入仍可用，但无法交换打洞信息，游戏留在中继。

**pair id：** 客户端的 `MHGP` 答案要求 `pair == 自己的 relay_pair`，所以两段必须使用同一个
pair id。A 在代理加入时优先复用 B 的 pair id（`pairA = pairB`）；若本服已有同号 pair/bridge，
则保留各自的 id，该对局只走中继。

**直连密钥：** 双方独立算出同一个值：

```text
dkey = LE64(SHA-256("MHGU federation direct:" || u32 pair (LE) || u64 player_secret (LE))[0..8])
       (0 -> 1)
```

其中 `(pair, player_secret)` 是玩家侧服务器看到的 pair id 和 player secret：A 用 bridge 的
`remote/remote_secret`，B 用自己的 pair 和 `secret[1]`。

**控制消息**（在已认证的 MHGF 连接上，一次一个请求）：

```text
PUNCH_ASK:  u32 pair | u64 player_secret
PUNCH_ADDR: u32 pair | u64 player_secret | IPv4[4] | u16 port (BE) | u64 dkey
```

流程（`S` 为本地游戏，`srv` 为本服，`peer` 为对端服务器）：

1. `S` 向 `srv` 发 `MHGQ`（和同服打洞完全一样）：`srv` 记录 `S` 的公网 UDP 地址；
2. `srv` 向 `peer` 发 `PUNCH_ASK`（**不带地址**，只表示“本端已同意”）；
3. 对方的游戏也发 `MHGQ` 后，双方都已知“两端都同意”，于是互发 `PUNCH_ADDR`；
4. 收到 `PUNCH_ADDR` 后，`srv` 给自己的游戏回 `MHGP`：
   `MHGP | 本地 pair | 本地 secret | 对端游戏 IPv4 | 对端端口(BE) | 0,0 | dkey`；
5. 两个游戏随后用 `MHGR | pair | dkey | payload` 直接互发，服务器中继仍并行保留；
6. 地址变化时游戏会再次 `MHGQ`，服务器重发 `PUNCH_ADDR` 并重新回答 `MHGP`。

**隐私：** 在双方都发过 `MHGQ` 之前不会发送任何地址；`PUNCH_ASK` 只暴露“对方开了 Direct”。
控制消息走已认证的 MHGF 连接，对端必须已在 `-federation-allow` 中。

**传递链路：** A→B→C 时，每一跳在代理加入时都复用下一跳的 pair id，因此 A 的玩家侧和 C 的
host 侧最终拿到同一个 relay pair。打洞消息用 `PUNCH_ASK_EXT`/`PUNCH_ADDR_EXT` 携带：

```text
ASK_EXT:  u32 pair | u64 player_secret | u8 hops | u8 back
ADDR_EXT: u32 pair | u64 player_secret | IPv4[4] | u16 port (BE) | u64 dkey | u8 hops | u8 back
```

- `hops` 是向 origin 方向还剩的跳数，每经过一个中间服务器减 1；`back` 留给返回路径。
- 中间服务器按 bridge key 判断方向（local ↔ remote），把消息转发到下一跳，不解析地址、不回答 MHGP。
- **dkey 由 origin host 服务器决定**：玩家侧服务器在收到 origin 的 `ADDR` 之前不发送自己的
  `ADDR`，拿到后采用同一个 dkey 再回传，避免两端同时生成不同的 key。
- 任一跳 pair id 冲突或路径上仍有旧版服务器时，该对局回退到中继。

### 6.2 成员发现（peer introductions / gossip）

手工给每台服务器写地址和 id 不适合大规模联邦。每台服务器在认证连接上支持：

```text
PEERS:         (空) -> u32 count | count × (
                 u8 id_len | id | u8 addr_len | addr | u8 name_len | name
               )
```

- 启动后以及之后每 30 秒，向每个已配置 peer 请求一次 PEERS，得到它直接知道的成员。
- 介绍来的成员先进入管理页的候选表（`.well-known` 之外不需要手工输入）。
- `-federation-auto`（默认关闭）开启后，**由已配置 peer 介绍的成员会自动加入**：
  写入 `-federate` 与 `-federation-allow`（v2 id 或 v1 共享 token）、建立连接，并保存到
  `-federation-state`；上限 `-federation-auto-max`（默认 64）。
- 只需给每台服务器配置**一个种子服务器**；种子把新成员介绍出去，新成员再继续介绍自己的
  peer，最终形成网状联邦。双方都开启 auto 时才能互相加入。
- HELLO/HELLO2 末尾可带 `u8 len | endpoint`（本服对外 hub 地址）。开启 auto 的种子服务器
  在认证成功后即用这个地址把入站成员加入 peer 列表，因此种子本身可以**零预配置**：
  v2 种子用 `-federation-allow '*' -federation-auto`，成员只写
  `-federate 'http://seed:39511'`（或 `seed:39510,ed25519:<id>,seed`）。v1 种子用同一个
  `-federation-token` 即可。
- 自动加入的成员同样参与直连打洞（互相成为直连 peer 后，A-C 不必再走 B）。

安全：介绍本身没有独立签名，信任来自“已认证的已配置 peer”。自动模式只应对可信的联邦网络
开启，并保持 `-federation-auto-max` 合理；关闭时只显示候选，需管理员 Approve。

## 7. 好友在线（PRESENCE）

握手完成后，任一方可发送：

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
- 建链时先发送全量在线快照（每帧最多 128 条），然后增量；20 秒无数据发空帧心跳，
  120 秒无数据由对端关闭。
- 对端保存为“远端在线记录”，90 秒无更新过期；连接断开立即清掉该连接带来的记录。
- 回答客户端 PRESENCE 时本地与远端记录按同一规则合并：互为好友才显示在线；
  单向列出成为好友请求；被对方删除进入移除列表。状态只发给互相列出的玩家。
- 扩展流可转发其他服务器的记录，`hops+1 <= min(depth, 本服 N)`；断流或自然离线时发 tombstone。
- `-federation-presence=false` 完全关闭。

## 8. 传输中的端点与发现

### 8.1 `.well-known/mhgu-federation`

Web 端口（`-web`，默认 `:39511`）提供：

```json
{
  "server_id": "ed25519:ABCDEFGH12345678",
  "endpoint": "hub-b.example:39510",
  "versions": [2, 1],
  "keys": [{"key_id": "ed25519:ABCDEFGH12345678", "public_key": "<64 hex>"}],
  "capabilities": ["list", "find", "join", "identity"]
}
```

- `-federate 'http://hub-b.example:39511'` 时，启动/刷新会抓取该文档，得到 endpoint 和公钥。
- 只支持 `http://`；TLS 放在反向代理后。
- 地址迁移时只改 `endpoint`，对端 60 秒内自动跟随。
- well-known 不产生信任：仍须 `-federation-allow`。

### 8.2 局域网候选

`-discover lan`（Go 版为 `-discover-lan`）：

- 每 30 秒向 `255.255.255.255:39513` 和 `127.0.0.1:39513` 发送已签名广播：
  `"MHGFDISC" | u16 1 | id | pk[32] | endpoint | name | sig[64]`；
- 收到后验签、忽略自己，按 id 存为候选，90 秒过期；
- **只出现在管理页/API 候选表，不会自动成为 peer、不会被列表、不会自动连接**；
- 要真正联邦，仍需两端写 `-federate` 与 `-federation-allow`。

### 8.3 批准文件

`-federation-state`（默认 `mhgu-hub.federation`）为纯文本，一行一条：

```text
allow ed25519:ABCDEFGH12345678
peer  ed25519:ABCDEFGH12345678 hub-b.example:39510 B
```

管理页的 Approve 会同时写入 allow 和 peer，并原子替换文件（Unix `0600`）。
v1 token 永远不会写入该文件。

## 9. 行为与限制

- **列表缓存**：每个 `(peer, room)` 缓存 3 秒；过期后下一次搜索并行刷新，单 peer 超时 1.5 秒
  （传递查询按跳数放宽，最多 10 秒）。某个 peer 挂了只影响它的 hub。
- **别名稳定**：同一 `(origin, hub_id)` 在进程内保持同一个 alias；alias 不写盘，重启后客户端重新搜索。
- **去重**：同一 hub（`NetworkInfo` 的 session id + BSSID）本地优先。
- **代码冲突**：代码跨服不保证全局唯一；本地优先，其后按 peer 顺序。
- **断线**：玩家 TCP 断开 → A 关闭到 B 的连接并删除 bridge；B 的对端连接关闭 → 删除 pair。
  peer 列表消失后，已有跨服对局仍可继续，直到链路本身断开。
- **上限**：所有对端数据都校验 `NetworkInfo`、协议版本、房间、hub 数/帧长；
  请求受每 IP 限速；连接/ hub 数受配置限制。

## 10. 最小互通示例

假设 B 监听 `hub-b.example:39510`，Web 在 `:39511`，身份为 `ed25519:ABCDEFGH12345678`：

```sh
# B：接受 A 的 id，并发布 well-known
mhgu-hub -identity /var/lib/server/federated/rust/identity \
         -advertise hub-b.example:39510 -web :39511 \
         -federation-allow 'ed25519:AAAAAAAAAAAAAAAA'

# A：通过 well-known 找到 B
mhgu-hub -identity /var/lib/server/federated/rust/identity \
         -federate 'http://hub-b.example:39511'

# 或直接写地址 + 期望 id
mhgu-hub -federate 'hub-b.example:39510,ed25519:ABCDEFGH12345678,B'
```

Go 版对应：

```sh
cd server/federated/go
go build -o mhgu-hub-go .

# v1 共享 token
./mhgu-hub-go -addr :39510 -web :39511 -identity mhgu-hub.identity \
  -federation-token secret -federate 'hub-b.example:39510,secret,B'

# v2 Ed25519
./mhgu-hub-go -addr :39510 -web :39511 -identity mhgu-hub.identity \
  -federation-allow 'ed25519:ABCDEFGH12345678' -advertise hub.example:39510

# 手动探针（会打印自己的临时 id，便于加到对端 allow）
go run ./examples/peer-probe -peer http://hub-b.example:39511 -list
```

Python 版：

```sh
cd server/federated/python
pip install -r requirements.txt
python3 -m mhgu_hub -addr :39510 -web :39511 -identity mhgu-hub.identity \
  -federation-token secret -federate 'hub-b.example:39510,secret,B'
```

双方都要配置对方；联邦是双向的。完整的可运行示例见
[`server/federated/go/examples`](../server/federated/go/examples)。

## 11. 实现对照

| 能力 | 原版 Go `server/` | Go 联邦 `server/federated/go/` | Python 联邦 `server/federated/python/` | Rust `server/federated/rust/` |
|---|---|---|---|---|
| 客户端协议 / HUBS4 / 代码 / 好友 | ✅ | ✅（同原版） | ✅ | ✅ |
| MHGF v1 token | — | ✅ | ✅ | ✅ |
| MHGF v2 Ed25519 | — | ✅ | ✅ | ✅ |
| LIST / FIND / JOIN 代理 | — | ✅ | ✅ | ✅ |
| UDP 前缀桥 | — | ✅ | ✅ | ✅ |
| 跨服 UDP 打洞（直连与传递） | — | ✅ | ✅ | ✅ |
| 自动成员发现 / 网格联邦 | — | ✅ | ✅ | ✅ |
| PRESENCE 同步 / 转发 | — | ✅ | ✅ | ✅ |
| 传递广告 / 传递加入 | — | ✅ | ✅ | ✅ |
| LAN 候选嗅探 | — | ✅ | ✅ | ✅ |
| well-known / 管理页 | — | ✅ | ✅ | ✅ |

互操作测试覆盖 Go↔Rust、Go↔Python、Python↔Rust 的 v1/v2 双向 LIST、JOIN、TCP 和 UDP
（见 `server/federated/go/federation_test.go`、`server/federated/python/tests/` 与本仓库的 Rust 测试），
包括三服传递直连和自动网格发现。
