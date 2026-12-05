# MHGU hub server（Go + 联邦）

本目录是原版 Go 大厅服务器 `server/original/` 的联邦版本：保留原版的客户端协议、中继、会话代码、
好友列表和热更新设置，并加入 **MHGF v2** 联邦能力。玩家仍然只连接自己的服务器；列表里会出现
对端服务器的 hub，选中后由本服代理加入，TCP 与 UDP 都经两段中继桥接。

- 原版参考实现：`../../original/`（不含联邦，保持不动）
- Rust 联邦实现：`../rust/`（同一套 MHGF 线格式）
- Python 联邦实现：`../python/`（同一套 MHGF 线格式）
- **协议规范**：[`../docs/FEDERATION.md`](../../../docs/FEDERATION.md)
- 可运行示例：[`examples/`](examples/)

## 构建与测试

需要 Go 1.22+，只使用标准库。

```sh
cd server/federated/go
go build -o mhgu-hub-go .
go test ./...
```

Rust 与 Go 两个联邦实现可以互相加入联邦；v1（共享 token）和 v2（Ed25519）都支持。

## 运行

```sh
# 基础大厅（不启用任何联邦）
./mhgu-hub-go -addr :39510

# v1：A、B 两端共享一个 token
./mhgu-hub-go -addr :39510 -web :39511 \
  -identity mhgu-hub.identity -federation-token secret \
  -federate 'hub-b.example:39510,secret,B'

# v2：Ed25519 身份；B 必须在 -federation-allow 中列出 A
./mhgu-hub-go -addr :39510 -web :39511 \
  -identity mhgu-hub.identity \
  -federation-allow 'ed25519:ABCDEFGH12345678' \
  -advertise hub-a.example:39510
```

首次启动会在 `-identity`（默认 `mhgu-hub.identity`）生成 32 字节种子；启动日志会打印
`ed25519:` 身份。**备份并保密身份文件**，服务器 id 由它派生。

联邦是双向的：A 要配置 B，B 也要把 A 的 id 加入 `-federation-allow`（或两端用同一个 v1 token）。

### 常用参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-addr` | `:39510` | 游戏 TCP + UDP 监听地址 |
| `-web` | `:39511` | Web/well-known 端口（空：关闭） |
| `-web-token` | 随机 | `/admin` 所需 token，启动日志会打印 |
| `-identity` | `mhgu-hub.identity` | Ed25519 seed 文件（空：临时身份） |
| `-advertise` | `-addr` | 写进 well-known 的对外地址 |
| `-federate` | 无 | `ADDR[,TOKEN_OR_ID[,NAME]]`，可重复；`http://` 开头时抓 well-known |
| `-federation-allow` | 无 | 接受的 `ed25519:` 身份，可重复；`*` = 任意有效身份 |
| `-federation-token` | 空 | v1 共享 token（空：拒绝 v1 入站） |
| `-federation-name` | 空 | 对端日志/管理页显示的名字 |
| `-federation-state` | `mhgu-hub.federation` | 管理页批准结果（空：不持久化） |
| `-federation-presence` | `true` | 与 peer 同步好友在线状态 |
| `-federation-transitive` | `0` | 传递广告的最大额外跳数（0：仅直连） |
| `-federation-auto` | `false` | 自动加入已配置 peer 介绍的成员 |
| `-federation-auto-max` | `64` | 自动加入的 peer 上限 |
| `-discover-lan` | `false` | 监听/发送局域网候选广播（只出候选，不自动加入） |
| `-key` | 空 | 只服务这个匹配键的房间 |
| `-presence-ttl` | `90s` | 好友在线状态保留时间 |
| `-settings` | 空 | min-proto / max-proto / link-pool / separate-phones，启动时读取、SIGHUP 重载 |

其余客户端参数（`-max-conns`、`-max-hubs`、`-list-max`、`-bandwidth`、`-min-proto` 等）
与原版 `server/README.md` 相同。

## 目录

| 文件 | 内容 |
|---|---|
| `server.go` | 客户端协议、LIST/HOST/JOIN/ATTACH、TCP splice、UDP 中继、PRESENCE（继承原版并扩展） |
| `federation.go` | MHGF v1/v2 握手、peer 列表、远程 alias、传递广告、代理加入、UDP bridge、presence 流、发现 |
| `identity.go` | Ed25519 身份、`ed25519:` 指纹、十六进制工具 |
| `web.go` | `.well-known/mhgu-federation`、`/api/hubs`、最小管理页 |
| `main.go` | 参数、设置文件、启动 |
| `federation_test.go` | 两服/三服联邦、v1/v2、TCP+UDP、跨服直连（含传递）、自动网格、presence 测试 |
| `server_test.go`, `server_v4_test.go` | 原版客户端协议回归测试 |

## 行为要点

- **列表**：本地 hub 与 peer 的 hub 合并；远程 hub 用本服分配的 64 位 alias 表示，
  同一 `(origin, hub id)` 在进程内 alias 稳定。每个 `(peer, room)` 缓存 3 秒。
- **加入**：玩家 JOIN alias → 本服向 peer 发 `FED_JOIN` → peer 按普通玩家流程
  `INCOMING/ATTACH/SPLICED` → 本服给玩家发自己的 `SPLICED`，随后双向 splice。
- **UDP**：两段 pair，前缀 `MHGR + pair + secret` 在每一跳改写。直连 peer 且双方游戏都开
  Direct 时支持跨服打洞（路径上的服务器需互相 `-federate`），直连和传递链路都有效；
  打洞失败时自动回退中继。
- **传递**：`-federation-transitive N` 开启后，列表带 depth/path，加入带逐跳递减预算；
  中间服务器按 origin 找下一跳。传递链路也支持端到端 UDP 打洞。只应对可信 peer 开启。
- **成员发现**：每 30 秒向 peer 要一份成员列表；`-federation-auto` 时自动加入介绍来的服务器，
  只需手工配置一个种子。
- **好友**：每对服务器保持一条认证的双向 presence 流；本地与远端记录按相同的
  “互为好友才显示在线 / 单向列出是请求 / 对方删除则移除”规则合并。扩展流可逐跳转发。
- **候选**：LAN 发现只进入管理页候选表，Approved 后才写入 allow + peer 并持久化。

## 安全

- 认证不加密。公网部署请使用 WireGuard/VPN 或 TLS 终止代理；well-known 抓取只支持 `http://`。
- v2 默认封闭；不要把 `-federation-allow '*'` 用在公网。
- 传递广告没有 origin 签名，中间服务器能看到 hub 元数据与会话代码；`N` 建议保持 1–2。
- 只把 `-identity` 和 `-federation-state` 当作需要备份的联邦状态。

## 示例

- [`examples/peer-probe`](examples/peer-probe)：独立 Go 小程序，演示 well-known、v1/v2 握手、
  LIST 和 FIND，可直接用来验证第三方实现。
- [`examples/two-hubs`](examples/two-hubs)：本机启动两个联邦服务器的脚本与说明。

协议细节（逐字段线格式、transcript、错误码、presence 记录、传递规则）见
[`../docs/FEDERATION.md`](../../../docs/FEDERATION.md)。
