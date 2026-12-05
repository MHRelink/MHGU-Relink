# MHGU hub server（Python + 联邦 v3）

本目录是 MHGU 大厅服务器的 Python 实现，独立于 `server/original/`（原版 Go）与
`server/federated/go/`（Go 联邦），实现同一套客户端协议和 **MHGF v3** 联邦协议。
玩家仍只连接自己的服务器；列表中出现对端 hub，加入时由本服代理，TCP 经两段中继；
UDP 默认走两段中继，路径上的服务器互相 `-federate` 且双方游戏都开 Direct 时支持跨服打洞
（直连和传递链路都有效，失败回退中继）。

- v3 线格式（规范）：[`../../../docs/FEDERATION.md`](../../../docs/FEDERATION.md)
- v3 设计与迁移清单：[`../../../docs/FEDERATION-V3.md`](../../../docs/FEDERATION-V3.md)
- 其他实现：[`../../original/`](../../original)、[`../go/`](../go)、[`../rust/`](../rust)

## v3 要点

| 版本 | 握手 | 传输 | 默认 |
|---|---|---|---|
| v1 | 共享 token + HMAC | 明文 | **拒绝**（`ERR_VERSION`） |
| v2 | Ed25519 | 明文 | 仅 `-federation-min-version 2` |
| v3 | Ed25519 | 控制面 TLS 1.3 | **默认** |

- **控制面**：独立 TLS 1.3 端口 `-control-addr`（默认 `:39514`）。证书由 Ed25519 身份
  即时生成（CN = `ed25519:<id>`，自签，临时文件 `0600`）。客户端 `CERT_NONE`，
  身份仍由 HELLO3/CHALLENGE3/AUTH3 签名证明。LIST / FIND / PRESENCE / PUNCH / PEERS3
  都走这里。
- **数据面**：JOIN / JOIN_EXT 仍在游戏端口（`-addr`，TCP+UDP）上用**明文 v3**握手，
  中继和打洞逻辑不变。
- **签名广告**：`HUBS3` / `HUBS_EXT3` 的每条 hub 广告由 origin 用 Ed25519 签名，
  接收方校验 `id == fingerprint(pk)`、签名和 `issued_at` ±5 分钟；传递时只改 `hops`，
  签名原样转发。
- **PEERS3**：带签名的 peer 介绍列表（id、公钥、游戏地址、控制地址、名字、时间），
  用于发现；`-federation-auto` 自动加入并写入 allow 列表（最多 `-federation-auto-max`）。
- `.well-known/mhgu-federation` 增加 `control_endpoint`、`min_version` 与
  `versions: [3, 2]`；`/api/hubs` 与 `/admin` 标注每个 peer 的版本、控制地址和降级状态。

## 依赖

- Python 3.10+
- [`cryptography`](https://pypi.org/project/cryptography/)（Ed25519 与自签证书）

```sh
cd server/federated/python
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

## 运行

```sh
# v3（默认）：控制面 :39514，游戏 :39510，Web :39511
python3 -m mhgu_hub -addr :39510 -control-addr :39514 -web :39511 \
  -identity mhgu-hub.identity \
  -federation-allow 'ed25519:ABCDEFGH12345678' \
  -advertise hub-a.example:39510

# 混合升级：允许 v2 对端（管理页/API 会标 degraded）
python3 -m mhgu_hub -federation-min-version 2 ...

# 只跑 v2：关闭 v3 控制面，同时允许 v2
python3 -m mhgu_hub -control-addr '' -federation-min-version 2 ...
```

首次启动生成 `mhgu-hub.identity`（32 字节 Ed25519 seed，Unix `0600`），启动日志打印
`ed25519:` 身份和控制面地址。备份并保密该文件；服务器 id 由它派生。

只给对端 `host:39510`、没有 well-known 时，按同主机 `host:39514` 尝试控制端口；
`-federate` 的第四段可显式给出控制地址。

也可以安装为命令：

```sh
pip install .
mhgu-hub-py -addr :39510 -control-addr :39514 -web :39511
```

## 常用参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-addr` | `:39510` | 游戏 TCP + UDP 监听地址 |
| `-control-addr` | `:39514` | MHGF v3 TLS 控制端口（空：v3 关闭，只能 v2） |
| `-federation-min-version` | `3` | `3` 只接受 v3；`2` 允许 v2 降级 |
| `-web` | `:39511` | Web / well-known 端口（空：关闭） |
| `-web-token` | 随机 | `/admin` 所需 token，启动日志打印 |
| `-identity` | `mhgu-hub.identity` | Ed25519 seed（空：临时身份） |
| `-advertise` | `-addr` | 写进 well-known 的对外地址；控制地址按同主机 + 控制端口推导 |
| `-federate` | 无 | `ADDR[,ID_OR_TOKEN[,NAME[,CONTROL]]]`，可重复；`http://` 开头时抓 well-known |
| `-federation-allow` | 无 | 接受的 `ed25519:` 身份，可重复；`*` = 任意有效身份 |
| `-federation-token` | 空 | 已废弃：MHGF v1 一律拒绝 |
| `-federation-name` | 空 | 对端日志/管理页显示的名字 |
| `-federation-state` | `mhgu-hub.federation` | 批准的 peer / allow（空：不持久化） |
| `-federation-presence` | `true` | 与 peer 同步好友在线状态 |
| `-federation-transitive` | `0` | 传递广告的最大额外跳数（0：仅直连） |
| `-federation-auto` | `false` | 自动加入签名 PEERS3 介绍 / 入站 HELLO3 的成员 |
| `-federation-auto-max` | `64` | 自动加入的 peer 上限 |
| `-discover-lan` | `false` | 局域网候选广播（只出候选，不自动加入） |
| `-key` | 空 | 只服务该匹配键的房间 |
| `-presence-ttl` | `90` | 好友在线状态保留秒数 |
| `-settings` | 空 | 四个热更新设置的文件，SIGHUP 重载 |

其余参数（`-max-conns`、`-max-hubs`、`-list-max`、`-bandwidth`、`-min-proto` 等）与原版
[`server/README.md`](../../original/README.md) 一致。

也接受 `-separate-phones=false`、`-federation-presence=false`、`-control-addr=` 这样的等号写法。

## 实现范围

- 原版客户端协议：LIST / HOST / JOIN / ATTACH、UPDATE / PING
- HUBS4、会话代码、FIND、PRESENCE（好友请求/移除）
- TCP splice、UDP `MHGR` 中继、`MHGQ/MHGP` 打洞协商
- **MHGF v3**：TLS 1.3 控制面、HELLO3/CHALLENGE3/AUTH3（"MHGU federation auth v3"）、
  HUBS3/HUBS_EXT3 origin 签名、PEERS3 + PEERS3_SIG、±5 分钟窗口
- v2（Ed25519 明文）兼容路径，仅在 `-federation-min-version 2` 时启用；v1 已移除
- 跨服 LIST / FIND / JOIN、两段 TCP/UDP 桥、跨服 UDP 打洞（`PUNCH_ASK`/`PUNCH_ADDR`
  与传递版 `_EXT`，中继回退）
- 好友在线状态双向同步、逐跳转发、tombstone
- `-federation-transitive N` 传递广告/加入，签名广告只增加 `hops`
- `-federation-auto` 基于签名 PEERS3 的自动组网，入站 HELLO3 自动学习种子成员
- `.well-known/mhgu-federation`、`/api/hubs`、管理页版本标记、LAN 候选
- SIGHUP 热更新 `min-proto` / `max-proto` / `link-pool` / `separate-phones`

实现使用单个 asyncio 事件循环；状态修改都在不 `await` 的代码段内完成。

## 测试

```sh
python3 -m unittest discover -s tests -t . -v
```

覆盖：帧/房间/代码/好友 ID、客户端 HOST/LIST/JOIN/会话代码、TCP+UDP 中继、
TLS 1.3 控制面 LIST、HELLO3 握手与版本门禁（v1/v2 拒绝、min=2 的 v2 降级）、
签名 HubAd 的校验/篡改/时间窗、签名 PEERS3 校验/篡改/持久化、
v3 联邦 LIST/JOIN/FIND、三服传递加入与直连、跨服 UDP 打洞、自动组网、好友状态同步。

## Web

- `GET /.well-known/mhgu-federation`（含 `control_endpoint`、`versions`、`min_version`）
- `GET /api/hubs`（含 `federation` 与每个 peer 的 `version`/`degraded`/`control`）
- `GET /admin?token=...`
- `POST /admin/approve?token=...`（表单字段 `id`）
- `GET /admin/log?token=...`

## 安全

- TLS 只保护控制面；游戏链路仍需 WireGuard/VPN 或额外隧道。
- 自签证书不做 PKI：TLS 只负责保密，身份由 Ed25519 握手指责。
- 签名广告防止中间服务器伪造/篡改 list/find/peer 元数据；不防拒绝服务或延迟。
- 自动组网是信任委托：只在可信网络开启，并保持 `-federation-auto-max` 合理。
- `issued_at` 窗口与 3 秒列表缓存限制重放。
- 不要在公网使用 `-federation-allow '*'`。
- 只把 `-identity` 和 `-federation-state` 当作需要备份的联邦状态。

## 示例与容器

```sh
# 本机启动两个 v3 联邦服务器，Ctrl-C 停止
./examples/two-hubs/run.sh

# 容器
docker build -t mhgu-hub-py .
docker run -d --restart unless-stopped \
  -p 39510:39510/tcp -p 39510:39510/udp -p 39511:39511/tcp -p 39514:39514/tcp \
  -v mhgu-hub-py-data:/data mhgu-hub-py
```

容器内身份与批准文件保存在 `/data`（`identity`、`federation`），控制面默认 `:39514`。
