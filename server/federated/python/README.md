# MHGU hub server（Python + 联邦）

本目录是 MHGU 大厅服务器的 Python 实现，独立于 `server/original/`（原版 Go）与 `server/federated/go/`（Go 联邦），
实现同一套客户端协议和 **MHGF v1/v2** 联邦协议。玩家仍只连接自己的服务器；列表中出现对端 hub，
加入时由本服代理，TCP 经两段中继；UDP 默认走两段中继，路径上的服务器互相 `-federate`
且双方游戏都开 Direct 时支持跨服打洞（直连和传递链路都有效，失败回退中继）。

- 协议规范：[`../docs/FEDERATION.md`](../../../docs/FEDERATION.md)
- 其他实现：[`../../original/`](../../original)、[`../go/`](../go)、[`../rust/`](../rust)

## 依赖

- Python 3.10+
- [`cryptography`](https://pypi.org/project/cryptography/)（仅用于 Ed25519；其余全部标准库）

```sh
cd server/federated/python
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

## 运行

```sh
# 基础大厅（不启用联邦）
python3 -m mhgu_hub -addr :39510

# v1：A、B 共享 token
python3 -m mhgu_hub -addr :39510 -web :39511 \
  -identity mhgu-hub.identity -federation-token secret \
  -federate 'hub-b.example:39510,secret,B'

# v2：Ed25519；B 的 -federation-allow 必须列出 A 的 id
python3 -m mhgu_hub -addr :39510 -web :39511 \
  -identity mhgu-hub.identity \
  -federation-allow 'ed25519:ABCDEFGH12345678' \
  -advertise hub-a.example:39510
```

首次启动生成 `mhgu-hub.identity`（32 字节 Ed25519 seed，Unix `0600`），启动日志打印
`ed25519:` 身份。备份并保密该文件；服务器 id 由它派生。

也可以安装为命令：

```sh
pip install .
mhgu-hub-py -addr :39510 -web :39511
```

## 常用参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-addr` | `:39510` | 游戏 TCP + UDP 监听地址 |
| `-web` | `:39511` | Web / well-known 端口（空：关闭） |
| `-web-token` | 随机 | `/admin` 所需 token，启动日志打印 |
| `-identity` | `mhgu-hub.identity` | Ed25519 seed（空：临时身份） |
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
| `-discover-lan` | `false` | 局域网候选广播（只出候选，不自动加入） |
| `-key` | 空 | 只服务该匹配键的房间 |
| `-presence-ttl` | `90` | 好友在线状态保留秒数 |
| `-settings` | 空 | 四个热更新设置的文件，SIGHUP 重载 |

其余参数（`-max-conns`、`-max-hubs`、`-list-max`、`-bandwidth`、`-min-proto` 等）与原版
[`server/README.md`](../../original/README.md) 一致。

也接受 `-separate-phones=false`、`-federation-presence=false` 这样的等号写法。

## 实现范围

- 原版客户端协议：LIST / HOST / JOIN / ATTACH、UPDATE / PING
- HUBS4、会话代码、FIND、PRESENCE（好友请求/移除）
- TCP splice、UDP `MHGR` 中继、`MHGQ/MHGP` 打洞协商
- MHGF v1（HMAC）和 v2（Ed25519）握手
- 跨服 LIST / FIND / JOIN、两段 TCP/UDP 桥
- 跨服 UDP 打洞（`PUNCH_ASK`/`PUNCH_ADDR` 与传递版 `_EXT`，中继回退）
- 好友在线状态双向同步、逐跳转发、tombstone
- `-federation-transitive N` 传递广告/加入
- `.well-known/mhgu-federation`、`/api/hubs`、最小管理页、LAN 候选
- SIGHUP 热更新 `min-proto` / `max-proto` / `link-pool` / `separate-phones`

实现使用单个 asyncio 事件循环；状态修改都在不 `await` 的代码段内完成。

## 测试

```sh
python3 -m unittest discover -s tests -t . -v
```

覆盖：帧/房间/代码/好友 ID、客户端 HOST/LIST/JOIN/会话代码、TCP+UDP 中继、
v1/v2 联邦列表与加入、三服传递加入与直连、跨服 UDP 打洞、自动网格发现、好友状态同步。

跨实现互操作已实测：

- Python ↔ Go：v1 双向 LIST/JOIN/TCP/UDP
- Python ↔ Rust：v2 双向 LIST/JOIN/TCP/UDP
- Python ↔ Python：v1/v2、presence

## Web

- `GET /.well-known/mhgu-federation`
- `GET /api/hubs`
- `GET /admin?token=...`
- `POST /admin/approve?token=...`（表单字段 `id`）
- `GET /admin/log?token=...`

## 安全

- 认证不加密。公网部署请使用 WireGuard/VPN 或 TLS 终止代理；well-known 只抓取 `http://`。
- 不要在公网使用 `-federation-allow '*'`。
- 传递广告无 origin 签名；`N` 建议保持 1–2。
- 只把 `-identity` 和 `-federation-state` 当作需要备份的联邦状态。

## 示例与容器

```sh
# 本机启动两个联邦服务器（v1 token），Ctrl-C 停止
./examples/two-hubs/run.sh

# 容器
docker build -t mhgu-hub-py .
docker run -d --restart unless-stopped \
  -p 39510:39510/tcp -p 39510:39510/udp -p 39511:39511/tcp \
  -v mhgu-hub-py-data:/data mhgu-hub-py
```

容器内身份与批准文件保存在 `/data`（`identity`、`federation`）。
