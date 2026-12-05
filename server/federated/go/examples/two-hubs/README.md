# 两个本机 hub 的联邦示例

这个例子在本机启动 A、B 两台 Go 联邦服务器，用 v1 共享 token 互相加入联邦，
然后打印各自的游戏端口、Web 端口和 well-known 地址。

```sh
./run.sh
```

脚本会：

1. 在 `server/federated/go/` 构建 `mhgu-hub-go`；
2. 在临时目录生成两份 Ed25519 身份；
3. 启动：
   - A：游戏 `127.0.0.1:39510`，Web `127.0.0.1:39511`
   - B：游戏 `127.0.0.1:39520`，Web `127.0.0.1:39521`
   两端共享 `-federation-token demo-token`，并互相 `-federate`；
4. 按 Ctrl-C 同时停止两台服务器。

验证联邦是否生效：

```sh
curl -s http://127.0.0.1:39511/.well-known/mhgu-federation
curl -s http://127.0.0.1:39511/api/hubs
go run ../peer-probe -peer http://127.0.0.1:39511 -list
```

用 v2 Ed25519 时，把各自的 id 写进对方的 `-federation-allow`，并把 `-federate` 的第二项
从 token 换成 `ed25519:<id>`。协议细节见 [`../../../docs/FEDERATION.md`](../../../../../docs/FEDERATION.md)。

## Docker Compose

```sh
docker compose up --build
```

同样得到 A/B 两台联邦服务器。身份文件保存在命名卷里；`hub-a` / `hub-b` 两个服务名在
Compose 网络内可直接解析。
