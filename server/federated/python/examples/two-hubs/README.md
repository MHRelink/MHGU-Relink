# 两个本机 Python hub 的 v3 联邦示例

`./run.sh` 会启动两台 Python 联邦服务器：

- A：游戏 `127.0.0.1:39510`，TLS 控制 `127.0.0.1:39514`，Web `127.0.0.1:39511`
- B：游戏 `127.0.0.1:39520`，TLS 控制 `127.0.0.1:39524`，Web `127.0.0.1:39521`

两端默认只接受 MHGF v3，控制面为 TLS 1.3，hub 广告和 PEERS3 都带 Ed25519 签名。
示例用 `-federation-allow '*'` 简化首次启动；生产环境请改成对端的 `ed25519:` id。
Ctrl-C 同时停止。

```sh
../../  # 先安装依赖：pip install -r requirements.txt
./run.sh
```

验证：

```sh
curl -s http://127.0.0.1:39511/.well-known/mhgu-federation
curl -s http://127.0.0.1:39511/api/hubs
```
