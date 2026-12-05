# 两个本机 Python hub 的联邦示例

`./run.sh` 会启动两台 Python 联邦服务器：

- A：游戏 `127.0.0.1:39510`，Web `127.0.0.1:39511`
- B：游戏 `127.0.0.1:39520`，Web `127.0.0.1:39521`

两端使用 v1 共享 token `demo-token`，并互相 `-federate`。Ctrl-C 同时停止。

```sh
../../  # 先安装依赖：pip install -r requirements.txt
./run.sh
```

验证：

```sh
curl -s http://127.0.0.1:39511/.well-known/mhgu-federation
curl -s http://127.0.0.1:39511/api/hubs
```
