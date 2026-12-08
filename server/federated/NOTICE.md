# License

The **whole** `server/federated/` directory — the Go, Python and Rust
implementations, their tests, examples and documentation — is licensed under the
**GNU General Public License, version 3 only** (`GPL-3.0-only`). The full text is
in [`LICENSE`](LICENSE).

There is deliberately no "or later" clause and no linking exception: if you
modify one of these servers and let others use it, or distribute it, you must
make the corresponding source available under GPL-3.0-only.

## Attribution: the MIT notice

These servers are based on the original hub server in
[`../original/`](../original/), Copyright (c) 2026 Rokk, which was released under
the MIT License. The Python and Rust implementations follow the same base design,
and the federation layer is built on top of it.

The MIT copyright and permission notice is reproduced in
[`LICENSE-MIT`](LICENSE-MIT) and kept with every copy **because the MIT License
requires that notice to accompany the code it covers** — it is attribution, not a
second license for this directory. Every file here is distributed under
GPL-3.0-only; the original code remains available from its authors under MIT.

Copies of this directory obtained before 2026-12-08 were distributed under MIT,
like the rest of MHGU Recomp. Everything outside this directory (runtime,
android, tools, ...) remains MIT; see [`../../LICENSE`](../../LICENSE).

## 中文说明

`server/federated/` 目录下的**全部内容**——Go、Python、Rust 三套实现，连同测试、示例与文档——
都按 GNU 通用公共许可证第 3 版、且**仅限此版本**（GPL-3.0-only）授权，完整文本见
[`LICENSE`](LICENSE)。这里刻意不写 "or later"，也没有链接例外：修改后让他人使用或分发时，
必须以 GPL-3.0-only 提供对应的完整源码。

这些服务端基于 [`../original/`](../original/) 的原版 Go 服务端（版权归 Rokk (c) 2026，原以 MIT
发布），Python 和 Rust 版沿用同一套基础设计，联邦层在其上构建。

[`LICENSE-MIT`](LICENSE-MIT) 中保留 MIT 的版权与许可声明，**只是因为 MIT 许可证要求该声明随其
覆盖的代码一起分发**——它在这里是署名声明，不是本目录的第二许可证。本目录每个文件都按
GPL-3.0-only 分发；原始代码仍可从其作者处按 MIT 获得。

2026-12-08 之前获得的副本与 MHGU Recomp 其余代码一样是 MIT。本目录之外的代码
（runtime、android、tools 等）仍为 MIT，见 [`../../LICENSE`](../../LICENSE)。

## Acknowledgements / 致谢

The MHXX wire protocol used here (lobby protocol 2 with a 16-byte port id, link
protocol 0x5802, the old HUBS answer) was checked against
[SDK1175/MHXXRecomp](https://github.com/SDK1175/MHXXRecomp), an MIT-licensed
fork of MHGU Recomp; the MH Rise one (lobby protocol 1, link protocol 0x5201 /
0x5202, the old HUBS answer) against
[MHRelink/MHRise-Relink](https://github.com/MHRelink/MHRise-Relink) (GPL-3.0);
and the MH3U/MH4U one (link protocols 0x3401/0x3402 and 0x3501/0x3502 per region,
the old HUBS answer) against
[MHRelink/MH3G-Relink](https://github.com/MHRelink/MH3G-Relink) and
[MHRelink/MH4G-Relink](https://github.com/MHRelink/MH4G-Relink) (GPL-3.0).
No source code from these projects is included in this directory; the Go, Python
and Rust implementations here were written from the wire protocol. If any
runtime is merged later, its license notice must be kept with it.

这里用到的 MHXX 线协议（大厅协议 2、16 字节 port id、链接协议 0x5802、旧 HUBS 应答）是
对照 [SDK1175/MHXXRecomp](https://github.com/SDK1175/MHXXRecomp)（MHGU Recomp 的 MIT 分支）
核对的；MH Rise 的线协议（大厅协议 1、链接协议 0x5201 / 0x5202、旧 HUBS 应答）对照
[MHRelink/MHRise-Relink](https://github.com/MHRelink/MHRise-Relink)（GPL-3.0）核对；
MH3U / MH4U 的（按区域 0x3401/0x3402 与 0x3501/0x3502、旧 HUBS 应答）对照
[MHRelink/MH3G-Relink](https://github.com/MHRelink/MH3G-Relink) 与
[MHRelink/MH4G-Relink](https://github.com/MHRelink/MH4G-Relink)（GPL-3.0）核对。
本目录没有包含这些项目的源码，三套实现是照协议独立编写的；如果以后合并任一运行时，
必须保留其许可证声明。
