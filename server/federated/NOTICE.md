# Licensing of the federated hub servers

The federated hub server implementations in this directory (`go/`, `python/`,
`rust/`) are licensed under the **GNU General Public License, version 3 only**
(`GPL-3.0-only`). The full text is in [`LICENSE`](LICENSE).

There is deliberately no "or later" clause and no linking exception: if you
modify one of these servers and let others use it, or distribute it, you must
make the corresponding source available under GPL-3.0-only.

## History: MIT → GPL

Until 2026-12-08 this directory was distributed under the MIT License, like the
rest of MHGU Recomp. The MIT License still applies to:

- copies of this directory obtained before 2026-12-08;
- the original hub server in [`../original/`](../original/), which stays MIT;
- the portions of `go/`, `python/` and `rust/` that come from, or are modelled
  on, the original server, Copyright (c) 2026 Rokk.

The MIT permission notice is reproduced in [`LICENSE-MIT`](LICENSE-MIT) and must
be kept in all copies, as the MIT License requires. Everything outside this
directory (runtime, android, tools, ...) remains MIT; see
[`../../LICENSE`](../../LICENSE).

## 中文说明

本目录下的联邦服务端（Go / Python / Rust）自 2026-12-08 起改为 GNU 通用公共许可证第 3 版，
且**仅限此版本**（GPL-3.0-only），完整文本见 [`LICENSE`](LICENSE)。

这里刻意不写 "or later"，也不提供链接例外：修改后让他人使用或分发时，必须以 GPL-3.0-only
提供对应的完整源码。

此前本目录与 MHGU Recomp 其余代码一样以 MIT 许可证发布。MIT 仍然适用于：

- 2026-12-08 之前获得的副本；
- [`../original/`](../original/) 下的原始服务端（继续为 MIT）；
- `go/`、`python/`、`rust/` 中源自或参照原始服务端、版权归 Rokk (c) 2026 的部分。
  （三套联邦实现都参照了原版 Go 服务端的协议与结构，因此三者都要保留该声明。）

MIT 许可声明全文保留在 [`LICENSE-MIT`](LICENSE-MIT)，按 MIT 的要求，分发时必须一并保留。
本目录之外的代码（runtime、android、tools 等）仍为 MIT，见 [`../../LICENSE`](../../LICENSE)。
