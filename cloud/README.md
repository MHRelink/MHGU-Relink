# MHGU CLOUD · Relink

本目录的 CLOUD 集成和存档转换代码按 MIT 许可提供，见 [LICENSE](LICENSE)。第三方依赖保留各自的许可，见 [Android](licenses/Android-dependencies.txt) 和 [Windows](licenses/PC-dependencies.txt)。宿主 Relink 沿用仓库根目录的 LICENSE 及 THIRD_PARTY_NOTICES。

## 来源

适配目标为 MHRelink/MHGU-XX-Relink，基线提交 `8fe0e4650367b66366e78a13f90eaf58c9990309`。

转换和网络模块来自 MEKCCK 及 MHGU-Relink contributors 的 `MHGU-Relink-main.zip`。归档注释为 `f2420f096cc65d1582aa464a1858793945d2b9f1`，SHA-256 为 `3c2f632c1f82cb8c16808d769ebef6588aebc3bd18763de14260d3d0a006f4ad`。

- 安卓采用原包的 `android/app/src/main/java/io/github/mhsave/` 和六个网络依赖 JAR。SaveConverter、SaveArchive 和 ZipExporter 沿用原文件。WebDavClient 在校验来源后按解码后的路径段匹配目录，兼容中文路径的大小写百分号编码，区分目录不存在和空目录。界面及存档写入由宿主包内的 CloudActivity 和 CloudFiles 负责。
- Windows 使用原包的 `crates/mhgu-cloud`，独立构建 Cargo 包。转换器 convert.rs 保持原样。新增 local.rs 实现本地备份和安全写入。dav.rs 增加下载后布局检查，lib.rs 和 runtime/cloud.h 接入本地操作。runtime/cloud_panel.cpp 在游戏设置界面中调用 DLL。
- 两端均使用现有游戏存档作为目标格式模板。转换库可双向转换。游戏里的下载操作将 MHXX 转为 MHGU，上传写入 MHGU 目录。

## 使用

安卓同时按 ＋ 和 －，Windows 按 F1。在显示设置中打开 MHGU CLOUD → 连接设置。

1. 登录坚果云网页版，进入账户信息 → 安全选项 → 第三方应用管理。
2. 添加应用 MHGU CLOUD，生成应用密码。填写登录邮箱和应用密码，选择保存并测试连接。旧版凭据不会自动迁移。输入框显示明文，请勿在直播或截图时展示。
3. 请先在本机建立 MHGU 存档。Windows 首次使用前，请在坚果云根目录创建 MH存档 文件夹，并在里面创建 MHGU 和 MHXX 两个子目录。安卓首次上传会自动创建 MHGU 目录。从对应目录选择 ZIP，存档文件为 system，支持根目录或 0100770008DD8000 子目录。下载后可在本地存档中管理。
4. 请先回到游戏标题界面再备份、上传或覆盖，期间不要进入游戏或保存进度。覆盖会一起替换三个角色槽，默认开启覆盖前备份。操作完成后重新读取存档，不会强制退出。
5. 安卓本地归档放在所选文件夹的 MHGUCloud/archives，Windows 放在 save_0 的上级目录下的 MHGUCloud/archives。旧版备份可手动复制到新归档目录。

## 构建与验证

保留上游的常规构建环境。Windows 额外需要 Rust stable 与 Cargo。在工程根目录执行 `cargo test --locked --manifest-path cloud/pc/Cargo.toml` 运行离线单元测试。正常构建 Windows 程序会将 `mhgu_cloud.dll` 放在可执行文件旁，发布时需一并提供 DLL 及 licenses 目录。安卓按上游 android/apk.mk 构建，依赖位于 android/libs。

交叉验证可使用自行准备的临时目录，目录内放解压后的 xx、gu 文件以及对应的 xx.zip、gu.zip。不要使用真实游戏存档目录作为测试目录。先运行 `cargo run --locked --manifest-path cloud/pc/Cargo.toml --example check -- <临时目录>`。用 javac 以 UTF-8 编译 android/java/io/github/mhsave 下的 SaveConverter、SaveArchive、ZipExporter，以及宿主包的 CloudFiles 和 cloud/tests/Check.java。运行 `java -cp <类目录> io.github.morerokk.mhgurecomp.Check <临时目录>`。测试会写入对照输出和临时存档副本，不需要连接坚果云。

请勿向仓库提交个人存档、登录凭据、游戏文件或签名密钥。

## 安卓列表兼容性测试

从仓库根目录运行以下命令。Windows 使用分号分隔运行时类路径，其他系统请换成冒号。测试使用模拟的 WebDAV 目录响应，不需要联网。

```sh
javac -encoding UTF-8 -cp "android/libs/*" -d build/dav-check android/java/io/github/mhsave/WebDavClient.java cloud/tests/DavListTest.java
java -cp "build/dav-check;android/libs/*" DavListTest
```
