# Latchbook Android

这是与仓库根目录隔离的 Android 版本。所有 Android 入口、手机界面适配、资源
和存储路径改动都放在本目录中。

Android 版固定为竖屏。解锁和创建密码本时，输入法会切换到 Android 密码字段
类型，并请求输入法不要保存个性化学习数据；进入正文编辑器后再恢复普通多行输入。

## 密码本位置

- Android：密码本保存在应用私有数据目录下的
  `.latchbook/book.pmb`，不使用公共家目录，也不读取旧桌面版文件。
  Android 的 APK 安装目录本身是只读的，无法在其旁边直接写入文件，因此这里使用
  随应用安装归属、卸载时由系统清理的私有数据目录。
- 非 Android 构建：密码本保存在可执行文件所在目录下的
  `.latchbook/book.pmb`。

## Android 本机构建

在已经安装 Rust、Android 构建工具和 `cargo-apk` 的 Termux 中执行：

```bash
cd /path/to/Android
./scripts/build-apk.sh
```

当前 manifest 只构建 `aarch64-linux-android`，适合 ARM64 真机。生成的 APK 位于
`target/debug/apk/`。

测试包同样设置 `debuggable=false`。脚本不会使用 Android 公共调试密钥，而是在
被版本控制忽略的 `signing/dev.keystore` 生成一把仅属于本机的测试签名密钥。
如果手机上仍安装着早期使用 Android 公共调试密钥签名的测试包，需要先卸载一次。

`scripts/termux-env.sh` 只建立兼容的 SDK/NDK 路径映射，复用 Termux 已安装的
`clang`、`ndk-sysroot`、`aapt`、`zipalign`、`apksigner` 和 `android.jar`，不需要
再下载 Google 的完整 Android Studio、SDK 或 NDK。

较新的 Termux `aapt` 包不再附带 `android.jar`。脚本会依次检查
`$PREFIX/share/aapt/android.jar`、`$PREFIX/share/java/android.jar`，或者从设备
自带的 `/system/framework/framework-res.apk` 生成一个最小平台 JAR，仍不需要下载
完整 Android SDK。

正式发布构建需要自行提供签名密钥，避免把发布密钥写入项目：

```bash
export \
CARGO_APK_RELEASE_KEYSTORE=/path/to/release.keystore \
CARGO_APK_RELEASE_KEYSTORE_PASSWORD='your-keystore-password'

./scripts/build-apk.sh --release
```

发布包位于 `target/release/apk/`。

## 桌面检查

本目录的副本也可以在 Linux 桌面运行测试：

```bash
cargo test --locked
cargo run --release
```

## 中文字体

Android 构建内置 `assets/fonts/DroidSansFallbackFull.ttf`，避免设备缺少中文系统
字体时显示方框。该字体按 Apache License 2.0 分发，许可文件位于同目录。
