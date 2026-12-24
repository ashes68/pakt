# Pakt（PAKT-1）

> 不止打包，还是一份约定 / A pack with a pact.

Pakt 是一个离线归档格式和命令行工具。它把文件和目录打成 `.pakt` 归档，支持压缩、口令或收件人加密、按成员提取，以及可选的归档签名和损坏修复。

**首个预览版 `v0.0.0-preview.1` 已发布为私有仓库仅源码预发行版。** [查看 GitHub Release](https://github.com/ashes68/pakt/releases/tag/v0.0.0-preview.1)；仓库保持私有，不附二进制。预览版不是稳定版；请用可丢弃数据试用，保留独立备份。

**[查看预览版报告：功能、风险与验证状态](docs/预览版功能与风险报告-v1.md)**

## 快速上手

从本仓库根目录构建。源码构建最低为 Rust `1.92`，仓库默认开发工具链为 `1.100.1`。以下是 Windows PowerShell 示例；Linux/WSL 将 `target\release\pakt.exe` 换成 `./target/release/pakt`。

```powershell
cargo build --release --locked -p pakt-cli
Set-Content -Path hello.txt -Value 'Hello, Pakt' -Encoding UTF8
.\target\release\pakt.exe pack -o hello.pakt --plaintext hello.txt
.\target\release\pakt.exe verify hello.pakt --plaintext
.\target\release\pakt.exe extract hello.pakt -C out --plaintext
```

示例使用 **不加密** 的 `--plaintext`。普通 `pack` 默认使用 PaktLZ FAST；需要不压缩时显式传入 `--codec store`。其他命令见 `pakt --help`。

## 文档

- [PAKT-1 格式规范](docs/spec-pakt-1.md) · [M1](docs/Pakt-M1-勘误-v0.1.md) / [M2](docs/Pakt-M2-勘误-v0.2.md) / [M3](docs/Pakt-M3-勘误-v0.3.md) 勘误
- [路线图与发布条件](docs/路线图与预览版退出条件-v1.md) · [工程质量标准](docs/工程质量标准-v1.md)
- [变更日志](CHANGELOG.md) · [开发进度与历史记录](docs/开发进度.md)
- [安全政策与私密漏洞报告](SECURITY.md)

## 许可

规范与项目文档采用 [CC BY 4.0](LICENSE-CC-BY-4.0)。参考实现、CLI、测试、工具和生成向量采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE)；归属声明见 [NOTICE](NOTICE)。
