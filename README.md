# Pakt（PAKT-1）

> 不止打包，还是一份约定 / A pack with a pact.

Pakt 是一个离线归档格式和命令行工具。它把文件和目录打成 `.pakt` 归档，支持压缩、口令或收件人加密、按成员提取，以及可选的归档签名和损坏修复。

**首个预览版 `v0.0.0-preview.1` 已发布为私有仓库仅源码预发行版；四个 Rust 库 crate（`pakt-spec` / `pakt-crypto` / `pakt-filters` / `pakt-engine`）的 `0.0.0-preview.1` 已发布到 crates.io。** [查看 GitHub Release](https://github.com/ashes68/pakt/releases/tag/v0.0.0-preview.1)；仓库保持私有，不附二进制。预览版不是稳定版；请用可丢弃数据试用，保留独立备份。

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

长耗时操作（`pack`、`extract`、`verify`、`list`、`sign`、`rekey`、`repair`）在终端 stderr 默认显示进度条，脚本/管道下默认关闭以保持 stderr 干净；可用 `--progress` 强制开启（管道下按行输出快照）或 `--no-progress` 强制关闭，进度不会污染 stdout。按 **Ctrl+C** 取消当前操作（Windows 也支持 **Ctrl+Break**）：命令在下一个数据块/条带边界收尾并退出码 **130**（stderr `pakt: cancelled`），不会发布半成品归档；再按一次会立即强制退出（退出码 130，可能留下 `.pakt-tmp-*` 临时文件需手动清理）。

## 作为 Rust 库使用（`pakt-engine`）

`pakt` CLI 与 Opakt 前端共用的归档引擎位于 [`crates/pakt-engine`](crates/pakt-engine)。S1 的读侧 v0 公共面覆盖免密钥 `inspect`、整档 `verify`、`ArchiveReader` 打开/列成员/按成员流式读取；S2 补齐写侧 `pack_paths`（`PackOptions`/`PackSummary`）、目录提取 `extract_archive`（`ExtractOptions`/`ExtractReport`/`ExtractWarning`/`ExtractFailure`）与 `host` 模块（原子写、临时文件、时间/权限映射、CSPRNG）；S3 补齐签名写入 `sign_archive`、原地 FEC 修复 `repair_keyed`/`repair_no_key`（类型化 `RepairOutcome`/`RepairMode`）与换钥 `rekey_archive`/`write_rekey_archive`（`RekeyOptions`/`RekeySummary`/`ShredOldSlots`），并收回 S1 的 7 组内部过渡缝。查缺补漏补齐密钥生成/加载 API：`keygen_identity`/`keygen_signing_key`、`read_identity_key`/`read_signing_key`、`IdentityKeySummary`/`SigningKeySummary`，并在根导出 `Identity`；CLI `keygen`/`sign-keygen` 与密钥文件读取已薄壳化。S4 补齐可选进度/协作式取消（`ProgressObserver`/`CancelToken`/`OperationControl` 与各 `*_with_control` 入口，取消返回 `EngineError::Cancelled`）及公开 push 流写入器（`PackEntry`/`PushArchiveWriter`）。`pakt` CLI 已把受控入口接为 `--progress`/`--no-progress` 进度条与 Ctrl+C/Ctrl+Break 协作取消（`pakt` CLI 取消退出码 130；`pakt-engine-smoke` 取消退出码仍为 2）。错误模型以 `EngineError::{Pakt, Io, Arg, Cancelled}` 区分归档错误、宿主 I/O、参数错误与协作式取消，`Pakt` 仍透传 22 个冻结 `ErrorCode` 的 `PaktError`。库不依赖 `pakt-cli`，仅支持 64 位目标，Rust 最低 `1.92`。`Codec::PaktLzHc`（`0x02`）是实验性变体：CLI 不暴露、`Codec::parse_cli("paktlz-hc")` 返回 `None`、不推荐新归档使用，仅保留 `0x02` 解码与内部实验。

已发布到 crates.io（D-1 方案 A，2026-12-25；按 `pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine` 顺序，版本均为 `0.0.0-preview.1`）：

```toml
[dependencies]
pakt-engine = { version = "=0.0.0-preview.1" }
```

workspace 内联调或原型期仍可使用本地 path 依赖：

```toml
[dependencies]
pakt-engine = { path = "../pakt/crates/pakt-engine" }
```

```rust
use pakt_engine::{inspect_archive_source, verify_archive_source_with_options, ArchiveReader, FileSource, ReadOptions, Secret};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source = FileSource::open(std::path::Path::new("hello.pakt")).expect("open archive");
    let len = source.len();
    let _meta = inspect_archive_source(&source, len).expect("unauthenticated metadata");
    let summary = verify_archive_source_with_options(&source, len, Secret::Plaintext, None, ReadOptions::sequential()).expect("verify whole archive");
    let reader = ArchiveReader::open(source, len, Secret::Plaintext).expect("open reader");
    let idx = reader.find_file("hello.txt").expect("member exists");
    let mut out = Vec::new();
    reader.stream_file_with_options(idx, &mut out, ReadOptions::sequential()).expect("stream member");
    assert_eq!(out, std::fs::read("hello.txt")?);
    let _ = summary.merkle_root;
    Ok(())
}
```

完整 API 契约、安全四态、错误码与"新增功能"维护规则见 **[pakt-engine 开发指南](docs/pakt-engine-开发指南-v1.md)**；只依赖 `pakt-engine` 的独立消费端示例见 [`crates/pakt-engine-smoke`](crates/pakt-engine-smoke)。D-1 外部发布形态已定为 **crates.io 方案 A**：`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine` 四个库 crate 已于 2026-12-25 发布 `0.0.0-preview.1`；独立空目录消费者构建与 docs.rs 四 crate 构建已验证，检查明细与边界见 [`pakt-engine-对外发布准备与证据记录-v1.md`](docs/pakt-engine-对外发布准备与证据记录-v1.md)。

## 文档

- [PAKT-1 格式规范](docs/spec-pakt-1.md) · [M1](docs/Pakt-M1-勘误-v0.1.md) / [M2](docs/Pakt-M2-勘误-v0.2.md) / [M3](docs/Pakt-M3-勘误-v0.3.md) 勘误
- [pakt-engine 开发指南](docs/pakt-engine-开发指南-v1.md) · [pakt-engine API 化参考方案](docs/pakt-engine-API化改造参考方案-v1.md) · [对外发布准备与证据记录](docs/pakt-engine-对外发布准备与证据记录-v1.md)
- [S2 实施与证据记录](docs/pakt-engine-S2实施与证据记录-v1.md) · [S3 实施与证据记录](docs/pakt-engine-S3实施与证据记录-v1.md) · [API 补遗实施与证据记录](docs/pakt-engine-API补遗实施与证据记录-v1.md) · [S4 与 push 实施与证据记录](docs/pakt-engine-S4与公开push写入器实施与证据记录-v1.md)
- [路线图与发布条件](docs/路线图与预览版退出条件-v1.md) · [工程质量标准](docs/工程质量标准-v1.md)
- [变更日志](CHANGELOG.md) · [开发进度与历史记录](docs/开发进度.md)
- [安全政策与私密漏洞报告](SECURITY.md)

## 许可

规范与项目文档采用 [CC BY 4.0](LICENSE-CC-BY-4.0)。参考实现、CLI、测试、工具和生成向量采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE)；归属声明见 [NOTICE](NOTICE)。
