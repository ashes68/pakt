# Pakt（PAKT-1）

> 不止打包，还是一份约定 / A pack with a pact.

Pakt 是一个离线归档格式与命令行工具：把文件和目录打成单个 `.pakt` 归档，在同一个容器里提供压缩、口令或收件人加密、可验证完整性、可选签名与损坏修复，并对外提供可复用的 Rust 归档引擎。

**当前预览版：`v0.0.0-preview.2`。** [GitHub Release](https://github.com/ashes68/pakt/releases/tag/v0.0.0-preview.2)（源码预发行版，不附二进制）；四个 Rust 库 crate（`pakt-spec` / `pakt-crypto` / `pakt-filters` / `pakt-engine`）的 `0.0.0-preview.2` 已发布到 crates.io。仓库已开源：参考实现采用 MIT 或 Apache-2.0 双许可，规范与文档采用 CC BY 4.0。预览版不是稳定版；请只用可丢弃的数据试用，并保留独立备份。

**[查看预览版报告：功能、风险与验证状态](docs/预览版功能与风险报告-v1.md)**

## 能力概览

- **单文件离线归档**：64 B 文件头、自包含清单、按砖（brick）校验与可校验跳读。
- **压缩与过滤器**：默认 PaktLZ FAST，另支持 STORE、Zstd、XZ 与逐帧竞争选择；支持强制预压缩过滤器、字典与固实组。
- **加密与签名**：口令或收件人公钥加密；可选 Ed25519 + ML-DSA-65 双算法归档签名。
- **完整性与修复**：BLAKE3 链与逐砖 AEAD；可选 FEC 冗余与 `pakt repair` 原地修复；`pakt rekey` 支持换密换钥。
- **CLI 体验**：7 个长耗时命令支持进度条与 Ctrl+C / Ctrl+Break 协作式取消（退出码 130），进度只写 stderr，不污染 stdout。
- **Rust 库 API**：`pakt-engine` 提供读侧、写侧、提取、签名、修复、换钥、密钥文件、进度/取消与 push 式流写入器；仅支持 64 位目标，最低 Rust `1.92`。
- **实验与预研边界**：`Codec::PaktLzHc`（`0x02`）是实验性变体（CLI 不暴露、不推荐新归档）；PaktCM 仍是独立预研线，未纳入当前默认能力。

## 快速上手（CLI）

源码构建最低为 Rust `1.92`，仓库默认开发工具链为 `1.100.1`。以下为 Windows PowerShell 示例；Linux/WSL 将 `target\release\pakt.exe` 换成 `./target/release/pakt`：

```powershell
cargo build --release --locked -p pakt-cli
Set-Content -Path hello.txt -Value 'Hello, Pakt' -Encoding UTF8
.\target\release\pakt.exe pack -o hello.pakt --plaintext hello.txt
.\target\release\pakt.exe verify hello.pakt --plaintext
.\target\release\pakt.exe extract hello.pakt -C out --plaintext
```

示例使用不加密的 `--plaintext`。普通 `pack` 默认使用 PaktLZ FAST；需要不压缩时显式传入 `--codec store`。其他命令见 `pakt --help`。

长耗时命令（`pack`、`extract`、`verify`、`list`、`sign`、`rekey`、`repair`）在终端 stderr 默认显示进度条，脚本/管道下默认关闭；可用 `--progress` 强制开启（管道下按行输出快照）或 `--no-progress` 强制关闭。按 **Ctrl+C**（Windows 也支持 **Ctrl+Break**）在下一个数据块/条带边界协作取消并退出码 **130**（stderr `pakt: cancelled`），不会发布半成品归档；再按一次会立即强制退出（退出码 130，可能留下 `.pakt-tmp-*` 临时文件需手动清理）。

## 作为 Rust 库使用（`pakt-engine`）

从 crates.io 引入（版本精确固定为 `0.0.0-preview.2`）：

```toml
[dependencies]
pakt-engine = { version = "=0.0.0-preview.2" }
```

workspace 内联调或原型期仍可使用本地 path 依赖：

```toml
[dependencies]
pakt-engine = { path = "../pakt/crates/pakt-engine" }
```

`pakt-engine` 的公开面覆盖：

- **读侧**：`inspect_archive_source`、`verify_archive_source_with_options`、`ArchiveReader`（列成员与按成员流式读取）。
- **写侧与提取**：`pack_paths`、`PackOptions`、`extract_archive`、`ExtractOptions`，以及 `host` 模块（原子写、临时文件、时间/权限映射、CSPRNG）。
- **签名、修复与换钥**：`sign_archive`、`repair_keyed` / `repair_no_key`、`rekey_archive` / `write_rekey_archive`。
- **密钥文件**：`keygen_identity` / `keygen_signing_key`、`read_identity_key` / `read_signing_key`、`Identity`。
- **进度与取消**：`ProgressObserver`、`CancelToken`、`OperationControl` 与各 `*_with_control` 入口；取消返回 `EngineError::Cancelled`。
- **流式写入**：`PackEntry`、`PushArchiveWriter`。
- **错误模型**：`EngineError::{Pakt, Io, Arg, Cancelled}`；`Pakt` 透传 22 个冻结 `ErrorCode`。

库不依赖 `pakt-cli`。`Codec::PaktLzHc`（`0x02`）为实验性变体：CLI 不暴露、`Codec::parse_cli("paktlz-hc")` 返回 `None`、不推荐新归档使用，仅保留 `0x02` 解码与库内显式实验。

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

四个库 crate 的职责与发布顺序为：

| crate | 职责 |
|---|---|
| [`pakt-spec`](https://crates.io/crates/pakt-spec) | PAKT-1 格式基础类型、常量、错误与布局校验 |
| [`pakt-crypto`](https://crates.io/crates/pakt-crypto) | 密钥槽、AEAD、签名与 FEC MAC |
| [`pakt-filters`](https://crates.io/crates/pakt-filters) | 强制预压缩过滤器 |
| [`pakt-engine`](https://crates.io/crates/pakt-engine) | 归档读/写/提取/签名/修复/换钥引擎 |

完整 API 契约、安全四态、错误码与扩展维护规则见 **[pakt-engine 开发指南](docs/pakt-engine-开发指南-v1.md)**；只依赖 `pakt-engine` 的独立消费端示例见 [`crates/pakt-engine-smoke`](crates/pakt-engine-smoke)。发布记录、校验与边界见 [`pakt-engine-对外发布准备与证据记录-v1.md`](docs/pakt-engine-对外发布准备与证据记录-v1.md)。

## 文档

- [PAKT-1 格式规范](docs/spec-pakt-1.md) · [M1](docs/Pakt-M1-勘误-v0.1.md) / [M2](docs/Pakt-M2-勘误-v0.2.md) / [M3](docs/Pakt-M3-勘误-v0.3.md) 勘误
- [预览版功能与风险报告](docs/预览版功能与风险报告-v1.md) · [路线图与发布条件](docs/路线图与预览版退出条件-v1.md) · [工程质量标准](docs/工程质量标准-v1.md)
- [pakt-engine 开发指南](docs/pakt-engine-开发指南-v1.md) · [pakt-engine API 化参考方案](docs/pakt-engine-API化改造参考方案-v1.md) · [对外发布准备与证据记录](docs/pakt-engine-对外发布准备与证据记录-v1.md)
- [S2 实施与证据记录](docs/pakt-engine-S2实施与证据记录-v1.md) · [S3 实施与证据记录](docs/pakt-engine-S3实施与证据记录-v1.md) · [API 补遗实施与证据记录](docs/pakt-engine-API补遗实施与证据记录-v1.md) · [S4 与 push 实施与证据记录](docs/pakt-engine-S4与公开push写入器实施与证据记录-v1.md)
- [变更日志](CHANGELOG.md) · [开发进度与历史记录](docs/开发进度.md)
- [安全政策与私密漏洞报告](SECURITY.md)

## 许可

规范与项目文档采用 [CC BY 4.0](LICENSE-CC-BY-4.0)。参考实现、CLI、测试、工具和生成向量采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE)；归属声明见 [NOTICE](NOTICE)。