# 契包 Pakt（PAKT-1）

> 不止打包，还是一份约定 / A pack with a pact.

契包 Pakt 是面向 Windows / Linux / Android（仅 64 位）的压缩归档格式：目标是把压缩、认证加密、收件人加密、签名、可验证完整性与自愈条带放进同一个离线容器，后缀 `.pakt`。

**当前状态：M0 完成（本地自检签核）**——PAKT-1 最小规格已冻结，已实现单文件明文/口令归档的密码层、一致性向量与最小 CLI；多文件、多砖清单、zstd/XZ 透传等进入 M1（见 `docs/M1交接清单-v1.md`）。

## M0 已实现

- `pakt-spec`（`no_std` + `#![forbid(unsafe_code)]`）：常量/22 个错误码、规范 varint、CRC32C、Superblock 512 B 双副本选择、KeySlot、BrickHeader/FrameHeader、BrickDirectory、最小清单（META/FILES/EXTENTS）、Merkle、名称策略 M0 子集。
- `pakt-crypto`：Argon2id、HKDF-SHA-256、XChaCha20-Poly1305、KeySlot 口令/密钥文件/明文槽、砖 AEAD、`sb_mac`、Merkle。
- `pakt-cli`：`pack` / `extract` / `inspect` / `verify`（单文件；明文或口令；两阶段落盘；统一错误码退出）。
- `pakt-conformance` + `vectors/v0/`：13 条冻结黄金向量（MANIFEST SHA-256 固定），Rust 生成器/校验器与独立 Python 复现脚本。
- 测试与证据：100 个 Rust 测试、4 入口各 10^6 次确定性 fuzz、V0.10a/10b 逐字节篡改审计、8 MiB 基准（明文 verify 峰值 RSS 22,616 KiB ≤ 24,576 KiB）、cargo-deny / cargo-audit 通过。

## 快速使用

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;" + $env:PATH
cargo build --release --locked -p pakt-cli

# 明文归档
target\release\pakt.exe pack -o hello.pakt --plaintext hello.txt
target\release\pakt.exe inspect hello.pakt --all-fields
target\release\pakt.exe verify hello.pakt --plaintext
target\release\pakt.exe extract hello.pakt -C out --plaintext

# 口令归档（口令也可来自 PAKT_PASSWORD 或 --password-file）
target\release\pakt.exe pack -o secret.pakt -p "your-passphrase" hello.txt
target\release\pakt.exe verify secret.pakt -p "your-passphrase"
```

## 质量门禁

```powershell
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo-deny check
cargo-audit audit
```

## 目录

- `crates/pakt-spec/`：PAKT-1 字节规范层（`no_std`）
- `crates/pakt-crypto/`：密码原语与协议层封装
- `crates/pakt-conformance/`：黄金向量生成/校验（`pakt-vectors`）
- `crates/pakt-cli/`：命令行 `pakt`
- `crates/pakt-fuzz/`：确定性 fuzz 驱动（M0 证据）
- `vectors/v0/`：冻结向量与 `MANIFEST.txt`
- `tools/`：独立 Python 复现、篡改审计、基准、fuzz 种子生成
- `docs/spec-pakt-1.md`：**M0 冻结规范草案（PAKT-1）**
- `docs/M0签核记录-v1.md` / `docs/M1交接清单-v1.md`：M0 签核与 M1 输入
- `docs/工程质量标准-v1.md` / `docs/开发节奏与实施计划-v1.md` / `docs/开发进度.md`：质量门禁、节奏与进度
- `docs/m0-bench.md` / `docs/m0-deps-audit.md` / `docs/fuzz记录-m0.md`：M0 基准、依赖审计、fuzz 记录
- `CHANGELOG.md`：版本变更摘要