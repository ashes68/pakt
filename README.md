# Pakt（PAKT-1）

> 不止打包，还是一份约定 / A pack with a pact.

Pakt 是面向 Windows / Linux / Android（仅 64 位）的压缩归档格式：目标是把压缩、认证加密、收件人加密、签名、可验证完整性与自愈条带放进同一个离线容器，后缀 `.pakt`。

**当前状态：M0 完成；M1-S0 完成（范围冻结 + 双平台 CI）；M1-S1 完成（多砖清单、位置读、世代链只读、`vectors/v1` 起步；推送 `9d65211` 后用户确认 GitHub Actions 全绿）；M1-S2 本地门禁完成（多帧砖、多文件 FILES/EXTENTS、0 字节/空目录边界、`pack/extract/list/verify` 多文件闭环，待推送 CI 闭合）**——PAKT-1 最小规格已冻结；M1 继续推进完整路径安全与 zstd/XZ 透传（见 `docs/M1范围冻结-v1.md`、`docs/Pakt-M1-勘误-v0.1.md`）。

## M0 已实现

- `pakt-spec`（`no_std` + `#![forbid(unsafe_code)]`）：常量/22 个错误码、规范 varint、CRC32C、Superblock 512 B 双副本选择、KeySlot、BrickHeader/FrameHeader、BrickDirectory、最小清单（META/FILES/EXTENTS）、Merkle、名称策略 M0 子集。
- `pakt-crypto`：Argon2id、HKDF-SHA-256、XChaCha20-Poly1305、KeySlot 口令/密钥文件/明文槽、砖 AEAD、`sb_mac`、Merkle。
- `pakt-cli`：`pack` / `extract` / `inspect` / `verify`（M0 基线为单文件；明文或口令；两阶段落盘；统一错误码退出）。
- `pakt-conformance` + `vectors/v0/`：13 条冻结黄金向量（MANIFEST SHA-256 固定），Rust 生成器/校验器与独立 Python 复现脚本。
- 测试与证据：100 个 Rust 测试（M0 基线）；4 入口各 10^6 次确定性 fuzz、V0.10a/10b 逐字节篡改审计、8 MiB 基准（明文 verify 峰值 RSS 22,616 KiB ≤ 24,576 KiB）、cargo-deny / cargo-audit 通过。

## M1 进展

- **M1-S1（完成，CI 全绿）**：`decode_manifest` 通用清单节解析（严格升序 + 未知节跳过）；`BrickSource` 位置读（`MemorySource`/`FileSource`）；目录静态校验、三步 O(1) 读砖、世代链只读校验、多砖清单拼接；`verify_and_open_source` 按超块 `manifest_brick` 定位并校验多砖清单，兼容 M0/v0 冻结字节；`vectors/v1/` V1.00 向量（281 B 清单跨两砖、3 砖、13,519 B 归档）。
- **M1-S2（本地门禁完成，待推送）**：`parse_brick_frames` 支持 STORE 多帧砖与零填充边界；`verify_and_open` 校验多文件 FILES/EXTENTS（跨帧、重叠、长度、目录 extent 负向表全拒）；确定性 `build_m1_archive` 支持多文件、共享砖、跨帧/跨砖、空文件/空目录；CLI `pack` 支持多输入与目录递归、`list` 新增、`extract` 落盘目录/空目录、`verify` 逐条输出；修正 EXTENTS 规范排序键为 `(entry_index, brick_index, raw_offset)`（见勘误 E03）。
- 当前 workspace 共 **126 个 Rust 测试**通过（fmt/clippy/vectors v0+v1/release CLI/cargo-deny/cargo-audit/actionlint 本地通过）；完整 NFC/折叠/保留名、`--loose-names`、zstd/XZ 透传与按需随机提取端到端验收留 M1-S3 以后。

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

本地与 CI（`.github/workflows/ci.yml`：ubuntu-latest + windows-latest + supply-chain）同口径：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v0
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v1
cargo build --release --locked -p pakt-cli
# 独立 Python 复现（干净 venv）
py -m venv .venv-verify; .venv-verify\Scripts\python.exe -m pip install -r tools\requirements.txt
.venv-verify\Scripts\python.exe tools\verify_vectors.py
# 供应链
cargo-deny check
cargo-audit audit --deny warnings
```

- 工具固定：Rust `1.100.1`（`rust-toolchain.toml` 固定，含 rustfmt + clippy；Windows 本地默认 `x86_64-pc-windows-msvc`）、Python `3.13`、cargo-deny `0.22.3`、cargo-audit `0.23.0`；GitHub Actions 固定到具体版本标签。
- CI 额外跑 release CLI 冒烟（pack → inspect → verify → extract → cmp）。

## 目录

- `crates/pakt-spec/`：PAKT-1 字节规范层（`no_std`）
- `crates/pakt-crypto/`：密码原语与协议层封装
- `crates/pakt-conformance/`：黄金向量生成/校验（`pakt-vectors`）
- `crates/pakt-cli/`：命令行 `pakt`
- `crates/pakt-fuzz/`：确定性 fuzz 驱动（M0 证据）
- `vectors/v0/`：冻结向量与 `MANIFEST.txt`
- `vectors/v1/`：M1 起步向量（V1.00 多砖清单归档）与 `MANIFEST.txt`
- `tools/`：独立 Python 复现、篡改审计、基准、fuzz 种子生成
- `docs/spec-pakt-1.md`：**M0 冻结规范草案（PAKT-1）**
- `docs/M0签核记录-v1.md` / `docs/M1交接清单-v1.md`：M0 签核与 M1 输入
- `docs/M1范围冻结-v1.md` / `docs/Pakt-M1-勘误-v0.1.md` / `docs/backlog.md`：M1 范围与验收表、M1 字节级口径、暂缓项
- `.github/workflows/ci.yml`：双平台 CI 与供应链门禁
- `docs/工程质量标准-v1.md` / `docs/开发节奏与实施计划-v1.md` / `docs/开发进度.md`：质量门禁、节奏与进度
- `docs/m0-bench.md` / `docs/m0-deps-audit.md` / `docs/fuzz记录-m0.md`：M0 基准、依赖审计、fuzz 记录
- `CHANGELOG.md`：版本变更摘要