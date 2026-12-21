# 契包 Pakt（PAKT-1）

契包 Pakt 是一个面向 Windows / Linux / Android（仅 64 位）的压缩归档格式：把压缩、认证加密、收件人加密、签名、可验证完整性与自愈条带放进同一个离线容器。

当前处于 **M0（规格骨架 + 密码层）** 的第一小步，尚未有完整归档实现。

## 目录

- `docs/开发节奏与实施计划-v1.md`：小步开发节奏与 M0-S0 ~ M0-S9 拆分
- `docs/工程质量标准-v1.md`：已核定的分级质量门禁与工程规范
- `docs/开发进度.md`：当前完成项与唯一下一步
- `crates/pakt-spec/`：`no_std` 字节规范原语（错误码、常量、varint；CRC32C 等在后续小步加入）

## 构建与测试

PowerShell（新终端先补 PATH）：

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;" + $env:PATH
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```