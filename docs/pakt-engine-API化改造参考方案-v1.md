# Pakt API 化（pakt-engine 库化）改造参考方案 v1

> 性质：**已采纳并完成 S1、S2、S3、API 化补遗与 S4（S1 = 读侧 `pakt-engine` 库 + v0 承诺面 + 独立消费端 `pakt-engine-smoke`；S2 = 写侧 `pack_paths`、目录提取 `extract_archive`、`pakt-engine::host` 与统一 `EngineError`；S3 = `sign_archive`、`repair_keyed`/`repair_no_key` 类型化结果、`rekey_archive` 与收回 7 组过渡缝；API 化补遗 = 密钥生成与密钥文件加载 API；S4 = 进度/协作式取消与公开 push 式流写入器）**
> 日期：2026-12-25
> 基线：workspace `0.0.0-preview.2`（2026-12-25；S1–S4 实施历史基线 `6a2d0de` 为 preview 线早期提交）；M3 已签核，首个源码预发行版已发布；2026-12-25 仓库已开源公开
> 依据：`docs/开发节奏与实施计划-v2.md` §6、`docs/backlog.md`、`docs/路线图与预览版退出条件-v1.md`、`docs/工程质量标准-v1.md`、`../Opakt/docs/Opakt技术方案与实施路线-v1.md`
> 读者：Pakt 维护者、Opakt P1 设计者

> **实施状态（2026-12-24）**：用户决定**现在启动 S1**，并明确 Pakt 后续开源、API 将对外开放，开发者文档与实现同步维护。S1 已落地：`crates/pakt-engine`（v0 读侧承诺面）、`pakt-cli` 薄壳化并保留 `pakt_cli::*` 旧路径 re-export、`crates/pakt-engine-smoke` 独立消费端、`crates/pakt-engine/tests/v0_public_api.rs`、CI "Engine consumer smoke" 步骤；开发者文档见 [`pakt-engine-开发指南-v1.md`](pakt-engine-开发指南-v1.md)，实施与证据见 [`pakt-engine-S1实施与证据记录-v1.md`](pakt-engine-S1实施与证据记录-v1.md)。S1 范围按 §6 收紧（不做 C ABI/FFI、不做进度取消、不顺手优化）。随后按计划完成 **S2**：`pack_paths`/`PackOptions`/`PackSummary`、`extract_archive`/`ExtractOptions`/`ExtractReport`/`ExtractWarning`/`ExtractFailure`、`pakt-engine::host`、统一 `EngineError`、CLI `pack`/`extract` 薄壳化、`s2_public_api.rs`（6 项）与 `pakt-engine-smoke --roundtrip` + CI 断言；实施与证据见 [`pakt-engine-S2实施与证据记录-v1.md`](pakt-engine-S2实施与证据记录-v1.md)。D-1（crates.io / git tag / path）**仍未拍板**，当前为方案 C 本地 path 原型形态。随后按计划完成 **S3**：`sign_archive`/`SignOptions`/`SignSummary`、`repair_keyed`/`repair_no_key`/`RepairOutcome`/`RepairMode`、`rekey_archive`/`write_rekey_archive`/`RekeyOptions`/`RekeySummary`/`ShredOldSlots`，7 组 `#[doc(hidden)]` 过渡缝收回为 `pub(crate)`，CLI `sign`/`repair`/`rekey` 薄壳化、conformance/fuzz 切到 engine、`s3_public_api.rs`（3 项）与 `pakt-engine-smoke --s3-ops` + CI 断言；实施与证据见 [`pakt-engine-S3实施与证据记录-v1.md`](pakt-engine-S3实施与证据记录-v1.md)。随后按用户要求完成**查缺补漏（API 化补遗）**：新增 `keygen_identity`/`keygen_signing_key`/`read_identity_key`/`read_signing_key`、`IdentityKeySummary`/`SigningKeySummary` 与 `Identity` 根导出，CLI `keygen`/`sign-keygen` 和身份/签名密钥文件读取薄壳化，新增 `keys_public_api.rs`（4 项；WSL 含 `cfg(unix)` 符号链接用例共 5 项）与 `pakt-engine-smoke --key-ops` + CI 断言；实施与证据见 [`pakt-engine-API补遗实施与证据记录-v1.md`](pakt-engine-API补遗实施与证据记录-v1.md)。查缺补漏确认其余 CLI 侧代码为参数/输出/退出码、`--trust` 信任锚、口令文件与 `PAKT_PASSWORD`、安全确认闸及 `bench` 诊断，不属于归档引擎漏迁。随后用户要求实现 **S4 进度/协作式取消与公开 push 式流写入器**，已落地 `ProgressPhase`/`ProgressEvent`/`ProgressObserver`/`CancelToken`/`OperationControl`、`EngineError::Cancelled`、全部 `*_with_control` 入口、`PackEntry`/`PushArchiveWriter`、`s4_public_api.rs`（6 项）与 `pakt-engine-smoke --s4-ops` + CI 断言；实施与证据见 [`pakt-engine-S4与公开push写入器实施与证据记录-v1.md`](pakt-engine-S4与公开push写入器实施与证据记录-v1.md)。**2026-12-25 更新：D-1 已拍板采用方案 A（crates.io）**；四个库 crate 已补齐发布元数据、精确版本依赖、许可证副本与 `tools/check_publish_metadata.py` / CI 打包预检，并已于 2026-12-25 发布：先按顺序发布 `0.0.0-preview.1`，随后按用户指示升版并重新按顺序发布 `0.0.0-preview.2`（当前 crates.io 版本；独立消费者与 docs.rs 构建通过）。证据见 [`pakt-engine-对外发布准备与证据记录-v1.md`](pakt-engine-对外发布准备与证据记录-v1.md)。

## 0. 结论摘要

1. **计划里已有"库化"方向，但没有"API 化"方案。** `开发节奏与实施计划-v2.md` §6 的「`pakt-engine` 库化方案」（2026-12-23 确认）与 `backlog.md` 对应行已经定了：CLI 与 Opakt 共用一个 Rust 库 crate、读侧先行、不预建 C ABI、不拆 `pakt-core` / `pakt-host`、不自动开工。接口清单、错误模型、版本与外部发布形态、独立消费端验收都还没有。
2. **值得做，但要把定义收窄。** 值得做的是 **`pakt-engine` 窄 Rust 库 API**：Opakt 的 Tauri Rust 后端在进程内直接依赖它。不是 REST/JSON-RPC，不是 CLI `--json`，也不是 Pakt 侧出 C ABI。
3. **时机：现在适合做 S1（第一刀），不适合全面开工。** 格式与 22 个错误码已冻结、有独立 Python 复验；`v0.0.0-preview.1` 是干净基线；Opakt 目前只有方案文档、没有代码，接口还能按 P1 需求定形；待搬内核里只有 2 处 CLI 残留，搬迁是机械成本。反方理由（1.0 证据线、A5 性能基线、Opakt P0 未冻结）用"只承诺读侧、零行为变化、单独性能 A/B、不碰 FFI / 进度取消"隔离。
4. **启动条件**：Opakt P1 开工前落完 S1 即可，不要求今天就写代码；若 Opakt 暂缓，本方案留在 backlog，不自动进入预览版证据线。
5. 本文件只是参考方案。采纳时按 M3-S0 的做法做一次范围冻结（小步表 + 验收表 + 非目标），再动第一行代码。

## 1. 计划里现在有什么、缺什么

### 1.1 已有（原文要点）

| 维度 | 已写进计划的内容 |
|---|---|
| 目标依赖方向 | 新增公共 Rust 库 `pakt-engine`；`pakt-cli` 和 Opakt 的 Rust 后端分别依赖它；向下复用 `pakt-spec` / `pakt-crypto` / `pakt-filters`，不反向依赖 CLI 或 GUI；不拆 `pakt-core` / `pakt-host`，不为桌面 Rust 调用预建 C ABI |
| 接口语义 | 窄的同步 Rust API、类型化结果/错误/警告；不暴露 `CliError`、终端交互或内部布局；CLI 保留参数、交互、输出和退出码；Opakt 负责文件授权、后台任务、UI 状态；区分打开/列成员、选中成员读取与整档验证；全量提取先整档验证再触碰输出；流式 `Write` ≠ 落盘提交 |
| 迁移顺序 | ① 读侧优先（`inspect`、`list`、`verify`、单成员流式读取 + 只依赖 `pakt-engine` 的独立 Rust 消费端）→ ② 打包、目录提取与本地输出发布 → ③ 签名、`repair`、`rekey`；之后按实际 GUI 需求加阶段进度与协作式取消 |
| 验收与纪律 | 每步保持 v0–v9 冻结向量字节、旧归档兼容、CLI 默认值/输出/错误码/退出行为不变；Windows/WSL 门禁 + Rust/独立 Python 复验；热路径搬迁后补同档性能对照；Opakt 的 CI/发行锁定已提交 revision 或已发布 crate，不依赖脏工作树 |
| 边界与触发 | 不自动开工；不与性能修复、`pakt-core`/`pakt-host` 拆分或 FFI 一起做；触发条件是"M3-S4 之后、Opakt 或其他 Rust 调用方出现实际集成需求时单独立项"；路线图的 M3 出口评审也明确"不在本次启动 Android、`pakt-engine` 或格式新特性" |

前置的"先在旧实现上完成 A5 复查和基线留证"已于 2026-12-24 处置：A5-WIN-STARTUP 标为已知差异、接受延期，**未修复、不判 A5 PASS**，保留原始证据并在预览报告披露。

### 1.2 缺的（本方案补齐）

1. v0 公共 API 清单与签名（哪些符号算承诺面，哪些只是"随 crate 存在"）。
2. 模块搬迁映射与**过渡缝**（哪些 `pub(crate)` 项要暂时公开给留在 CLI 的代码、何时收回）。
3. 错误模型与**已知接口债务**（I/O 错误被映射成 `E_TRUNCATED` 之类，S1 不改但必须写明）。
4. 独立消费端的定义与验收命令（怎么证明"只依赖 `pakt-engine` 就能打开/列成员/提取/整档校验"）。
5. 性能同批 A/B 方案（跨 crate 会改内联与代码布局，A5 基线刚测完，不能口头保证）。
6. **外部可消费形态**：Pakt 仓库私有、Opakt 要开源——开源 Opakt 的 clean clone 无法 path 依赖私有目录；必须选 crates.io 发布、仓库公开 + git tag，或只限原型期 path。
7. 文档 / CI / 仓库改动清单与每步时间盒。

## 2. 研判：值不值得，时机对不对

### 2.1 为什么值得

- **Opakt P1 的硬需求就是它。** Opakt 方案（Tauri 2 + TypeScript + Rust 原生核心，`opakt-bridge` → `pakt-engine` façade + `storage-host`）写明 P1 交付"Rust engine API、保留原 CLI、既有 Pakt 向量 0–9 全回归、现有 CLI 基线不退化"。没有 `pakt-engine`，Opakt 只剩三条差路：
  - 直接依赖 `pakt-cli` lib：把 `cmd/`（2,623 行参数解析 + `println!` + `process::exit` 语义）、`CliError`、退出码映射一起编进来，公开的是 2 万行无边界实现；
  - shell out 调 `pakt.exe`：解析文本/退出码、拿不到类型化错误与流式输出、双倍 I/O、Android 不可行、Windows 还要付进程创建开销（A5 刚测出 `--version` 配对慢 3.2 ms）；
  - 复制代码：必然漂移。
- **内核已经是库的形状。** `BrickSource: Sync` 位置读（`MemorySource` / `FileSource`）、`ArchiveReader`（打开 / 列成员 / `find_file` / 按成员流式读）、`verify_archive_source_with_options`（整档校验）、`inspect_archive_source`、`ReadOptions`（线程上限与 96 MiB 读窗口预算）、`M1StreamingArchive`（push 模型）、`Secret`、`StreamError`、22 个冻结错误码都已存在。真正缺的只是 **crate 边界 + 承诺面**，不是重写。
- **搬迁面比听起来小。** 待搬的 10 个内核文件共 14,148 行（另 `testutil.rs` 590 行），全量扫描只有 `stream.rs` 2 处 CLI 残留（`impl From<StreamError> for CliError`、`open_archive_source`）；其余无 `CliError`、无打印、无 `std::env::var`、无 `process::exit`。`fec_writer` 用 `temp_dir()` + `pid()` 只是临时 spool 文件命名，属宿主细节。
- **越早定边界越便宜。** 预览版刚发、格式冻结，此刻定 API 不会边做边追格式；等 Opakt UI 写完再倒逼，必然返工。

### 2.2 为什么不能大干

- **主线是证据闭合。** 预览版之后的一般门禁（`ml-dsa` 独立审查、coverage-guided/24h fuzz、发布工程）仍未完成；路线图明确 M3 出口评审不启动 `pakt-engine`。
- **性能基线敏感。** A5-WIN-STARTUP 刚测完（单成员提取 −7.927%、`--version` 配对 +3.2153 ms）；PaktLZ 吞吐、10 GiB 读侧也刚留证。跨 crate 调用会改变内联与代码布局，必须同批 A/B，不能"应该没影响"。
- **Opakt P0 未冻结。** Tauri 还是 Flutter、首发平台、是否首发 Android、Pakt 依赖用 pin revision 还是 crates 发布都没拍板。UI 层的进度/取消/能力模型/C ABI 现在设计就是猜，违反"不预写以后可能用到的抽象"。
- **范围蔓延。** `pakt-engine` / `pakt-core` / `pakt-host` / `pakt-capi` 一起上就不是"一个小步"了。

### 2.3 时机表

| 工作 | 现在（2026-12-24 起） | 条件 |
|---|---|---|
| **S1 读侧 `pakt-engine` + 独立消费端** | **合适，可立项**：格式冻结、preview.1 干净基线、Opakt 无代码可定形接口、搬迁几乎零逻辑改动 | Opakt P1 前完成；按 4 个小步、1–2 个专注时段 |
| S2 打包、目录提取、本地输出发布 | 暂缓 | 等 Opakt P1 真调用到 pack/extract，或出现第二个消费者 |
| S3 签名、`repair`、`rekey` | **已交付（2026-12-24）** | 按计划完成；详见 S3 实施与证据记录 |
| API 化补遗：密钥生成与密钥文件加载 | **已交付（2026-12-24）** | 查缺补漏发现 `keygen`/`sign-keygen` 与密钥文件读取仍在 CLI；已迁入 engine 并保持 CLI 行为，详见 API 补遗实施与证据记录 |
| S4 进度、协作式取消与 push 写入器 | 已交付（2026-12-24） | 见 §6 S4 与开发指南 §6.10 |
| C ABI / FFI | **不做** | 只有 Flutter 路线胜出才评估；放 Opakt 仓（`opakt-bridge`）或将来独立 `pakt-capi` 薄层 |
| CLI `--json` / JSON-RPC | **不做** | 不是 Opakt 的接入方式；将来脚本需要属 CLI 独立功能 |

### 2.4 一句话

**值得做的是"把内核收进 `pakt-engine`，把读侧 10 来个符号定为 v0 承诺面"；现在做这一刀正好，做"全面 API 化"太早。**

## 3. 现状基线（代码事实，2026-12-24）

### 3.1 分层与规模

| crate | 行数（`src/`） | 角色 | 备注 |
|---|---:|---|---|
| `pakt-spec` | 6,323 | `no_std` 字节原语、超块/目录/清单/FEC 表/签名块、22 错误码 | 64 位守卫 `compile_error!` |
| `pakt-crypto` | 2,877 | Argon2id、AEAD、BLAKE3、Merkle、密钥槽、收件人、双签 | 精确 pin |
| `pakt-filters` | 371 | 帧过滤器 | — |
| `pakt-cli` | 20,289 | `bin pakt` + `lib pakt_cli`：10 个内核文件 14,148 + `testutil` 590 + `cmd/` 2,623 + `rekey/` 1,011 + `rekey.rs` 315 + `repair.rs` 1,104 + `fsutil.rs` 329 + `error.rs` 76 + `cli.rs` 58 + `lib.rs` 26 + `main.rs` 9 | 依赖 `pakt-spec/crypto/filters`、`getrandom`、`zeroize`、`structured-zstd`、`lzma-rust2` |
| `pakt-conformance` | 6,699 | 黄金向量生成与检查；依赖 `pakt-cli`（库函数 + `pakt_cli::cli::run`） | — |
| `pakt-fuzz` | 1,148 | 15 个确定性 fuzz 入口；依赖 `pakt-cli` | `publish = false` |
| `tools/verify_vectors*.py` | — | 独立 Python 复验 v0–v9 | 不调 Rust |

S1 启动前门禁基线（历史，2026-12-24）：Windows 329 / WSL Ubuntu-26.04 334 个 workspace 测试通过；Rust 与独立 Python 向量 v0–v9 通过；22 个错误码有运行时负向断言；`v0.0.0-preview.1` 已发（私有源码预发行）。S3 当前基线与完整证据见 S3 实施记录。

### 3.2 内核里已经可复用的接口

| 符号 | 现位置 | 作用 |
|---|---|---|
| `BrickSource: Sync`、`MemorySource`、`FileSource` | `source.rs` | 线程安全位置读；`read_at(offset, buf)` 无共享游标 |
| `ReadOptions`（`sequential()` / `with_threads(n)` / `new(threads, budget)`） | `pipeline.rs` | 读并发上限与在途窗口预算（`DESKTOP_READ_WINDOW_BUDGET_KIB = 98_304`） |
| `inspect_archive_source` → `InspectInfo` | `stream.rs` | 免密钥、**未认证**的元数据读取 |
| `verify_archive_source_with_options` → `VerifiedSummary` | `stream.rs` | 整档校验（超块/槽/目录/清单/FEC/砖 AEAD/Merkle/sb_mac/签名块）；另有 `_full`、`_observed(FnMut(VerifyPhase))` |
| `ArchiveReader<S>`：`open` / `entries` / `find_file` / `stream_file_with_options` / `name_policy` / `used_mirror` | `stream.rs` | 随机访问读；`stream_file` 结束校验 `size` 与 `content_hash`（若清单记录，`E_HASH_MISMATCH`） |
| `Secret<'a>`：`Plaintext` / `Password` / `Identity` / `RecipientPublicKeys` | `archive.rs` | 凭据借用；DEK 不外露 |
| `StreamError::{Pakt, Io}`、`PaktError`、`ErrorCode` | `stream.rs` / `pakt-spec` | 类型化错误 |
| `M1StreamingArchive`（`begin_file` / `push_file_chunk` / `end_file` / `finish`） | `stream.rs` | 打包的 push 模型（S2 用） |
| `write_rekey_archive` / `RekeyOptions` | `rekey.rs` | 追加世代核心（S3 用） |
| `repair_no_key` / `repair_keyed` | `repair.rs` | 当前返回 `CliError`、自带文件发布（S3 用，S1 不碰） |

### 3.3 S1 必须先处理的耦合

| # | 位置 | 耦合 | S1 处置 |
|---|---|---|---|
| 1 | `stream.rs:86` | `impl From<StreamError> for CliError` | 移回 `pakt-cli`（`error.rs`） |
| 2 | `stream.rs:2235` | `open_archive_source(path) -> CliError`（只有 `cmd/*` 用） | 移回 `pakt-cli`（新 `paths.rs` 或 `error.rs` 旁） |
| 3 | `error.rs` `CliError::pakt` | 用 `crate::source::is_source_io_error` 把源 I/O 异常转 exit 2 | `pakt-engine::source::is_source_io_error` 设为 `#[doc(hidden)] pub` |
| 4 | `fec_writer.rs` | 用 `fsutil::random_bytes` 生成 spool 临时名 | `hexutil` 随内核搬；engine 内部加 8 行 `rand::random_bytes`（`getrandom`，`io::Result`） |
| 5 | `pakt-cli` 留存的 `rekey.rs`、`rekey/history.rs`、`repair.rs`、`cmd/sign.rs` | 需要内核 7 个 `pub(crate)` 项：`archive::{secret_material, unlock_slots, DEFAULT_ARGON2}`、`signature::{seal_superblock, verify_signed_superblock}`、`stream::{verify_archive_source_with_options_unlocked, unlock_for_repair}` | S1 暂设 `#[doc(hidden)] pub`（**过渡缝**，S3 收回）；文档写明"非承诺面" |
| 6 | `testutil.rs` | `archive`/`layout` 单测与 `pakt-cli` 的 `rekey/tests.rs` 使用 | 随 engine 走，`#[doc(hidden)] pub mod testutil`；S3 后可收回 |
| 7 | `fsutil.rs`（329 行） | `CliError` + `eprintln!` 警告 + 原子写 + 权限/mtime + `TempGuard` | **整份留在 `pakt-cli`**；S2 才析出 `pakt-engine` 的 `host` 模块并统一错误类型 |
| 8 | `archive.rs`（3,189 行） | M0/M1 内存实现与 `stream.rs` 并存（两套） | S1 原样搬；v0 **不承诺** `archive` 的 legacy 符号，只承诺其中的 `Secret`（conformance/fuzz 仍可经模块路径使用） |
| 9 | `pakt-conformance`、`pakt-fuzz` 的 `Cargo.toml` | 依赖 `pakt-cli` 库 | S1 改为依赖 `pakt-engine`；conformance 里用 `pakt_cli::cli::run` 的个别向量保留 `pakt-cli` 依赖 |
| 10 | 默认 codec 双轨 | CLI 默认 PaktLZ FAST（E-M3-01.2），**库默认 STORE 不变** | engine 不内置 CLI 默认；S2 的 pack 接口默认必须是 STORE，由 CLI 解析后显式传入 |

### 3.4 已知接口债务（记录，不在 S1 修）

- `FileSource::open` 把打开/stat 的 I/O 失败映射成 `E_TRUNCATED` + 固定 context，CLI 的 `CliError::pakt` 靠 `is_source_io_error` 再转回 exit 2。Opakt 会分不清"磁盘错误 / 归档损坏"。v0 照旧；S2/S3 引入引擎级 `Io` 错误时单独冻结并回归 CLI 映射。
- `verify_archive_source_with_options` 返回 `PaktError`（源读 I/O 也走 `PaktError` context）；`ArchiveReader::stream_file_with_options` 返回 `StreamError`（`Io` 可区分）。两者风格不统一。
- `InspectInfo` 的 `file_len` 等是 `usize`（64 位限定下无碍；若将来 FFI 需要改 `u64`）。
- `verify_archive_source_observed` 的 `VerifyPhase`（`Other/Read/Open/Decode/Filter/Aggregate`）只是粗粒度阶段，不是进度百分比。
- `ArchiveReader::open` **不**做整档校验；`stream_file` 只保证目标成员。调用方必须按 §5.4 的四态展示，不能合并成"安全"。

## 4. 目标架构与边界

### 4.1 依赖图

改前：

```text
pakt-spec ← pakt-crypto ← pakt-filters
                 ↑
   pakt-cli（bin pakt + lib：cmd/cli/error/fsutil + 10 个内核文件 + rekey/repair）
        ↑                     ↑
  pakt-conformance         pakt-fuzz
（Opakt 无法依赖：仓库私有；pakt-cli 公开面 = 2 万行含 CLI 层）
```

S1 之后：

```text
pakt-spec ← pakt-crypto ← pakt-filters
                 ↑
           pakt-engine  ←  Opakt 的 opakt-engine / opakt-bridge
           ↑          ↑        （原型期 path；发布期 git tag 或 crates.io，见 §7）
       pakt-cli   pakt-conformance / pakt-fuzz
（cmd/cli/error/fsutil/rekey/repair 壳 + `pub use pakt_engine::{...}` 兼容旧路径）
```

S3 之后：`pakt-cli` 只剩参数解析、默认值策略、输出文案、退出码映射与 `bench`。API 化补遗之后：密钥生成与密钥文件加载也由 `pakt-engine` 承担，`pakt-cli` 仅保留参数解析、默认值策略、输出文案、退出码映射、口令文件/环境变量解析、`--trust` 信任判断与 `--confirm` 安全闸以及 `bench` 诊断；归档操作与密钥文件格式均归 `pakt-engine`。

### 4.2 职责划分

| 层 | 负责 | 不负责 |
|---|---|---|
| `pakt-engine` | 归档读写/校验/修复/轮换/签名的 Rust API；位置读源；引擎内宿主实现（S2 起：临时输出、原子发布、权限/mtime）；类型化结果与错误 | CLI 参数、`PAKT_PASSWORD`、退出码、stdout/stderr 文案；任务队列；UI 进度；FFI/C ABI |
| `pakt-cli` | 参数解析、默认值策略（默认 codec）、交互、输出文本、退出码、`bench`；`CliError` | 归档逻辑（S3 后为零） |
| `opakt-engine` / `opakt-bridge`（Opakt 仓） | 能力查询、`operation_id`、事件合并、取消 token、预算策略、错误→UI 文案、C ABI（如需） | 不重实现格式/密码/校验 |
| `pakt-spec` / `pakt-crypto` / `pakt-filters` | 既有字节原语 | 不变 |

### 4.3 硬约束（S1 不许破）

- 不改 `docs/spec-pakt-1.md`、`vectors/v0..v9`、22 个错误码、`docs/*勘误*`、`docs/错误码负向覆盖表-v2.md`。
- 不改 CLI 行为：命令集、参数、默认 codec、stdout/stderr 文本、退出码；`PAKT_PASSWORD` 仅在无显式秘密且非 `repair`/`rekey` 时生效。
- 不改默认归档字节。
- 不新增第三方依赖；沿用 `=` 精确 pin，`Cargo.lock` 入库。
- engine `#![forbid(unsafe_code)]`；库路径不新增 `unwrap` / `expect` / `panic!`（测试除外）。
- 不拆 `pakt-core` / `pakt-host` / `pakt-capi`；不做进度/取消/异步；不顺手做性能优化。
- 不改 `pakt_cli::...` 现有公开路径：`lib.rs` 用 `pub use pakt_engine::{archive, codec, fec_writer, hexutil, layout, paktlz, pipeline, signature, source, stream};` 保兼容，conformance / fuzz / 既有测试先零改动编译。

## 5. `pakt-engine` 公共 API 设计（v0 承诺面，S1）

### 5.1 原则

- **同步阻塞**；线程/异步由调用方（`opakt-bridge`）承载；engine 不引 tokio/async。
- **窄面**：crate 根 re-export 的类型/函数算承诺面；其余 `pub` 项（含 `#[doc(hidden)]` 过渡缝）是实现细节，可随时改。
- **错误码是契约，`context` 只是诊断**；错误到用户文案/退出码的映射永远在调用方。
- **密钥不越界**：`ArchiveReader` 内部持有 DEK 不外露；`Secret` 只借用；不新增会 `Debug`/`Display` 密钥的类型。
- **索引由 reader 给出**：`entry_index: usize` 来自 `entries()` / `find_file()`，不接受外部偏移量。

### 5.2 v0 承诺面（沿用现有符号名，不改名）

| 符号 | 契约 |
|---|---|
| `PaktError`、`ErrorCode`（re-export `pakt-spec`） | 22 个冻结码；`code()` 为 u8 数值，`name()` 为稳定名 |
| `StreamError::{Pakt, Io}` | 流式读写的协议错误 / 底层 I/O 错误 |
| `Secret<'a>` | `Plaintext` / `Password(&str)` / `Identity(&Identity)` / `RecipientPublicKeys(&[[u8; 32]])` |
| `BrickSource: Sync`、`MemorySource<'a>`、`FileSource` | 位置读源；`FileSource::open(&Path)` / `len()` |
| `ReadOptions`、`DEFAULT_READ_THREADS`、`DESKTOP_READ_WINDOW_BUDGET_KIB` | `sequential()` / `with_threads(n)` / `new(threads, max_inflight_mem_kib)`；预算语义不变 |
| `InspectInfo`、`inspect_archive_source(&S, file_len)` | 免密钥、**未认证**的元数据；不等于校验 |
| `VerifiedSummary`、`VerifiedSummaryEntry`、`verify_archive_source_with_options(&S, file_len, secret, expect_root, options)` | 整档校验；Ok 才返回；含 `entries` / `merkle_root` / `used_mirror` / `superblock` / `signature_fingerprint` |
| `verify_archive_source_full`、`verify_archive_source_observed` | 顺序版整档校验；带 `FnMut(VerifyPhase)` 粗粒度阶段回调 |
| `ManifestFileMeta`（`kind` / `path` / `mode` / `mtime_ns` / `size` / `content_hash`） | 成员元数据 |
| `ArchiveReader<S>`：`open` / `entries` / `name_policy` / `used_mirror` / `superblock` / `find_file` / `stream_file` / `stream_file_with_options` | 随机访问读；**open 不做整档校验**；`stream_file*` 结束校验 `size` 与 `content_hash`（若清单记录） |

签名草图（S1 预期形态，名字全部沿用现有实现）：

```rust
pub use pakt_spec::error::{ErrorCode, PaktError};

pub use archive::Secret;
pub use pipeline::{ReadOptions, DEFAULT_READ_THREADS, DESKTOP_READ_WINDOW_BUDGET_KIB};
pub use source::{BrickSource, FileSource, MemorySource};
pub use stream::{
    ArchiveReader, InspectInfo, ManifestFileMeta, StreamError, VerifiedSummary,
    VerifiedSummaryEntry, inspect_archive_source, verify_archive_source_full,
    verify_archive_source_observed, verify_archive_source_with_options,
};

// 关键调用形状：
// let src = FileSource::open(path)?;                       // -> Result<FileSource, PaktError>
// let info = inspect_archive_source(&src, src.len())?;     // 未认证元数据
// let sum = verify_archive_source_with_options(
//               &src, src.len(), Secret::Plaintext, None, ReadOptions::sequential())?; // 整档校验
// let reader = ArchiveReader::open(src, len, Secret::Plaintext)?; // 结构 + 目录/清单，不整档校验
// let n = reader.stream_file_with_options(idx, &mut out, ReadOptions::with_threads(2))?;
```

### 5.3 错误模型

| 层 | 类型 | 说明 |
|---|---|---|
| 协议 / 认证 | `PaktError { code: ErrorCode, context: &'static str }` | 22 码冻结；`context` 仅诊断，不承诺逐字稳定 |
| 流式读 / 写 | `StreamError::{Pakt, Io}` | 写端、成员流式读的 I/O 可区分 |
| 源打开 | `FileSource::open -> Result<FileSource, PaktError>` | 已知债务（§3.4）：I/O 走 `E_TRUNCATED` + context |

- CLI exit 映射留在 `pakt-cli`：`E_ARG` → 2，其他 `E_*` → `code()` 数值；源 I/O context → 2；`CliError::io` → 2。
- Opakt 侧：把 `ErrorCode` 映射成 UI 文案/建议，**不要解析 `context` 字符串**。

### 5.4 安全语义 ↔ Opakt 的"四态"展示

| Opakt UI 状态 | 引擎依据 | 不能宣称 |
|---|---|---|
| 结构可打开 / 能读元数据 | `inspect_archive_source` 成功（**未认证**）；或 `ArchiveReader::open` 成功（已解锁且目录/清单/字典/结构通过） | 不能写"完整校验通过"；`inspect` 连结构都没验 |
| 所选成员读出成功 | `stream_file_with_options` 返回 `Ok(n)`（含 `size` 与 `content_hash` 校验，若清单记录） | 不等于整档校验；不覆盖其它成员 |
| 整档完整验证成功 | `verify_archive_source_with_options` 返回 `Ok(VerifiedSummary)`（Merkle 根、全部砖、FEC `parity_mac`、`sb_mac` 均通过） | 不证明发布者身份 |
| 签名有效且可信 | `summary.signature_fingerprint == Some(fp)`，且调用方用自己的信任锚判定 `fp` 匹配 | **engine 不判信任**；`--trust` 匹配逻辑留在调用方 / CLI |

### 5.5 预留形状（已按 S4 交付）

- **进度**：新增 `ProgressObserver`（`ProgressEvent`：阶段、砖/stripe 计数与字节快照），以 `*_with_control` 新方法加入，不破坏既有签名。
- **取消**：协作式 `CancelToken`，只在砖 / 条带 / 64 KiB chunk 边界检查；取消 = 停止派发并返回 `EngineError::Cancelled`，整档 pack/sign/repair/rekey 清理临时文件、不发布；目录提取保留已 rename 成员并返回已提交清单/报告。
- 交付：控制类型与受控入口见开发指南 §6.10；未做异步/墙钟超时。`pakt` CLI 已接 `--progress`/`--no-progress` 进度条与 Ctrl+C（Windows 另支持 Ctrl+Break）取消，取消退出码 130；smoke 未接信号、取消仍为退出码 2。

## 6. 分阶段改造路线

### S0 冻结（0.5–1 小时，仅文档）

- 采纳本方案 → 在 `docs/开发节奏与实施计划-v2.md` 之后出新版（或追加章节）：S1 小步表、非目标、§8 验收；`docs/backlog.md` 的 `pakt-engine` 行改为"已立项 S1"。
- 不改代码。

### S1 读侧先行（现在可做；4 个小步，每步 60–120 分钟）

| 步骤 | 内容 | 出口 |
|---|---|---|
| **S1a** | 建 `crates/pakt-engine` 空壳：workspace member、`#![forbid(unsafe_code)]`、Cargo 依赖（沿用 `pakt-cli` 的精确 pin）、crate 级文档（列 v0 承诺面与非目标）；`pakt-cli` 先不引用 | fmt / clippy / workspace tests / release 全绿（无行为变化） |
| **S1b** | **一次原子切换**：`git mv` 10 个内核文件（`archive` `codec` `fec_writer` `hexutil` `layout` `paktlz` `pipeline` `signature` `source` `stream`）+ `testutil` 进 engine；`pakt-cli` 壳化：`lib.rs` `pub use pakt_engine::{...}` 保旧路径、`error.rs` 接回 `impl From<StreamError> for CliError`、`paths.rs` 接回 `open_archive_source`、§3.3 的 7 个过渡缝 `#[doc(hidden)] pub`、`fec_writer` 改用 engine 内部 `rand`；`pakt-conformance`/`pakt-fuzz` 的 `Cargo.toml` 改依赖 `pakt-engine`（conformance 保留 `pakt-cli` 供 `cli::run`）；crate 根 re-export v0 承诺面 | 全部门禁绿（§8.1）+ Rust/Python v0–v9；Windows 329 / WSL 334 既有测试原样通过；CLI stdout/退出码零变化 |
| **S1c** | 独立消费端 `crates/pakt-engine-smoke`（`publish = false`，`Cargo.toml` **只依赖 `pakt-engine`**）：`inspect → verify → open → list → stream 指定成员 → 比对字节`；负向：篡改砖/清单后必须失败并映射到 `E_BRICK_AUTH` / `E_HASH_MISMATCH`；CI 增加该 step 与 `cargo tree` 断言 | `cargo run -p pakt-engine-smoke -- ...` 通过；`cargo tree -p pakt-engine-smoke --edges normal` 无 `pakt-cli` |
| **S1d** | 性能同批 A/B（§8.3）+ 原始 JSON 落 `docs/bench-results/`；文档同步（`开发进度.md`、`backlog.md`、新 API 文档）；本地提交，推送前征得确认 | 无稳定越线，或越线已定位并处置/回退；文档闭合 |

> 说明：**"读侧先行"指公开承诺面与 Opakt 首期消费面只覆盖读侧，不是把 `stream.rs` 按读写劈开。** 读侧的依赖闭包本身已包含 `stream.rs` 的写侧（`M1StreamingArchive`）、`archive.rs`、`fec_writer.rs`；硬拆 4,088 行的 `stream.rs` 只为一个提交好看，反而增加回归面。写侧代码随文件进 engine，但不进 v0 承诺面、文档标注"未承诺"。

### S2 打包、目录提取与本地输出发布（等 Opakt P1 真调用）

- 接口方向：`PackOptions`（**codec 默认 STORE**、`compete`、`content_hash`、filters、`dict auto`、`isolate`、`fec`、`name_policy`、可选签名密钥）；`PackEntry` + push 流程（`begin_file` / `push_file_chunk` / `end_file`）或路径便捷入口；`PackSummary`。
- `extract`：安全路径 join（沿用 `cmd/extract.rs::join_archive_path` 的组件规则）、Windows loose 名称碰撞检查、默认不覆盖、同目录临时文件 + 原子 rename、mtime/mode 回填、逐条告警 → `ExtractReport`；全量提取保持"先整档 `verify` 再触碰输出"。
- 宿主：从 `fsutil.rs` 析出 `pakt-engine::host`（`AtomicFile` / `TempGuard` / `random` / mode 映射）；统一引擎错误（新增 `Io` 类别），同步回归 `CliError` 映射。
- 验收：`pack`/`extract` CLI 行为与归档字节不变；10 GiB 读侧与 PaktLZ 打包同批 A/B；Opakt 不调 CLI 即可完成 pack/extract。

### S3 签名、`repair`、`rekey`（已交付 2026-12-24）

- `sign` / `sign-keygen` 的胶水（`seal_superblock` / `verify_signed_superblock`）收为 engine 内部；收回 S1 的 7 个过渡缝。
- `repair`：`RepairMode { Keyed { verified: bool } | NoKeyStructuralOnly }` 与 `RepairOutcome { repaired, mode }`——把现在只体现在 stdout 的"keyed verified / no-key structural only"变成一个**类型**（Opakt 要按它决定 UI 文案与颜色）；发布边界（同目录临时副本、`sync_all`、`rename`、Unix 权限保留、失败原档不变）保留在引擎内。
- `rekey`：`RekeyOptions` / `RekeySummary` / `ShredOldSlots` 类型化；输出不覆盖由引擎通过硬链接 create-if-absent 保证（不支持硬链接时 fail-closed）。
- 交付事实：公开 `sign_archive` / `repair_no_key` / `repair_keyed` / `rekey_archive` / `write_rekey_archive` 及选项/摘要类型；CLI `sign`/`repair`/`rekey` 薄壳化；7 组过渡缝改 `pub(crate)`；公开调用方测试 `s3_public_api.rs` 3 项、`--s3-ops` smoke 与 CI 断言；公开 push 式流写入器未随 S3 实现（留作后续）。
- 验收：`repair` / `rekey` / `signature` 既有测试与 CLI stdout/退出码保持不变；Opakt 能拿到 typed outcome 并通过 `pakt_engine` 根导出完成 sign/repair/rekey。

### S4 进度、协作式取消与公开 push 流写入器（已交付 2026-12-24）

- 在 `verify` / `stream_file` / `extract` / `pack` / `sign` / `repair` / `rekey` 的砖 / 条带 / 64 KiB 边界打点，新增 `*_with_control` 入口，不破坏既有签名。
- 写清取消语义（哪些输出已提交、临时文件如何清理、不能续跑）；`PushArchiveWriter` 以调用方驱动、停止 push 即取消，不内建控制对象。
- 交付事实：`ProgressPhase`/`ProgressEvent`/`ProgressObserver`/`CancelToken`/`OperationControl`、`EngineError::Cancelled`、`verify_archive_source_with_control`、`stream_file_with_control`、`extract_archive_with_control`、`pack_paths_with_control`、`sign_archive_with_control`、`rekey_archive_with_control`/`write_rekey_archive_with_control`、`repair_*_with_control`、`PackEntry`/`PushArchiveWriter`；集成测试 `s4_public_api.rs` 6 项、`--s4-ops` smoke 与 CI 断言。
- CLI 后续接入（2026-12-24 已完成本地验收）：7 个命令 `--progress`/`--no-progress`、默认 TTY stderr 进度条、`cli::run_with_cancel`、SIGINT/Windows SIGBREAK 信号适配（首次协作取消、第二次 `_exit(130)`），`pakt` CLI `Cancelled` 退出码调整为 **130**；详见 [`CLI进度条与取消接入实施与证据记录-v1.md`](CLI进度条与取消接入实施与证据记录-v1.md)。

## 7. 外部可消费形态与版本（D-1 已拍板：方案 A，crates.io）

**决定（2026-12-25）**：采用 **方案 A**，按 `pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine` 顺序发布到 crates.io；当时 Pakt 仓库保持私有也可让 Opakt 的 clean clone 自洽；随后 Pakt 仓库已开源公开（2026-12-25），crates.io 方案不变。

- **已落地（2026-12-25）**：workspace `repository`/`readme` 继承；四库 `description`/`documentation`/`keywords`/`categories`；`pakt-crypto` 补 `description`，`pakt-engine` 去掉 `(in progress)`；内部依赖当前精确 pin `=0.0.0-preview.2` 并 `path = "..."` 双写；每库附带 `LICENSE-MIT`/`LICENSE-APACHE`/`NOTICE` 副本；`pakt-cli`/`pakt-conformance`/`pakt-fuzz`/`pakt-engine-smoke` 设 `publish = false`；`tools/check_publish_metadata.py` 与 CI "Publish metadata preflight (library crates)" 校验 manifest 与 `cargo package --list` 文件清单（含 README、许可证，不含 `vectors/`/`target/`）。详见 [`pakt-engine-对外发布准备与证据记录-v1.md`](pakt-engine-对外发布准备与证据记录-v1.md)。
- **已发布（2026-12-25）**：先按顺序发布四个库 crate `0.0.0-preview.1`，随后升版为 `0.0.0-preview.2` 并再次按顺序执行 `cargo publish --locked --registry crates-io -p <crate>`，全部完成打包 verify 并 `Published`（`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine`，当前版本均为 `0.0.0-preview.2`）；crates.io API 可见各版本。独立空目录消费者只依赖 `pakt-engine = "=0.0.0-preview.2"` 构建运行输出 `consumer-ok`；docs.rs 四 crate 构建成功。GitHub `v0.0.0-preview.2` 源码预览 tag/Release 与 `main` 同步。证据与剩余边界见 [`pakt-engine-对外发布准备与证据记录-v1.md`](pakt-engine-对外发布准备与证据记录-v1.md)。
- **版本策略**：workspace 版本统一 `0.x` preview；`pakt-engine` 承诺"冻结格式与错误码不变；Rust API 在 0.x 阶段 minor 可破坏，但必须在 CHANGELOG 列出并同步 Opakt 的 pin；patch 只增不改"。四库内部依赖当前精确 pin `=0.0.0-preview.2`，后续版本需同步升 workspace 版本并更新精确 pin。
- **许可证**：实现 MIT OR Apache-2.0，规范文档 CC BY 4.0（根目录 `LICENSE-*` / `NOTICE`，四库目录有字节一致副本）；Opakt 遵守 NOTICE 即可。
- 历史备选（未采用）：B 仓库公开 + git tag 会触发公开仓库门禁重评；C path/vendored 仅原型期使用，不用于对外 CI/发行。

## 8. 验收与门禁（S1 完成定义）

### 8.1 每小步（沿用计划 v2 §2.3）

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo build --release --workspace --locked --offline
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v0 … v9
python tools/verify_vectors*.py（v0–v9 + verify_content_hash.py）
```

Windows 本地与 WSL Ubuntu-26.04 两端都要跑（`~/pakt` 副本）；改了 `.github/workflows/ci.yml` 就跑 `actionlint`；跑过 fuzz 的入口保持能构建（`cargo build --profile fuzz --workspace`）。

### 8.2 S1 完成 = 以下全绿

| 类别 | 检查 | 通过标准 |
|---|---|---|
| 依赖方向 | `cargo tree -p pakt-engine --edges normal` | 不含 `pakt-cli` |
| 源约束 | engine `src/` 文本扫描 | 无 `CliError`、无 `println!`/`eprintln!`、无 `std::env::var`、无 `process::exit`（`fec_writer` 的 `temp_dir`/`pid` 除外） |
| 行为回归 | 既有测试 | Windows ≥329 / WSL ≥334 通过，0 失败；原断言不改，只增新测试 |
| 字节 | Rust + Python v0–v9、content hash | 全部通过；`vectors/` 无 diff |
| CLI 行为 | `tests/cli.rs`、`repair`、`rekey`、`signature`、`fec_*` | 原样通过（stdout、退出码、默认 codec 不变） |
| 独立消费端 | `cargo run -p pakt-engine-smoke -- …` | inspect/verify/open/list/extract 成功且字节一致；篡改负向失败于 `E_BRICK_AUTH` / `E_HASH_MISMATCH`；`Cargo.toml` 只依赖 `pakt-engine` |
| 构建 | release workspace；本地 MSRV `1.92.0` 冒烟 | 通过 |
| 文档 | `开发进度.md`、`backlog.md`、v0 承诺面文档 | 落盘，未验证项如实标注 |
| 提交 | 每步一个本地提交；推送前用户确认 | 记录 CI run ID 与结论（推送后） |

### 8.3 性能同批 A/B（S1d）

- 同机同批、release：旧 `6a2d0de` vs S1 候选；Windows x64 MSVC + WSL；每项 5 次交替，保留原始 JSON 并报中位（沿用项目口径，不走"库读"与"CLI 读"混算）。
- 场景：
  1. `--version` 配对（A5 敏感项，测启动/代码布局是否漂移）；
  2. `pakt verify`（13.65 MB 固定语料，t1 与 t2）；
  3. `pakt extract MEMBER`（10 GiB STORE 冻结档；没有现成档则退到 54.6 MB 语料并注明）；
  4. `pakt pack`（13.65 MB，PaktLZ；`stream.rs` 随搬，写路径在影响面内）。
- 越线口径沿用：吞吐 −5% / 耗时 +5% / 体积 +3% 触发复查。单轮越线复测留证、不直接归因；稳定越线且可归因跨 crate 内联/布局，允许单变量尝试 `#[inline]` 并再 A/B，无效就回退；两次专注时段内无法收敛 → `git revert` S1b，退回单 crate。

### 8.4 回滚

- 每个小步一个提交；S1b 是唯一大 diff，`git revert` 即回到单 crate，无数据/格式影响；re-export 层保证下游零改动。

## 9. 风险与缓解

| 风险 | 影响 | 缓解 |
|---|---|---|
| 跨 crate 内联/代码布局变化 → 读侧吞吐或启动变慢 | 中 | 同批 A/B（§8.3）；越线先定位再决定 `#[inline]` 或回退；不在同一步做性能优化 |
| 机械搬迁漏改导致行为漂移 | 低 | 只搬不改逻辑；全量测试 + v0–v9 + Python；re-export 保旧路径；`git mv` 保历史 |
| API 承诺过早/过宽 | 中 | v0 只承诺读侧 12 个符号左右；其余 `#[doc(hidden)]`/非承诺；0.x 允许演进并写清破坏政策 |
| Pakt 私有 vs Opakt 开源 | 高（仅对 Opakt 发布） | D-1 在 Opakt 对外前闭合：优先 crates.io 发布四个库 crate；原型期 path 不对外 |
| 错误语义混淆（I/O 冒充 `E_TRUNCATED`） | 中 | v0 照旧并写明（§3.4）；S2/S3 统一引擎错误时单独冻结 + CLI 映射回归 |
| 范围蔓延（FFI / 异步 / 墙钟超时一起做） | 中 | §4.3 硬约束 + 非目标表；S4 已交付协作式取消与进度，异步/FFI 不在范围 |
| `pakt-conformance` / `pakt-fuzz` 改依赖后覆盖下降 | 低 | 向量命令与 fuzz 入口名/参数不变；CI 的 100k fuzz smoke 保持 |
| 时间被证据线挤占 | 中 | S1 只占 1–2 个专注时段；不阻塞 preview 证据工作；Opakt 暂缓就继续留在 backlog |

## 10. 改动清单（S1 预计）

- **新增**：`crates/pakt-engine/`（`Cargo.toml`、`src/lib.rs` + 10 个内核模块 + `testutil.rs`）；`crates/pakt-engine-smoke/`（`publish = false`）；`docs/pakt-engine-公共API-v0.md`（v0 承诺面，可从 §5 提升）。
- **修改**：根 `Cargo.toml`（members）；`Cargo.lock`（internal packages）；`crates/pakt-cli/Cargo.toml`（依赖 `pakt-engine`，去掉已随迁的 `structured-zstd`/`lzma-rust2`）；`crates/pakt-cli/src/{lib.rs,error.rs}` + 新 `paths.rs`；`cmd/*` 的 `use` 路径；`crates/pakt-conformance/Cargo.toml`、`crates/pakt-fuzz/Cargo.toml`；`.github/workflows/ci.yml`（smoke step + `cargo tree` 断言）；`docs/开发进度.md`；`docs/backlog.md`；新出计划版本或追加章节。
- **不改**：`docs/spec-pakt-1.md`、`vectors/**`、`docs/*勘误*`、`docs/错误码负向覆盖表-v2.md`、`tools/verify_vectors*.py`、`CHANGELOG` 的已发布条目。

## 11. 待拍板（附建议默认）

| 编号 | 问题 | 建议默认 |
|---|---|---|
| D-1 | Pakt 库 crate 的外部可消费形态：crates.io 发布 / 仓库公开 + git tag / 仅原型 path | **已拍板并完成（2026-12-25）：方案 A，crates.io**；`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine` 均已发布 `0.0.0-preview.2`（同日先发 `0.0.0-preview.1`） |
| D-2 | S1 何时启动 | Opakt P1 前完成 S1；不晚于 Opakt 第一次接真归档；不自动开工 |
| D-3 | 独立消费端形态 | workspace 内 `crates/pakt-engine-smoke`（`publish = false`，只依赖 `pakt-engine`） |
| D-4 | API 命名 | 沿用现有符号名（不改名），只在 crate 根 re-export；改名留到 v1 评审 |
| D-5 | 过渡缝 7 项是否接受（§3.3 #5） | 接受：`#[doc(hidden)] pub`，S3 收回；不进 API 文档 |