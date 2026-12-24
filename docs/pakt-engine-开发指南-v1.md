# `pakt-engine` 开发指南 v1

> 状态：**v0 读侧 API 已落地（S1）**，随 workspace `0.0.0-preview.1` 预览版线维护
> 日期：2026-12-24
> 适用对象：`pakt-engine` 内部维护者、`pakt-cli` 维护者、Opakt（`opakt-bridge`）及其他外部 Rust 消费者
> 参考：`docs/pakt-engine-API化改造参考方案-v1.md`、`docs/spec-pakt-1.md`、`docs/工程质量标准-v1.md`、`docs/backlog.md`

本指南同时承担两份职责：

1. **对外开发者文档**：告诉调用方 v0 承诺了哪些 API、保证什么、不保证什么、怎么接。
2. **维护者扩展手册**：说明 crate 的结构、兼容规则、测试门禁和"加一个新功能"的固定动作，保证后续增量功能（写侧、提取、repair/rekey、进度/取消）能小步、可回归地加进来。

> 当前仓库仍为私有，`pakt-engine` 尚未发布到 crates.io（外部可消费形态 D-1 待拍板，见 §8）。本指南里的接入示例在原型期使用 workspace 内 path 依赖。

---

## 1. 定位与边界

`pakt-engine` 是 `pakt` CLI 与 Opakt 前端共用的 **PAKT-1 归档引擎 Rust 库**：

| 负责 | 不负责 |
|---|---|
| 超块 / 密钥槽解锁、签名块校验 | 命令行参数解析、交互提示、`PAKT_PASSWORD` |
| 目录 / 清单 / FEC 表 / 字典表校验 | 终端输出文案、退出码映射 |
| 压缩编解码、过滤器、砖 AEAD 校验、Merkle 根 | UI 状态机、任务队列、`operation_id`、进度事件 |
| 位置读源（`BrickSource` / `MemorySource` / `FileSource`） | 异步运行时（不引 tokio / async） |
| 整档验证、随机访问流式读取指定成员 | 文件系统原子发布、权限/mtime 回填（S2 起才迁入） |
| （S2+）打包、目录提取、repair、rekey、签名写入 | C ABI / FFI、CLI `--json` / JSON-RPC（明确不做） |

**架构约束（不可破）**

- `pakt-engine` 只向下依赖 `pakt-spec`、`pakt-crypto`、`pakt-filters`（及既有锁定第三方库），**不得依赖 `pakt-cli`**；CI 用 `cargo tree -p pakt-engine --edges normal --locked | grep -q pakt-cli` 断言。
- `#![forbid(unsafe_code)]`；库代码不新增 `unwrap` / `expect` / `panic!`（测试除外）。
- CLI 与 Opakt 的差异（默认 codec、退出码、文案）留在调用方：**库默认 `STORE`，CLI `pack` 默认 PaktLZ FAST** 这类双轨由调用方显式选。
- 冻结字节（`docs/spec-pakt-1.md`、`vectors/v0..v9`、22 个错误码）不因库改造而变。

---

## 2. 接入

### 2.1 平台与工具链

- **仅支持 64 位目标**：`pakt-spec` 的 `compile_error!` 会拒绝 32 位目标，`pakt-engine` 传递依赖它。
- **Rust 最低版本 `1.92`**（workspace `rust-version`）；仓库开发与完整 CI 固定 `1.100.1`（`rust-toolchain.toml`）。
- 当前不支持 Android/mobile 的编译与实机验证（Android 8+ 原型在 backlog）。

### 2.2 Cargo 依赖

原型期（本地 path，被依赖 commit 需在 Opakt 侧记录）：

```toml
[dependencies]
pakt-engine = { path = "../pakt/crates/pakt-engine" }
```

v0 根导出已包含读侧全部所需类型：

- 明文 / 口令：只依赖 `pakt-engine` 即可（`Secret::Plaintext` / `Secret::Password(&str)`）。
- 收件人公钥：`Secret::RecipientPublicKeys(&[[u8; 32]])`，只需 `pakt-engine`。
- 身份文件（`Secret::Identity(&Identity)`）：`Identity` 类型来自 `pakt-crypto`（v0 未 re-export），需要同名同位 crate 级依赖 `pakt-crypto` 并按 workspace 精确 pin 同版本；**不要自己解析 `PAKTKEY1` 格式**。
- 函数返回/字段里的 `Superblock`、`Argon2Params` 等格式类型同样来自 `pakt-spec` / `pakt-crypto`；正常字段访问无需显式命名类型，需要命名时再加对应依赖。

依赖规则：整个 workspace 第三方依赖用 `=` 精确 pin 且 `Cargo.lock` 入库，**不要**在调用方追加不同版本。

### 2.3 版本与兼容速览

- 目前版本 `0.0.0-preview.1`，`0.x` 预览语义：**冻结格式与错误码不变；Rust API 在 0.x 允许 minor 破坏，但必须写入 `CHANGELOG.md` 并同步调用方 pin；patch 只增不改。**
- 根导出（crate root `pub use`）以外的 `pub` 项（含 `#[doc(hidden)]`）**不是承诺面**，可随版本改。

---

## 3. 快速开始

最小完整流程：`FileSource::open` → `inspect`（未认证元数据）→ `verify`（整档验证）→ `ArchiveReader::open` → `find_file` → `stream_file_with_options`。下面是 `crates/pakt-engine/tests/v0_public_api.rs` 与 `crates/pakt-engine-smoke/src/main.rs` 中已验证过的调用形状：

```rust
use pakt_engine::{
    inspect_archive_source, verify_archive_source_with_options, ArchiveReader, FileSource,
    ReadOptions, Secret,
};
use std::path::Path;

fn read_member(archive: &Path, password: Option<&str>, member: &str) -> Result<Vec<u8>, pakt_engine::StreamError> {
    let secret = match password {
        Some(pw) => Secret::Password(pw),
        None => Secret::Plaintext,
    };

    let source = FileSource::open(archive).map_err(pakt_engine::StreamError::Pakt)?;
    let len = source.len();

    // 1) 未认证元数据：只读文件末尾 1024 B 超块对，不证明真实性/完整性
    let _info = inspect_archive_source(&source, len).map_err(pakt_engine::StreamError::Pakt)?;

    // 2) 整档验证：全部砖 AEAD、Merkle 根、FEC parity_mac、sb_mac、签名块（如有）
    let summary = verify_archive_source_with_options(
        &source,
        len,
        secret,
        None, // expect_root：调用方有外部记录的 Merkle 根时传 Some(root) 防整段替换
        ReadOptions::sequential(),
    )
    .map_err(pakt_engine::StreamError::Pakt)?;

    let _ = &summary.merkle_root;

    // 3) 随机访问：open 解锁并校验结构/目录/清单/字典，但不做整档校验
    let reader = ArchiveReader::open(source, len, secret).map_err(pakt_engine::StreamError::Pakt)?;
    let index = reader
        .find_file(member)
        .ok_or_else(|| pakt_engine::StreamError::Pakt(pakt_engine::PaktError::new(
            pakt_engine::ErrorCode::Arg, "member not found",
        )))?;
    if reader.entries()[index].kind != 1 {
        return Err(pakt_engine::StreamError::Pakt(pakt_engine::PaktError::new(
            pakt_engine::ErrorCode::Arg, "not a regular file",
        )));
    }

    let mut out = Vec::new();
    reader.stream_file_with_options(index, &mut out, ReadOptions::sequential())?;
    Ok(out)
}
```

要点：

- `ArchiveReader::open` 吃掉 `source` 的所有权；需要复用同一源做 verify 时，先 verify 再 move。`MemorySource::new(&bytes)` 同理传值或 `&source`（`&T: BrickSource` 已实现）。
- `stream_file_with_options` **边解码边写 `out`**；`size` 与 `content_hash` 在**写完后**才校验。要落盘时必须写临时文件，`Ok(n)` 之后再原子发布；返回 `Err` 时 `out` 里可能已有部分字节，不能提交。
- `ReadOptions::with_threads(n)` 的 `n` 是上限而非保证：有效并发 = `min(threads, total_bricks, 64, max_inflight_mem_kib / 单砖预算)`，且至少 1。

更多可运行示例见：

- `crates/pakt-engine-smoke/src/main.rs`（只依赖 `pakt-engine` 的独立消费端 CLI）
- `crates/pakt-engine/tests/v0_public_api.rs`（公共面集成测试）

---

## 4. 安全语义：四个结论不能混用

调用方（尤其是 Opakt UI）必须按四种状态分别展示，**不能合并成一个"安全"**：

| 状态 | 引擎依据 | 引擎保证 | 不能宣称 |
|---|---|---|---|
| ① 元数据可读 | `inspect_archive_source` 成功 | 解析出末尾超块字段；**未认证、未解锁**，连目录/清单都没校验 | 不能说"结构校验通过"或"完整校验通过" |
| ② 可打开 / 可列成员 | `ArchiveReader::open` 成功 | 解锁成功；超块/偏移/世代链/签名块（如有）/`sb_mac`/槽区与 FEC 表/静态目录 hash 通过；清单、字典表与跨表规则通过 | 不能写"整档校验通过"；未读的砖未验 |
| ③ 所选成员读出 | `stream_file_with_options` 返回 `Ok(n)` | 覆盖该成员的砖 AEAD、帧/过滤器解码、`size`；若清单记录 `content_hash` 则校验（不符 `E_HASH_MISMATCH`） | 不覆盖其他成员，不等于整档校验 |
| ④ 整档完整 | `verify_archive_source_with_options` 返回 `Ok(VerifiedSummary)` | 全部砖 AEAD、Merkle 根（含 `expect_root` 匹配如有）、FEC `parity_mac`、`sb_mac`、签名块结构/密码学有效性（如有签名） | 不证明发布者身份可信 |

**签名信任由调用方判定**：`VerifiedSummary::signature_fingerprint: Option<[u8; 32]>` 只是"已通过双算法验签的密钥指纹"，不是信任结论。调用方拿它和自己的信任锚（指纹白名单）比较后，才能展示"签名有效且可信"。

**密钥边界**：

- `Secret<'a>` 只借用凭据（`Plaintext` / `Password(&str)` / `RecipientPublicKeys(&[[u8; 32]])` / `Identity(&Identity)`），不复制、不序列化；口令/身份的生命周期由调用方管理，调用方不要在日志/错误里打印口令。
- DEK 只在 `ArchiveReader` 内部持有（`Zeroizing`），不对外暴露；解锁派生临时 key 用完清零。

---

## 5. 错误模型

```rust
pub struct PaktError {
    pub code: ErrorCode,       // 22 个冻结错误码，契约
    pub context: &'static str, // 固定短诊断串，不承诺逐字稳定、不承诺长期语义
}
```

- **`code` 是契约**（数值与 `name()` 冻结）；`context` 只用于日志/调试，调用方**不要解析 `context` 做分支**。
- `PaktError` 为 `Copy`，`Display` 形如 `E_BRICK_AUTH (0x0d): brick AEAD authentication failed`。
- `StreamError::{Pakt(PaktError), Io(std::io::Error)}`：`ArchiveReader::stream_file*` 与写侧流式接口用它区分"协议/认证错误"与"调用方提供的 `Write` 失败"。

**错误类型出现位置（v0 现状，S2/S3 统一前如此）**

| 入口 | 错误类型 | 说明 |
|---|---|---|
| `FileSource::open` | `PaktError` | 已知债务：打开/stat 的 I/O 失败被映射成 `E_TRUNCATED` + 固定 `context`（见 §9） |
| `ArchiveReader::open` / `find_file`+边界检查 | `PaktError` | 源 I/O 失败同样以 `PaktError` 形式返回 |
| `inspect_archive_source` / `verify_archive_source_with_options` / `verify_archive_source_full` | `PaktError` | 含源读 I/O（以 `PaktError` 形式） |
| `stream_file` / `stream_file_with_options` | `StreamError` | `Io` 仅指 `out.write` 失败 |

**22 个冻结错误码**（`ErrorCode::code()` / `name()`）：

| code | 名称 | 典型场景 |
|---:|---|---|
| 0x01 | `E_FORMAT` | 格式/结构非法、清单/目录/参数形状错误；`ArchiveReader::stream_file*` 的成员索引越界或选中非普通文件（目录） |
| 0x02 | `E_TRUNCATED` | 归档截断（或 v0 的 `FileSource` I/O 债务，见 §9） |
| 0x03 | `E_MAGIC` | 魔数/签名密钥文件 magic 错 |
| 0x04 | `E_VERSION` | 版本不支持 |
| 0x05 | `E_FLAG_UNKNOWN` | 未知标志位 |
| 0x06 | `E_CANON` | 规范排序/唯一性违反（如 `stripe_id` 非严格升序） |
| 0x07 | `E_SUITE_UNSUPPORTED` | 密码套件不支持 |
| 0x08 | `E_KDF_RANGE` | KDF 参数越界 |
| 0x09 | `E_UNLOCK_FAILED` | 口令/身份/密钥槽解锁失败 |
| 0x0A | `E_HASH_MISMATCH` | 目录/FEC 表/槽区/文件 `content_hash` 不符 |
| 0x0B | `E_SB_MAC` | 超块 MAC 不符 |
| 0x0C | `E_BRICK_HEADER` | 砖头字段/范围与目录不符 |
| 0x0D | `E_BRICK_AUTH` | 砖 AEAD 认证失败（payload 篡改）、`parity_mac` 不符 |
| 0x0E | `E_CODEC` | 压缩解码失败 |
| 0x0F | `E_FRAME` | 帧头/帧结构非法 |
| 0x10 | `E_RAW_LEN` | 解码后原始长度不符 |
| 0x11 | `E_QUOTA` | 超声明配额/解码内存上限 |
| 0x12 | `E_MERKLE` | Merkle 根/叶不符 |
| 0x13 | `E_PATH` | 成员路径非法/不安全 |
| 0x14 | `E_ARG` | 调用参数非法（如 `ReadOptions` 的 `threads == 0`） |
| 0x15 | `E_LOCAL_BUDGET` | 本地预算不足 |
| 0x16 | `E_SIGNATURE` | 签名块/双签验签失败 |

> 在真机运行时尚未全部有负向断言的码，覆盖状态以 `docs/错误码负向覆盖表-v2.md` 为准；本表只描述语义。
>
> CLI 的退出码映射（**留给调用方**）：`E_ARG` → `2`，其他 `E_*` → `code()` 数值，源 I/O 失败 → `2`。Opakt 应把 `ErrorCode` 映射成 UI 文案与建议，不要透传 `context` 原文。

---

## 6. v0 公共 API 参考（crate 根 re-export）

`crates/pakt-engine/src/lib.rs` 根部的 `pub use` 即 v0 承诺面。其余 `pub` 项（模块路径下的 legacy `archive` 构建器、`M1StreamingArchive`、`stream::open_archive_path`、`OwnedManifest`、`layout::VerifyPhase`、`testutil`、`#[doc(hidden)]` 过渡缝）**不承诺**，随实现调整。

### 6.1 符号总表

| 符号 | 签名 / 形态 | 说明 |
|---|---|---|
| `Secret<'a>` | `Plaintext` / `Password(&'a str)` / `RecipientPublicKeys(&'a [[u8; 32]])` / `Identity(&'a Identity)` | 凭据借用，`Copy` |
| `BrickSource` | `trait: Sync { fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), PaktError> }` | 位置读源；`&T: BrickSource` 已实现 |
| `MemorySource<'a>` | `MemorySource::new(bytes: &'a [u8]) -> Self` | 内存源（越界读返回 `E_FORMAT`） |
| `FileSource` | `FileSource::open(path: &Path) -> Result<Self, PaktError>`；`len() -> u64`；`is_empty() -> bool` | 基于 `pread`/`seek_read` 的位置读 |
| `ReadOptions` | 字段 `threads: usize`、`max_inflight_mem_kib: u64`；`Default`、`sequential()`、`with_threads(n)`、`new(threads, budget)`；`validate()`、`effective_slots(total_bricks, reserve_kib)` | 读并发上限与在途窗口预算 |
| `DEFAULT_READ_THREADS` | `usize = 1` | 默认读并发 |
| `DESKTOP_READ_WINDOW_BUDGET_KIB` | `u64 = 98_304`（96 MiB） | 桌面端在途窗口默认预算 |
| `inspect_archive_source` | `fn<S: BrickSource + ?Sized>(source: &S, file_len: u64) -> Result<InspectInfo, PaktError>` | 免密钥、**未认证**的元数据 |
| `InspectInfo` | `file_len: usize`、`superblock_offset: usize`、`mirror_offset: usize`、`used_mirror: bool`、`superblock: Superblock` | 只读末尾 1024 B 超块对的结果 |
| `verify_archive_source_with_options` | `fn<S: BrickSource + ?Sized>(source: &S, file_len: u64, secret: Secret<'_>, expect_root: Option<[u8; 32]>, options: ReadOptions) -> Result<VerifiedSummary, PaktError>` | 整档验证（完整单遍校验） |
| `verify_archive_source_full` | `fn<S: BrickSource + ?Sized>(source: &S, file_len: u64, secret: Secret<'_>, expect_root: Option<[u8; 32]>) -> Result<VerifiedSummary, PaktError>` | 顺序版整档验证（等价 `ReadOptions::sequential()`） |
| `VerifiedSummary` | `entries: Vec<VerifiedSummaryEntry>`、`name_policy: u8`、`merkle_root: [u8; 32]`、`used_mirror: bool`、`superblock: Superblock`、`signature_fingerprint: Option<[u8; 32]>` | 仅在整档验证通过时返回 |
| `VerifiedSummaryEntry` | `path: String`、`kind: u8`、`size: u64`、`mode: u16`、`mtime_ns: i64` | 验证摘要里的成员元数据 |
| `ManifestFileMeta` | `kind: u8`（1=文件，2=目录）、`path: String`、`mode: u16`、`mtime_ns: i64`、`size: u64`、`content_hash: Option<[u8; 32]>` | `ArchiveReader::entries()` 返回的成员元数据 |
| `ArchiveReader<S: BrickSource>` | `open(source: S, file_len: u64, secret: Secret<'_>) -> Result<Self, PaktError>`；`entries()`、`find_file(path)`、`name_policy()`、`used_mirror()`、`superblock()`、`stream_file(entry_index, out)`、`stream_file_with_options(entry_index, out, options)` | 随机访问读；**open 不做整档校验** |
| `PaktError` / `ErrorCode` | re-export 自 `pakt-spec` | 见 §5 |
| `StreamError` | `Pakt(PaktError)` / `Io(std::io::Error)` | 见 §5 |

### 6.2 `Secret`：四种凭据

- `Secret::Plaintext`：未加密归档（仍做砖头/结构/Merkle/签名校验）。
- `Secret::Password(&str)`：口令解锁密钥槽（Argon2id）。
- `Secret::RecipientPublicKeys(&[[u8; 32]])`：按收件人公钥尝试槽位，不泄露私钥。
- `Secret::Identity(&Identity)`：身份文件解锁；`Identity` 来自 `pakt-crypto`。

同一 `Secret` 值可重复使用（`Copy`）于 verify 与 open；哪个变体能解锁由归档密钥槽决定，错误时为 `E_UNLOCK_FAILED`。

### 6.3 `BrickSource`：自定义源（内存 / 文件 / 自研）

`FileSource` / `MemorySource` 覆盖桌面常见场景。若 Opakt 要让引擎直接读自己持有的文件描述符/内存映射，实现 `BrickSource`：

- `read_at(offset, buf)` 必须把 `buf` **完整填满**或返回错误；不得改变共享游标（可并发调用，`Sync`）。
- 偏移或长度越界建议返回 `E_TRUNCATED` 或 `E_FORMAT`（`MemorySource` 越界为 `E_FORMAT`）；v0 没有独立 `Io` 错误类别。
- 调用方负责保证源长度稳定；`file_len` 参数由调用方传入，`ArchiveReader` 不会重新 stat。

### 6.4 `ReadOptions`：并发上限与内存预算

- `ReadOptions::sequential()`：`threads = 1`，窗口预算 `DESKTOP_READ_WINDOW_BUDGET_KIB`（96 MiB）。既有单线程调用等价于 `Default`。
- `ReadOptions::with_threads(n)`：请求最多 `n` 个在途砖解码，共享 96 MiB 预算。
- `ReadOptions::new(threads, max_inflight_mem_kib)`：自定义预算，供低内存宿主（未来 Android）使用。
- `effective_slots(total_bricks, single_brick_reserve_kib)`：`threads` 只是上限，实际并发受砖数、`MAX_READ_SLOTS = 64` 与预算约束，结果至少为 1（只要 `threads > 0` 且砖数 > 0）；`threads == 0` 在 `validate()` 报 `E_ARG`。
- 单砖预算来自归档超块 `max_decoder_mem_kib` 与编解码器上限（`pipeline::single_brick_limit_kib` 可查，属非承诺内部项）；调度器保证输出仍按清单 extent 顺序写到调用方 `out`。
- **不提供**进度回调与取消 token（S4 待 Opakt 事件模型冻结后以新方法加入）。

### 6.5 函数与 `ArchiveReader` 细节

- `inspect_archive_source(source, file_len)`：
  - 只读取 `[file_len - 1024, file_len)` 的超块对；`file_len < 1024` 返回 `E_TRUNCATED`；不读目录/清单/砖。
  - `InspectInfo.used_mirror` 表示选中了镜像超块；`superblock` 是解析出的 `Superblock` 结构（未做签名/MAC 校验）。
  - 适用于"打开前快速侧写"（世代号、砖数、是否签名/FEC 等字段自 `superblock` 读取），**不能**用于放行或判定完整性。
- `verify_archive_source_with_options(source, file_len, secret, expect_root, options)`：
  - 解锁 → 目录/槽区/FEC 表检查 → 清单/跨表检查 → 全部砖逐砖 AEAD + 解帧 + `content_hash` 重算 → Merkle 根（有 `expect_root` 时额外交比）→ FEC `parity_mac` → 签名块（如签名）→ `sb_mac`，全部通过才返回 `Ok(VerifiedSummary)`。
  - `expect_root: Some(root)` 用于防整段替换：调用方需从受信渠道（外部记录/签名清单等）拿到期望的 Merkle 根；`None` 表示只信归档自洽。
  - 读并发与在途内存由 `options` 控制；不保留解出的文件数据，只留摘要。
- `verify_archive_source_full(...)`：不带 `options` 的顺序版，等价 `verify_archive_source_with_options(..., ReadOptions::sequential())`。
- `ArchiveReader::open(source, file_len, secret)`：解锁并装载超块、目录、清单、字典表；**不读取数据砖、不做整档校验**。成员按清单规范路径（升序）排列。
- `ArchiveReader::entries()` 返回全部成员（文件+目录，规范顺序）；`find_file(path)` 按**精确规范路径**二分查找返回 `entry_index`（目录也可找到，但 `stream_file*` 对其返回 `E_FORMAT`）。
- `stream_file_with_options(entry_index, out, options)`：按该成员的 extent 顺序流式解码写出并返回写入字节数；只读取覆盖该成员的砖；写完校验 `written == entry.size`（否则 `E_FORMAT`）及 `content_hash`（如有记录，`E_HASH_MISMATCH`）。
  - 输出是**边解边写**，错误时不回滚 `out`（见 §3 要点）。
  - 多线程只并行"同一成员的连续 extent 段"对应的砖解码，写出顺序始终是单一写线程的清单顺序。
- `stream_file(entry_index, out)`：等价 `stream_file_with_options(..., ReadOptions::sequential())`。
- `name_policy()`：清单的名称策略字节（1=严格规范；0=loose，v0 引擎不拒绝，由宿主的平台策略决定是否能落盘——参考 `pakt-spec::name_policy`）；`used_mirror()` / `superblock()` 暴露打开时的超块来源。

---

## 7. 与 CLI 的对应关系

| CLI 行为 | 引擎入口 | CLI 保留的职责 |
|---|---|---|
| `pakt inspect ARCHIVE` | `inspect_archive_source(&FileSource, len)` | 参数、`PAKT_PASSWORD` 规则、文本输出 |
| `pakt verify ARCHIVE [--threads N] [--expect-root] [--trust]` | `verify_archive_source_with_options` | 根/指纹解析、`--trust` 信任判定、退出码、文本 |
| `pakt list ARCHIVE` | `ArchiveReader::open` + `entries()` | 输出格式 |
| `pakt extract ARCHIVE -C DIR MEMBER...` | `ArchiveReader::open` + `find_file` + `stream_file_with_options` | 安全路径 join、覆盖策略、临时文件/原子发布、权限/mtime（S2 起迁引擎） |
| `pakt pack` / `pakt repair` / `pakt rekey` / `pakt sign` | **S1 仍直接调用 `pakt-cli` 内的宿主代码**（内部经 `pakt_engine` 模块或过渡缝） | 这些写/修复/轮换接口尚未进入 v0 承诺面（S2/S3） |

- `pakt-cli` 现在只是薄壳：`crates/pakt-cli/src/lib.rs` 用 `pub use pakt_engine::{archive, codec, fec_writer, hexutil, layout, paktlz, pipeline, signature, source, stream};` 保留旧路径（供既有测试、`pakt-conformance`、`pakt-fuzz`）。
- `pakt-conformance` 与 `pakt-fuzz` 已改为直接依赖 `pakt-engine`；仅 `cli::run`、`repair`、`rekey` 仍用 `pakt-cli`。
- 退出码映射在 `pakt-cli/src/error.rs`：`CliError::pakt` 对 `E_ARG` 映射 2、其余映射 `code()`；`CliError::io` 映射 2；源 I/O 通过内部 `is_source_io_error` 识别的过渡逻辑留在 CLI。

---

## 8. 外部发布形态（D-1，待拍板）

Opakt 要开源而 `ashes68/pakt` 目前私有，**开源 Opakt 的 clean clone 不能用 path 依赖私有目录**。三个选项：

| 方案 | 做法 | 状态 |
|---|---|---|
| A. crates.io | 按依赖顺序发布 `pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine` | 推荐；需补 `description`/`license`/`repository`/`readme`、`version + path` 双写依赖、`cargo package --list` / `publish --dry-run` |
| B. 仓库公开 + git tag | 公开 Pakt 后 `git = "...", tag = "v0.0.0-preview.N"` | 需按路线图重新评估公开门禁 |
| C. 仅 path / vendored | 原型期本地 path | **当前状态**；只限 S1/S2 原型，禁止用于 Opakt 对外 CI/发行 |

决定前：Opakt 需在自身文档/锁文件记录所依赖的 Pakt commit；`pakt-engine` 的 Cargo 元数据保持最小（`publish` 未禁用，供方案 A 直接使用）。

---

## 9. 当前限制与已知接口债务（S1 记录，不装成已解决）

1. **`FileSource::open` 的 I/O 错误伪装成协议错误**：打开/stat 失败返回 `E_TRUNCATED` + 固定 `context`（`"failed to open brick source"` 等），源读失败返回 `E_TRUNCATED` + `"source positional read failed"`。Opakt 目前无法仅凭 v0 API 区分"磁盘权限/拔盘"与"归档截断"；CLI 通过内部 `is_source_io_error` 转 exit 2。S2/S3 引入引擎级 `Io` 错误时统一并单独冻结，调用方在此之前可先用 `std::fs::metadata` 预检存在性与类型（CLI 的 `paths::open_archive_source` 即如此）。
2. **错误风格不统一**：`verify_archive_source_with_options` 返回 `PaktError`（源 I/O 也在其中），`ArchiveReader::stream_file_with_options` 返回 `StreamError`（`Io` 可区分写出失败）。
3. **`InspectInfo` 的偏移/长度为 `usize`**：64 位限定下无碍；若将来 FFI 需要改 `u64`（破坏性，走 minor）。
4. **`verify_archive_source_observed` 与 `VerifyPhase` 未进入 v0 承诺面**：目前只提供粗阶段（`Other/Read/Open/Decode/Filter/Aggregate`），不是百分比进度；S4 进度接口以新方法加入。
5. **`ArchiveReader::open` 不做整档校验**、`stream_file` 只保证目标成员——调用方必须按 §4 四态展示，不能把 "open ok" 写为"完整校验通过"。
6. **`Identity` / `Superblock` 等字段类型未全部 re-export**：需要显式命名时加同版本 `pakt-crypto` / `pakt-spec` 依赖（见 §2.2）。
7. **没有异步/取消/进度**：同步阻塞 API；Opakt 需在 `opakt-bridge` 的阻塞线程池/后台任务中调用，并自行承接取消语义（v0 无法中途取消）。
8. **写侧、提取落盘、repair、rekey、sign 未进承诺面**：它们随文件进入了 `pakt-engine` 但签名/行为未冻结为公开契约（`M1StreamingArchive`、`archive` legacy 构建器等）；Opakt 不得直接调用，等 S2/S3 正式收口。

---

## 10. 维护者扩展指南（后续增量功能怎么加）

### 10.1 crate 结构

| 文件（`crates/pakt-engine/src/`） | 职责 | v0 状态 |
|---|---|---|
| `lib.rs` | crate 文档、模块声明、**v0 承诺面 re-export** | 承诺面入口 |
| `stream.rs` | 解锁、整档验证、`ArchiveReader`、`inspect`、`M1StreamingArchive`（写侧 push 模型）、过渡缝 | 读侧符号已承诺；写侧未承诺 |
| `archive.rs` | `Secret`、`InspectInfo`、legacy 内存构建/验证器、槽位/密钥材料辅助 | 仅 `Secret` / `InspectInfo` 承诺 |
| `source.rs` | `BrickSource`、`MemorySource`、`FileSource`、`is_source_io_error`（过渡缝） | 承诺（除过渡缝） |
| `pipeline.rs` | `ReadOptions`、并发调度窗口 | 承诺（除内部项） |
| `layout.rs` | 静态布局校验、`VerifyPhase` | 内部 |
| `codec.rs` / `paktlz.rs` / `fec_writer.rs` | 压缩编解码、PaktLZ、FEC 写出 | 内部 |
| `signature.rs` | 签名块封装/验证、`seal_superblock`/`verify_signed_superblock`（过渡缝） | 内部 |
| `hexutil.rs` / `rand.rs` | 十六进制/随机字节小工具 | 内部 |
| `testutil.rs` | 测试用夹具构建器（feature `testutil`，`#[doc(hidden)]`） | 内部 |
| `tests/v0_public_api.rs` | 只走 crate 根导出的公共面集成测试 | 门禁 |

`pakt-cli` 里尚未迁入 engine 的宿主代码：`fsutil.rs`（原子写/权限/mtime/`TempGuard`）、`repair.rs`、`rekey.rs`、`rekey/`、`cmd/`（参数解析、输出、退出码）、`paths.rs`、`error.rs`。S2/S3 逐步把 `fsutil`、`repair`、`rekey`、签名胶水搬入 engine。

### 10.2 过渡缝（`#[doc(hidden)] pub`，S3 收回）

以下 7 组符号只为让 `pakt-cli` 的 `rekey` / `repair` / `cmd::sign` 在 S1 不改逻辑即可编译，**不属于 v0、不得在文档/示例/Opakt 中使用**：

- `archive::{DEFAULT_ARGON2, secret_material, unlock_slots}` 及 `SecretMaterial` 字段
- `signature::{seal_superblock, verify_signed_superblock}`
- `stream::{verify_archive_source_with_options_unlocked, unlock_for_repair, RepairArchive}`
- `source::is_source_io_error`

S3 把这些操作本身迁入 engine 后收回为 `pub(crate)` 私有。

### 10.3 加一个新公开 API 的流程（按顺序）

1. **判阶段**：读侧增强 → 直接做；写侧/提取/签名/repair/rekey → 等对应 S2/S3 范围；进度/取消 → 等 S4 事件模型。不要在 S1 风格下顺手加空 trait/占位参数。
2. **定承诺面**：是否必须从 crate 根导出？优先**新增**符号，不改既有签名；默认最小面。公开前先写清四件事：签名、错误码与失败语义、安全语义（哪些保证/哪些不保证）、内存/并发/预算影响。内部辅助保持 `pub(crate)` 或 `#[doc(hidden)]` 并加注释。
3. **错误**：只能复用 22 个冻结 `ErrorCode`；确需新类别 → 先走勘误/规范流程升 `vector_set`，不能私自在 engine 新增错误码。新接口优先统一返回 `PaktError`；涉及调用方 `Write` 时用 `StreamError`。
4. **实现与可见性**：不引入 `unsafe`、不新增第三方依赖；新增宿主行为（临时文件/原子发布）先在 engine 内建 `host` 模块（S2 计划），不要从 `pakt-cli` 反向依赖。
5. **测试（三层）**：
   - `src/` 内单测：内部逻辑、负向分支、边界；
   - 若进根承诺面：在 `crates/pakt-engine/tests/` 新增/扩展集成测试，**只 `use pakt_engine::{...}` 根导出**（自造夹具如需 builder 请继续用 `archive::` 内部实现或 feature `testutil`，并在测试注释声明它是实现细节）；
   - 若改读侧消费链：更新 `crates/pakt-engine-smoke` 并在 CI "Engine consumer smoke" step 跑通（正向 + 负向）。
6. **回归与门禁**（见 §11）：`fmt`、`clippy -D warnings`、`cargo test --workspace --locked --offline`、`release` 构建、Rust 向量 `v0..v9`、独立 Python `verify_vectors*.py`、Windows + WSL 双端。**不得修改 `vectors/` 或既有断言**（只增测试）。
7. **性能**：动到热路径（`stream.rs` 读侧、`codec`/`paktlz`、`pipeline` 调度）时做同机同批 A/B：基线 vs 候选 release，每项 5 次交替，保留原始 JSON 到 `docs/bench-results/`，报中位并区分库读/CLI 读、热缓存、文件系统；越线口径（吞吐 −5% / 耗时 +5% / 体积 +3%）触发复查；无效优化回退。
8. **文档同步（同一提交）**：
   - 本指南 §6/§9 更新 API 表与债务；
   - `CHANGELOG.md` 写一条（含是否破坏 0.x API、是否需要同步 Opakt pin）；
   - `docs/开发进度.md` 追加记录（证据、测试数、未做项如实写）；
   - `docs/backlog.md` 对应项状态更新；
   - 如新增/修改 `#[doc(hidden)]` 过渡缝，在 §10.2 与代码注释同步。
9. **提交**：小步一个本地提交（S1b 这类大迁移允许单步大 diff，但前置/后置文档分开）；推送远端前征得用户确认。

### 10.4 从 `pakt-cli` 往 engine 迁移的纪律（S2/S3 适用）

- 用 `git mv` 保留历史；迁移提交尽量"**只搬不改逻辑**"，先加 `#[doc(hidden)]` 过渡缝或 re-export 保证全绿，再在下一个小步清理。
- 迁入前扫描并剥离：`CliError`、`println!`/`eprintln!`、`std::env::var`、`process::exit`、`std::process::exit` 依赖；宿主提示（如临时目录命名）抽成本地模块（如 `rand.rs`）。
- CLI 的默认值/输出/退出码保持不变；CLI 侧保留 `pub use pakt_engine::{...}` 兼容旧路径，直到确认 conformance/fuzz/测试全部切到直接依赖。
- 过渡缝每收回一项：删 `#[doc(hidden)]`、改回 `pub(crate)`、确认 `pakt-cli` 不再引用、更新 §10.2 表。

### 10.5 后续里程碑预留（尚未实现，现在不写代码）

| 阶段 | 范围 | 预留接口方向 |
|---|---|---|
| S2 | 写侧打包、目录提取与本地发布、`host` 模块（原子写/临时文件/权限 mtime）、统一引擎 `Io` 错误 | `PackOptions`（**codec 默认 STORE**）、push 或路径入口、`PackSummary`、`ExtractReport`；`fsutil` 析出 `pakt-engine::host`；I/O 错误不再借用 `E_TRUNCATED` |
| S3 | 签名写入、`repair`、`rekey` 公开类型化接口，收回 §10.2 过渡缝 | `RepairOutcome { repaired, mode: Keyed(verified) \| NoKeyStructuralOnly }`、`RekeyOptions`/`RekeySummary` |
| S4 | 进度与协作式取消 | 以新方法/新选项加入 `ProgressObserver`/`CancelToken`，只在砖/条带/64 KiB 边界检查；不破坏 v0 |
| 不做 | C ABI / FFI、CLI `--json` / JSON-RPC、`pakt-core`/`pakt-host` 拆分 | 确需 FFI 时放 Opakt `opakt-bridge` 或独立 `pakt-capi` 薄层 |

---

## 11. 测试与门禁（维护者）

### 11.1 每步必跑

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo build --release --workspace --locked --offline
cargo run --release --locked --offline -p pakt-conformance --bin pakt-vectors -- check vectors/v0   # v0 … v9 各一次
.venv\Scripts\python.exe tools\verify_vectors.py                                      # v0
.venv\Scripts\python.exe tools\verify_vectors_v1.py                                   # … v9 同 CI
```

- WSL Ubuntu-26.04 副本 `~/pakt` 同样跑一遍（含 `cfg(unix)` 用例；WSL 基线 334 项，Windows 329 项）。
- 改了 `.github/workflows/ci.yml`：`actionlint .github/workflows/ci.yml`。
- 本地 `git diff --check`。

### 11.2 独立消费端 smoke（证明不依赖 `pakt-cli`）

`crates/pakt-engine-smoke`（`publish = false`，`Cargo.toml` **只依赖 `pakt-engine`**）：

```text
pakt-engine-smoke ARCHIVE (--plaintext | --password PW) [--member PATH] [--out FILE] [--expect FILE]
```

- 成功依次打印 `inspect: ok …` / `verify: ok …` / `open: ok …` / `extract: ok …`（带 `--expect` 时 `match: ok`），退出 0；
- 协议错误打印 `error: E_… (0x..): …`，退出码为 `ErrorCode::code()` 数值；本地 I/O / 用法错误退出 1。

CI 的 **"Engine consumer smoke (pakt-engine only, no pakt-cli)"** step（在 CLI smoke 后）复检：

1. 用 release `pakt pack` 造夹具 → smoke 正向：inspect/verify/open/list/extract 字节一致；
2. 翻转归档中点字节 → smoke 必须非零退出且 stderr 含 `E_BRICK_AUTH`；
3. `cargo tree -p pakt-engine --edges normal --locked` 与 `-p pakt-engine-smoke` 均不含 `pakt-cli`。

`E_HASH_MISMATCH` 负向当前只在 `stream::tests` / CLI 测试与本 crate 集成测试中覆盖，smoke 尚未单独构造该夹具（见 `docs/backlog.md` 记录）。

### 11.3 依赖方向与源约束（人工复核项）

- `cargo tree -p pakt-engine --edges normal --locked` 不含 `pakt-cli`。
- `crates/pakt-engine/src/` 扫描：无 `CliError`、无 `println!`/`eprintln!`、无 `std::env::var`、无 `process::exit`（`fec_writer.rs` 的 `temp_dir`/`pid` 例外，属临时 spool 文件命名）。
- `pakt-engine` `Cargo.toml` 只有 feature `testutil`（空 feature，仅打开 `#[doc(hidden)] pub mod testutil`）。

---

## 12. 变更记录

| 版本 | 日期 | 内容 |
|---|---|---|
| v1 | 2026-12-24 | 首版：S1 读侧 v0 承诺面、安全四态、错误模型、并发/内存预算、CLI 对应、D-1 形态、已知债务、扩展 checklist 与门禁 |