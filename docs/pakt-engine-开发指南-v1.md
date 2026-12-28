# `pakt-engine` 开发指南 v1

> 状态：**v0 读侧 API（S1）+ S2 写侧/提取与 host + S3 签名写入/repair/rekey + 密钥与密钥文件 API（API 化补遗）+ S4 进度/协作式取消 + 公开 push 式流写入器 + CLI 进度条与 Ctrl+C 取消接入 + PaktLZ FAST v2 及后续编解码热路径优化（位流未变）已落地；D-1 已定为 crates.io 方案 A：`v0.0.0-preview.3` 曾发布五个库 crate（`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-scheduler` → `pakt-engine`），发布后已将调度内核合并回 `pakt-engine` 内部 `scheduler` 模块，当前 `main` 的发布集合恢复为四个库 crate（`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine`；历史 `pakt-scheduler 0.0.0-preview.3` 保留不 yank，下一预览版不再发布）**，随 workspace `1.0.1` 稳定版线维护（`v1.0.0` 由预览线直接转正：规范字节、公共 API 与默认行为相对 `v0.0.0-preview.3` 之后的 `main` 不变，已知未完成项见 `docs/预览版功能与风险报告-v1.md` 与 `docs/路线图与预览版退出条件-v1.md#v100-exit`；`v1.0.1` 为维护版本，包含压缩率 opt-in 开关、自动分条带 FEC 与自适应砖目标、全量提取单遍融合/并行写入、PaktLZ FAST v3 与 `PAKT_EXTRACT_WRITE_THREADS` 旋钮，不改 PAKT-1 字节格式与 `1.x` 兼容承诺）；`main` 已合入原 `experiment/xz-tuning` 的 XZ 档位/预检回退、写侧并发 P1、P0 预留冻结、P2 `tuning` 规划 API、P3 短时阶段剖析与纯 STORE 封砖流水线、P4 单砖多帧并行解码与冷盘/慢存储读并发上限、历史 `pakt-scheduler` 独立 crate 抽取（已合并回内部 `scheduler` 模块）、资源/编码策略收口（`resources.rs`/`codec_policy.rs`）、`ExecutionPlan` 路线/预留/预算报告与 `stream` 子模块拆分、可选 `ExecutionReport`/`OperationContext` 执行记账与多帧峰值校准矩阵（`report.rs`、`pack_peak_probe`，P5/P5b：19 用例 × 3 平台 3 轮，PaktLZ/PaktLZ-HC 预留重校准）、可选 `async` feature 异步卸载接口（`future.rs`，P6）（架构边界见 `docs/ADR-0001-长期架构边界.md`）。
> 日期：2026-12-28（v1.39 修订于 2026-12-28）
> 适用对象：`pakt-engine` 内部维护者、`pakt-cli` 维护者、Opakt（`opakt-bridge`）及其他外部 Rust 消费者
> 参考：`docs/spec-pakt-1.md`、`docs/Pakt-M1-勘误-v0.1.md` / `docs/Pakt-M2-勘误-v0.2.md` / `docs/Pakt-M3-勘误-v0.3.md`、`docs/预览版功能与风险报告-v1.md`、`docs/路线图与预览版退出条件-v1.md`

本指南同时承担两份职责：

1. **对外开发者文档**：告诉调用方公开 API 承诺了哪些能力、保证什么、不保证什么、怎么接。
2. **维护者扩展手册**：说明 crate 的结构、兼容规则、测试门禁和"加一个新功能"的固定动作，保证后续增量功能（repair/rekey/签名写入、进度/取消等）能小步、可回归地加进来。

> 当前仓库已开源公开（2026-12-25 由私有转为公开）。D-1 已采用 **crates.io 方案 A**：`v0.0.0-preview.3` 发布时包含五个库 crate（`pakt-spec`、`pakt-crypto`、`pakt-filters`、`pakt-scheduler`、`pakt-engine`）；发布后 `pakt-scheduler` 已合并回 `pakt-engine` 内部 `scheduler` 模块（历史预览包保留在 crates.io、不 yank），当前 `main` 的发布集合为四个库 crate（`pakt-spec`、`pakt-crypto`、`pakt-filters`、`pakt-engine`，依赖链 `pakt-spec` → `pakt-crypto`/`pakt-filters` → `pakt-engine`；`0.0.0-preview.1`/`.2` 为前序预览版本）。外部调用方使用已发布 `version` 依赖（见 §2.2），workspace 内联调使用 path 依赖。

---

## 1. 定位与边界

`pakt-engine` 是 `pakt` CLI 与 Opakt 前端共用的 **PAKT-1 归档引擎 Rust 库**：

| 负责 | 不负责 |
|---|---|
| 超块 / 密钥槽解锁、签名块校验 | 命令行参数解析、交互提示、`PAKT_PASSWORD` |
| 目录 / 清单 / FEC 表 / 字典表校验 | 终端输出文案、退出码映射 |
| 压缩编解码、过滤器、砖 AEAD 校验、Merkle 根 | UI 状态机、任务队列、`operation_id`、自动生成进度文案 |
| 位置读源（`BrickSource` / `MemorySource` / `FileSource`） | 异步运行时依赖（不引 tokio / async-std / 全局线程池）；可选 `async` feature（P6）仅提供 std-only 线程卸载适配层，核心仍是同步 API |
| 整档验证、随机访问流式读取指定成员、S4 进度回调与协作式取消（`*_with_control`） | 强制中止正在进行的砖解码/系统调用、回滚已提交输出 |
| 路径打包（`pack_paths`/`pack_paths_with_control`）与公开 push 流写入器（`PushArchiveWriter`） | 参数语义（如 `--dedupe` no-op、CLI 默认 codec） |
| 目录/成员提取（`extract_archive`/`extract_archive_with_control`，安全路径、原子写、mtime/mode 回填与告警） | 逐条打印文案、环境变量口令解析 |
| 宿主基础件（`host`：原子写/无覆盖发布/临时文件/随机/权限 mtime） | repair / rekey 警告文案、`--confirm` 等 CLI 安全闸 |
| 签名写入（`sign_archive`）、原地 FEC 修复（`repair_no_key`/`repair_keyed`）、换密换钥（`rekey_archive`/`write_rekey_archive`）及其 `*_with_control` 受控入口 | 调用方自己的信任锚决策、取消后的业务态呈现 |
| 身份/签名密钥生成（`keygen_identity`/`keygen_signing_key`）与冻结密钥文件加载（`read_identity_key`/`read_signing_key`） | KMS/密钥托管、口令文件/环境变量解析、CLI `bench` 诊断与参数策略 |

**架构约束（不可破）**

- `pakt-engine` 只向下依赖 `pakt-spec`、`pakt-crypto`、`pakt-filters`（及既有锁定第三方库），**不得依赖 `pakt-cli`**；CI 用 `cargo tree -p pakt-engine --edges normal --locked | grep -q pakt-cli` 断言。
- `#![forbid(unsafe_code)]`；库代码不新增 `unwrap` / `expect` / `panic!`（测试除外）。
- CLI 与 Opakt 的差异（默认 codec、退出码、文案）留在调用方：**库默认 `STORE`，CLI `pack` 默认 PaktLZ FAST** 这类双轨由调用方显式选。注意库调用方一旦显式传 `Codec::PaktLz` 且 `compete: false`，归档数据帧层会自动做非竞争 PaktLZ 的大帧 STORE 预检与回退（见 §9 #15），这与纯编码器 `paktlz::encode_fast*` 的逐帧纯 PaktLZ 输出不同；显式 `compete: true` 时帧上限自动收敛到 4 MiB，且 >64 KiB 帧适用 64 KiB 样本 STORE 快速退出（见 §9 #16）。
- 冻结字节（`docs/spec-pakt-1.md`、`vectors/v0..v9`、22 个错误码）不因库改造而变。

---

## 2. 接入

### 2.1 平台与工具链

- **仅支持 64 位目标**：`pakt-spec` 的 `compile_error!` 会拒绝 32 位目标，`pakt-engine` 传递依赖它。
- **Rust 最低版本 `1.92`**（workspace `rust-version`）；仓库开发与完整 CI 固定 `1.100.1`（`rust-toolchain.toml`）。
- 当前不支持 Android/mobile 的编译与实机验证（Android 8+ 原型尚未纳入当前范围）。

### 2.2 Cargo 依赖

已发布到 crates.io（D-1 方案 A，2026-12-26 起；`v0.0.0-preview.3` 发布时为五个库 crate，含历史 `pakt-scheduler`；当前 `main` 的发布集合为四个库 crate `pakt-spec`/`pakt-crypto`/`pakt-filters`/`pakt-engine`；最新稳定版 `1.0.1`）：

```toml
[dependencies]
pakt-engine = { version = "=1.0.1" }
```

workspace 内联调或原型期（本地 path，被依赖 commit 需在 Opakt 侧记录）：

```toml
[dependencies]
pakt-engine = { path = "../pakt/crates/pakt-engine" }
```

可选异步接口（P6，默认关闭，不新增第三方依赖；已随 `1.0.1` 发布）：

```toml
pakt-engine = { version = "=1.0.1", features = ["async"] }
```

启用后从 crate 根导出 `spawn_blocking`、`BlockingTask`、`JoinError`、`AsyncError`、`OwnedSecret`、`AsyncOperationControl`、`pack_paths_async`、`verify_archive_file_async`、`extract_archive_async`（见 §6.13）。

v0 根导出已包含读侧全部所需类型；S2/S3 起写侧、提取、签名、repair、rekey、密钥与密钥文件的选项与摘要类型也由根导出：

- 明文 / 口令：只依赖 `pakt-engine` 即可（`Secret::Plaintext` / `Secret::Password(&str)`）。
- 收件人公钥：`Secret::RecipientPublicKeys(&[[u8; 32]])`，只需 `pakt-engine`。
- 身份文件（`Secret::Identity(&Identity)`）：`Identity` 已从 `pakt-engine` 根导出，配合 `read_identity_key` 加载冻结的 `PAKTKEY1` 文件即可，只依赖 `pakt-engine`；**不要自己解析 `PAKTKEY1` 格式**。
- 身份与签名密钥文件：`keygen_identity`/`keygen_signing_key` 生成并独占写出 `PAKTKEY1`/`PAKSIGN1` 与可选公钥/指纹文件；`read_identity_key`/`read_signing_key` 拒绝 symlink 与非普通文件后加载。生成摘要只含公钥/指纹，不含私钥。
- 打包选项：`Codec`、`FecParams`、`FilterSpec`、`SigningKeyPair`、`NAME_POLICY_LOOSE`/`NAME_POLICY_PORTABLE`、`FEC_DEFAULT_K`/`FEC_DEFAULT_R` 均从 `pakt-engine` 根导出；使用 `FilterSpec` 构造过滤器时需要 `pakt-spec::consts::FILTER_ID_*` 常量，可加同版本 `pakt-spec` 依赖（或只依赖 `pakt-engine` 并在需要过滤器时显式加 `pakt-spec`）。
- 函数返回/字段里的 `Superblock`、`Argon2Params` 等格式类型同样来自 `pakt-spec` / `pakt-crypto`；正常字段访问无需显式命名类型，需要命名时再加对应依赖。

依赖规则：整个 workspace 第三方依赖用 `=` 精确 pin 且 `Cargo.lock` 入库，**不要**在调用方追加不同版本。

### 2.3 版本与兼容速览

- 目前版本 `0.0.0-preview.3`，`0.x` 预览语义：**冻结格式与错误码不变；Rust API 在 0.x 允许 minor 破坏，但必须写入 `CHANGELOG.md` 并同步调用方 pin；patch 只增不改。**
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
- `ReadOptions::with_threads(n)` 的 `n` 是上限而非保证：有效并发 = `min(threads, total_bricks, 64, max_inflight_mem_kib / 单砖预算)`，且至少 1。多砖读走砖级并行；单砖多帧读（P4）可把 `threads` 用于砖内帧级并行，但受归档声明 `max_decoder_mem_kib` 预算约束：默认 24 MiB 下 XZ/Zstd 大工作集帧常被压回 1 个工作线程，纯 STORE 无过滤帧也保持顺序；`verify_archive_source_with_options`、全量/指定成员提取与 `ArchiveReader::stream_file_with_options` 均按“多砖用砖级、单砖 run 用帧级、不嵌套”选择。

更多可运行示例见：

- `crates/pakt-engine-smoke/src/main.rs`（只依赖 `pakt-engine` 的独立消费端 CLI，含读侧与 `--roundtrip` 打包/验证/提取）
- `crates/pakt-engine/tests/v0_public_api.rs`（v0 读侧公共面集成测试）
- `crates/pakt-engine/tests/s2_public_api.rs`（S2 打包/提取公共面集成测试）
- `crates/pakt-engine/tests/s3_public_api.rs`（S3 签名/修复/换钥公共面集成测试）
- `crates/pakt-engine/tests/keys_public_api.rs`（密钥生成/加载与归档联用公共面集成测试）

### 3.1 打包与提取最小流程（S2）

```rust
use pakt_engine::{
    extract_archive, pack_paths, EngineError, ExtractOptions, PackOptions, Secret,
};
use std::path::Path;

fn pack_and_extract(
    input: &Path,
    out_archive: &Path,
    out_dir: &Path,
) -> Result<(), EngineError> {
    // 库默认：Codec::Store、content_hash=true、portable 名称策略。
    let summary = pack_paths(
        out_archive,
        &[input.to_path_buf()],
        Secret::Plaintext,
        &PackOptions::default(),
    )?;
    let _ = (summary.archive_len, summary.entry_count);

    // 不选成员 = 单遍校验并写入目标目录内临时文件，整档通过后才发布；已存在目标一律拒绝（E_PATH）。
    let report = extract_archive(
        out_archive,
        out_dir,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .map_err(|failure| failure.error)?;
    let _ = (report.extracted, report.warnings);
    Ok(())
}
```

要点：

- `pack_paths` 的输出目标是"新建"：目标已存在返回 `E_PATH`；先写同目录 `.pakt-tmp-*` 临时文件，成功 fsync 后才原子 rename，失败自动清理临时文件。
- 库默认 codec 是 `Store`（与 CLI `pack` 默认 PaktLz FAST 不同）；需要压缩时显式传 `Codec::PaktLz` 等。非 `compete` 且 `PaktLz`/`Zstd` 时自动用 4 MiB 帧上限（对齐 CLI FAST 语义）；`compete: true` 时无论所选 codec 都收敛到 4 MiB 帧上限（见 §9 #16）。
- `ExtractOptions::default()` 是顺序读（`ReadOptions::sequential()`）；可用 `ReadOptions::with_threads(n)` 启用所选成员的并行读取。
- 提取失败时 `extract_archive` 返回 `ExtractFailure { error, report }`：`report` 里包含失败前已发布的条目/告警；单个文件不会留下半成品（临时文件自动删除、目标未覆盖）。全量提取在整档校验通过前只写目标目录内临时文件、不发布最终文件，失败或取消会清理临时文件与本次新建目录；发布阶段取消时保留已发布条目。归档所需目录在校验前并行预创建（失败/取消回滚本次新建目录），临时文件的创建/写入/mtime/fsync/关闭由内部按条目分片的写线程池并行执行（最多 16 个 I/O 辅助线程、全局 32 MiB 字节预算背压，独立于 `ReadOptions.threads`；线程数可用环境变量 `PAKT_EXTRACT_WRITE_THREADS` 覆盖：`off`/`0`/`1` 关闭线程池由协调线程直写，`2..=16` 指定 worker 数，未设或 `auto` 为默认自动，无法识别的值回退自动；详见 §9 #32），发布 rename 仍由协调线程按清单顺序执行。
- 不选成员的全量提取用单遍融合扫描完成整档 verify（含 Merkle 根、FEC parity_mac、签名块/sb_mac、每文件 `content_hash` 与 EXTENTS/SOLID 规则）并把解码字节写入目标目录内临时文件，全部通过后才按清单顺序 rename 发布；选成员只校验所选普通文件，不能把部分提取当整档认证。

### 3.2 签名、修复与换钥最小流程（S3）

```rust
use pakt_engine::{
    rekey_archive, repair_keyed, sign_archive, EngineError, RekeyOptions, RepairMode,
    Secret, ShredOldSlots, SignOptions, SigningKeyPair,
};
use std::path::Path;

fn sign_repair_rekey(
    archive: &Path,
    signed: &Path,
    rekeyed: &Path,
) -> Result<(), EngineError> {
    let key = SigningKeyPair::generate()?;

    // 先整档验证输入，再生成新归档；不覆盖已存在目标。
    let _sign = sign_archive(
        archive,
        signed,
        Secret::Plaintext,
        &key,
        &SignOptions::default(),
    )?;

    // 带密钥修复：定位损坏砖 → FEC 重建 → 临时副本整档 verify → 原子替换。
    let repair = repair_keyed(archive, Secret::Plaintext)?;
    assert!(matches!(repair.mode, RepairMode::Keyed { verified: true }));
    let _ = repair.repaired;

    // 换钥并重签；Shred 只清零输出归档中的历史密钥槽，不是物理擦除。
    let _rekey = rekey_archive(
        signed,
        rekeyed,
        Secret::Plaintext,
        RekeyOptions {
            new_secret: Secret::Plaintext,
            signing_key: Some(&key),
            drop_signature: false,
            shred_old_slots: ShredOldSlots::Keep,
        },
    )?;
    Ok(())
}
```

要点：

- `sign_archive` 的 `out` 必须与输入不同且不存在（同文件 `E_ARG`、已存在 `E_PATH`）；re-sign 只替换签名块，归档长度不变；`SignSummary.key_fingerprint` 是“已验签的密钥指纹”，不是信任判决。
- `repair_keyed` 必须能解锁并认证；成功后临时副本经过整档 verify 才原子 rename 覆盖原档，失败时原档字节不变、临时文件清理。`repair_no_key` 只能按显式缺失砖列表做无密钥结构修复，返回 `RepairMode::NoKeyStructuralOnly`，**不证明未修复部分或整体真实性**。
- `rekey_archive` 先整档验证输入，再写同目录临时文件并通过硬链接 create-if-absent 发布（不覆盖已有目标；不支持硬链接的文件系统 fail-closed）。失败不保留临时文件。
- CLI 保留安全闸与文案：`pakt repair` 要求 `--confirm`/`--no-key` 等参数、`pakt rekey --shred-old-slot --confirm` 不可逆警告、`pakt sign` 同路径参数检查顺序。

### 3.3 密钥生成与密钥文件最小流程（API 化补遗）

```rust
use pakt_engine::{
    keygen_identity, keygen_signing_key, read_identity_key, read_signing_key, EngineError,
};
use std::path::Path;

fn make_and_load_keys(dir: &Path) -> Result<(), EngineError> {
    let identity_secret = dir.join("identity.key");
    let identity_public = dir.join("identity.pub");
    let identity_summary = keygen_identity(&identity_secret, Some(&identity_public))?;
    let identity = read_identity_key(&identity_secret)?;
    assert_eq!(identity.public_key_bech32()?, identity_summary.public_key);

    let signing_secret = dir.join("signing.key");
    let fingerprint_file = dir.join("signing.fp");
    let signing_summary = keygen_signing_key(&signing_secret, Some(&fingerprint_file))?;
    let signing_key = read_signing_key(&signing_secret)?;
    assert_eq!(signing_key.fingerprint(), signing_summary.fingerprint);
    Ok(())
}
```

要点：

- 两个生成 API 在生成密钥前先检查全部输出路径：已存在或 symlink 返回 `EngineError::Arg`，不会覆盖已有文件；两个输出相同路径也返回 `Arg`（`--public-out`/`--fingerprint-out` 必须不同于 `--secret-out`）。
- 私钥文件以独占 create-new 方式写出，POSIX 权限 `0600`、写入后 `sync_all`；可选公钥/指纹文件权限 `0644`，公钥为小写 bech32 `pakt1...` 加换行，指纹为 64 位小写十六进制加换行；若侧文件写出失败，本次已创建的私钥文件会被删除。Windows 不宣称 ACL 隔离。
- `keygen_identity`/`keygen_signing_key` 只返回公钥/指纹摘要，不返回私钥字节；密钥材料在生成函数内部以 `Zeroizing` 缓冲使用。
- `read_identity_key`/`read_signing_key` 在读取前拒绝 symlink 和非普通文件（`Arg`）；读取失败为 `Io`；magic/格式错误透传底层 `Pakt` 错误。库不打印私钥，不读取环境变量或口令文件。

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
- `keygen_identity`/`keygen_signing_key` 生成密钥时使用 `Zeroizing` 缓冲，摘要类型只含公钥/指纹；私钥只写入 `0600` 独占创建的密钥文件（不放宽为覆盖写，不跟随输出 symlink）。`read_*_key` 拒绝 symlink/非普通文件。这里的 `0600` 是 POSIX 权限语义，Windows 不宣称 ACL 隔离，也不做 KMS/硬件密钥托管。

**S2 写侧/提取语义（`pack_paths` / `extract_archive`）**：

- **写侧原子性**：`pack_paths` 先检查目标不存在（`E_PATH`），在同目录创建唯一临时文件，写入完整归档并 `sync_all` 后原子 rename；任何失败都会删除临时文件且不触碰已有目标。路径遍历拒绝 symlink、非 UTF-8 名称、空名、深度 >256、成员/归档路径 >4096 B；portable 策略做 NFC 规范化。
- **全量提取安全**：`members` 为空时用单遍融合扫描完成整档校验（认证全部砖、Merkle 根、FEC parity_mac、签名块、sb_mac、每文件 `content_hash` 与 EXTENTS/SOLID/重叠规则）并把解码字节写入目标目录内的原子临时文件；只有全部校验通过后才按清单顺序 rename 发布最终文件并逐个发出 `Extract` 进度。校验通过前不发布任何最终文件；失败或取消会删除临时文件与本次新建目录（预存在条目不变）；发布阶段取消保留已发布条目并写入部分报告。归档所需目录在扫描前并行预创建（失败或取消回滚本次新建目录），临时文件 create/write/mtime/fsync/close 由分片写线程池并行（最多 16 个 I/O 辅助线程、全局 32 MiB 字节预算背压，写线程按条目分片保序），发布 rename 仍由协调线程严格按清单顺序执行。逐文件 extent 砖号非单调（非官方写入布局）的归档回退为旧路径：先整档 verify 再创建输出目录逐成员提取。发布 rename 前会复查目标不存在（`E_PATH`），但不宣称跨进程原子排他。
- **成员提取安全边界**：`members` 非空时只校验目录/清单/静态结构和所选普通文件；未选砖/未选成员损坏、整档截断或替换不会被发现（同 CLI 既有语义）；成员不存在、非普通文件、重复在创建输出目录前返回 `E_ARG`。
- **不覆盖**：提取默认从不覆盖已存在目标（文件/目录占位冲突均为 `E_PATH`），不提供 overwrite 开关；需要覆盖策略由调用方在隔离目录完成。
- **安全路径**：成员路径按 `/` 组件校验，拒绝空组件、`.`、`..` 与尾随空格/点；`name_policy=0`（loose）在 Windows 上检查大小写折叠/NFC 碰撞与文件/目录祖先碰撞（`E_PATH`）。
- **权限/mtime**：文件 mtime/mode、目录 mtime/mode 均为 best-effort；失败不使提取失败，而是写入 `ExtractReport::warnings`（`FileMtime`/`FileMode`/`DirectoryMtime`/`DirectoryMode`）。目录元数据按深度逆序回填，先 mtime 后 mode。
- **I/O 错误**：S2/S3 API 用 `EngineError::Io` 区分宿主 I/O；协议/认证错误仍是 `PaktError`（冻结 22 码），动态参数错误是 `EngineError::Arg`（显示 `E_ARG`）。

**S3 签名/修复/换钥语义（`sign_archive` / `repair_*` / `rekey_archive`）**：

- **签名写入**：先按 `SignOptions.read` 对输入做完整 `verify`（含签名块），全部通过后才创建临时输出；输出必须与输入不同（含 canonicalize 同文件）且不存在。新签名块替换旧签名块后长度不变；`SignSummary.key_fingerprint` 仅供调用方比对信任锚，不是信任结论。
- **带密钥修复（`repair_keyed`）**：通过 AEAD/`parity_mac` 定位损坏砖，按 FEC 条带重建；修复结果先写同目录临时副本并**整档 verify** 通过才原子 rename 覆盖原档；任何失败原档不变、临时文件删除。成功返回 `RepairMode::Keyed { verified: true }`。需要 FEC 条带可恢复；超过纠删能力时报错。
- **无密钥修复（`repair_no_key`）**：调用方显式提供缺失砖索引，只做无密钥结构、哈希与 Merkle 根检查，返回 `RepairMode::NoKeyStructuralOnly`；未修复砖的内容真实性、签署者身份与未被检测的伪造**不被保证**。安全上只在调用方明确接受该边界时使用。
- **换钥（`rekey_archive` / `write_rekey_archive`）**：先完整验证输入（旧凭据/可选签名），再写出新世代归档；输出路径必须与输入不同且不存在（`E_ARG`），发布使用同目录临时文件 + `hard_link` create-if-absent（不覆盖、竞态安全；文件系统不支持硬链接时 fail-closed）。`ShredOldSlots::Shred` 仅把**输出归档**中的历史密钥槽清零，不擦除输入/备份/快照/SSD/COW 残留，也不防回滚到未清零副本；调用方必须向用户如实说明。
- **CLI 职责**：`pakt repair` 的 `--confirm`/`--no-key` 规则、`pakt rekey` 的确认与不可逆警告、`pakt sign` 参数与输出文案仍留在 CLI；库不读环境变量、不打印。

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
- `EngineError::{Pakt(PaktError), Io { context: &'static str, source: std::io::Error }, Arg(String)}`（S2 新增，S3 扩展为 signature/repair/rekey 的统一操作错误）：
  - `Pakt`：协议/认证/格式/静态参数错误，携带冻结 `ErrorCode`；
  - `Io`：宿主/文件系统 I/O 失败（含来自 v0 源读取的固定 I/O context），`context` 仅诊断用，`is_io() == true`，`code() == None`；
  - `Arg`：动态参数错误，`code() == Some(ErrorCode::Arg)`，`Display` 以 `E_ARG: ` 开头；
  - `code()` 返回 `Option<ErrorCode>`，`Display` 对 `Pakt` 透传 `PaktError` 显示、对 `Io` 为 `context: source`，`std::error::Error::source()` 对 `Io` 返回底层 I/O 错误。
  - `From<PaktError>` 统一走 `from_source_pakt`：v0 源读取的固定 I/O context 映射为 `Io`，其余保留为 `Pakt`；S3 的 `repair` / `rekey` / `sign` 全程返回 `EngineError`。
  - 不新增冻结错误码：`Io` 是引擎层错误类别，不占用 22 个协议错误码。

**错误类型出现位置**

| 入口 | 错误类型 | 说明 |
|---|---|---|
| `FileSource::open` | `PaktError` | 已知 v0 债务：打开/stat 的 I/O 失败被映射成 `E_TRUNCATED` + 固定 `context`（见 §9） |
| `ArchiveReader::open` / `find_file`+边界检查 | `PaktError` | v0 读侧源 I/O 失败同样以 `PaktError` 形式返回 |
| `inspect_archive_source` / `verify_archive_source_with_options` / `verify_archive_source_full` | `PaktError` | v0 读侧含源读 I/O（以 `PaktError` 形式） |
| `stream_file` / `stream_file_with_options` | `StreamError` | `Io` 仅指 `out.write` 失败 |
| `pack_paths` / `extract_archive` | `EngineError`（`extract_archive` 失败返回 `ExtractFailure`，`error` 为 `EngineError`） | S2 新接口：源打开/读、目标 I/O 为 `Io`；协议/认证为 `Pakt`；成员缺失/冲突等动态参数为 `Arg` |
| `sign_archive` / `repair_no_key` / `repair_keyed` / `rekey_archive` / `write_rekey_archive` | `EngineError` | S3 新接口：协议/认证为 `Pakt`，宿主 I/O 为 `Io`，动态参数为 `Arg`（如签名/换钥同路径；换钥输出已存在/输入非普通文件）；签名目标已存在由 `AtomicFile` 返回 `Pakt(Path)` |
| `keygen_identity` / `keygen_signing_key` / `read_identity_key` / `read_signing_key` | `EngineError` | 密钥文件 API：已存在路径/symlink/同路径/非普通文件为 `Arg`；stat/创建/写/sync/读失败为 `Io`；密钥格式错误与生成内部长度异常为 `Pakt` |
| `host::*`（`AtomicFile`/`write_new_atomic*`/`random_bytes`） | `EngineError` | 目标已存在等为 `Pakt(Path)`；I/O 失败为 `Io`；随机源失败为 `Io` |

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

> 运行时负向断言覆盖以测试套件为准；本表只描述错误码语义。
>
> CLI 的退出码映射（**留给调用方**）：`E_ARG` → `2`，其他 `E_*` → `code()` 数值，源 I/O 失败 → `2`。S2 起 `CliError::from(EngineError)` 直接映射：`Pakt` 走 `CliError::pakt`，`Io` 退出 2，`Arg` 退出 2 且带 `E_ARG:`。Opakt 应把 `ErrorCode` 映射成 UI 文案与建议，不要透传 `context` 原文。

---

## 6. 公共 API 参考（crate 根 re-export）

`crates/pakt-engine/src/lib.rs` 根部的 `pub use` 即公开承诺面：v0 读侧符号（S1，签名不变）、S2 新增的写侧/提取/host 符号、S3 新增的签名/修复/换钥符号与 API 化补遗的密钥/密钥文件符号。其余 `pub` 项（模块路径下的 legacy `archive` 构建器、`M1StreamingArchive`、`stream::open_archive_path`、`OwnedManifest`、`layout::VerifyPhase`、`testutil`、`host` 模块内未在根导出的实现）**不承诺**，随实现调整。

### 6.1 v0 读侧符号总表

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
- `Secret::Identity(&Identity)`：身份文件解锁；`Identity` 由 `pakt-engine` 根导出，可用 `read_identity_key` 从 `PAKTKEY1` 文件加载（或由调用方用 `pakt-crypto` 构造）。

同一 `Secret` 值可重复使用（`Copy`）于 verify 与 open；哪个变体能解锁由归档密钥槽决定，错误时为 `E_UNLOCK_FAILED`。

### 6.3 `BrickSource`：自定义源（内存 / 文件 / 自研）

`FileSource` / `MemorySource` 覆盖桌面常见场景。若 Opakt 要让引擎直接读自己持有的文件描述符/内存映射，实现 `BrickSource`：

- `read_at(offset, buf)` 必须把 `buf` **完整填满**或返回错误；不得改变共享游标（可并发调用，`Sync`）。
- 偏移或长度越界建议返回 `E_TRUNCATED` 或 `E_FORMAT`（`MemorySource` 越界为 `E_FORMAT`）；`BrickSource::read_at` 的签名仍是 `PaktError`（v0 不变），S2 的 `EngineError::Io` 是操作层错误类别，不改变该 trait。
- 调用方负责保证源长度稳定；`file_len` 参数由调用方传入，`ArchiveReader` 不会重新 stat。

### 6.4 `ReadOptions` / `WriteOptions`：并发上限与内存预算

- `ReadOptions::sequential()`：`threads = 1`，窗口预算 `DESKTOP_READ_WINDOW_BUDGET_KIB`（96 MiB）。既有单线程调用等价于 `Default`。
- `ReadOptions::with_threads(n)`：请求最多 `n` 个在途砖解码，共享 96 MiB 预算。
- `ReadOptions::new(threads, max_inflight_mem_kib)`：自定义预算，供低内存宿主（未来 Android）使用。
- `ReadOptions::effective_slots(total_bricks, single_brick_reserve_kib)`：`threads` 只是上限，实际并发受砖数、`MAX_READ_SLOTS = 64` 与预算约束，结果至少为 1（只要 `threads > 0` 且砖数 > 0）；`threads == 0` 在 `validate()` 报 `E_ARG`。
- 单砖预算来自归档超块 `max_decoder_mem_kib` 与编解码器上限（`pipeline::single_brick_limit_kib` 可查，属非承诺内部项）；调度器保证输出仍按清单 extent 顺序写到调用方 `out`。
- `ReadOptions` 只承载并发上限与在途内存预算；进度回调与协作式取消通过独立的 `OperationControl`（`ProgressObserver` + `CancelToken`）传入各 `*_with_control` 入口（见 §6.10），`verify_archive_source_with_options` / `stream_file_with_options` 本身不接收控制参数。
- **写侧对称项 `WriteOptions`（P1 + P0 冻结，PaktLZ/PaktLZ-HC 经 P5b 多帧矩阵重校准，已随 `v0.0.0-preview.3` 发布）**：`sequential()`/`Default()` 为 `threads = 1`；`with_threads(n)` 共享桌面预算 `DESKTOP_WRITE_WINDOW_BUDGET_KIB = 262_144` KiB（256 MiB）；`new(threads, max_inflight_mem_kib)` 自定义预算；`threads()`/`max_inflight_mem_kib()` 只读访问；`validate()` 对 `threads == 0` 报 `E_ARG`；`effective_slots(reserve_kib)` 受 `threads`、`MAX_WRITE_SLOTS = 64` 与预算约束，至少 1（`threads > 0` 时），内部与读侧共用 `effective_slot_cap`。实际槽数还受按 codec/档位/帧上限计算的单帧峰值预留 `write_task_reserve_kib` 限制；**P0 已冻结常数**：`PROBE_SCRATCH_KIB=128`、`FIXED_FRAME_TASK_OVERHEAD_KIB=64`、非空过滤追加 `raw + 1`、输出峰值非竞争 `raw + 4` / 竞争 `2 × raw + 4`、allocator 余量 `ceil(raw_kib / 8) + 16`；编码器工作集 PaktLZ `4 × raw_kib + 4096`（4 MiB 为 20,480 KiB；P5b 由 `3 × raw_kib + 1024` 重校准）、PaktLZ-HC 为 PaktLZ 工作集加哈希链索引 `77,824 KiB`（4 MiB 为 98,304 KiB：头表 `2^hash_bits × u32` = 16,384 KiB + links `(8 MiB window + 4 MiB 帧) × 4 B` = 49,152 KiB + 可选字典拼接副本 12,288 KiB）、Zstd `3 × raw_kib + 2048`、XZ 按 profile 的窗口 + `Hash234` + BT4/HC4 表（`Max` 8 MiB 为 95,238 KiB，`Balanced`/`Fast` 为 62,470 KiB；`lzma2_get_memory_usage` 是解码器口径，不用于编码预留）、`compete` 取三者最大。对应单任务预留：XZ Max 8 MiB 112,858 KiB（256 MiB→2 槽）、XZ Balanced/Fast 8 MiB 80,090 KiB（→3 槽）、`--compete` 4 MiB 61,146 KiB（→4 槽）、PaktLZ 4 MiB 29,396 KiB（256 MiB→4 槽；8 线程/8 槽 `235,168 KiB` 仍可容纳，9 槽起被预算夹取；校准前 22,228 KiB）、PaktLZ-HC 4 MiB 107,220 KiB（非空过滤 111,317 KiB；256 MiB→2 槽）、Zstd 4 MiB 23,252 KiB。预算只限制在途任务预留之和，**不是进程 RSS 上限**；预算只够 1 槽时自动走原同步路径，不创建半满线程池。纯 `STORE`（`codec == Store && !compete`）且 `threads > 1` 时走有界有序**封砖流水线**（内部 `seal_window.rs` 复用 `crate::scheduler::OrderedWindow` 调度，路线由 `schedule.rs` 选择，单砖任务预留 `store_seal_task_reserve_kib = 43,600 KiB`，256 MiB→6 槽）：worker 并行组装砖明文、`seal_brick`（AEAD）与计算砖头/叶哈希，协调线程独占 writer/目录/FEC，按提交顺序 append 并观察 FEC；`threads = 1` 或预算不足 2 槽保持原同步路径。压缩型 codec 与 `--compete` 仍走 `frame_window.rs` 帧编码窗口。固定元数据/清单下 `threads > 1` 与 `threads = 1` 归档逐字节一致（纯 STORE 含多砖与 FEC 顺序单测）；不改变 codec/档位/过滤/加密参数或错误码。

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

### 6.6 S2 写侧/提取符号（根导出）

| 符号 | 签名 / 形态 | 说明 |
|---|---|---|
| `EngineError` | `Pakt(PaktError)` / `Io { context: &'static str, source: std::io::Error }` / `Arg(String)` | S2 操作错误；方法 `arg(msg)`、`io(context, source)`、`code() -> Option<ErrorCode>`、`is_io() -> bool`；`From<PaktError>`、`From<StreamError>`、`From<std::io::Error>` |
| `Codec` | `pakt_engine::Codec`（即 `M1Codec`） | 公开变体 `Store` / `PaktLz` / `Zstd` / `Xz`；`PaktLz` 在非竞争归档写出时对 >64 KiB 数据帧自动做 64 KiB 预检与整帧 STORE 回退（见 §9 #15）；`Xz` 在非竞争归档写出时同样对 >64 KiB 数据帧做 64 KiB 预检与整帧 STORE 回退（见 §9 #18）；`compete: true` 时归档层统一 4 MiB 帧并适用 >64 KiB 帧的 64 KiB 样本 STORE 快速退出（见 §9 #16）；`PaktLzHc`（`0x02`）为实验性变体，CLI 不暴露、不默认、不推荐新归档使用，仅保留 `0x02` 解码与内部实验（见 §9 #14）；`parse_cli(&str)` 只解析 `store` / `paktlz` / `zstd` / `xz`，`paktlz-hc` 返回 `None`；`from_codec_id(0x02)` 仍返回 `PaktLzHc` 以读取既有 `0x02` 帧 |
| `XzProfile` | `pakt_engine::XzProfile`：`Max`（默认）/ `Balanced` / `Fast` | `0x11 XZ-PASSTHRU` 的编码档位：`Max`=preset 6（Normal BT4，历史默认）、`Balanced`=Normal 模式 + HC4 + `nice_len=32` + 自动深度（以 preset 5 为种子，字典按帧/样本大小覆盖）、`Fast`=preset 1（Fast HC4）；`parse_cli("max"\|"balanced"\|"fast")`、`as_str()`、`preset()`（返回种子预设 6/5/1）；所有档位仍输出标准单 Block、LZMA2、CRC64 `.xz` 流，只影响编码速度/压缩率，读取端与帧头不变（见 §9 #17/#19） |
| `FecParams` | 字段 `data_count: u16`、`parity_count: u16`；`FecParams::new(k, r) -> Result<Self, PaktError>`、`validate()` | k∈4..=64，r∈1..=8，k+r<=255 |
| `FEC_DEFAULT_K` / `FEC_DEFAULT_R` | `16` / `2` | CLI 裸 `--fec` 与库默认推荐值 |
| `FecProfile` | `Light` / `Balanced` / `Strong`；`parse_cli` / `as_str` | `Light`(r=1)/`Balanced`(r=2) 自动把每个连续数据砖段均分为 k≤64 的条带并覆盖尾砖（不足 4 砖的段跳过，无可建段仍 E_ARG）；写侧同时搜索候选帧/砖 raw 目标（256 KiB 起，按输入大小设下限：≥256 MiB→1.5 MiB、≥64 MiB→1 MiB、≥16 MiB→512 KiB、其余→256 KiB），按校验上界 + 元数据代价选最低且可建条带的候选（平局取较粗）；候选小于默认上限时抽样最多 4 个 >候选上限的大文件中部 64 KiB，任一可用当前 codec/`--compete`/过滤器压缩则放弃自适应并保持默认上限；含字典/固实组计划也保持默认上限。`Strong` 映射固定 16,2，不参与自适应 |
| `ZstdProfile` | `Fast`（默认）/ `Balanced` / `Max`；`as_str()` / `parse_cli(&str)` | Zstd 级别 3 / 7 / 13；`Fast` 保持历史 Zstd 位流字节不变，作用于非竞争 `Codec::Zstd` 与共帧编码 |
| `PackStrategy` | `coalesce: bool`、`auto_filter: bool`、`zstd_profile: ZstdProfile`、`fec_profile: Option<FecProfile>`；全部默认（`Default`）保持旧行为 | 配合 `pack_paths_with_strategy(out, inputs, secret, options, &strategy, write_options, control)` 使用；为不破坏 `PackOptions` 下游字面量构造，新开关不加入 `PackOptions` 字段。互斥：`coalesce`×`compete`/`dict_auto`、`auto_filter`×显式 `filters`/`compete`（报错 `E_ARG` 不落盘）；CLI `--coalesce` / `--auto-filter` / `--zstd-profile <fast\|balanced\|max>`（`--zstd-profile` 另要求 `--codec zstd`）；另提供 `pack_paths_with_context_and_strategy`（挂 `OperationContext`/`ExecutionRecorder`）、`PushArchiveWriter::set_frame_strategy(FrameStrategy)`（推式首个 `begin_file` 前调用）与 `pack_paths_with_strategy_async`（`async` feature）；`zstd_profile` 非 `Fast` 时引擎层与 CLI 均要求 `Codec::Zstd`，否则报 `E_ARG` |
| `FilterSpec` | re-export 自 `pakt-spec::frame::FilterSpec { id: u8, param: u8 }` | 过滤器链元素；常量在 `pakt-spec::consts::FILTER_ID_*` |
| `NAME_POLICY_LOOSE` / `NAME_POLICY_PORTABLE` | `0` / `1` | 归档名称策略常量 |
| `SigningKeyPair` | re-export 自 `pakt-crypto::signature::SigningKeyPair` | `generate()`、`from_file_bytes(&[u8])`、`fingerprint()`；文件生成/加载优先用 `keygen_signing_key`/`read_signing_key`（`PAKSIGN1`，80 B） |
| `PackOptions` | 字段：`codec: Codec`（默认 `Store`）、`xz_profile: XzProfile`（默认 `Max`）、`compete: bool`、`content_hash: bool`（默认 `true`）、`filters: Vec<FilterSpec>`、`dict_auto: bool`、`isolate: bool`、`fec: Option<FecParams>`、`name_policy: u8`（默认 portable）、`signing_key: Option<SigningKeyPair>`；`Default` + 脱敏 `Debug`（只显示签名密钥指纹） | 写侧全部选项；后续新增字段走 `Default` 扩展（调用方用 `..Default::default()` 构造）。当 `codec == PaktLz && !compete` 时 >64 KiB 数据帧自动 STORE 预检/回退（见 §9 #15）；`compete` 时统一 4 MiB 帧并适用 >64 KiB 帧样本 STORE 快速退出（见 §9 #16）；`xz_profile` 作用于显式 `Xz` 与 `compete` 的 XZ 候选，显式 `Xz` 的 >64 KiB 帧还适用 `xz_profile` 驱动的样本预检与 STORE 回退（见 §9 #17/#18） |
| `WriteOptions` | `#[non_exhaustive]`；私有字段 `threads: usize`、`max_inflight_mem_kib: u64`；`Default`、`sequential()`、`with_threads(n)`、`new(threads, budget)`、`threads()`、`max_inflight_mem_kib()`、`validate()`、`effective_slots(reserve_kib)` | 写侧并发上限与有界窗口预算（P1；P0 预留常数已冻结，见 §6.4）；`threads == 0` 报 `E_ARG` |
| `DEFAULT_WRITE_THREADS` / `MAX_WRITE_SLOTS` / `DESKTOP_WRITE_WINDOW_BUDGET_KIB` | `1` / `64` / `262_144` KiB | 写侧默认并发、槽位上限与冻结桌面窗口预算（非 RSS 上限） |
| `PackSummary` | `archive_len`、`entry_count`、`total_bricks`、`data_bricks`、`manifest_brick`、`manifest_brick_count`、`logical_input_bytes`、`merkle_root`、`dictionary_bytes`、`dict_auto_fallback: Option<&'static str>`、`signed: bool` | 成功打包摘要；`dict_auto_fallback` 供调用方转发回退原因 |
| `pack_paths` | `fn(out_path: &Path, inputs: &[impl AsRef<Path>], secret: Secret<'_>, options: &PackOptions) -> Result<PackSummary, EngineError>` | 收集路径（排序、NFC/loose、拒 symlink）、可选 dict auto 训练/FEC/签名，流式写入并原子发布；目标已存在 `E_PATH` |
| `pack_paths_with_write_options` | 同 `pack_paths` 加 `write_options: WriteOptions` | 显式写并发；先用 `WriteOptions::validate()` 校验，再走 `pack_paths_with_control_and_write_options` |
| `pack_paths_with_fec_profile` / `pack_paths_with_context_and_fec_profile` | 同 `pack_paths_with_context` 加 `fec_profile: FecProfile`（前一入口使用顺序写） | 自动分条带 FEC 档位；`light`/`balanced` 按上述代价约束搜索自适应砖目标并受可压缩抽样/字典固实组保护，`strong` 固定 16,2；与 `options.fec` 同时设置返回 `E_ARG` |
| `pack_paths_with_control` | 同 `pack_paths` 加 `control: OperationControl<'_>` | S4 受控路径打包：每 1 MiB 读取块检查取消并发 `Pack` 事件；取消清理临时文件、不创建目标；固定使用 `WriteOptions::sequential()` |
| `pack_paths_with_control_and_write_options` | 同 `pack_paths` 加 `write_options: WriteOptions` 与 `control: OperationControl<'_>` | 写并发与 S4 控制同时启用；CLI `pack --threads N` 的薄封装转发目标 |
| `ExtractOptions` | 字段 `read: ReadOptions`（默认 `ReadOptions::sequential()`）；`Default` | 提取读取并发/预算 |
| `ExtractedKind` | `File` / `Directory` | 提取结果条目类型 |
| `ExtractedEntry` | `path: String`、`kind: ExtractedKind`、`bytes: u64` | 按清单/选择顺序成功落盘的条目 |
| `ExtractWarningKind` | `FileMtime` / `FileMode` / `DirectoryMtime` / `DirectoryMode` | 非致命元数据告警类别 |
| `ExtractWarning` | `path: String`（归档路径）、`kind`、`detail: String` | 逐条告警；调用方可自行展示 |
| `ExtractReport` | `extracted: Vec<ExtractedEntry>`、`warnings: Vec<ExtractWarning>`；`Default` | 成功报告；失败时同样结构随 `ExtractFailure` 返回 |
| `ExtractFailure` | `{ error: EngineError, report: ExtractReport }`；`Display`/`Error` | 失败与已完成的条目/告警（单文件不留半成品） |
| `extract_archive` | `fn(archive_path: &Path, dest_dir: &Path, secret: Secret<'_>, members: &[String], options: &ExtractOptions) -> Result<ExtractReport, ExtractFailure>` | 全量/选成员提取；安全路径、Windows loose 碰撞检查、不覆盖、同目录临时文件 + 原子 rename、mtime/mode 告警 |

> 库默认值 vs CLI 默认值：`PackOptions::default()` 的 `codec` 是 `Store`；CLI `pack` 无 `--codec` 且无 `--compete` 时用 `PaktLz`（4 MiB FAST 帧），`--compete` 缺省 codec 为 `Store`。库在 `!compete` 且 `PaktLz`/`Zstd` 时与 CLI 一样把 `max_frame_raw` 设为 `M2_FAST_MAX_FRAME_RAW`（4 MiB）；`compete: true` 时同样把有效 `max_frame_raw` 收敛到 4 MiB（见 §9 #16）。
>
> `pack_paths` 是路径打包入口（内部复用 `M1StreamingArchive` 的 `begin_file`/`push_file_chunk`/`end_file`）；不需要输入路径的调用方使用 §6.10 的公开 `PushArchiveWriter`，两者写入的归档格式一致。
>
> `extract_archive` 的 `members` 类型固定为 `&[String]`（非泛型），避免空切片类型推断问题；调用方可用 `&[]` 表示全量提取。

### 6.7 `host` 模块（S2 根导出之外的公开模块）

`pakt_engine::host` 是从 CLI `fsutil` 析出的宿主基础件，供引擎内部、CLI 与需要自定义落盘流程的调用方复用；它不打印、不读环境变量、不退出进程：

| 符号 | 形态 | 说明 |
|---|---|---|
| `system_time_to_ns` / `now_ns` / `ns_to_system_time` | 时间转换函数 | Unix epoch 纳秒（`i64`）与 `SystemTime` 互转；负值支持到 epoch 前 |
| `archive_unix_mode(mode)` | `u16 -> u32` | `mode & 0o777` |
| `archive_mode_readonly(mode)` | `u16 -> bool` | `(mode & 0o200) == 0`，Windows 只读位映射 |
| `apply_archive_mode(path, mode)` | `-> std::io::Result<()>` | Unix 设置 `mode & 0o777`；Windows 设置只读位；其他平台 no-op；目录需调用方按后序应用 |
| `random_bytes::<N>()` | `-> Result<[u8; N], EngineError>` | OS CSPRNG；失败为 `EngineError::Io { context: "OS CSPRNG unavailable", .. }` |
| `TempGuard` | `new(path)`、`path()`、`disarm()`；`Drop` 删除仍 armed 的文件 | 临时文件清理守卫；只有 armed 时删除，发布成功后 `disarm()` |
| `AtomicFile` | `create(dest) -> Result<Self, EngineError>`、`file_mut()`、`path()`、`commit(self, dest, mtime_ns) -> Result<Option<std::io::Error>, EngineError>` | 创建同目录唯一 `.pakt-tmp-{pid}-{hex16}`；`create` 先检查 `dest` 不存在（`E_PATH`）；`commit` 尽力设置 mtime（返回告警错误）、`sync_all`、原子 rename；未 commit 或失败时 `Drop` 清理临时文件 |
| `write_new_atomic` / `write_new_atomic_with_mtime` | `(dest, data[, mtime_ns]) -> Result<(), EngineError>` | 整块数据的两阶段写入 |
| `write_new_atomic_stream` | `(dest, mtime_ns, FnOnce(&mut File) -> Result<T, EngineError>) -> Result<T, EngineError>` | 流式生成内容的两阶段写入；闭包失败自动清理临时文件；mtime 告警被忽略（需要告警时直接用 `AtomicFile::commit`） |

> `pakt-cli/src/fsutil.rs` 现在只是 `pakt_engine::host` 的兼容外壳；`rekey` 无覆盖发布与临时文件辅助已全部迁入 `host`，CLI 不再保留重复实现。

### 6.8 S3 签名/修复/换钥符号（根导出）

| 符号 | 签名 / 形态 | 说明 |
|---|---|---|
| `SignOptions` | 字段 `read: ReadOptions`（默认 `ReadOptions::sequential()`）；`Default` | 签名前整档验证的读取并发/预算 |
| `SignSummary` | `archive_len: u64`、`key_fingerprint: [u8; 32]` | 成功签名摘要；指纹是“已验签的密钥指纹”，不是信任判决 |
| `sign_archive` | `fn(archive: &Path, out: &Path, secret: Secret<'_>, signing_key: &SigningKeyPair, options: &SignOptions) -> Result<SignSummary, EngineError>` | 先完整验证输入，再复制并写入新签名块 + 双超块；同路径 `E_ARG`、目标已存在 `E_PATH`；re-sign 不改变长度 |
| `RepairMode` | `Keyed { verified: bool }` / `NoKeyStructuralOnly` | 修复模式；`Keyed { verified: true }` 表示临时副本已整档 verify 后替换，`NoKeyStructuralOnly` 明确不保证真实性和完整性认证 |
| `RepairOutcome` | `repaired: usize`、`mode: RepairMode` | 修复结果计数与模式 |
| `repair_no_key` | `fn(archive: &Path, missing_bricks: &[u64]) -> Result<RepairOutcome, EngineError>` | 显式缺失砖列表的结构修复，返回 `NoKeyStructuralOnly` |
| `repair_keyed` | `fn(archive: &Path, secret: Secret<'_>) -> Result<RepairOutcome, EngineError>` | 解锁后通过 AEAD/`parity_mac` 定位损坏砖并做 FEC 修复；整档 verify 通过才原子替换，失败原档不变 |
| `ShredOldSlots` | `Keep` / `Shred` | rekey 时是否清零输出归档中的历史密钥槽 |
| `RekeyOptions<'a>` | 字段 `new_secret: Secret<'a>`、`signing_key: Option<&'a SigningKeyPair>`、`drop_signature: bool`、`shred_old_slots: ShredOldSlots`；`Debug, Clone, Copy` | 换钥选项；签名源必须给 `signing_key` 或显式 `drop_signature` |
| `RekeySummary` | `superblock: Superblock`、`archive_len: u64` | 换钥后的新世代超块与归档长度 |
| `rekey_archive` | `fn(archive: &Path, out: &Path, old_secret: Secret<'_>, options: RekeyOptions<'_>) -> Result<RekeySummary, EngineError>` | 先整档验证输入；输出必须不同且不存在（`E_ARG`）；同目录临时文件 + `hard_link` create-if-absent 发布，不支持硬链接时 fail-closed |
| `write_rekey_archive` | `fn<S: BrickSource + ?Sized, W: Write>(source: &S, file_len: u64, old_secret: Secret<'_>, options: RekeyOptions<'_>, writer: &mut W) -> Result<RekeySummary, EngineError>` | 面向自定义源/写入者的通用换钥；调用方负责目标临时文件与发布 |

> `repair_no_key` / `repair_keyed` 是原地原子替换（同目录临时副本 + rename）；`rekey --shred-old-slot` 不可逆警告/`--confirm` 与 `repair --confirm` 属于 CLI 安全闸，库调用方必须自行确认用户意图。`write_rekey_archive` 失败可能留下部分目标，调用方负责丢弃。

### 6.9 密钥与密钥文件符号（API 化补遗，根导出）

| 符号 | 签名 / 形态 | 说明 |
|---|---|---|
| `Identity` | re-export 自 `pakt-crypto::identity::Identity` | 收件人身份（X25519 + ML-KEM-768）；`public_key_bech32()`、`public_key_bytes()`、`to_file_bytes()` 等 |
| `IdentityKeySummary` | `public_key: String` | `keygen_identity` 成功摘要；公钥为小写 bech32 `pakt1...`，不含私钥 |
| `keygen_identity` | `fn(secret_out: &Path, public_out: Option<&Path>) -> Result<IdentityKeySummary, EngineError>` | 先检查路径（已存在/symlink/同路径 `Arg`），生成身份并以 `0600` 独占写 `PAKTKEY1`（2448 B），可选 `0644` 写公钥+换行；侧文件失败清理私钥 |
| `read_identity_key` | `fn(path: &Path) -> Result<Identity, EngineError>` | 拒绝 symlink 与非普通文件后读取/校验 `PAKTKEY1`；stat/读失败 `Io`，格式错误 `Pakt` |
| `SigningKeySummary` | `fingerprint: [u8; 32]` | `keygen_signing_key` 成功摘要；指纹在归档验签中也以同一字节形式出现 |
| `keygen_signing_key` | `fn(secret_out: &Path, fingerprint_out: Option<&Path>) -> Result<SigningKeySummary, EngineError>` | 先检查路径（已存在/symlink/同路径 `Arg`），生成签名密钥并以 `0600` 独占写 `PAKSIGN1`（80 B），可选 `0644` 写 64 位十六进制指纹+换行；侧文件失败清理私钥 |
| `read_signing_key` | `fn(path: &Path) -> Result<SigningKeyPair, EngineError>` | 拒绝 symlink 与非普通文件后读取/校验 `PAKSIGN1`；stat/读失败 `Io`，格式错误 `Pakt` |

> 密钥生成/加载 API 只处理冻结文件格式与安全写出，不做 KMS/硬件槽、口令管理或信任锚判断；`keygen`/`sign-keygen` 的 stdout 文案与退出码仍由 CLI 决定。

### 6.10 S4 进度/取消与公开 push 流写入器（根导出）

| 符号 | 签名 / 形态 | 说明 |
|---|---|---|
| `ProgressPhase` | `Verify` / `StreamFile` / `Extract` / `Pack` / `Sign` / `Repair` / `Rekey` | 进度事件阶段 |
| `ProgressEvent` | `phase`、`completed_bricks`、`total_bricks: Option<u64>`、`processed_bytes`、`total_bytes: Option<u64>` | 同步快照；verify/stream/pack 按砖计数，extract 只报字节（砖字段 `0`/`None`），repair 按 stripe 计数，sign/rekey 不报砖计数；`processed_bytes` 是各阶段逻辑工作量（verify 为解码逻辑字节，pack 为输入字节，其余为写出/复制字节） |
| `ProgressObserver` | `trait { fn on_progress(&self, ProgressEvent) }`；`Fn(ProgressEvent) + Send + Sync` 有 blanket impl | 在协调线程同步调用；应轻量、不阻塞；panic 会传回调用方 |
| `CancelToken` | `new()`、`cancel()`、`is_cancelled()`；`Clone` 共享同一标志 | 粘性协作式取消；不会中止正在进行的砖解码/系统调用 |
| `OperationControl<'a>` | `{ progress: Option<&'a dyn ProgressObserver>, cancel: Option<&'a CancelToken> }`；`Copy`、`Default` | 统一控制参数；两个字段均可省略 |
| `EngineError::Cancelled` | 新变体；`code() == None`、`is_cancelled() == true` | 取消哨兵映射；不新增/修改冻结 `ErrorCode`；`pakt` CLI 映射退出码 130（`pakt: cancelled`），独立 smoke 二进制仍映射 2 |
| `verify_archive_source_with_control` | `fn(source, file_len, secret, expect_root, ReadOptions, OperationControl) -> Result<VerifiedSummary, EngineError>` | 每消费一砖检查取消并发 `Verify` 事件；并行路径只在协调线程消费闭包检查，停止派发并等待 worker join |
| `ArchiveReader::stream_file_with_control` | `fn(&self, entry_index, out, ReadOptions, OperationControl) -> Result<u64, EngineError>` | 每个 brick run 前检查取消，写完发 `StreamFile` 事件；取消不回滚 `out` 已写字节 |
| `extract_archive_with_control` | `fn(archive, dest, secret, members, &ExtractOptions, OperationControl) -> Result<ExtractReport, ExtractFailure>` | verify 阶段透传控制；每个条目前后检查；取消丢弃当前临时文件，已 rename 的成员保留并在 `ExtractFailure.report` 返回 |
| `pack_paths_with_control` | 同 `pack_paths` 加 `OperationControl` | 收集/字典训练/每 1 MiB 读取块检查取消并发 `Pack` 事件；取消清理临时文件、不发布目标 |
| `sign_archive_with_control` | 同 `sign_archive` 加 `OperationControl` | verify 透传控制；复制 64 KiB 分块发 `Sign` 事件；提交前最终检查；取消不留下目标 |
| `rekey_archive_with_control` / `write_rekey_archive_with_control` | 同 S3 函数加 `OperationControl` | 受控 verify、64 KiB 复制检查发 `Rekey` 事件、提交前最终检查；路径版取消清理临时文件，通用版可能留部分输出 |
| `repair_no_key_with_control` / `repair_keyed_with_control` | 同 S3 函数加 `OperationControl` | 临时副本/条带/64 KiB 循环检查发 `Repair` 事件；keyed 最终 verify 受控且提交前检查；取消清理临时副本、原档不变 |
| `PackEntry` | 字段 `path`、`kind`（1 文件 / 2 目录）、`size`、`mode`、`mtime_ns`；`file(path, size, mtime_ns)`、`directory(path, mtime_ns)`、`with_mode(mode)` | push 写入前声明的清单条目；必须按 `path` 字节严格排序，目录 `size == 0` |
| `PushArchiveWriter<W: Write>` | `new(writer, &[PackEntry], secret, &PackOptions)`（等价 `WriteOptions::sequential()`）、`new_with_write_options(..., WriteOptions)`、`begin_file`、`push_chunk`、`end_file`、`push_file(idx, &mut reader)`、`input_bytes()`、`emitted_brick_count()`、`finish() -> Result<(W, PackSummary), EngineError>` | 公开 push 流式写入器：从任意 `Read`/分块喂数据，无需输入路径；拒绝空 entries、`Secret::Identity`、`dict_auto` 与非法 `WriteOptions`（`E_ARG`）；其余 `PackOptions` 能力（codec/compete/filters/FEC/内容哈希/名称策略/签名）与写侧帧并行沿用；调用方负责 sink 临时文件与发布，取消即停止 push 并丢弃 writer |

> **既有入口不变**：S3/S2 的无后缀函数保留原签名，内部调用对应 `*_with_control(..., OperationControl::default())`；v0 读 API 保持原返回类型。进度回调只做观察，不改变归档字节、错误码或确定性。
>
> `PushArchiveWriter` 没有内建 `ProgressObserver`/`CancelToken`：调用方驱动写入，用 `input_bytes()`/`emitted_brick_count()` 自行观察，取消就是停止 push 并丢弃 writer（sink 清理由调用方负责）。

### 6.11 设备性能自适应规划 API（`pakt_engine::tuning`，P2 + P4，本地实验分支）

模块 `pakt_engine::tuning` 同时从 crate 根导出常用类型；全部为 `#[non_exhaustive]` + 私有字段 + 构造器/只读访问器，`Clone + Copy + Debug + PartialEq + Eq + Send + Sync`。`plan_execution` 是纯函数（不读环境/不跑基准/不发系统调用），只规划并发与窗口预算，**不改写 `PackOptions`，不自动切 codec/XZ 档位/过滤/加密**；同一输入必得同一 `ExecutionPlan`。

| 类型 / 函数 | 构造与访问 | 说明 |
|---|---|---|
| `plan_execution(&DeviceProfile, &WorkloadHint, &ExecutionPolicy) -> Result<ExecutionPlan, PaktError>` | — | 纯函数规划入口；无效参数返回 `E_ARG` |
| `DeviceProfile` | `new(logical_cpus)`、`basic()`（`available_parallelism` 至少 1，其余未知/false/0）、`with_physical_cpus`、`with_available_memory(bytes)`、`with_reserve_cores`、`with_power_saver(bool)`、`with_thermal_limited(bool)`、`with_storage_class(StorageClass)`、`with_cold_storage(bool)` + 对应 getter | 宿主提供的设备画像；`basic()` 之外不主动探测系统；`cold_storage` 默认 `false`，表示首次读取/休眠盘唤醒/新挂载网络共享等冷缓存提示 |
| `StorageClass` | `Unknown`（默认）/ `Hdd` / `SataSsd` / `Nvme` / `Removable` / `Network` | 存储类型提示 |
| `WorkloadOperation` | `Pack` / `Verify` / `Extract` / `List` | 操作类型 |
| `WorkloadHint` | `new(operation)`、`for_pack(&PackOptions, Option<u64>)`、`with_codec`、`with_compete`、`with_xz_profile`、`with_filters`、`with_input_bytes`、`with_estimated_frames`、`with_estimated_bricks` + getter | 工作负载提示；`for_pack` 镜像 codec/compete/xz_profile/filters，输入字节已知时按帧上限自动估算 `estimated_frames` |
| `ConcurrencyMode` | `Off` / `Auto` / `Fixed { threads, max_inflight_mem_kib: Option<u64> }` | 并发模式 |
| `ExecutionPolicy` | `Default`/`auto()`、`off()`、`fixed(threads)`、`fixed_with_memory(threads, KiB)`、`with_max_threads`、`with_max_memory_bytes`、`with_allow_encoder_tradeoff(bool)` + getter | `allow_encoder_tradeoff` 默认 false；`max_memory_bytes` 为单操作窗口硬上限 |
| `PlanReason` | `Enabled { threads }`、`DisabledByPolicy`、`DisabledByPowerOrThermal`、`DisabledByCpu`、`DisabledByMemory`、`DisabledByWorkloadSize`、`DisabledBySingleTask`、`DisabledByStorePack`、`DisabledByStorage`；`is_enabled()` | 固定优先级见下 |
| `ExecutionPlan` | `sequential(reason)`、`multithreading()`、`read()`、`write()`、`reason()`、`route()`、`planned_slots()`、`task_reserve_kib()`、`window_budget_kib()`、`suggested_xz_profile()`、`explain() -> String` | 返回 `ReadOptions`/`WriteOptions`（未启用的一侧为 `sequential()`）；`route()` 与运行期调度共用同一预留/预算算术，裸 `sequential()` 的预留/预算为 0，经 `plan_execution` 生成时即使禁用也填入该工作负载的预留/预算；`explain()` 为不泄露设备细节的英文原因文案 |
| `ExecutionRoute` | `Sequential` / `FrameParallel { slots }` / `StoreSealParallel { slots }` / `ReadBrickParallel { slots }` / `ReadFrameParallel { slots }`；`slots()` | 规划路线；写侧路线与实际窗口一致；读侧 `ReadBrickParallel`/`ReadFrameParallel` 表示预期路线，运行期 `schedule::plan_read` 仍按实际有效砖/run 数夹取且不嵌套并行 |

**规划规则（P2 当前冻结实现口径）**：

- 参数校验 `E_ARG`：`logical_cpus == 0`、`physical_cpus == Some(0)`、`Fixed { threads: 0 }`、`Fixed max_inflight_mem_kib == Some(0)`、`max_threads == Some(0)`、`max_memory_bytes == Some(0)`。
- 优先级：`InvalidArg`（错误）→ `Off` / 任意模式 `max_threads == Some(1)` → `DisabledByPolicy` → `Fixed` 结果 → Auto：`DisabledByPowerOrThermal` → `DisabledByCpu` → `DisabledBySingleTask` → `DisabledByWorkloadSize` → `DisabledByStorePack` → `DisabledByStorage` → `DisabledByMemory` → `Enabled`。
- **Auto**：省电/热节流先关闭；`effective_cpus = physical_cpus.map(min(logical, physical)).unwrap_or(logical)`，`cpu_cap = max(1, effective_cpus - reserve_cores)`，`<=1` 关闭；Pack 估算任务数 `<=1`（纯 STORE 按砖数：`estimated_bricks` 优先，否则按 `ceil(input_bytes / (MAX_BRICK_STORED − 16))`；压缩型/竞争按帧数：`estimated_frames` 优先，否则按 `ceil(input_bytes / 帧上限)`）或读操作 `estimated_bricks <= 1` → 单任务关闭；`input_bytes < AUTO_MIN_INPUT_BYTES = 8 MiB` → `DisabledByWorkloadSize`；纯 STORE pack（非竞争）与读侧纯 STORE（非竞争）均仅 `SataSsd`/`Nvme` 允许启用，`Unknown`/`Hdd`/`Removable`/`Network` 返回 `DisabledByStorePack`（压缩型/竞争不因存储类型关闭）；**随后对 Auto 读操作（Verify/Extract/List）应用慢存储上限**：`Hdd`/`Removable` 热 2、冷 1（上限 ≤1 → `DisabledByStorage`），`Network` 热 4/冷 2，`Unknown` 热不额外限流、冷 2，`SataSsd`/`Nvme` 不额外限流；`Pack` 与 `Fixed` 不受此上限影响；预算默认 Pack 256 MiB / 读 96 MiB，可用内存已知时再取 `available_memory_bytes / 1024 / 4`（`AUTO_MEMORY_DIVISOR = 4`），并与 `policy.max_memory_bytes` 取最小；写预留：纯 STORE pack 用 `store_seal_task_reserve_kib(MAX_BRICK_STORED − 16) = 43,600 KiB`，其余用 `write_task_reserve_kib_parts`（Hint codec 缺失按最坏 XZ Max 8 MiB）；读预留 `single_brick_limit_kib(24 MiB) = 24,576 KiB`；`planned = effective_slot_cap(min(cpu_cap, policy.max_threads, 64, storage_cap), 操作 MAX 槽, budget, reserve)`；预算不足 2 槽或 `planned <= 1` → `DisabledByMemory`，否则 `Enabled { threads: planned }` 并只填充对应一侧的 `WriteOptions`/`ReadOptions`（预算为实际生效 `budget_kib`）。
- **Fixed**：显式覆盖电源/热/CPU/大小/存储/冷盘启发式（包括纯 STORE pack）；仍受 `policy.max_threads`、请求 `threads`、64 槽、预算（默认操作窗口或显式 `max_inflight_mem_kib`，再被 `policy.max_memory_bytes` 与设备 1/4 可用内存上限夹取）约束；上限 ≤1 时按策略/显式 1 线程归 `DisabledByPolicy`、预算不足 2 槽归 `DisabledByMemory`。慢存储上限是静态启发式，未做真实 HDD/网络盘硬件标定。
- `suggested_xz_profile`：仅当 `allow_encoder_tradeoff == true`、`operation == Pack`、`codec == Some(Xz)` 且 Hint 的 `xz_profile` 为 `None` 或 `Some(Max)` 时返回 `Some(Balanced)`；其它情况 `None`。它只是建议，调用方不写回时归档字节不变。
- **计划与执行一致性**：`ExecutionPlan` 的 `route()`、`planned_slots()`、`task_reserve_kib()`、`window_budget_kib()` 由 `resources::CodecDescriptor` 与 `schedule::write_schedule_from_parts` 的同一口径生成；Pack 路线与实际 `plan_write` 相同，读侧路线为规划预期并允许运行期按有效砖/run 夹取。`Fixed` 显式指定 `EstimatedBricks == 1` 时读路线报告 `ReadFrameParallel`，否则报告 `ReadBrickParallel`。
- 每个 `ExecutionPlan` 是**单操作**预算；同一进程并发多个操作时各计划预算会叠加，应用层需自行串行化重任务或收紧 `max_memory_bytes`/`max_threads`。CLI 未新增 `--threads auto`，`pakt pack --threads N` 仍为显式整数参数，默认 `threads = 1`。

```rust
use pakt_engine::{
    pack_paths_with_control_and_write_options,
    tuning::{plan_execution, DeviceProfile, ExecutionPolicy, WorkloadHint, WorkloadOperation},
    Codec, OperationControl, PackOptions, Secret,
};

let device = DeviceProfile::basic()
    .with_available_memory(8 * 1024 * 1024 * 1024)
    .with_power_saver(false);
let workload = WorkloadHint::new(WorkloadOperation::Pack)
    .with_codec(Codec::Xz)
    .with_input_bytes(512 * 1024 * 1024);
let plan = plan_execution(&device, &workload, &ExecutionPolicy::auto())?;
let options = PackOptions { codec: Codec::Xz, ..Default::default() };
let summary = pack_paths_with_control_and_write_options(
    out_path, &inputs, Secret::Plaintext, &options, &plan.write, OperationControl::default(),
)?;
println!("{}", plan.explain());
```

解压/校验：把 `plan.read` 写入 `ExtractOptions { read: plan.read, ..Default::default() }` 或传给 `verify_archive_source_with_options`；push 写入用 `PushArchiveWriter::new_with_write_options(..., &plan.write)`。`WorkloadHint::for_pack(&options, Some(total_bytes))` 可避免手工镜像 PackOptions 字段。

**P3 STORE 封砖流水线与验证口径（2026-12-26，短测）**：早期临时 `PAKT_PROFILE_STAGES` 埋点（已还原、未提交）显示 PaktLZ/Zstd/XZ 写侧由编码主导，协调线程 `seal/write/accept` 占比很小；纯 STORE 128 MiB 随机数据 t4 写侧 `seal` 约 31% wall、`write` 约 12%。据此本轮落地纯 STORE 封砖流水线：新增内部 `ordered_window.rs`（通用有界有序调度）与 `seal_window.rs`（`SealedDataBrick` worker：并行组装明文→`seal_brick`→叶哈希；协调线程顺序 append/观察 FEC），`frame_window.rs` 改为 `OrderedWindow` 薄封装并保留 `store_seal_task_reserve_kib = 43,600 KiB`；`tuning` 纯 STORE pack 在 Auto 下按 `SataSsd`/`Nvme` + 多砖 + SSD 存储允许 6 槽（256 MiB 预算），Fixed 可显式覆盖，其他存储自动禁用。Windows 本机 i5-10400 release CLI 对 128 MiB 随机单文件（`--plaintext --no-progress --codec store`、热缓存）5 轮交错中位：`--threads 1` 607.9 ms → `--threads 4` 385.4 ms（约 1.58×，耗时约 -36.6%；归档均 134,289,263 B，双方 verify 通过）；CLI 元数据每次不同故仅比耗时/大小，固定 `M1StreamMeta` 的逐字节一致由单测锁定。读侧 verify 32 MiB 归档 t1→t4 约 1.6–2.0x（含进程启动），现有砖级读并行保留；`tests/tuning_public_api.rs` 共 6 项通过，覆盖 Auto 存储/砖数/内存分支、Fixed 纯 STORE 启用与 2 砖 Extract 端到端字节一致。详细数据与边界见设计草案 §10 P3 小节与 `CHANGELOG.md`；P5 已补 8 组单 fixture 多帧短校准（见 §6.12 与 §9 #27），真实媒体矩阵/冷盘/HDD/完整 P0 矩阵仍待补测，Auto 阈值仍为当前实现口径。

**P4 单砖多帧并行解码 + 冷盘/慢存储规则（2026-12-26，本地实验分支，未推送/未发版）**：`layout.rs` 新增 `parse_brick_frames_parallel_observed`/`select_frame_workers`，在单砖内用有序窗口并行解码/反过滤多个压缩帧并按帧序聚合，预算按声明 `max_decoder_mem_kib` 收敛（`MIN_FRAME_PARALLEL_BYTES = 512 KiB`，纯 STORE 无过滤帧保持顺序）；`stream.rs` 在 verify 仅 1 个有效数据砖（或窗口退化为 1 砖）时启用帧级并行，多砖仍用砖级并行，`ArchiveReader::stream_file_core` 在单砖 run 时启用帧级并行，extract 全量校验/成员流写出与指定成员提取复用同一路径。`tuning` 新增 `DeviceProfile::with_cold_storage(bool)`/`cold_storage()` 与 `PlanReason::DisabledByStorage`；Auto 读操作存储上限为 HDD/移动盘热 2/冷禁用（`DisabledByStorage`）、网络盘热 4/冷 2、未知存储热沿用原值/冷 2、SATA SSD/NVMe 不限流，Pack 与 Fixed 不受影响。当前默认 24 MiB 解码预算下，XZ/Zstd 单帧大工作集常使单砖多帧并行回退为 1 线程，实际主要受益于 PaktLZ 单砖多帧或显式高解码预算归档；Windows release CLI 单砖 XZ Fast 8×1 MiB 短测 verify t1/t8 中位 166.2/166.6 ms（含进程启动，无差异，符合预算回退边界）。验证：`layout` 两测、`stream::single_brick_multi_frame_verify_and_stream_use_parallel_decoder`、`tests/tuning_public_api` 6 项、新增 `tests/storage_scenarios` 2 项（慢源 8 组存储/冷热场景最大并发与 Merkle 一致 + 慢 sink 并行 push 可校验/内容一致）通过，`cargo clippy -p pakt-engine --all-targets --locked --offline -- -D warnings` 通过。边界：慢源/慢 sink 为进程内延迟模拟，真实 HDD/网络盘/移动盘与 P4 多帧峰值内存/真实媒体矩阵未实测；不改冻结格式/`vectors/v0..v9`/22 错误码/默认参数/`Cargo.lock`，无新依赖/无 unsafe。

### 6.12 可选执行记账与操作上下文（P5，根导出 / `pakt_engine::report`，本地实验分支）

默认路径不创建记录器、不在热路径做原子计数；只有调用方显式传入 `ExecutionRecorder` 时才记录调度记账峰值与完成工作单元数。报告中的 `peak_reserved_kib` 是**调度器预留记账峰值**（峰值在途工作单元数 × 单任务预留 KiB），不是 OS RSS 或 Rust 堆峰值；两者需分别用进程/分配器探针测量（见下）。

| 符号 | 要点 |
|---|---|
| `report::ExecutionRecorder` | `Clone + Default + Debug`；`new()`、`report() -> Option<ExecutionReport>`。内部 `Arc` 共享状态；同一 recorder 同一时间只挂一个操作，下一次 `begin` 会重置计数；`report()` 在尚无完成操作时返回 `None` |
| `report::ExecutionReport` | `#[non_exhaustive]` + 只读 getter：`operation()`、`route()`、`requested_threads()`、`planned_slots()`、`task_reserve_kib()`、`window_budget_kib()`、`planned_peak_reserved_kib()`、`completed_tasks()`、`peak_in_flight_slots()`、`peak_reserved_kib()`；另提供 `within_planned_peak()` 与 `budget_headroom_kib()` |
| `OperationContext<'a>` | `#[non_exhaustive]`，`Clone + Copy + Default + Debug`；`new()`、`from_control(OperationControl<'_>)`、`with_control(...)`、`with_recorder(...)`、`control() -> OperationControl<'_>`、`recorder() -> Option<&ExecutionRecorder>`。统一挂载控制与执行记录器，避免继续扩增 `_with_*` 参数组合；字段可独立省略 |
| `pack_paths_with_context(out_path, inputs, secret, options, write_options, context)` | 等价于 `pack_paths_with_control_and_write_options` 并挂载 `context.recorder()`；旧入口全部保留原签名并转发默认上下文 |
| `verify_archive_source_with_context(source, file_len, secret, expect_root, options, context)` | 等价于 `verify_archive_source_with_control` 并挂载 `context.recorder()`；旧入口保留原签名 |
| `PushArchiveWriter::new_with_context(writer, entries, secret, options, write_options, context)` | push 流写入器入口；调用方驱动提交，记录器挂载到本次写入。注意 `context.control()` 在 push 构造器不生效（push 由调用方自行驱动并检查取消），`context.recorder()` 生效 |

- **记账语义**：写侧帧并行按完整帧编码工作单元计数，纯 STORE 封砖并行按封砖工作单元计数，顺序路由按同步单元计数；verify 顺序路径按解码砖 guard 计数并在消费成功后 `note_completed()`，并行路径按并发解码砖数计峰值（单砖帧并行时 `planned_peak_reserved_kib` 为一个砖预留，而不是 `route.slots() × reserve`）。报告用于核对“计划 vs 调度记账峰值”，不用于自调参或动态 Permit；不引入 async runtime 或动态内存账本。
- **多帧峰值校准矩阵（P5b，取代原 8 组短测）**：`crates/pakt-cli/examples/pack_peak_probe.rs` 独立进程打包并输出调度记账、`PeakWorkingSetSize`/Linux `VmHWM` 与自定义分配器请求字节峰值；探针新增 `paktlz-hc`、可重复过滤（`delta:N`/`shuffle:N`/`bcj-x86`/`bcj-arm64`）与打包后 verify；`tools/run_pack_peak_calibration.py` 支持 `--suite basic|full`、`--rounds`、`--fixture-dir`、`--fixture`、`--cases`、`--cold-cache`、`--probe`/`--no-build`/`--target-dir`。2026-12-26 最终矩阵 19 用例 × 3 轮 × 3 平台（Windows 暖、WSL2 暖、WSL2 Linux 页缓存冷）共 171 次，全部 `within_planned_peak=true` 且 `verified=true`；3 轮中位 WS 最高为 WSL 冷 `compete-zstd-t4` 的 227,492/244,584 KiB（93.0%），单轮 WS 最高为 WSL 冷 `mixed-paktlz-t4` 的 112,316/117,584 KiB（95.5%）。矩阵暴露并修复：PaktLZ 旧公式在混合语料 WS 中位最高 103,596 KiB 超原计划 88,912 KiB，重校准为 `4 × raw_kib + 4096`（29,396 KiB/任务）；PaktLZ-HC 旧值复用 PaktLZ 公式导致 WS 达 175,740–192,604 KiB（约原计划 2 倍），单独计入哈希链索引后 107,220/111,317 KiB。Zstd/XZ/compete/STORE 预留不变。证据见 `docs/Pack-多帧峰值校准记录-v2.md` 与三份 `docs/pack-peak-calibration-matrix-2026-12-26-*.json`；未覆盖真实 HDD/网络盘/移动盘硬件（仅 P4 慢源/慢 sink 模拟测试）、字典/固实组、加密/签名/FEC、mixed 上的 XZ Max/compete、Windows 冷缓存、extract 多阶段记录聚合与正式 5 轮性能基线；`within_planned_peak` 仍只是调度预留记账口径。

### 6.13 可选异步接口（P6，`async` feature，根导出 / `pakt_engine::future`，本地实验分支）

核心引擎仍是同步 API；`async` feature 默认关闭，仅用标准库实现线程卸载与 `Future` 唤醒（不引 tokio/async-std、不建全局线程池、不改 `Cargo.lock`、归档字节、冻结格式、错误码、默认 `threads=1` 或既有同步入口签名）。启用后每次调用通过 `spawn_blocking` 起一个名为 `pakt-async` 的协调线程执行原同步入口，返回的 Future 可在任意执行器上 poll；内部 worker 并发仍由 `ReadOptions`/`WriteOptions`/`tuning` 决定。

| 符号 | 要点 |
|---|---|
| `spawn_blocking<F, T>(f) -> Result<BlockingTask<T>, JoinError>` | std-only 卸载原语：`F: FnOnce() -> T + Send + 'static`，`T: Send + 'static`；线程立即启动，返回 `BlockingTask<T>: Future<Output = Result<T, JoinError>> + Send`。用于自定义 `BrickSource`、`PushArchiveWriter`、签名、repair、rekey、密钥文件等尚无专用包装的同步入口 |
| `JoinError` | `#[non_exhaustive]`：`Spawn(std::io::Error)`（系统拒绝建线程）或 `Panicked`（worker 内 panic 被 `catch_unwind` 捕获，panic payload 丢弃；panic hook 仍会运行） |
| `AsyncError<E>` | `#[non_exhaustive]`：`Operation(E)`（同步兜底错误原样返回）或 `Join(JoinError)`；实现 `Display`/`Error` 与 `From<JoinError>` |
| `OwnedSecret` | `'static` 所有权凭据，构造器 `plaintext()`/`password(impl Into<String>)`/`recipient_public_keys(Vec<[u8; 32]>)`/`identity(Identity)`；`as_secret() -> Secret<'_>` 可借给同步入口；口令存于 `Zeroizing<String>`，`Debug` 不输出密钥材料；因 `Identity` 不可 `Clone`，`OwnedSecret` 不实现 `Clone` |
| `AsyncOperationControl` | `Clone + Default + Debug`；`new()`、`with_progress(Fn(ProgressEvent) + Send + Sync + 'static)`、`with_progress_arc(Arc<dyn ProgressObserver>)`、`with_cancel_token(CancelToken)`、`with_recorder(ExecutionRecorder)`；克隆共享取消 token/观察器/记录器的内部句柄 |
| `pack_paths_async(out_path, inputs, secret, options, write_options, control)` | 等价于 `pack_paths_with_context` 的 owned 输入版本；转发进度、取消与 `ExecutionRecorder`；错误为 `AsyncError<EngineError>` |
| `verify_archive_file_async(archive_path, secret, expect_root, options, control)` | 在线程内打开 `FileSource` 并调用 `verify_archive_source_with_context`；转发进度、取消与 `ExecutionRecorder`；错误为 `AsyncError<EngineError>` |
| `extract_archive_async(archive_path, dest_dir, secret, members, options, control)` | 等价于 `extract_archive_with_control` 的 owned 输入版本；转发进度与取消；错误为 `AsyncError<ExtractFailure>`（取消时保留部分 `ExtractFailure::report`）。当前 extract 未产出单一聚合 `ExecutionReport`，因此挂在 control 上的 recorder 被忽略（文档已注明） |

- **Future 生命周期语义**：poll 过的 Future 被 drop 后**不会**终止或 join 后台线程，操作继续运行到结束；需要停止时把 `CancelToken` 克隆在外部，调用 `cancel()` 后等待 Future/后台线程完成，再认为输出状态确定。未 poll 就 drop 的 `async fn` Future 不会启动线程。`BlockingTask` 只 await 一次，结果在第一次 `Ready` poll 交付。
- **并发与线程边界**：每个在途异步调用占一个协调 OS 线程；库不维护隐藏线程池或队列，调用方应以自己的异步信号量/队列限制并发归档数。`pakt-async` 线程只调用现有同步核心，不接触新的共享可变状态；无 `unsafe`、无新依赖、无 `unwrap`/`expect`/`panic!`（测试除外）。
- **兼容与验证边界**：默认构建不编译 `future.rs`，不改变 `pakt-engine` 默认公开面；同步入口、CLI、归档字节、向量、22 错误码、默认 `threads=1` 均不变。定向测试用纯 std 手写 `block_on` 验证（未与 Tokio/smol 等真实运行时做集成测试，但其 `Future` 为标准库 trait、无运行时绑定）；未覆盖 push/自定义源/签名/repair/rekey 的专用 async 包装（用 `spawn_blocking` 组合）；extract 执行报告聚合仍待后续独立设计。

---

## 7. 与 CLI 的对应关系

| CLI 行为 | 引擎入口 | CLI 保留的职责 |
|---|---|---|
| `pakt inspect ARCHIVE` | `inspect_archive_source(&FileSource, len)` | 参数、`PAKT_PASSWORD` 规则、文本输出 |
| `pakt verify ARCHIVE [--threads N] [--expect-root] [--trust]` | `verify_archive_source_with_options` | 根/指纹解析、`--trust` 信任判定、退出码、文本 |
| `pakt list ARCHIVE` | `ArchiveReader::open` + `entries()` | 输出格式 |
| `pakt extract ARCHIVE -C DIR MEMBER...` | `extract_archive`（安全 join、Windows loose 碰撞、原子写、mtime/mode 告警、`ExtractReport`） | 参数/口令解析、报告逐条打印、退出码 |
| `pakt pack` | `pack_paths_with_control_and_write_options` + `PackOptions` + `WriteOptions`（CLI 填默认 codec：无 `--compete` 时 `PaktLz` FAST 4 MiB；无 `--codec` 且 `--compete` 时 `Store`；显式 `--codec xz` 的 >64 KiB 帧适用 64 KiB 预检/STORE 回退，见 §9 #18；竞争模式统一 4 MiB 帧并启用 >64 KiB 帧样本 STORE 快速退出，见 §9 #16；`--xz-profile <max\|balanced\|fast>` 仅允许配 `--codec xz` 或 `--compete`，默认 `max`，见 §9 #17；`--threads N` 省略/1 为原单线程，N>1 启用写侧帧并行（压缩型/`--compete`）或纯 STORE 封砖流水线） | 参数解析、`--dedupe` no-op/冲突、`--dict auto` 回退 stderr 文案、stdout |
| `pakt repair` / `pakt rekey` / `pakt sign` | `repair_no_key` / `repair_keyed`（`RepairOutcome`/`RepairMode`）、`rekey_archive`（`RekeyOptions`/`ShredOldSlots`）、`sign_archive`（`SignOptions`/`SignSummary`） | 参数解析与选项冲突、`--confirm`/`--no-key` 安全闸、密码文件读取、同路径参数检查顺序、无信息回显的报错、不可逆/降级警告、stdout/退出码 |
| `pakt keygen` / `pakt sign-keygen` | `keygen_identity` / `keygen_signing_key`（`IdentityKeySummary`/`SigningKeySummary`） | 参数解析、重复/缺值/未知选项、stdout 公钥或指纹、退出码映射 |
| 密钥文件加载（`--identity`/`--sign-key`/`--old-identity` 等） | `read_identity_key` / `read_signing_key` | 参数解析与口令文件/`PAKT_PASSWORD` 规则、CLI 退出码 |

- `pakt-cli` 现在只是薄壳：`crates/pakt-cli/src/lib.rs` 用 `pub use pakt_engine::{archive, codec, fec_writer, hexutil, layout, paktlz, pipeline, signature, source, stream};` 保留旧路径（供 `pakt-conformance` 的 `cli::run` 断言调用）；`cmd/pack.rs`、`cmd/extract.rs`、`cmd/sign.rs`、`cmd/repair.rs`、`cmd/rekey.rs`、`cmd/keygen.rs`、`cmd/sign_keygen.rs` 只做参数解析、默认值/打印/退出码；`fsutil.rs` 只是 `pakt_engine::host` 的兼容外壳；`cmd/mod.rs` 只保留参数/口令解析与 `CliError` 映射，密钥格式加载已改调 `pakt_engine::read_identity_key`/`read_signing_key`。进度渲染与信号接线同样放在 CLI 侧（均为表现层/宿主入口适配，不进入 engine）：`src/progress.rs`（`pub(crate)`，`#![forbid(unsafe_code)]` 内）把 `ProgressObserver` 快照渲染为 stderr 进度条并透传 `CancelToken`；`src/signal_handler.rs` 仅由二进制目标 `src/main.rs` 声明 `mod signal_handler;` 引用，使用 C 运行时 `signal`/`_exit` 把 SIGINT（Unix/Windows）与 Windows SIGBREAK 接到进程级 `CancelToken` 上。
- **有意留在 CLI、不属于未 API 化**：`bench kdf`/`bench codec` 是开发诊断工具而非归档引擎能力；`verify --trust` 的信任锚比较、口令文件/`PAKT_PASSWORD` 解析、`--confirm` 安全闸、终端文案和退出码均由调用方负责。S4 进度/取消同时通过库的 `*_with_control` 入口与 `pakt` CLI 的进度条/取消功能提供（见 §7.1）；公开 push 式流写入器（§6.10）已提供，CLI `pack` 仍走路径入口（内部 `pack_paths_with_control`）。
- `pakt-conformance` 与 `pakt-fuzz` 已改为直接依赖 `pakt-engine`：`vectors_v8`/`vectors_v9` 与 `fuzz_rekey_history` 直接调用 `repair_*`/`write_rekey_archive`；`vectors_v9` 仅保留 `pakt_cli::cli::run` 用于 missing-confirmation CLI 断言；`pakt-fuzz` 已移除 `pakt-cli` 依赖。
- 退出码映射在 `pakt-cli/src/error.rs`：`CliError::pakt` 对 `E_ARG` 映射 2、其余映射 `code()`；`CliError::io` 映射 2；`From<EngineError>` 对 `Pakt` 复用 `CliError::pakt`、对 `Io`/`Arg` 映射 2、对 `Cancelled` 调 `CliError::cancelled()` 映射 **130**（message `cancelled`，无 `E_*` 前缀）；`EngineError::from(PaktError)` 与 `CliError::pakt` 共享 `is_source_io_error` 映射（源 I/O 归 `Io` 退出 2 且无 `E_*`），`is_source_io_error` 已变为 engine 内部 `pub(crate)`。

### 7.1 `pakt` CLI 进度条与 Ctrl+C 取消（已交付 2026-12-24）

- **接入命令（7 个长耗时归档操作）**：`pack`、`verify`、`extract`、`list`（内部先做全档 verify）、`sign`、`rekey`、`repair`。这些命令接受互斥的 `--progress`（强制开启）与 `--no-progress`（强制关闭）；重复或同时给出两者返回 `E_ARG`（退出码 2）。`inspect`、`keygen`、`sign-keygen`、`bench` 不接这两个参数（传入报未知选项，`E_ARG` / 2）。
- **默认策略与输出通道**：默认 `Auto`——仅当 stderr 连接到终端（`stderr().is_terminal()`）时绘制进度条；管道/重定向默认关闭且 stderr 无额外输出。`--progress` 在管道下也输出（换行分隔的限速快照，供日志记录）。**进度只写 stderr，stdout 与 `--json`（bench）完全不变。**
- **渲染格式与节流**：纯 ASCII 24 格条（不依赖 ANSI 转义，兼容 cmd/PowerShell/Terminal）加阶段标签与计数；TTY 最短刷新间隔 100 ms（`\r` 原地覆盖并补齐空格），非 TTY `--progress` 最短 500 ms 且首事件必打，成功结束时补打最终状态并换行，失败/取消只收尾换行、不伪造 100%。`Verify` 阶段按 `completed_bricks / total_bricks` 显示砖数（避免逻辑字节大于压缩后归档字节导致百分比超 100%）；`Repair` 有 stripe 计数时显示 `stripes a / b`，否则回退字节比；`list` 显示 `verify` 标签是因为 `list` 先做全档验证。
- **速率、耗时与 ETA（2026-12-26 补齐）**：CLI 表现层按相邻进度快照的 `Δunits / Δt` 做指数平滑，每秒速率以 `rate …` 显示（字节阶段 `B/s | KiB/s | MiB/s | GiB/s | TiB/s`，`verify` 为 `bricks/s`，`repair` 为 `stripes/s`），同时显示从 `ProgressReporter` 创建起算的 `elapsed` 和按当前阶段剩余量估算的 `eta`（`mm:ss` 或 `h:mm:ss`，向上取整；总量或速率未知时 `--`）。速率估算按阶段/推进单位重置基线，阈值 100 ms，平滑系数 0.4；仅改 `crates/pakt-cli/src/progress.rs` 表现层，**不改 `ProgressEvent` 字段、引擎公共 API、归档字节或第三方调用方式**。首帧或极短任务速率不足 100 ms 时仍以实际耗时补算；第三方应用若需数值可沿用同一算法读取回调字节增量。
- **取消入口**：进程内调用方使用 `pakt_cli::cli::run_with_cancel(args, &cancel)`；7 个 `cmd::*` 模块也有 `pub fn run_with_cancel`，既有 `run` / `cli::run` 签名不变并内部委托新 `CancelToken`（`main.rs` 创建进程级共享 token 并安装信号处理）。
- **信号与退出码**：Unix 监听 `SIGINT`（Ctrl+C）；Windows 同时监听 `SIGINT`（Ctrl+C）与 `SIGBREAK`（Ctrl+Break，MSVC 信号值 21）。第一次信号只调用 `CancelToken::cancel()`，引擎在砖/stripe/条目/64 KiB 边界协作式返回 `EngineError::Cancelled`；第二次信号调用 C 运行时 `_exit(130)` 立即退出。`pakt` CLI 对取消打印 `pakt: cancelled` 并退出 **130**（128+SIGINT 惯例；覆盖 S4 阶段暂定的退出码 2）。`pakt-engine-smoke` 未接信号处理，其 `Cancelled` 分支仍为退出码 2。
- **取消后的持久状态与强制退出边界**：第一次信号协作取消时，pack/sign/rekey 删除同目录未发布临时文件、不创建目标；repair 在临时副本上操作、失败/取消不替换原档；extract 保留已原子 rename 的成员并在内存中附 `ExtractFailure.report`（CLI stderr 打印取消而非部分清单）。**第二次信号 `_exit(130)` 不执行 Rust Drop**，可能残留 `.pakt-tmp-*` 临时副本（不会留下已发布的半成品目标，但需手动清理孤儿临时文件）。Windows 下 Ctrl+Break 同样走协作取消；`CREATE_NEW_PROCESS_GROUP` 创建的子进程按 Windows 规则默认忽略 `CTRL_C_EVENT`，测试以 `CTRL_BREAK_EVENT` 验证同一信号处理路径。
- **unsafe 边界说明**：`signal()`/`_exit()` 为 C 运行时标准接口；因 `pakt-cli` 库与 `pakt-engine` 均保持 `#![forbid(unsafe_code)]` 且本次零新增第三方依赖（`Cargo.toml`/`Cargo.lock` 未改），`unsafe extern` 块只出现在 `main.rs` 专属模块 `signal_handler.rs`——`main.rs` 是独立二进制 crate 根，未声明 `forbid(unsafe_code)`，而 `pakt-cli` 库 crate 根 `lib.rs` 的 `forbid(unsafe_code)` 不受影响）。信号 handler 内只做重 arm `signal`、一次 `AtomicUsize::fetch_add`、`OnceLock::get` 与原子 store，不分配、不锁锁、不格式化字符串。

---

## 8. 外部发布形态（D-1 已落地：方案 A，crates.io）

**决定（2026-12-25）**：Opakt 开源与第三方 Rust 消费采用 **方案 A：crates.io 公开库 crate**（`v0.0.0-preview.3` 发布时为五个：`pakt-spec`、`pakt-crypto`、`pakt-filters`、`pakt-scheduler`、`pakt-engine`；发布后 `pakt-scheduler` 已合并回引擎内部模块，当前 `main` 起发布集合为四个：`pakt-spec`、`pakt-crypto`、`pakt-filters`、`pakt-engine`）。Pakt 仓库随后也已开源公开（2026-12-25）；Opakt 的对外构建通过 crates.io 依赖，不依赖本地 path，但源码也可直接查阅与复用。

**发布状态（2026-12-26）**：`v0.0.0-preview.3` 已按历史顺序实际发布五个 crate 到 crates.io，发布命令均完成打包 verify 并 `Published`；`pakt-scheduler` 为首次发布。发布后已将调度内核合并回 `pakt-engine` 内部 `scheduler` 模块，`pakt-scheduler 0.0.0-preview.3` 保留在 crates.io、不 yank（避免破坏 `pakt-engine 0.0.0-preview.3` 的精确依赖解析），下一预览版起发布集合恢复为四个 crate。发布提交与 GitHub `v0.0.0-preview.3` tag/Release 同步。发布与剩余边界见 [`CHANGELOG.md`](../CHANGELOG.md) 与 [`预览版功能与风险报告-v1.md`](预览版功能与风险报告-v1.md)。

**发布状态（2026-12-27 / 2026-12-28）**：`v1.0.0` 已发布四个库 crate（`1.0.0`）与 GitHub tag/Release；`v1.0.1`（2026-12-28）为维护版本，workspace 与四个库 crate 同步升至 `1.0.1` 并按序发布到 crates.io，GitHub tag/Release `v1.0.1` 同步。

**发布集合与顺序**（必须自底向上，前一个发布成功后才能发布下一个）：

| 顺序 | crate | 版本 | 状态 | 说明 |
|---|---|---|---|---|
| 1 | `pakt-spec` | `1.0.1` | 2026-12-28 已发布 | 格式基础类型、常量、错误、布局校验；无内部依赖 |
| 2 | `pakt-crypto` | `1.0.1` | 2026-12-28 已发布 | 密钥槽、AEAD、签名、FEC MAC；精确依赖 `pakt-spec` |
| 3 | `pakt-filters` | `1.0.1` | 2026-12-28 已发布 | 强制预压缩过滤器；精确依赖 `pakt-spec` |
| 4 | `pakt-engine` | `1.0.1` | 2026-12-28 已发布 | 归档引擎；精确依赖 `pakt-spec` / `pakt-crypto` / `pakt-filters`；内部模块含 `scheduler` |

> 历史说明：`v0.0.0-preview.3` 发布时曾有第 4 个 crate `pakt-scheduler 0.0.0-preview.3`（有界有序窗口内核、`for_each_ordered` 并行原语与槽位收敛公式，精确依赖 `pakt-spec`），`pakt-engine` 当时也精确依赖它。它在发布后已合并回 `pakt-engine` 内部 `scheduler` 模块，不再列入当前发布集合；已有包保留在 crates.io、不 yank。

- **不发布到 crates.io** 的工作区 crate 已显式 `publish = false`：`pakt-cli`、`pakt-conformance`、`pakt-fuzz`、`pakt-engine-smoke`。`pakt` CLI 将来如要发布，另行评审并去掉其 `publish = false`。
- **已补齐的发布元数据**：
  - workspace 继承 `repository`（`https://github.com/ashes68/pakt`）与 `readme`（根 `README.md`，打包时复制到各 crate 根）；
  - 四个库 crate 均有 `description`、`documentation = "https://docs.rs/<crate>"`、`keywords`、`categories`，`pakt-engine` 描述已去掉 `(in progress)`；
  - 内部依赖同时写 `version = "=1.0.1"` 与 `path = "../..."`：workspace 内走 path，打包/发布时 Cargo 去掉 path、按锁定版本解析；
  - 每个库 crate 根目录附带与仓库根字节一致的 `LICENSE-MIT`、`LICENSE-APACHE`、`NOTICE`，确保 `.crate` 包内含许可证文本。
- **本地/CI 发布预检**：
  ```powershell
  .venv\Scripts\python.exe tools\check_publish_metadata.py --allow-dirty
  ```
  脚本校验 manifest 字段、关键词长度、精确版本依赖、许可证副本一致性，并对每个库 crate 执行 `cargo package --list --locked --offline --registry crates-io`，断言包含 `Cargo.toml`/`README.md`/`LICENSE-MIT`/`LICENSE-APACHE`/`NOTICE`/`src/lib.rs` 且不含 `vectors/`、`target/` 等目录。CI 已增加 "Publish metadata preflight (library crates)" 步骤（不带 `--allow-dirty`）。
- **发布命令（`v0.0.0-preview.3`、`v1.0.0`、`v1.0.1` 发布时已执行；当前 `main` 的发布集合为前四条，历史 preview.3 还额外执行过 `-p pakt-scheduler`）**：
  ```powershell
  $env:CARGO_REGISTRY_TOKEN = '<crates.io token>'   # 仅进程环境变量，不写入仓库或文档
  cargo publish --locked --registry crates-io -p pakt-spec
  cargo publish --locked --registry crates-io -p pakt-crypto
  cargo publish --locked --registry crates-io -p pakt-filters
  cargo publish --locked --registry crates-io -p pakt-engine
  ```
  显式 `--registry crates-io` 用于绕过本机 `source.crates-io` 替换为 `rsproxy-sparse` 的配置；各命令均自动下载前序已发布的内部依赖完成 verify。**发布到 crates.io 不可撤回（只能 yank）**，后续版本仍需按发布顺序、核对版本号与 crate 名占用；`pakt-scheduler 0.0.0-preview.3` 为历史包，保留不 yank，下一预览版不再发布。
- **发布后调用方式**：Opakt 与外部调用方使用 `pakt-engine = { version = "=0.0.0-preview.3" }` 并提交 `Cargo.lock`；workspace 内联调仍可用 path（见 §2.2）。Opakt 仍 pin `0.0.0-preview.2` 时不受影响，是否升级另行决定。
- **为什么不选 B / C**：B（仓库公开 + git tag）会触发路线图的公开仓库门禁重评；C（path/vendored）无法让开源 Opakt 的 clean clone 自洽。方案 A 与 Pakt 仓库是否公开解耦，预览版阶段最稳妥。
- 发布与验收记录见 [`CHANGELOG.md`](../CHANGELOG.md) 与 [`预览版功能与风险报告-v1.md`](预览版功能与风险报告-v1.md)。

---

## 9. 当前限制与已知接口债务（S2/S3 记录，不装成已解决）

1. **v0 读侧 `FileSource` 的 I/O 错误仍伪装成协议错误**：`FileSource::open`/源读失败仍返回 `E_TRUNCATED` + 固定 `context`（`"failed to open brick source"`、`"source positional read failed"` 等），v0 签名保持不变；S2 的 `pack_paths`/`extract_archive`/`host` 通过 `EngineError::Io` 暴露 I/O，并在操作层把上述历史 context 转为 `Io`（`"archive I/O failed"`），不再要求调用方解析 `context`。直接使用 v0 读 API 的调用方仍可按 §9 旧建议用 `std::fs::metadata` 做存在性/类型预检；公开的"读侧统一 `EngineError`"接口尚未承诺（后续以新增方法/新版本解决，不破坏 v0）。
2. **两代错误类型并存**：v0 读侧是 `PaktError`/`StreamError`；S2/S3 操作层是 `EngineError`。CLI 映射已统一（`From<EngineError>`），Opakt 应按调用的入口区分错误类型，不能假设所有函数返回同一错误。
3. **`InspectInfo` 的偏移/长度为 `usize`**：64 位限定下无碍；若将来 FFI 需要改 `u64`（破坏性，走 minor）。
4. **`verify_archive_source_observed` 与 `VerifyPhase` 未进入 v0 承诺面**：旧的粗阶段探针仍为 `#[doc(hidden)]`；外部调用方应使用 §6.10 的 `ProgressObserver`/`ProgressEvent`（S4 新入口），它不是百分比墙钟/进度预测。
5. **`ArchiveReader::open` 不做整档校验**、`stream_file` 只保证目标成员——调用方必须按 §4 四态展示，不能把 "open ok" 写为"完整校验通过"。
6. **`Superblock` 等格式字段类型仍未全部 re-export**：`Identity` 已在 API 化补遗中根导出，其余需要显式命名的 `pakt-spec` / `pakt-crypto` 类型（如 `Superblock`、`Argon2Params`）仍按 §2.2 加同版本依赖。
7. **取消是协作式、同步阻塞 API**：S4 只在砖/stripe/条目/64 KiB 边界检查取消；不会中断正在执行的单砖解码或系统调用，不提供墙钟超时。取消返回 `EngineError::Cancelled`（`code() == None`），不新增冻结错误码；已提交输出不回滚（提取保留已 rename 成员，流式读取可能已写部分 `out`；全量融合提取在发布前取消会清理全部临时文件与本次新建目录），归档生成操作不发布半成品。核心仍无异步运行时依赖；可选 `async` feature（§6.13）只是 std-only 线程卸载适配层，不改变上述取消/提交语义。`pakt` CLI 已将该错误映射为退出码 130（`pakt: cancelled`）。
8. **push 写入器的边界**：`PushArchiveWriter` 要求调用方预先声明完整清单且 path 已按字节排序，`dict_auto` 因需两遍训练被拒绝（`E_ARG`），`Secret::Identity` 只用于读侧；它不负责 sink 的原子发布/临时文件清理，也不内建进度/取消（调用方以停止 push 作为取消）。路径打包仍用 `pack_paths`。
9. **提取只有"不覆盖"语义**：`extract_archive` 不提供 overwrite 开关；目标存在一律 `E_PATH`。按成员提取不做整档校验；全量提取为单遍融合：校验通过前只在目标目录内写原子临时文件，整档通过后按清单顺序 rename 发布，校验失败或取消会清理临时文件与本次新建目录（预存在条目不变），发布阶段取消保留已发布条目并写入 `ExtractFailure.report`；非单调 extent 布局回退为先 verify 再逐成员提取。文件目标存在性在发布 rename 前复查，但复查与 rename 之间仍是检查-使用窗口（与既有单文件提交同一边界，不宣称跨进程原子排他）。
10. **`ExtractWarning.path` 使用归档路径**：文件/目录告警的 `path` 是归档内的 `/` 路径（不是宿主绝对路径）；需要展示宿主路径时由调用方拼 `dest_dir` + 安全组件。
11. **`repair`/`rekey`/`sign` 的 S3 边界**：
    - `repair_keyed` 依赖 FEC 条带冗余：损坏砖/擦除计数超过纠删能力时失败，不能修复未启用 FEC 的归档；`repair_no_key` 只验无密钥结构，不能证明被信任；两者都原地覆盖，失败已写入的临时副本被删除，但成功覆盖后旧归档的磁盘残留不保证被擦除。
    - `rekey_archive` 的 create-if-absent 发布依赖目标文件系统硬链接支持；不支持硬链接时 fail-closed（报 I/O 错，不退回可能覆盖的 rename）。`--shred-old-slot` 只清零**输出归档**历史密钥槽，不擦除输入、备份、快照、SSD/COW 残留，也不防回滚；`write_rekey_archive` 不负责原子发布，失败可能留下部分输出。
    - `sign_archive` 只生成签名副本（不原地签名）；签名身份可信度由调用方信任锚判定；不做密钥管理/KMS/时间戳。
    - CLI 边缘顺序（如实披露，详见 S3 记录 §7）：`pakt rekey` 的 shred 不可逆警告改为 `rekey_archive` 成功后打印（旧为 prepare 后、写入前），写入阶段失败不再提前打印；输出已存在/硬链接别名检查由引擎执行，晚于 CLI 读取凭据文件（单独触发时文案与退出码不变）。
    - 公开 push 式流写入器与 S4 受控入口已提供（§6.10）；受控版本只增加可选进度/取消检查，不改变既有入口的签名、字节或错误码。
12. **`host` 模块是公开的 S2/S3 基础件，但不是完整"事务存储层"**：只提供同目录单文件原子发布、create-if-absent 硬链接发布、临时文件守卫、时间/权限/CSPRNG 映射；不做目录级事务、跨文件回滚、符号链接安全策略或 Windows ACL 继承控制。
13. **密钥文件 API（API 化补遗）的边界**：`keygen_identity`/`keygen_signing_key` 每次只生成一对文件，不做跨文件事务——并发读取方可能在可选侧文件出现前先看到私钥文件；若侧文件写出失败会删除本次私钥文件，但不会回滚调用方并发观察。POSIX 权限设为 `0600`/`0644`，不宣称 Windows ACL、加密磁盘或防内存窃取；不实现 KMS/硬件槽/口令派生。`read_identity_key`/`read_signing_key` 的 symlink 与非普通文件检查是检查时点判断（TOCTOU 边界由宿主文件系统权限负责），不替代受控目录权限。库不提供"只返回内存私钥、不落盘"的生成 API（避免扩大私钥暴露面；确有内存密钥需求时另行评审新增 API）。
14. **`Codec::PaktLzHc` 是实验性公开变体，不是推荐编码器**：`0x02` 编码器 2026-12-25 已实现于 engine 内部并在 PZL1 主语料上未通过竞争门槛（帧体比 XZ4 大 1.48%，整档大 3.05%，未达解码吞吐验收），因此 CLI `pack`/`bench` 隐藏该入口，`Codec::parse_cli("paktlz-hc")` 返回 `None`。为保持 `0x02` 解码兼容与内部实验，枚举变体与 `from_codec_id(0x02)` 保留；库调用方显式选择 `PackOptions { codec: Codec::PaktLzHc, .. }` 仍可生成 `0x02` 归档，但不受推荐/默认/稳定性承诺保护，不应写入新数据流程。默认与竞速路径保持 `Store`/`PaktLz`/`Zstd`/`Xz` 不变。
15. **非竞争 `Codec::PaktLz` 的归档层 STORE 预检与回退（2026-12-26）**：调用 `pack_paths`（含 `*_with_control`）或 `PushArchiveWriter`（或内部内存构建器）传入 `codec: Codec::PaktLz` 且 `compete: false` 时，`>64 KiB` 的数据帧（含固实组帧）先取前 64 KiB（应用相同 `filters` 与 `dict`）做 PaktLZ 预检：压缩体不小于 64 KiB 就直接写 `STORE` 帧、跳过整帧 PaktLZ 编码；预检通过后，只有完整 PaktLZ 编码帧严格小于完整 `STORE` 帧才保留 PaktLZ（平局归 `STORE`）。预检/整帧的精确规则与动机见 [M3 勘误](Pakt-M3-勘误-v0.3.md) E-M3-01.2.1。调用方需知：
    - `<=64 KiB` 小帧、库默认 `Codec::Store`、`Store`/`Zstd`/`Xz`/`PaktLzHc`、以及纯编码器函数 `paktlz::encode_fast*` / CLI `bench codec` 均**完全不变**（`pakt bench codec` 与内部编码器 Oracle 衡量的仍是纯 PaktLZ 编码器本身）。`PackOptions` 不新增字段，公开函数签名不变。#15 最初记录时写作完全不变的 `compete: true` 已由同日后续的 §9 #16 调整（4 MiB 帧 + 样本 STORE 快速退出），不再保持旧的 8 MiB 竞争行为。
    - 回退帧是标准 `STORE` 帧（`codec_id=0x00`、`filter_count=0`、`dict_ref=0`），砖内可同时含 `0x01` 与 `0x00` 帧（格式原生支持，`--compete` 即混合 codec）；`META.tier_id` 仍为 `1`（策略档位标签），读取端按每帧帧头 `codec_id` 分派，旧版 `pakt` 或其他 PAKT-1 实现可正常读取（不存在读取端版本兼容门槛，双向兼容：新读旧归档不变，旧读新归档也不变）。需要纯 STORE 位流给外部只支持固定 codec 的工具看时，显式传 `--codec store`（纯 `STORE` 归档不经过回退逻辑）。
    - 整个归档全落 `STORE` 回退时，分帧/砖切分粒度仍是 PaktLZ 的 `max_frame_raw`（CLI 4 MiB），因此整包字节可能比 `--codec store`（8 MiB 帧）略高（多出的砖对齐/头开销，按 4096 B 对齐填充估算约 +0.05% 量级的容器侧上限），但**帧体无压缩膨胀**，且打包耗时接近 `STORE`、提取/校验也不用为压不动的帧跑 PaktLZ 解码。若前端针对纯视频集合想极致省时省容器开销，可自行提示用户选 `Codec::Store`；`compete: true` 自 §9 #16 起已对不可压视频做样本 STORE 快速退出（不会再像旧版那样慢几十倍），但纯视频仍以 `Codec::Store` 为最短路径，可压混合内容才更适合竞争模式。
16. **竞争模式统一 4 MiB 帧与 64 KiB 样本 STORE 快速退出（2026-12-26）**：调用 `pack_paths`（含 `*_with_control`）、`PushArchiveWriter` 或内部内存构建器传入 `compete: true` 时，有效 `max_frame_raw = min(调用方上限, 4 MiB)`：`M2_FAST_MAX_FRAME_RAW` 同时是 `pack.rs`/`push.rs` 的显式设置值和其他入口 `with_effective_frame_cap` 的收敛值；原有输入上界 ≤8 MiB 与 24 MiB 预算校验保留。这样 PaktLZ FAST（整帧 ≤4 MiB）在每帧都成为合法候选，不再被 8 MiB 帧上限跳过。对 `raw.len() > 65,536` 的数据帧：先编码所有非 STORE 候选的 64 KiB 样本帧（含空过滤链与显式 `filters`，字典只给匹配 codec；XZ 样本按 65,536 B 样本上限使用 64 KiB 字典，避免每帧分配 4 MiB 整帧字典），与无过滤 STORE 样帧比较完整帧字节长度；若所有非 STORE 候选均 `>= STORE` 样帧（平局归 STORE），候选集直接收为 `[store]`，只生成/复验完整 STORE 帧，不再整帧运行 PaktLZ/Zstd/XZ。若有候选严格胜出，仍沿用原规则（样本排名前两的非 STORE 候选 + STORE 做整帧实测、预算检查、解码往返复验与 tie-break）。≤64 KiB 帧仍全候选实测；样本编码错误按原错误上报。精确规则、兼容边界、测试与合成基准见 [M3 勘误](Pakt-M3-勘误-v0.3.md) E-M3-01.2.2 与 [CHANGELOG](../CHANGELOG.md)。调用方需知：
    - 这是 `compete: true` 归档布局/字节的有意变更：与旧版 8 MiB 竞争归档相比，同样输入在相同 META/固定随机源下不再逐字节相同（但仍确定性可复现）；旧版 8 MiB 竞争归档仍可读，冻结 `vectors/v0..v9` 不涉及竞争归档、逐字节不变。
    - 非竞争路径（含 E-M3-01.2.1 的 PaktLZ 预检/回退）不变；`META.tier_id=2`、候选集合、各帧 `codec_id`/`codec_params`/过滤链记录、`--dict auto` 归属、固实组/FEC/签名/加密均不变；纯编码器函数与 `pakt bench codec` 不变；`PackOptions` 不新增字段、公开函数签名不变、无新依赖、22 个错误码与 `Cargo.lock` 不变。
    - XZ 在竞争中的单帧最大上下文/字典随 4 MiB 帧上限由旧版 8 MiB 降到 4 MiB，可压数据的竞争收益可能略小于旧版；容器砖数因帧粒度减半而略增。旧版 `--compete` 在 3 视频小样（223 MiB）上中位 92.5 s 的异常耗时代价已消除；合成 64 MiB 随机数据的 `--compete` 中位约 0.53 s（`--codec store` 约 0.335 s），真实 108 文件规模尚未本轮复测。
17. **XZ 编码档位抽离与 `--xz-profile` 实验入口（2026-12-26，本地实验分支）**：新增根导出 `XzProfile`：`Max`（默认，XZ preset 6，保持历史输出逐字节不变）、`Balanced`（初版为 preset 3；同日 #19 多语料 A/B 后重定义为 Normal+HC4 `nice_len=32` 中间档，当前口径见 #19）、`Fast`（preset 1）；`PackOptions::xz_profile` 与 `M1PackOptions::xz_profile` 默认 `Max`，CLI `pakt pack --xz-profile <max|balanced|fast>` 仅在 `--codec xz` 或 `--compete` 时允许，非法值/重复/缺值/无关 codec 返回 `E_ARG`。调用方需知：
    - 档位只改变 `lzma-rust2` 编码器搜索强度；全部仍写标准单 Block、单 LZMA2、CRC64、无尾部填充的 `.xz` 流，`0x11` 帧头、`codec_params`、字典上限、单砖预算与读取端均不变，旧归档/旧读取端不受影响；不新增 codec ID，不改 PZL1/加密/FEC/清单/向量。
    - 默认 `Max` 保持既有归档字节与 `vectors/v0..v9`；`--compete` 默认仍用 `Max`，只有调用方显式传 `--xz-profile balanced|fast` 才改变 XZ 候选。合成实测（初版 `Balanced=preset 3`）：16 MiB 源码语料 `--codec xz` 从 4.862 s 降到 preset 3 的 0.567 s / preset 1 的 0.389 s，归档 595,151→677,071 B（+13.8%）/726,223 B（+22.0%）；同语料 `--compete` 5.235→0.973 s（归档 +13.8%）/0.683 s（+22.1%）；8 MiB 日志语料 preset 3 归档 345,295→615,631 B（+78.3%），说明低档对重复日志的体积代价可能很大；8 MiB 随机数据三档均约 3.38 s 且归档相同（8,397,983 B），调参不能解决不可压输入。
    - 因此本轮不把竞争模式默认切到快档，也不把显式 XZ 的“不可压样本直接 STORE”混入本步；后者已在同日后续 §9 #18 单独落地（默认档/竞争策略仍不变）。真实 108 文件媒体语料尚未在本轮复测；`PackOptions` 新增字段属于 0.x 公开选项增量，Opakt 继续精确 pin crates.io `0.0.0-preview.2` 不受本地实验分支影响，未推送/未发版。
18. **显式 `Codec::Xz` 的 64 KiB 预检与整帧 STORE 回退（2026-12-26，本地实验分支）**：当 `compete == false`、选定 codec 为 `M1Codec::Xz` 且数据帧 `raw.len() > 65,536` 时，先取前 64 KiB 应用 `options.filters`，以 `max_frame_raw = 65,536`（64 KiB 字典）和当前 `xz_profile` 编码 XZ 帧体；若帧体不严格小于 65,536 B（即 XZ 样帧不严格优于 STORE 样帧，平局归 STORE），直接写标准无过滤 STORE 帧，跳过整帧 XZ；否则完整编码 XZ 帧（当前 `xz_profile`/过滤链/按 `max_frame_raw` 的字库），仅当完整 XZ 帧严格小于无过滤 STORE 帧时保留，否则写标准 STORE 帧。预检过滤器/编码错误视为放行，由完整编码给权威错误。调用方需知：
    - `raw.len() <= 65,536` 小帧、`--compete`、默认 PaktLZ 预检、`--codec store/zstd`、`PaktLzHc`、纯编码器函数与 `pakt bench codec` 均不变；不含 XZ 的既有归档字节与 `vectors/v0..v9` 不变；XZ 归档含 `STORE`/`0x11` 混合帧属于 PAKT-1 既有能力（同 `--compete`），读取端无需改动，旧读取端可读。`PackOptions` 不新增字段（`xz_profile` 为 §9 #17 已公开），无新 CLI 参数/依赖，22 个错误码不变。
    - 实测（Windows i5-10400、release、`--plaintext --no-progress`、热缓存、新进程墙钟）：8 MiB 随机数据显式 `--codec xz` 不再整帧跑 XZ（改造前 `max` 单次 3.391 s），新逻辑 `max`/`balanced`/`fast` 中位分别为 0.095 s（n=3）/ 0.091 s（n=2）/ 0.104 s（n=2），归档均为 8,397,983 B，与直接 `--codec store`（0.090 s，n=3，8,397,983 B）完全等长且无 XZ 流膨胀，verify/extract SHA-256 通过；8 MiB Rust 源码切片显式 `--codec xz max` 新逻辑中位 2.466 s / 308,431 B（n=3）对比改造前 2.441 s / 308,431 B（n=3），归档逐字节长度相同、预检开销在噪声内，可压帧仍保留完整 XZ 且码流与直接编码逐字节一致。真实 108 文件媒体语料尚未复测。
19. **`XzProfile::Balanced` 重定义为 Normal+HC4 中间档（2026-12-26，本地实验分支）**：初版 `Balanced`=preset 3（Fast 模式 + HC4）与 `Max`（Normal BT4 nice64）之间存在明显空档，且旧日志语料上体积代价曾达 +78%。多语料短探针比较了 Normal+BT4 preset 5/4 与 Normal+HC4（nice 32/64）后，选定 `Balanced`=Normal 模式 + HC4 匹配器 + `nice_len=32` + 自动深度（`depth_limit=0`，`lzma-rust2` 按 `4 + nice_len/4 = 12` 计算），以 preset 5 为种子、字典仍由帧/样本大小覆盖（与所有档位一致）；`Max`（preset 6 Normal BT4）与 `Fast`（preset 1 Fast HC4）不改。`preset()` 返回种子预设 6/5/1；新增内部 `xz_encoder_options` 统一构造并供单测断言字段。调用方需知：
    - 仅显式 `--xz-profile balanced` 的编码输出改变；仍写标准单 Block/LZMA2/CRC64 `.xz`，帧头/读取端/格式/向量/默认 `Max` 全不变，无新依赖/CLI 参数/公开字段，22 个错误码不变；`--compete` 默认仍 `Max`，只有显式 `balanced` 才改变 XZ 候选样本/整帧输出。本轮未推送/发版。
    - CLI 实测（Windows i5-10400、release、`--plaintext --no-progress`、热缓存、每档 n=3 中位，8 MiB 切片）：Rust 源码 `max` 2.456 s / 308,431 B、新 `balanced` 0.502 s / 337,103 B（+9.3% 字节，快 4.9×）、`fast` 0.247 s / 369,871 B（+19.9%，快 9.9×）；文档/文本 `max` 2.308 s / 971,983 B、新 `balanced` 1.131 s / 1,045,711 B（+7.6%，快 2.0×）、`fast` 0.425 s / 1,176,783 B（+21.1%，快 5.4×）；变化日志 `max` 4.260 s / 1,418,399 B、新 `balanced` 2.642 s / 1,471,647 B（+3.8%，快 1.6×）、`fast` 0.634 s / 1,799,327 B（+26.9%，快 6.7×）；同语料旧 `balanced`（preset 3）为 0.330 s / 345,295 B、0.683 s / 1,119,439 B、1.579 s / 1,741,983 B（新档在日志上比旧档小 15.5%、慢约 1.67×）。最终归档用新 `balanced` 打包后 `verify` 通过。
20. **写侧统一多线程 P1（2026-12-26，本地实验分支）**：新增公开 `WriteOptions`（`#[non_exhaustive]`，构造器/getter）、`pack_paths_with_write_options`、`pack_paths_with_control_and_write_options`、`PushArchiveWriter::new_with_write_options` 与 CLI `pakt pack [--threads N]`；内部新增 `frame_window.rs` 有界动态有序窗口，以完整 `encode_data_frame` 帧任务为统一工作单元覆盖 PaktLZ FAST/HC、Zstd、XZ、`--compete`，worker 只做纯帧编码，协调线程独占归档状态并按提交顺序接收结果（错误顺序与单线程一致，高 seq 错误不抢先）；`threads=1`/缺省仍走原同步路径零额外调度，纯 `STORE`（`codec == Store && !compete`）即使 `threads > 1` 也旁路不建窗口。调用方需知：
    - `encode_m1_frame_with_dict_profile` 增加空过滤链零拷贝快路径（空过滤直接以 `raw` 作为编码输入，不再复制整帧；字节由单测锁定一致）；worker panic 映射 `E_FORMAT`，线程拉起失败清理已建线程并返回 `E_LOCAL_BUDGET`，`FrameWindow` Drop 置 closed、清空队列并 join，不 detach；窗口槽位/任务结构由内部 `frame_window.rs` 管理，不把线程锁逻辑堆入 `stream.rs`。
    - 固定元数据/清单时 `threads > 1` 与 `threads = 1` 归档逐字节一致（覆盖 PaktLz/Zstd/Xz Fast/`Store+compete` 单测），不改变冻结格式、`vectors/v0..v9`、22 个错误码、默认 codec/档位/过滤/加密参数与 `Cargo.lock`；无新依赖、无 `unsafe`、无 async runtime/全局线程池/work-stealing/帧内并行/运行中途扩缩线程/隐式跑分。
    - 桌面写窗口预算 `DESKTOP_WRITE_WINDOW_BUDGET_KIB = 256 MiB` 与单帧预留估算已由 P0 实测冻结（见 §9 #21 与 §6.4）：`write_task_reserve_kib` 按 raw、过滤副本、输出/最佳候选、编码器工作集、探测 scratch、分配余量与固定开销计算；预算不是严格 RSS 上限，只限制窗口内任务峰值预留之和。`threads` 只是上限，实际槽数受预算/64 槽限制，预算只够 1 槽时自动回退同步路径。
    - P1 本身仅交付并发机制与显式 API；后续 P2 `tuning`、P3 纯 STORE 封砖流水线、P4 单砖多帧并行与冷盘/慢存储规则、P5 可选 `ExecutionReport`/`OperationContext` 与多帧短校准、P6 可选 `async` feature 异步接口已落地（编号 #21–#28）；scratch 复用与 feeder 预读仍未实现。未推送/未发版，Opakt 继续 pin crates.io `0.0.0-preview.2` 不受影响。
21. **P0 单帧峰值实测冻结与 P2 `tuning` 设备自适应 API（2026-12-26，本地实验分支；其中 PaktLZ/PaktLZ-HC 预留后续由 #29 重校准）**：P0 在 Windows 本机（i5-10400、Rust 1.100.1、release、`--plaintext --no-progress --threads 1`）对约 8 MiB 结构化可压文本 fixture 用 `GetProcessMemoryInfo.PeakWorkingSetSize` 做 2 次短测：`store` 32,078 KiB、`paktlz` 24,212 KiB、`zstd` 12,912 KiB、`xz max` 91,528 KiB、`xz balanced` 58,706 KiB、`xz fast` 58,504 KiB、`--compete` 54,956 KiB。关键发现：`lzma2_get_memory_usage(dict)` 实测是**解码器**口径（1/4/8/16/32 MiB 字典仅 1,128/4,200/8,296/16,488/32,872 KiB），不含 XZ 编码器 BT4/HC4 匹配查找表，旧 XZ 预留严重低估 Max 峰值。已按 `lzma-rust2` 编码器窗口 + `Hash234` + BT4/HC4 表重写 `xz_encoder_workspace_upper_kib`（profile-aware；`lzma2_get_memory_usage` 仅留解码路径），抽出 `frame_window::write_task_reserve_kib_parts` 作为单一预留来源，并在 `pipeline.rs` 统一 `effective_slot_cap`。冻结写预留：XZ Max 8 MiB 单任务 112,858 KiB（256 MiB→2 槽）、XZ Balanced/Fast 80,090 KiB（→3 槽）、`--compete` 4 MiB 61,146 KiB（→4 槽）、PaktLZ 4 MiB 22,228 KiB、Zstd 4 MiB 23,252 KiB；常数 `PROBE_SCRATCH_KIB=128`、`FIXED_FRAME_TASK_OVERHEAD_KIB=64`、非空过滤 `raw+1`、输出峰值非竞争 `raw+4`/竞争 `2*raw+4`、allocator `ceil(raw_kib/8)+16`；写窗口 256 MiB、读窗口 96 MiB、读单砖预留 24,576 KiB。P2 新增公开 `pakt_engine::tuning` 并在 crate 根导出 `plan_execution`、`DeviceProfile`、`StorageClass`、`WorkloadOperation`、`WorkloadHint`、`ConcurrencyMode`、`ExecutionPolicy`、`PlanReason`、`ExecutionPlan`：全部 `#[non_exhaustive]` + 私有字段 + 构造器/只读 getter，`plan_execution` 为纯函数，按 §6.11 固定优先级与规则规划（Auto 默认 8 MiB 小任务禁用、可用内存 1/4 上限、读侧纯 STORE 仅 `SataSsd`/`Nvme` 自动启用、`suggested_xz_profile` 仅在允许折衷且 XZ 档位为 `None`/`Max` 时建议 `Balanced` 且不改归档字节）；非法参数 `E_ARG`。调用方需知：预算只限窗口任务预留之和、不是进程 RSS 上限；`ExecutionPlan` 是单操作预算；P0 仅单帧短测，未覆盖多帧并行峰值/阶段耗时拆分/真实媒体矩阵，Auto 启发式阈值待 P3 前校准；未新增 CLI `--threads auto`、未改默认 `threads=1`、未改冻结格式/向量/22 错误码/默认 codec 档位过滤加密/`Cargo.lock`、无新依赖/无 unsafe；未推送/未发版。验证：`tuning.rs` 2 项单测（预留表精确值/顺序/profile 感知与自动槽位）、`tests/tuning_public_api.rs` 5 项集成测试（公共面与默认值、`E_ARG`、Auto 优先级与禁用分支、全 codec/上限夹取、Fixed 覆盖与硬上限）、`stream` 新增 Off/Auto/Fixed 归档字节一致单测与既有 pipeline 7 项均通过；按控制测试时长要求，本轮未跑 workspace 全量、CLI 长测试、WSL、fuzz 与 rustdoc。
22. **P3 短时阶段剖析与提取自适应验证（2026-12-26，本地实验分支）**：用临时 `PAKT_PROFILE_STAGES` 埋点（已还原、未提交）在 Windows 本机 release CLI 做单次/极短剖析：PaktLZ/Zstd/XZ 写侧由编码主导，协调线程 `seal/write/accept` 占比很小（XZ Balanced t3 32 MiB 随机词日志 wall 5647 ms：`wait` 5529 ms、`encode_sum` 11472 ms、`seal` 10 ms、`write` 4 ms、`accept` 16 ms）；纯 STORE 128 MiB 随机数据 t4 wall 566.2 ms：`seal` 176.0 ms（约 31%）、`write` 70.2 ms（约 12%），是唯一较明显候选；读侧 verify 32 MiB 归档 t1→t4：PaktLZ 166.7→84.6 ms、STORE 131.5→80.7 ms（含进程启动）。结论：本轮不落地封砖流水线/scratch 复用/feeder 预读/统计快照，STORE 封砖流水线待单独立项设计；P4 单砖多帧并行仍不启动。`tests/tuning_public_api.rs` 新增 21 MiB（2 砖）STORE 归档的 `extract_plan_drives_parallel_extract_with_identical_bytes`，验证 `plan.read` 驱动 `extract_archive` 与顺序提取字节一致；共 6 项通过（debug 约 17 s，仅定向运行）。边界：剖析为带埋点单次短测，不是 5 次中位；P0 多帧并行峰值/真实媒体矩阵仍待补；未改生产逻辑/冻结格式/向量/22 错误码/默认参数/`Cargo.lock`，无新依赖/无 unsafe，未新增 CLI `--threads auto`，未推送/未发版。详见设计草案 §10 P3 小节、§6.11 与 CHANGELOG。
23. **P3 纯 STORE 封砖并行流水线 + `tuning` 自适应同步（2026-12-26，本地实验分支）**：新增内部 `ordered_window.rs` 通用有界有序窗口（`OrderedWindow<J, O>`，`Mutex`/`Condvar`、槽位 Drop 守卫、worker panic→`E_FORMAT`、拉起失败→`E_LOCAL_BUDGET`、Drop join），`frame_window.rs` 改为其帧编码薄封装并保留 P0 冻结预留与 `write_task_reserve_kib_parts`；新增 `seal_window.rs`：纯 STORE（`Store && !compete`）且 `threads > 1`、写预算至少 2 槽时启用 `SealWindow`，worker 持有 `Arc<Zeroizing<[u8;32]>>` DEK 副本，按序接收帧缓冲、构建 padded brick 明文→`seal_brick`（XChaCha20-Poly1305）→`leaf_hash`，返回 `{header,payload,leaf}`，不接触 writer/目录/FEC；`stream.rs` 协调线程独占 writer，按提交顺序 append 并经 `fec.observe_data_brick` 观察，`next_data_brick_index()` 计入在途封砖，`fec_end_segment()` 先 drain，`finish()` flush→drain→close 后计算 data_bricks/FEC/manifest；`threads = 1` 或预算不足 2 槽保持原同步路径，压缩型/`--compete` 仍走 `FrameWindow`。新预留 `store_seal_task_reserve_kib(max_brick_plain) = 2×20,480 + ceil(20,480/8)+16 + 64 = 43,600 KiB`（256 MiB→6 槽），单测锁定。`tuning`：Auto 下纯 STORE pack 与纯 STORE 读一样仅 `SataSsd`/`Nvme` 允许启用，其余存储 `DisabledByStorePack`；纯 STORE pack 单任务判定按预计砖数（`estimated_bricks` 优先，否则 `ceil(input_bytes / (MAX_BRICK_STORED−16))`）；写预留用 43,600 KiB；Fixed 不再对纯 STORE 特判，覆盖存储/大小启发式但受请求线程/64 槽/预算/设备内存上限约束（预算不足 2 槽→`DisabledByMemory`）。调用方需知：本轮只改变显式 `--threads > 1` 或宿主采用 `tuning` 计划时的纯 STORE 写侧执行方式；默认仍 `threads=1`，未加 CLI `--threads auto`，不改冻结格式/`vectors/v0..v9`/22 错误码/默认 codec 档位过滤加密/`Cargo.lock`，无新依赖/无 unsafe，未推送/未发版。验证：`frame_window::tests` 5 项、`stream` 的 21 MiB 2 砖 STORE t1/t4 字节一致 + 4 小砖 FEC(4,1) 顺序/并行字节一致并全量 verify、`pure_store_uses_seal_window_but_not_frame_window_when_parallel`、`tuning::` 3 项、`tuning_public_api` 6 项均通过；`cargo clippy -p pakt-engine --all-targets --locked --offline -- -D warnings` 通过。短 A/B：Windows i5-10400（6C/12T、16 GiB）release CLI、128 MiB 随机单文件 `--plaintext --no-progress --codec store` 热缓存 5 轮交错：`--threads 1` 中位 607.9 ms → `--threads 4` 385.4 ms（约 1.58×，-36.6%），归档均 134,289,263 B，双方 verify 通过；单机热缓存短测，不覆盖冷盘/HDD，CLI 元数据不同故仅比耗时与大小，固定 `M1StreamMeta` 字节一致由单测证明。未跑 workspace 全量、WSL、fuzz、rustdoc 与真实媒体矩阵。
24. **P4 单砖多帧并行解码 + 冷盘/慢存储自适应（2026-12-26，本地实验分支）**：`layout.rs` 新增 `select_frame_workers`/并行多帧解析（按声明预算收敛、纯 STORE 无过滤帧跳过）；`stream.rs` 单砖 verify 与单砖 run 的 `stream_file_with_options` 使用帧级并行，多砖保持砖级并行避免嵌套；`tuning.rs` 新增 `DeviceProfile::with_cold_storage(bool)`/`cold_storage()` 与 `PlanReason::DisabledByStorage`，Auto 读操作规则为 HDD/移动盘热 2/冷顺序（`DisabledByStorage`）、网络盘热 4/冷 2、未知存储热不限流/冷 2、SSD/NVMe 不限流，Pack 与 Fixed 绕过该规则；`extract_archive` 全量校验/成员流与指定成员提取复用同一读路径。调用方需知：默认 24 MiB 解码预算下 XZ/Zstd 大工作集帧多无法并行（按预算回退为 1），实际主要受益于 PaktLZ 单砖多帧或显式高解码预算归档；慢存储规则为静态启发式，未用真实 HDD/网络盘/移动盘硬件标定；慢源/慢 sink 仅为进程内延迟模拟。验证：`layout` 两测、`stream::single_brick_multi_frame_verify_and_stream_use_parallel_decoder`、`tuning::` 3 项、`tuning_public_api` 6 项、`storage_scenarios` 2 项通过；`cargo clippy -p pakt-engine --all-targets --locked --offline -- -D warnings` 通过；release CLI 单砖 XZ Fast 8×1 MiB verify t1/t8 各 9 轮中位 166.2/166.6 ms（含启动，无差异，符合预算边界）。未改冻结格式/`vectors/v0..v9`/22 错误码/默认参数/`Cargo.lock`，无新依赖/无 unsafe，未新增 CLI `--threads auto`，未推送/未发版；未跑 workspace 全量/WSL/fuzz/rustdoc/真实媒体矩阵。

25. **调度服务统一抽离为 `pakt-scheduler` crate（2026-12-26，本地实验分支）**：解决读写各有一套有序窗口实现、执行路线分散的问题。新增 workspace 库 crate `crates/pakt-scheduler`（仅依赖 `pakt-spec`，`#![forbid(unsafe_code)]`），内部用同一套 `Core<J, O>`（队列、固定槽位、`Condvar`、顺序消费、错误顺序、槽位 Drop 守卫、worker panic→`E_FORMAT`、拉起失败→`E_LOCAL_BUDGET`）同时支撑两个适配器：写侧 owned 持久 worker 的 `OrderedWindow<J, O>` 与读侧 scoped 借用并行的 `for_each_ordered`；`effective_slot_cap` 也迁入该库。引擎删除 `ordered_window.rs`，`frame_window.rs`/`seal_window.rs` 改为引用 `pakt_scheduler::OrderedWindow`；`pipeline.rs` 仅保留公开 `ReadOptions`/`WriteOptions`、预算常量与校验（公共模块路径和 API 不变）。新增内部 `schedule.rs` 作为 Pakt 专属执行路线单一决策点：`plan_write` 输出 `Sync`/`FrameParallel{slots}`/`StoreSealParallel{slots}`，`plan_read` 输出砖级槽位与砖内帧 worker，并统一保证不嵌套超订阅；`stream.rs` 与 `layout.rs` 只消费路线结果。测试计数器 `PARALLEL_FRAME_DECODES` 改为 `#[cfg(test)]` thread-local，消除并行测试间竞态。调用方需知：未改公开 `pakt-engine` API/CLI/默认 `--threads`/归档字节/错误码/向量；新增本地 crate 与 `pakt-engine` 的 path 依赖使 `Cargo.lock` 变化，尚未发布 `pakt-scheduler`（后续预览发布需按 `pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-scheduler` → `pakt-engine` 顺序）。验证：`pakt-scheduler` 单元测试 11 项、`pakt-engine --lib` 165 项、`write_options_public_api` 2 项、`tuning_public_api` 6 项、`storage_scenarios` 2 项、`cargo fmt --all` 与 `cargo clippy -p pakt-scheduler -p pakt-engine --all-targets --offline -- -D warnings` 均通过；未跑 workspace 全量、WSL、fuzz、rustdoc、性能复测，未推送/未发版。（历史记录：该独立 crate 已于 `v0.0.0-preview.3` 发布后合并回引擎内部 `scheduler` 模块，见 §9 #30。）

26. **长期架构收口第一批：资源描述/编码策略/计划路线/流式子模块（2026-12-26，本地实验分支）**：按 `docs/ADR-0001-长期架构边界.md` 落地。新增内部 `resources.rs::CodecDescriptor` 统一默认帧上限、显式帧上限收口、编码器工作集与单任务预留公式（冻结数值不变），`tuning`/`schedule`/`frame_window`/`archive` 只消费该来源；新增内部 `codec_policy.rs` 承接 PaktLZ/XZ 非竞争预检与 STORE 回退、`--compete` 候选/样本快速退出/排序/整砖与回读适配验证，`archive.rs` 只保留容器组装与纯位流调用；`schedule.rs` 新增 `WriteSchedule` 与 `write_schedule_from_parts`，规划与执行共用同一路线算术；公开 `ExecutionPlan` 增量新增只读 `route()`/`planned_slots()`/`task_reserve_kib()`/`window_budget_kib()` 与 `ExecutionRoute` 枚举（`#[non_exhaustive]`，含 `Sequential`/`FrameParallel`/`StoreSealParallel`/`ReadBrickParallel`/`ReadFrameParallel`），既有字段/getter/`explain()`/默认行为不变；`stream.rs` 拆出 `stream/{manifest,unlock,verify,read}.rs`（公共导出路径仍经 `stream` 保持），`M1StreamingArchive` 仍留在 `stream.rs` 保持单写者协调。明确不做：不拆 `pakt-codec`/`pakt-io` 新 crate、不引入 tokio/动态插件、不建异质任务 Permit 账本（当前同质任务静态槽位已满足预算）、不搬移写侧状态机。新增 `tools/check_architecture_guards.py` 与 ADR。验证（短门禁）：`resources` 2 项、`schedule` 3 项、`tuning` 3 项、`frame_window` 4 项、`pakt-scheduler` 11 项、`archive` 编码策略 3 项、`stream` 字节一致/单砖多帧并行 2 项、`tuning_public_api` 6 项、`pakt-conformance` 29 项通过；`cargo fmt --all -- --check`、`cargo clippy -p pakt-engine -p pakt-scheduler --all-targets --offline -- -D warnings`、架构守卫通过。未跑 workspace 全量、WSL、fuzz、rustdoc、性能复测；未改归档字节/冻结格式/向量/错误码/默认 `threads=1`/CLI 参数/既有公开 API；未推送/未发版。

27. **可选 `ExecutionReport`/`OperationContext` 与多帧峰值短校准（P5，2026-12-26，本地实验分支；后续扩展见 #29）**：新增公开 `report.rs`（`ExecutionRecorder`/`ExecutionReport`，报告字段与 `within_planned_peak()`/`budget_headroom_kib()`）及 `control.rs::OperationContext` 统一挂载 `OperationControl` 与记录器；`pack_paths_with_context`、`verify_archive_source_with_context`、`PushArchiveWriter::new_with_context` 为新增入口，旧入口签名不变并转发默认上下文。无 recorder 时热路径无原子记账；写侧按帧/STORE 封砖/同步工作单元计数，verify 按解码砖 guard 计数并区分单砖帧并行的一砖预留。探针 `crates/pakt-cli/examples/pack_peak_probe.rs` 与 `tools/run_pack_peak_calibration.py` 做 8 组单次短校准，结果见 `docs/Pack-多帧峰值校准记录-v1.md`/`docs/pack-peak-calibration-2026-12-26.json`：8 组 `within_planned_peak=true`、多用例达到计划槽数（xz-fast-t4 因预算 3 槽）、WS 增量峰值最高 store-t1 79.9%，未调整任何冻结预留常数；heap 请求字节与 WS 口径分离（PaktLZ heap requested 高于 WS，因最坏容量未触碰页）。边界：单 fixture 单次短测，未覆盖 XZ Max/Balanced、compete、非空过滤、PaktLZ-HC、真实媒体矩阵、冷盘/HDD/网络盘及 Linux/WSL 多轮中位；extract 多阶段聚合尚未接入记录器；未改归档字节/格式/向量/错误码/默认 `threads=1`/CLI 参数/既有 API，未引入 async runtime/动态内存账本，未推送/未发版。验证：`report::tests` 4 项、`tests/execution_report_public_api.rs` 3 项、`pakt-conformance` 29 项、`tuning_public_api` 6 项、`storage_scenarios` 2 项通过；`cargo fmt --all -- --check`、`cargo clippy -p pakt-engine -p pakt-scheduler -p pakt-cli --all-targets --offline -- -D warnings`、`cargo check --workspace --all-targets --offline` 与 `python tools/check_architecture_guards.py` 通过；按控制时长要求未跑 workspace 全量测试/WSL/fuzz/rustdoc。

28. **可选异步接口 `async` feature（P6，2026-12-26，本地实验分支）**：新增默认关闭的 Cargo feature `async` 与公开模块/根导出 `future.rs`：纯标准库 `spawn_blocking`（每次调用启动名为 `pakt-async` 的 OS 线程、`catch_unwind` 捕获 panic、自实现原子唤醒 `BlockingTask`）、`JoinError`/`AsyncError<E>`、`OwnedSecret`（口令 `Zeroizing<String>`、`Debug` 脱敏、`Identity` 装箱避免大枚举）、`AsyncOperationControl`（owned 进度/取消/记录器）、`pack_paths_async`/`verify_archive_file_async`/`extract_archive_async` 三个 owned 输入包装。pack/verify 调 `*_with_context` 转发 `ExecutionRecorder`；extract 调 `extract_archive_with_control` 仅转发进度/取消（当前无聚合执行报告，recorder 被忽略）。语义：Future drop 不终止后台线程，需协作取消用 `CancelToken`；panic→`JoinError::Panicked`，建线程失败→`JoinError::Spawn`；每次调用一个协调线程，调用方限制并发，不设全局线程池/runtime、无新依赖、无 `unsafe`；默认构建不编译该模块。边界：同步入口/CLI/归档字节/向量/错误码/默认 `threads=1`/`Cargo.lock` 不变；未为 push/自定义源/签名/repair/rekey 提供专用包装（用 `spawn_blocking`）；未与 Tokio/smol 等真实运行时做集成测试（测试用手写 std `block_on`）。验证：`future::tests` 2 项、`tests/async_public_api.rs` 3 项（线程卸载/panic/detach、pack-verify-extract 往返与进度/取消/执行报告、类型线程 trait）通过；`cargo fmt --all -- --check`、`cargo clippy -p pakt-engine --features async --all-targets --offline -- -D warnings`、`cargo clippy -p pakt-engine --all-targets --offline -- -D warnings`、`cargo check --workspace --all-targets --offline`、`python tools/check_architecture_guards.py` 与 `python tools/check_publish_metadata.py --allow-dirty` 通过；按控制时长只跑定向/短门禁，未跑 workspace 全量测试、WSL、fuzz、rustdoc 与真实运行时集成，未推送/未发版。

29. **P5b 多帧峰值校准矩阵扩展与 PaktLZ/PaktLZ-HC 预留重校准（2026-12-26，本地实验分支）**：扩展 `examples/pack_peak_probe.rs`（`--codec paktlz-hc`、可重复 `--filter delta:N|shuffle:N|bcj-x86|bcj-arm64`、打包后 verify、输出 `filters`/`verified`/`verified_entries`，保留旧字段）与 `tools/run_pack_peak_calibration.py`（`--suite basic|full`、`--rounds`、`--fixture-dir`、`--media-dir`、`--fixture`、`--cases`、`--cold-cache`、`--probe`、`--target-dir`、`--no-build`；full 19 用例：XZ Max/Balanced/Fast、`--compete`、非空过滤链、PaktLZ-HC、mixed 真实壁纸+随机+数值+结构化语料）。跑完 Windows 暖、WSL2 Ubuntu-26.04 暖、WSL ext4 页缓存冷三套矩阵，各 19 用例 × 3 轮（共 171 次），全部 `within_planned_peak=true` 且 `verified=true`；最终单轮 WS Δ 最高 95.5%（WSL 冷 `mixed-paktlz-t4` 112,316/117,584 KiB），3 轮中位最高 93.0%（WSL 冷 `compete-zstd-t4` 227,492/244,584 KiB）。矩阵暴露两处真实低估并修复：`codec.rs::encoder_workspace_upper_kib` 将 PaktLZ 由 `3 × raw_kib + 1024` 重校准为 `4 × raw_kib + 4096`（4 MiB 单任务 22,228→29,396 KiB）；新增 PaktLZ-HC 独立工作集（在 PaktLZ 基础上加 `77,824 KiB` 哈希链索引，4 MiB 工作集 98,304 KiB、单任务 107,220 KiB，非空过滤 111,317 KiB），256 MiB 下由 4 槽降为 2 槽。`paktlz.rs` 将 `PAKTLZ_FAST_MIN/MAX_HASH_BITS` 改为 `pub(crate)` 供公式复用；`resources.rs` 新增 HC 预留断言测试；`schedule.rs`/`tuning.rs`/`execution_report_public_api`/`tuning_public_api` 更新断言，其中自定义 50 MiB 预算对 PaktLZ 从 2 槽变为 1 槽（`DisabledByMemory`/`Sequential`，规划 API 行为如实随之变化）。Zstd 23,252、XZ Max 112,858、XZ Balanced/Fast 80,090、compete 61,146、STORE 封砖 43,600 不变；归档字节/冻结格式/向量/错误码/默认 `threads=1`/CLI 参数/既有公开 API 签名不变，无新依赖、无 unsafe。文档与原始数据：新增 `docs/Pack-多帧峰值校准记录-v2.md` 与 `docs/pack-peak-calibration-matrix-2026-12-26-{windows-warm,wsl-warm,wsl-cold}.json`，v1 记录标注历史，同步 §6.4/§6.12/§9/§10.1、ADR、设计草案、README、CHANGELOG。边界：真实 HDD/网络盘/移动盘硬件未实测（仅 P4 慢源/慢 sink 模拟测试）；字典/固实组、加密/签名/FEC、mixed 语料上的 XZ Max 与 `--compete`、Windows 冷缓存、extract 多阶段报告聚合未覆盖；3 轮中位是短校准而非正式 5 轮性能基线；WSL2 非 Linux 裸机。验证：`cargo fmt --all -- --check`、`cargo clippy -p pakt-engine -p pakt-scheduler -p pakt-cli --all-targets --offline -- -D warnings`、`python tools/check_architecture_guards.py`、`cargo check --workspace --all-targets --offline`、`cargo test -p pakt-engine --lib`（173）、`execution_report_public_api`（3）、`tuning_public_api`（6）、`storage_scenarios`（2）、`pakt-conformance`（29）、`pakt-scheduler`（11）通过；按控制时长未跑 workspace 全量长测试、WSL 全量、fuzz、rustdoc；未推送/未发版。

30. **调度内核合并回 `pakt-engine` 内部模块（2026-12-26，`main`，未发版）**：`pakt-scheduler` 作为独立发布 crate 属于过早抽离（仅 `pakt-engine` 一个消费者、绑定 `pakt-spec` 错误类型与 64 位限制、未公开重导出）。已将 `mod.rs`/`ordered.rs`/`scoped.rs`/`limits.rs` 移入 `crates/pakt-engine/src/scheduler/` 私有模块并改为 `pub(crate)`；`lib.rs` 增加私有 `mod scheduler;`，`frame_window.rs`/`seal_window.rs`/`stream.rs`/`layout.rs`/`pipeline.rs`/`tuning.rs` 改引 `crate::scheduler::*`；`Cargo.toml` 移除 workspace 成员与 `pakt-engine` 对 `pakt-scheduler` 的精确依赖，`Cargo.lock` 清理对应包；删除 `crates/pakt-scheduler`。`v0.0.0-preview.3` 已发布的 `pakt-scheduler` 保留在 crates.io、不 yank（避免破坏 `pakt-engine 0.0.0-preview.3` 的精确依赖解析），下一预览版起发布集合恢复为四个 crate（`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine`）。`tools/check_publish_metadata.py` 同步四库发布集合；`tools/check_architecture_guards.py` 改为检查内部 `scheduler` 模块文件、私有模块声明、不引用 archive/codec/I/O 内部模块且不引入 `pakt-scheduler` 依赖/目录；同步 README、ADR-0001、设计草案、路线图、风险报告与 CHANGELOG。调用方需知：不改变公开 `pakt-engine` API/CLI/归档字节/冻结格式/向量/错误码/默认 `threads=1`/性能路径，不 bump 版本。验证：`cargo fmt --all -- --check`、`cargo clippy -p pakt-engine -p pakt-cli --all-targets --offline -- -D warnings`、`cargo check --workspace --all-targets --offline`、`python tools/check_architecture_guards.py`、`python tools/check_publish_metadata.py --allow-dirty`（四库元数据与打包清单）、`cargo test -p pakt-engine --lib`（184，含原 scheduler 11 项）、`write_options_public_api`（2）、`tuning_public_api`（6）、`storage_scenarios`（2）、`execution_report_public_api`（3）、`pakt-conformance`（29）通过；按控制时长未跑 workspace 全量/WSL/fuzz/rustdoc/性能复测。

31. **压缩率正式化与全量共享解码提取（2026-12-27，本地提交）**：新增根导出 `ZstdProfile`（`Fast`/`Balanced`/`Max` → Zstd 级别 3/7/13）、`PackStrategy` 与 `pack_paths_with_strategy`（内部 `FrameStrategy` 经 crate 根重导出，公开接收者为 `PushArchiveWriter::set_frame_strategy`（`M1StreamingArchive` 不对外导出）；另有 `pack_paths_with_context_and_strategy` 与 `async` feature 下的 `pack_paths_with_strategy_async`）；CLI 新增 opt-in `--coalesce`、`--auto-filter`、`--zstd-profile <fast|balanced|max>`；`PackOptions` 与公开字段不加新字段。共帧在 `stream.rs` 把非固实文件字节连续写入共享缓冲，满 `max_raw` 切帧、剩余尾帧在 `finish` 前封帧，通过普通 EXTENTS 切片指向成员字节区间，不写 SOLID 表、字典砖或 `dict_ref`；共帧帧以哨兵 tag 进入原有序帧窗口/同步路径（`coalesce_span_queue` 记录每帧成员切片列表，`accept_encoded_frame` 按顺序展开写 EXTENTS 并复用整砖内存预算检查），因此支持 `--threads N` 且同固定元数据/DEK/salt 下 `threads=1` 与 `threads>1` 输出逐字节一致。共帧编码规则：按滤器全帧编码与整帧 STORE 取严格更小者（不做 64 KiB 前缀否决；STORE 预算回退无滤器编码器再回退 STORE）。自动滤器在 `codec_policy.rs` 用 128 KiB 四点分层抽样（4×32 KiB）以 PaktLZ FAST 对 5 候选池 `[none, bcj_x86, delta4+shuffle4, delta4, shuffle4]` 打分，最优候选比 `none` 节省 ≥2% 才选用（整数判定避免浮点不确定），再进入正常编码器流程。全量提取（`members` 为空，先全包 Merkle 认证不变）改由 `ArchiveReader::extract_files_shared` 按砖一次解码：将所选文件 extents 按 `brick_index` 聚合并用 `for_each_ordered` 并行解码有序消费，经 `SharedExtractEvent::{Start,Bytes,Finish}` 写入各文件 `AtomicFile` 临时文件，写齐并校验 size/`content_hash` 后标记 ready，由提交循环**严格按所选成员顺序**依次原子 rename 提交、每提交一个立即发出一次 `ProgressPhase::Extract` 进度并在提交前后执行 `control.check()?`（保持既有 S4 取消契约：在第 k 个 `Extract` 事件取消时仅前 k 个文件落盘，`failure.error == EngineError::Cancelled`）；对已提交项在中途失败/取消时按 `selected` 顺序（截断到首个未提交文件位置）写入 `ExtractFailure.report`；若外部包存在按 `brick_index` 非单调的 extents 则预扫描返回 false 回退原逐成员路径。按成员选择提取与单文件随机读取（`stream_file`）保持原逻辑。默认策略 `PackStrategy::default()` 走原 `encode_data_frame`/`encode_data_frame_impl` 路径，同固定元数据下字节与旧入口完全一致（`vectors/v0..v9` 不变）；22 个错误码、默认 `threads=1`、默认 CLI `paktlz` 均不变。已知边界与风险：共帧的随机单文件读取放大到整帧（尤其大文件跨帧时），`--coalesce` 与 `--dict auto`/`--compete` 互斥；共帧不做按扩展名分组，以路径字典序连续共帧；`--zstd-profile balanced|max` 显式生效。验证与实测 A/B 见 CHANGELOG。

32. **全量提取并行写入与 PaktLZ FAST v3（2026-12-27，本地提交 `952b0a5`（未推送），未改 PAKT-1 格式/冻结向量/22 错误码/公开 API 签名/默认 `threads=1`/默认 CLI `paktlz`）**：`extract.rs` 为全量融合提取新增内部 `WriterPool`/`ByteBudget`/`BytePermit` 与 `parallel_map`：按常规文件数取 `available_parallelism*2` 并 clamp 2..=16（不超过文件数；无常规文件、仅 1 个常规文件或显式关闭时不建池，由协调线程直写），每线程有界队列深度 8，按 `entry_index % workers` 分片保序执行同目录临时文件 create/write/mtime/fsync/close（不 rename），全局 32 MiB 字节预算背压且单块超预算时若队列为空仍放行防死锁；worker 错误/中止置 `AtomicBool` 立即唤醒等待者并丢弃未封存临时文件，发布 rename、占用复查、进度事件与 `control.check()` 仍由协调线程严格按清单顺序（S4 第 k 个 `Extract` 取消前缀不变）。`prepare()` 并行占用预检后按顺序折叠错误、按 `(深度, 路径)` 并行 `create_dir` 并记录本次新建目录；目录元数据回填按深度层逐层并行（同层并行且父子跨层严格子先父后）并保持告警保序；阻塞等待全局预算的生产者在 abort 时被唤醒并返回错误。写线程为 I/O 辅助线程，独立于 `ReadOptions.threads`，默认单线程 CLI 提取同样受益，输出确定性不变。写线程数可用进程级环境变量 `PAKT_EXTRACT_WRITE_THREADS` 覆盖（每次全量提取在 `prepare()` 读取一次）：未设/空/`auto` 为默认自动；`off`/`0`/`1` 关闭线程池，由协调线程内联写临时文件且不派生辅助线程；`2..=16` 指定 worker 数（仍受常规文件数限制，超过 16 截到 16）；无法识别的值回退 `auto`。该旋钮不影响归档字节、校验与发布结果。`paktlz.rs` FAST 编码器切换到 5 字节哈希链（`fast_hash5`/`fast_hash_insert5`）与浅链 lazy（`PAKTLZ_FAST_LAZY_CHAIN=4`、lazy 阈值 16）；HC 保持 4 字节哈希，PZL1 位流/解码器未变，oracle 摘要更新为 `348165ba5fd4725793cca9ea1fe7ca40bac88bc4aed85b314b7c1e79d0e30369`。实测（Windows x64 release 热缓存，5 轮中位，基线 `34eb797`）：QQ 归档 t4 提取 6,446.9→3,352.3 ms（-48.0%）、默认线程 7,415.4→3,336.3 ms（-55.0%），微信归档 t4 1,315.1→604.1 ms（-54.1%），1,200 个文本文件 coalesce 归档 t4 2,548.7→1,280.2 ms（-49.8%，新二进制单轮 1,128.9–2,313.2 ms 波动较大）；`bench codec` wmp.dll 1,632.9→942.6 ms（-42.3%）/ratio 0.4260→0.4250；315.5 MB 系统二进制 `pack --threads 4` 12,586→7,655.5 ms（-39.2%）/归档 -0.12%，QQ 目录打包归档 +0.03% 如实记录。回归测试：`fused_extract.rs` 7 项、`extract::tests` 7 项、`extract_writer_threads` 1 项、`paktlz_fast_oracle` 1 项；fmt/clippy/workspace 测试/架构守卫/release 构建通过。未测 WSL、Windows 冷缓存、真实 HDD/网络盘/移动盘、口令 KDF 提取与跨进程并发；未 bump/push；Opakt 未改。

---

## 10. 维护者扩展指南（后续增量功能怎么加）

### 10.1 crate 结构

| 文件（`crates/pakt-engine/src/`） | 职责 | 承诺状态 |
|---|---|---|
| `lib.rs` | crate 文档、模块声明、**公开面 re-export** | 承诺面入口 |
| `stream.rs` | 顶层公开 verify 包装、`StreamError`/流式类型/字典决策、内部 `M1StreamingArchive`（单写者写侧 push 模型）与受控 verify/stream 协调；子模块声明与公共路径 re-export | 读侧符号与 `*_with_control` 已承诺；其余内部实现 |
| `stream/{manifest,unlock,verify,read}.rs` | 内部子模块：`manifest` 负责 owned 清单解析/FEC 交叉校验/字典表加载；`unlock` 负责解锁与 repair 前缀；`verify` 负责按序校验核心/FEC 校验/整砖校验；`read` 负责位置读取 `ArchiveReader`、单成员流式读取与 inspect/open | 内部（不新增公开模块路径；公共类型仍从 `stream`/crate 根导出） |
| `archive.rs` | `Secret`、`InspectInfo`、legacy 内存构建/验证器、槽位/密钥材料辅助（`pub(crate)`） | 仅 `Secret` / `InspectInfo` 承诺 |
| `error.rs` | `EngineError`（`Pakt`/`Io`/`Arg`/`Cancelled`）与操作层错误转换 | 承诺（S2/S3/S4） |
| `control.rs` | `ProgressPhase`/`ProgressEvent`/`ProgressObserver`/`CancelToken`/`OperationControl`/`OperationContext` 与取消哨兵映射 | 承诺（S4/P5） |
| `report.rs` | 可选执行记账：`ExecutionRecorder`/`ExecutionReport`、内部在途槽位/完成数原子计数与 verify `OwnedTaskGuard`；不改变默认热路径，不提供运行期动态 Permit | 公开模块 `pakt_engine::report` + 根导出（P5） |
| `future.rs` | 可选异步门面（feature `async`）：std-only `spawn_blocking`/`BlockingTask`、`AsyncError`/`JoinError`、`OwnedSecret`、`AsyncOperationControl`、`pack_paths_async`/`verify_archive_file_async`/`extract_archive_async`；不引运行时、不建全局线程池，默认构建不编译 | 公开模块 `pakt_engine::future` + 根导出（仅启用 feature 时，P6） |
| `push.rs` | `PackEntry`/`PushArchiveWriter`：公开 push 式流写入器 | 承诺（S4/公开 push） |
| `host.rs` | `AtomicFile`/`TempGuard`/原子写/无覆盖硬链接发布/CSPRNG/时间与权限映射 | 公开模块（S2/S3 基础件） |
| `keys.rs` | 身份/签名密钥生成、`PAKTKEY1`/`PAKSIGN1` 独占写出与加载、`IdentityKeySummary`/`SigningKeySummary` | 承诺（API 化补遗） |
| `pack.rs` | 输入遍历、dict auto 训练规划、FEC/签名选项、`pack_paths`/`PackOptions`/`PackSummary` | 承诺（S2） |
| `extract.rs` | 全量/选成员提取、安全路径、Windows loose 碰撞、原子文件、元数据告警、`ExtractReport`/`extract_archive` | 承诺（S2） |
| `sign.rs` | 签名写入：先整档 verify、复制并封新签名块、原子新建、`SignOptions`/`SignSummary`/`sign_archive` | 承诺（S3） |
| `repair.rs` | 原地 FEC 修复（带密钥/无密钥）、临时副本整档 verify、原子替换、`RepairMode`/`RepairOutcome` | 承诺（S3） |
| `rekey.rs` / `rekey/history.rs` | 换密/换钥、世代链、硬链接无覆盖发布、`RekeyOptions`/`RekeySummary`/`ShredOldSlots` | 承诺（S3） |
| `source.rs` | `BrickSource`、`MemorySource`、`FileSource`、内部 `is_source_io_error` | 承诺（除内部项） |
| `pipeline.rs` | 公开 `ReadOptions` / `WriteOptions`、读写并发常量、预算与选项校验；槽位公式调用 `crate::scheduler::effective_slot_cap` | 承诺（除内部项） |
| `scheduler/{mod,ordered,scoped,limits}.rs` | 内部调度模块：`OrderedWindow`（owned 持久 worker，写侧）、`for_each_ordered`（scoped 借用并行，读侧/砖内帧解码）、共享 `Core` 状态机与 `effective_slot_cap`；不感知 codec/归档/I/O，不通过 `pakt-engine` 公开导出（由历史 `pakt-scheduler` crate 合并回来） | 内部（不公开） |
| `schedule.rs` | Pakt 专属执行路线单一决策点：`plan_write` / `write_schedule_from_parts` 输出路线、预留与预算；`plan_read` 输出砖级槽位/砖内帧 worker，避免嵌套 | 内部（不公开） |
| `resources.rs` | `CodecDescriptor`：codec 默认帧上限、显式帧上限收口、编码器工作集与单任务预留的唯一来源（经 P5b 多帧矩阵校准：PaktLZ 29,396 KiB、PaktLZ-HC 107,220 KiB，其余冻结值不变）；`store_seal_task_reserve_kib` | 内部（不公开） |
| `codec_policy.rs` | 整帧编码策略：PaktLZ/XZ 非竞争 64 KiB 预检与 STORE 回退、`--compete` 候选生成/样本快速退出/确定性排序/整砖与回读适配验证；codec 位流本体仍在 `codec.rs`/`paktlz.rs` | 内部（不公开） |
| `frame_window.rs` | `crate::scheduler::OrderedWindow` 的帧编码薄封装与 `FrameEncoder`/`FrameWindow`；预留公式委托 `resources.rs` | 内部（不公开） |
| `seal_window.rs` | 纯 STORE 封砖任务与 `SealWindow`：worker 并行砖明文组装/`seal_brick`/叶哈希，返回 `SealedDataBrick`；协调线程顺序 append 与 FEC 观察 | 内部（不公开） |
| `tuning.rs` | 设备画像、工作负载提示、执行策略、`plan_execution` 纯函数与原因/计划类型（P2 设备性能自适应） | 公开模块 `pakt_engine::tuning` + 根导出常用类型 |
| `layout.rs` | 静态布局校验、内部 `VerifyPhase` | 内部 |
| `codec.rs` / `paktlz.rs` / `fec_writer.rs` | 压缩编解码、PaktLZ FAST、实验性 PaktLZ-HC（`0x02`，CLI 隐藏、`parse_cli` 拒绝）、FEC 写出 | 内部（`Codec`/`XzProfile`/`FecParams` 根导出值类型；`Codec::PaktLzHc` 为实验变体，见 §9 #14；XZ 档位见 §9 #17） |
| `signature.rs` | 签名块封装/验证、内部 `seal_superblock`/`verify_signed_superblock` | 内部 |
| `hexutil.rs` / `rand.rs` | 十六进制/随机字节小工具 | 内部 |
| `testutil.rs` | 测试用夹具构建器（feature `testutil`，`#[doc(hidden)]`） | 内部 |
| `tests/v0_public_api.rs` / `tests/s2_public_api.rs` / `tests/s3_public_api.rs` / `tests/keys_public_api.rs` / `tests/s4_public_api.rs` / `tests/write_options_public_api.rs` / `tests/tuning_public_api.rs` / `tests/storage_scenarios.rs` / `tests/execution_report_public_api.rs` | 只走 crate 根导出的 v0/S2/S3/密钥文件/S4+push/写侧并发/设备自适应/慢源与慢 sink/执行报告集成测试 | 门禁 |

`pakt-cli` 已无宿主实现：`fsutil.rs` 只是 `pakt_engine::host` 外壳；`cmd/` 只做参数解析、输出、退出码；`paths.rs` 是 CLI 路径/口令辅助；`error.rs` 做退出码映射。`pakt-conformance`/`pakt-fuzz` 的 repair/rekey/sign 断言已直接依赖 `pakt-engine`。

### 10.2 过渡缝（已由 S3 收回）

S1 曾保留 7 组 `#[doc(hidden)] pub` 过渡缝供 `pakt-cli` 的 `rekey` / `repair` / `cmd::sign` 编译；S3 已将这些操作迁入 engine 并全部改回 `pub(crate)`（不再是承诺面的一部分，也没有残留 `#[doc(hidden)]` 过渡缝）：

- `archive::{DEFAULT_ARGON2, secret_material, unlock_slots}` 及 `SecretMaterial` 字段 → `pub(crate)`
- `signature::{seal_superblock, verify_signed_superblock}` → `pub(crate)`
- `stream::{verify_archive_source_with_options_unlocked, unlock_for_repair, RepairArchive}` → `pub(crate)`
- `source::is_source_io_error` → `pub(crate)`

仍存在的 `#[doc(hidden)]` 仅为既有非承诺内部探针/测试辅助：`layout::VerifyPhase`、`stream::verify_archive_source_observed`（S4 进度前的粗阶段探针）与 `testutil` feature 的测试夹具；它们不属于过渡缝，也不得在调用方文档/示例中使用。

### 10.3 加一个新公开 API 的流程（按顺序）

1. **判阶段**：读侧增强 → 直接做；写侧/提取/签名/repair/rekey/进度取消 → 已按 S2/S3/S4 范围落地。不要在旧风格下顺手加空 trait/占位参数。
2. **定承诺面**：是否必须从 crate 根导出？优先**新增**符号，不改既有签名；默认最小面。公开前先写清四件事：签名、错误码与失败语义、安全语义（哪些保证/哪些不保证）、内存/并发/预算影响。内部辅助保持 `pub(crate)` 或 `#[doc(hidden)]` 并加注释。
3. **错误**：只能复用 22 个冻结 `ErrorCode`；确需新类别 → 先走勘误/规范流程升 `vector_set`，不能私自在 engine 新增错误码。S2 起新操作层接口统一返回 `EngineError`（协议/认证用 `Pakt`、宿主 I/O 用 `Io`、动态参数用 `Arg`）；沿用 v0 的读侧接口保持 `PaktError`/`StreamError` 签名不变，设计新转发方法时再映射到 `EngineError`。
4. **实现与可见性**：不引入 `unsafe`、不新增第三方依赖；宿主行为（临时文件/原子发布/权限 mtime/CSPRNG）统一用 `pakt-engine::host`，不要从 `pakt-cli` 反向依赖，也不要在新模块另写一套临时文件逻辑。
5. **测试（三层）**：
   - `src/` 内单测：内部逻辑、负向分支、边界；
   - 若进公开承诺面：在 `crates/pakt-engine/tests/` 新增/扩展集成测试，**只 `use pakt_engine::{...}` 根导出**（S2 的 `s2_public_api.rs` 即模板）；集成测试用 `std::env::temp_dir` + 唯一名创建临时夹具，用完清理；
   - 若改消费链：更新 `crates/pakt-engine-smoke`（读侧、`--roundtrip` 打包/提取）并在 CI "Engine consumer smoke" step 跑通（正向 + 负向）。
6. **回归与门禁**（见 §11）：`fmt`、`clippy -D warnings`、`cargo test --workspace --locked --offline`、`release` 构建、Rust 向量 `v0..v9`、独立 Python `verify_vectors*.py`、Windows + WSL 双端。**不得修改 `vectors/` 或既有断言**（只增测试）。
7. **性能**：动到热路径（`stream.rs` 读侧、`pack.rs`/`extract.rs` 落盘路径、`host` 原子写、`codec`/`paktlz`、`pipeline` 调度）时做同机同批 A/B：基线 vs 候选 release，每项 5 次交替，保留原始 JSON 到内部维护基准记录（不随公开仓库发布），报中位并区分库读/CLI 读、热缓存、文件系统；越线口径（吞吐 −5% / 耗时 +5% / 体积 +3%）触发复查；无效优化回退。
8. **文档同步（同一提交）**：
   - 本指南 §6/§9 更新 API 表与债务；
   - `CHANGELOG.md` 写一条（含是否破坏 0.x API、是否需要同步 Opakt pin）；
   - 在内部维护记录中追加记录（证据、测试数、未做项如实写；不随公开仓库发布）；
   - 同步内部 backlog 与发布/规划记录（不随公开仓库发布）；
   - 如新增/修改 `#[doc(hidden)]` 过渡缝，在 §10.2 与代码注释同步。
9. **提交**：小步一个本地提交（S1b 这类大迁移允许单步大 diff，但前置/后置文档分开）；推送远端前征得用户确认。

### 10.4 从 `pakt-cli` 往 engine 迁移的纪律（S2/S3 适用）

- 用 `git mv` 保留历史；迁移提交尽量"**只搬不改逻辑**"，先加 `#[doc(hidden)]` 过渡缝或 re-export 保证全绿，再在下一个小步清理。
- 迁入前扫描并剥离：`CliError`、`println!`/`eprintln!`、`std::env::var`、`process::exit`、`std::process::exit` 依赖；宿主提示（如临时目录命名）抽成本地模块（如 `rand.rs`）。
- CLI 的默认值/输出/退出码保持不变；CLI 侧保留 `pub use pakt_engine::{...}` 兼容旧路径，直到确认 conformance/fuzz/测试全部切到直接依赖。
- 过渡缝每收回一项：删 `#[doc(hidden)]`、改回 `pub(crate)`、确认 `pakt-cli` 不再引用、更新 §10.2 表。

### 10.5 阶段收敛记录（S1–S4 均已交付）

| 阶段 | 范围 | 状态 / 预留接口方向 |
|---|---|---|
| S2（已交付 2026-12-24） | 写侧路径打包、目录提取与本地发布、`host` 模块、`EngineError`（`Io`） | 已公开 `PackOptions`（默认 STORE）/`PackSummary`/`pack_paths`、`ExtractOptions`/`ExtractReport`/`ExtractFailure`/`extract_archive`、`pakt_engine::host`；`FileSource` 的 v0 读侧债务保留（见 §9） |
| S3（已交付 2026-12-24） | 签名写入、`repair`、`rekey` 公开类型化接口，收回 §10.2 过渡缝 | 已公开 `SignOptions`/`SignSummary`/`sign_archive`、`RepairMode`/`RepairOutcome`/`repair_no_key`/`repair_keyed`、`ShredOldSlots`/`RekeyOptions`/`RekeySummary`/`rekey_archive`/`write_rekey_archive`；7 组过渡缝已收回 `pub(crate)`；CLI/conformance/fuzz 已切到 engine API；公开 push 式流写入器**未做**（留作后续） |
| API 化补遗（已交付 2026-12-24） | 查缺补漏：密钥生成/加载与 CLI `keygen`/`sign-keygen`/凭据文件读取薄壳化 | 已公开 `Identity`/`IdentityKeySummary`/`keygen_identity`/`read_identity_key`/`SigningKeySummary`/`keygen_signing_key`/`read_signing_key`；CLI `keygen`/`sign-keygen` 与密钥文件读取改调 engine；`bench`、`--trust`、口令解析等有意留在 CLI |
| S4（已交付 2026-12-24） | 进度与协作式取消 + 公开 push 式流写入器 | 已公开 `ProgressPhase`/`ProgressEvent`/`ProgressObserver`/`CancelToken`/`OperationControl`、`EngineError::Cancelled`、`verify_archive_source_with_control`、`ArchiveReader::stream_file_with_control`、`extract_archive_with_control`、`pack_paths_with_control`、`sign_archive_with_control`、`rekey_archive_with_control`/`write_rekey_archive_with_control`、`repair_no_key_with_control`/`repair_keyed_with_control`、`PackEntry`/`PushArchiveWriter`；既有函数签名不变 |
| CLI 进度/取消接入（已交付 2026-12-24） | `pakt` CLI 进度条、`--progress`/`--no-progress` 与信号取消 | 7 个命令接入 `*_with_control`；默认 TTY stderr 自动显示；退出码 130；`signal_handler.rs` 仅在 bin 目标用 C `signal`/`_exit`，不改库 `forbid(unsafe_code)` 与 `Cargo.toml`/`Cargo.lock` |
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
.venv\Scripts\python.exe tools\check_publish_metadata.py --allow-dirty                # 发布元数据/文件清单预检
```

- WSL Ubuntu-26.04 工作副本同样跑一遍（含 `cfg(unix)` 用例；最近一次 Windows 全量实测 **405** 项通过，WSL 最近一次全量实测 **407** 项——WSL 那次尚未包含后加在 `archive.rs` 的通用测试与竞争模式新增用例，以各自 `cargo test --workspace --locked` 实测为准）。跨平台共用同一工作树时用独立 `CARGO_TARGET_DIR`（如 `$HOME/pakt-target-wsl`），避免覆盖对方平台的 `target/` 产物。
- 改了 `.github/workflows/ci.yml`：`actionlint .github/workflows/ci.yml`。
- 本地 `git diff --check`。
- 改动发布相关 manifest/README/许可证时跑 `tools/check_publish_metadata.py`（CI 的 "Publish metadata preflight (library crates)" 步骤自动执行；该步骤依赖前面 Clippy 已拉取的锁文件依赖，不访问 crates.io 索引）。

### 11.2 独立消费端 smoke（证明不依赖 `pakt-cli`）

`crates/pakt-engine-smoke`（`publish = false`，`Cargo.toml` **只依赖 `pakt-engine`**）：

```text
pakt-engine-smoke ARCHIVE (--plaintext | --password PW) [--member PATH] [--out FILE] [--expect FILE]
pakt-engine-smoke --roundtrip INPUT_DIR OUT_ARCHIVE OUT_DIR (--plaintext | --password PW) [--expect-member ARCHIVE_PATH --expect FILE]
pakt-engine-smoke --s3-ops INPUT_DIR WORK_DIR (--plaintext | --password PW)
pakt-engine-smoke --key-ops INPUT_DIR WORK_DIR
pakt-engine-smoke --s4-ops INPUT_DIR WORK_DIR (--plaintext | --password PW)
pakt-engine-smoke --neg-ops INPUT_DIR WORK_DIR
```

- 读侧模式成功依次打印 `inspect: ok …` / `verify: ok …` / `open: ok …` / `extract: ok …`（带 `--expect` 时 `match: ok`），退出 0；
- `--roundtrip` 模式只用 `pakt-engine` 完成 `pack_paths` → `verify_archive_source_with_options(Some(merkle_root))` → `extract_archive`，依次打印 `pack: ok …` / `verify: ok …` / `extract: ok …`（带 `--expect-member/--expect` 时 `match: ok`）；
- `--s3-ops` 模式只用 `pakt-engine` 完成 `pack_paths` → `sign_archive`（生成签名密钥）→ `rekey_archive`（重签、`ShredOldSlots::Keep`）→ verify，依次打印 `pack: ok …` / `sign: ok …` / `rekey: ok generation=2 …` / `s3-verify: ok …`（断言 generation=2 与签名指纹匹配）；
- `--key-ops` 模式只用 `pakt-engine` 完成 `keygen_identity` → `read_identity_key` → `keygen_signing_key` → `read_signing_key` → `pack_paths`（收件人公钥加密）→ verify（身份解锁）→ `sign_archive`（加载的签名密钥）→ verify，依次打印 `keygen: ok …` / `pack: ok …` / `verify: ok …` / `sign: ok …` / `key-verify: ok …`（断言公钥/指纹文件与摘要一致、签名指纹匹配）；
- `--s4-ops` 模式只用 `pakt-engine` 完成 `PushArchiveWriter`（遍历输入目录用 `push_file` 喂数据）→ `verify_archive_source_with_control`（观察 `Verify` 进度）→ 预取消 token 验证返回 `Cancelled`，依次打印 `push: ok …` / `progress: ok …` / `cancel: ok`；
- `--neg-ops` 模式（位置参数仅 `INPUT_DIR WORK_DIR`，不接 `--plaintext`/`--password`）只用 `pakt-engine` + `std` 在独立消费端构造负向夹具：内部 scratch 目录固定为 `WORK_DIR/neg-cases`（每次运行先清理重建），依次执行并打印 `hash-mismatch: ok checks=6`、`wrong-password: ok checks=5`、`s3-negative: ok checks=6`、`s4-negative: ok checks=5`、`push-negative: ok checks=5`；任一断言不符或预期失败的操作意外成功都会以退出码 1 报错（stderr 给出期望与实际错误）。覆盖矩阵：
  - `hash-mismatch`：按 `inspect_archive_source` 返回的 `superblock.brick_dir_offset`/`key_slots_offset` 在内存中翻转砖目录首/尾字节，断言 `verify_archive_source_with_options`、`verify_archive_source_with_control`、`ArchiveReader::open` 均返回 `ErrorCode::HashMismatch`（`E_HASH_MISMATCH`）；另在加密归档上用**正确口令**验证目录篡改仍报 `E_HASH_MISMATCH` 而非口令错误；
  - `wrong-password`：错误口令访问口令保护归档，`verify`、`ArchiveReader::open`（`PaktError`）与 `extract_archive`、`sign_archive`、`rekey_archive`（`EngineError.code() == Some(ErrorCode::UnlockFailed)`）全部命中 `E_UNLOCK_FAILED`，且目标文件/目录未被创建；
  - `s3-negative`：`sign_archive` 原地覆盖（`E_ARG`）与目标已存在（`E_PATH`）、`rekey_archive` 目标已存在/原地/已签名档缺签名钥且不 `drop_signature`（`E_ARG`）、`repair_no_key` 空砖索引（`E_ARG`），并断言原文件或预存文件字节完全不变；
  - `s4-negative`：预取消 token 下 `extract_archive_with_control`（`ExtractFailure.error` 为 `Cancelled` 且报告为空、目标目录未创建）、`stream_file_with_control`（返回 `Cancelled` 且输出缓冲 0 字节）、`pack_paths_with_control`、`sign_archive_with_control`、`rekey_archive_with_control`（返回 `EngineError::Cancelled` 且未留下目标文件）；
  - `push-negative`：`PushArchiveWriter` 空条目与 `dict_auto=true` 报 `E_ARG`，未 `begin_file` 直接 `push_chunk`、超声明大小 `push_chunk` 报 `E_FORMAT`（`ErrorCode::Format`），短数据 `end_file` 返回包含 `declared size` 的错误；
- `EngineError`：`Pakt` 打印 `error: E_… (0x..): …` 并按 `ErrorCode::code()` 退出；`Arg` 退出 2；`Io`/本地 I/O/用法错误退出 1；`Cancelled` 打印 `error: cancelled: operation cancelled` 并退出 2（smoke 二进制自身的映射，区别于 `pakt` CLI 的 130）。`--neg-ops` 内部捕获预期错误并返回 `Ok(())`，因此负向断言全部通过时整体退出 **0**。

CI 的 **"Engine consumer smoke (pakt-engine only, no pakt-cli)"** step（在 CLI smoke 后）复检：

1. 用 release `pakt pack` 造夹具 → smoke 读侧正向：inspect/verify/open/list/extract 字节一致；
2. 翻转归档中点字节 → smoke 必须非零退出且 stderr 含 `E_BRICK_AUTH`；
3. `$SMOKE --roundtrip ci-smoke/engine-input ci-smoke/engine-api.pakt ci-smoke/engine-api-out --plaintext --expect-member engine-input/hello.txt --expect ci-smoke/engine-input/hello.txt` → `pack: ok` / `verify: ok` / `extract: ok` / `match: ok`（证明不调 CLI 也能 pack/extract）；
4. `$SMOKE --s3-ops ci-smoke/engine-input ci-smoke/s3-work --plaintext` → grep 断言 `pack: ok `、`sign: ok `、`rekey: ok generation=2 `、`s3-verify: ok `（证明不调 CLI 也能 sign/rekey/verify）；
5. `$SMOKE --key-ops ci-smoke/engine-input ci-smoke/key-work` → grep 断言 `keygen: ok `、`pack: ok `、`verify: ok `、`sign: ok `、`key-verify: ok `（证明不调 CLI 也能生成/加载密钥并用其 pack/sign/verify）；
6. `$SMOKE --s4-ops ci-smoke/engine-input ci-smoke/engine-s4 --plaintext` → grep 断言 `push: ok `、`progress: ok `、`cancel: ok`（证明不调 CLI 也能 push 写入、观察进度与协作式取消）；
7. `$SMOKE --neg-ops ci-smoke/engine-input ci-smoke/engine-neg` → grep 断言 `hash-mismatch: ok `、`wrong-password: ok `、`s3-negative: ok `、`s4-negative: ok `、`push-negative: ok `（独立消费端负向夹具：E_HASH_MISMATCH、错误口令 E_UNLOCK_FAILED、S3 写侧负向、S4 取消负向与 push 写入器负向）；
8. `cargo tree -p pakt-engine --edges normal --locked`、`-p pakt-engine-smoke` 与 `-p pakt-fuzz` 均不含 `pakt-cli`。

`E_HASH_MISMATCH` 与口令错误、S3/S4 负向除单元/集成测试外，现已由 `--neg-ops` 在独立消费端覆盖并纳入 CI。

### 11.3 依赖方向与源约束（人工复核项）

- `cargo tree -p pakt-engine --edges normal --locked` 不含 `pakt-cli`。
- `crates/pakt-engine/src/` 扫描：无 `CliError`、无 `println!`/`eprintln!`、无 `std::env::var`、无 `process::exit`（`fec_writer.rs` 的 `temp_dir`/`pid` 是临时 spool 命名，`host.rs` 的 `pid` 是临时兄弟文件名，`host.rs` 与 `source.rs` 的 `temp_dir`/`pid` 仅 `#[cfg(test)]` 测试内出现）。
- `pakt-engine` `Cargo.toml` 只有 feature `testutil`（空 feature，仅打开 `#[doc(hidden)] pub mod testutil`）。
- 集成测试 `tests/s2_public_api.rs`、`tests/s3_public_api.rs`、`tests/keys_public_api.rs` 与 `tests/s4_public_api.rs` 只 `use pakt_engine::{...}` 根导出调用公共 API（`s3_public_api.rs` 仅用 `pakt_spec` 类型解析既有 fixture；不依赖 `pakt-crypto`/`pakt-cli`；`s4_public_api.rs` 同样仅用 `pakt_engine` 根导出）。

---

## 12. 变更记录

| 版本 | 日期 | 内容 |
|---|---|---|
| v1 | 2026-12-24 | 首版：S1 读侧 v0 承诺面、安全四态、错误模型、并发/内存预算、CLI 对应、D-1 形态、已知债务、扩展 checklist 与门禁 |
| v1.1 | 2026-12-24 | S2：新增 `EngineError`/`host`/`pack_paths`/`extract_archive` 公共面、默认值差异、落盘语义、错误矩阵、已知限制与 smoke/门禁同步 |
| v1.2 | 2026-12-24 | S3：新增 `sign_archive`/`repair_keyed`/`repair_no_key`/`rekey_archive`/`write_rekey_archive` 与类型化选项/摘要，收回 7 组过渡缝，CLI/conformance/fuzz 切换，补 `--s3-ops` smoke 与 S3 限制/债务 |
| v1.3 | 2026-12-24 | API 化补遗：新增 `keygen_identity`/`keygen_signing_key`/`read_identity_key`/`read_signing_key`、`IdentityKeySummary`/`SigningKeySummary` 与 `Identity` 根导出；CLI `keygen`/`sign-keygen`/密钥文件读取薄壳化；补 `--key-ops` smoke、`keys_public_api.rs`、错误/边界与测试基线 |
| v1.4 | 2026-12-24 | S4 与公开 push 流写入器：新增进度/取消控制类型与 `EngineError::Cancelled`、全部 `*_with_control` 受控入口、`PackEntry`/`PushArchiveWriter`；既有签名/错误码/归档字节不变；补 `--s4-ops` smoke、`s4_public_api.rs`、阶段语义与取消副作用边界 |
| v1.5 | 2026-12-24 | CLI 进度条与取消接入：7 个命令 `--progress`/`--no-progress`、TTY stderr 自动进度条、`run_with_cancel`/`cli::run_with_cancel`、bin 目标 `signal_handler.rs`（SIGINT + Windows SIGBREAK、第二次强退 `_exit(130)`）；`pakt` CLI `Cancelled` 映射由暂定 2 调整为 **130**，smoke 仍为 2；测试基线升至 378/384，补双端 A/B 与证据记录 |
| v1.6 | 2026-12-24 | PaktLZ FAST v2 编码器结构优化：自适应链早停（16/16）、rep 优先偏置 1B、最小匹配 5B、匹配前缀索引 24B、lazy 阈值 48、跳过步长上限 256、rANS 精确倒数除法、移除预取与运行时实验配置；位流/解码器/向量不变，旧解码器可解；oracle 摘要更新为 `3fdf1938…00abd6`，证据见 PaktLZ-FAST-v2优化实施与证据记录-v1.md（未做 WSL 复核与正式 5 次 ABBA，见记录边界） |
| v1.7 | 2026-12-24 | 以 `48e259e` 为基线优化 PaktLZ FAST 编码及共享 PZL1 解码，提前停止注定回退的 XZ 8 MiB 字典尝试；Zstd 保持原实现。新增可复跑的三路帧/CLI 配对对比、原始样本及双向交叉读，见 PaktLZ v2 基线三种 codec 复测。 |
| v1.8 | 2026-12-25 | D-1 拍板采用 crates.io 方案 A：四库 crate 补齐 `description`/`documentation`/`keywords`/`categories`/`repository`/`readme`、内部依赖 `version + path` 双写、每 crate 许可证/NOTICE 副本与非发布 crate `publish = false`；新增 `tools/check_publish_metadata.py` 与 CI 预检步骤。收敛文档漂移：§6.4 过期“不提供进度/取消”句、§6.6 `Codec` 变体表；明确 `Codec::PaktLzHc` 为实验性变体且 `parse_cli("paktlz-hc")` 现返回 `None`（CLI 原本已隐藏），§9 增 #14。证据见 pakt-engine-对外发布准备与证据记录-v1.md。 |
| v1.9 | 2026-12-25 | 记录 crates.io 实际发布：四个库 crate `0.0.0-preview.1` 按 `pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine` 顺序发布（`cargo publish --locked --registry crates-io` 全部成功）；更新标题状态、§2.2 依赖示例、§8 发布记录与命令（含 `--registry crates-io` 说明）及 §11.1 测试基线为 Windows 395 / WSL 401；独立消费者与 docs.rs 构建通过，证据与边界见 pakt-engine-对外发布准备与证据记录-v1.md。 |
| v1.10 | 2026-12-25 | 版本升至 `0.0.0-preview.2` 并与 README/SECURITY/发布文档同步；四个库 crate 按序重新发布 `0.0.0-preview.2` 到 crates.io，GitHub 创建 `v0.0.0-preview.2` 源码预览 tag/Release；独立消费者与 docs.rs 构建记录补充到发布证据。 |
| v1.11 | 2026-12-25 | 仓库由私有转为公开（开源）；更新当前仓库可见性与外部发布形态说明为公开仓库口径，代码、API、版本与 crates.io 包不变。 |
| v1.12 | 2026-12-25 | 公开文档精简：移除内部过程文档引用与路径，参考文档改为公开核心文档；扩展门禁中的内部进度/backlog/bench-results 改为“内部维护记录（不随公开仓库发布）”；同步发布状态与历史条目链接。 |
| v1.13 | 2026-12-26 | 非竞争 `Codec::PaktLz` 数据帧层对 `>64 KiB` 帧增加 64 KiB 预检与整帧 STORE 回退（平局归 STORE）：补充 §1 架构约束、§6.6 `Codec`/`PackOptions` 说明与 §9 #15（含 `tier_id` 与混合 codec 帧兼容口径、容器砖粒度开销边界）；`<=64 KiB` 小帧、纯编码器函数/`bench codec`、库默认 `Store`、`--compete`、PZL1 位流、`vectors/v0..v9`、公开选项字段与依赖不变。同步 M2 勘误 E-M2-11 补充说明与 M3 勘误 E-M3-01.2.1；§11.1 测试基线更新（首个提交 Windows 401 / WSL 407，同日追加 STORE 候选零分配帧长比较 `store_frame_encoded_len` 后 Windows 全量实测 402 项通过，编码决策与输出字节不变）；A/B 与三方复测摘要记入 [CHANGELOG](../CHANGELOG.md)。 |
| v1.14 | 2026-12-26 | 竞争模式改为统一 4 MiB 帧（使 PaktLZ FAST 在每帧参与竞争）并对 `>64 KiB` 帧增加 64 KiB 样本 STORE 快速退出（平局归 STORE）：补充 §1 架构约束、§4 包/写侧上限说明、§6.6 `Codec`/`PackOptions` 与 §9 #16；同步 M2 勘误 E-M2-04.1 追加、M3 勘误 E-M3-01.2.2、README、预览风险报告、CLI `pack` USAGE 与 CHANGELOG；非竞争路径、纯编码器/`bench codec`、PZL1 位流、`vectors/v0..v9`、公开选项字段与依赖不变。§11.1 测试基线更新为 Windows 405 项通过（本轮未重跑 WSL 全量）。 |
| v1.15 | 2026-12-26 | XZ 系统化改造第一步（本地实验分支 `experiment/xz-tuning`）：新增根导出 `XzProfile`（`Max`/`Balanced`/`Fast` → preset 6/3/1）与 `PackOptions::xz_profile`，`--xz-profile` 仅配 `--codec xz`/`--compete`，默认 `Max` 保持历史字节；模式/字典/CRC64/单 Block/`0x11` 读取端均不变。补 §6.6 `XzProfile`/`PackOptions`、§7 CLI 表与 §9 #17，同步 M1 勘误实现注、README、CHANGELOG 与定向测试；本轮未改默认竞争策略、未实现显式 XZ 样本 STORE 回退、未推送/发版。 |
| v1.16 | 2026-12-26 | XZ 系统化改造第二步（同分支 `experiment/xz-tuning`）：非竞争显式 `Codec::Xz` 对 `>64 KiB` 数据帧增加 64 KiB 前缀预检（64 KiB 字典、当前 `xz_profile`）与整帧 STORE 回退；仅完整 XZ 帧严格小于无过滤 STORE 帧才保留，平局归 STORE；`<=64 KiB` 小帧、`--compete`、其他 codec、纯编码器/`bench codec`、格式/读取端/向量不变。补 §6.6、§7、§9 #18 与 M3 勘误 E-M3-01.2.3，同步 README/预览报告/CLI 帮助/CHANGELOG，新增单元与公开 API 回退测试；未推送/发版。 |
| v1.17 | 2026-12-26 | XZ 系统化改造第三步（同分支 `experiment/xz-tuning`）：`XzProfile::Balanced` 从初版 preset 3（Fast+HC4）重定义为 Normal 模式 + HC4 + `nice_len=32` + 自动深度（seed preset 5，字典按帧/样本覆盖），`Max`/`Fast`/默认档不变；`preset()` 返回种子 6/5/1。补 §6.6、§9 #19 与 M3 勘误 E-M3-01.2.4，同步 M1 勘误、README、CLI 帮助、rustdoc、预览报告与 CHANGELOG；补单测字段断言与三语料 CLI 短 A/B；格式/读取端/向量/API 字段不变，未推送/发版。 |
| v1.18 | 2026-12-26 | 写侧统一多线程 P1（同分支 `experiment/xz-tuning`）：新增公开 `WriteOptions`/`DEFAULT_WRITE_THREADS`/`MAX_WRITE_SLOTS`/`DESKTOP_WRITE_WINDOW_BUDGET_KIB`、`pack_paths_with_write_options`、`pack_paths_with_control_and_write_options`、`PushArchiveWriter::new_with_write_options`、CLI `pakt pack --threads N`；内部 `frame_window.rs` 有界有序窗口、worker panic/拉起失败/Drop 收口、空过滤零拷贝快路径；`threads=1` 原路径、纯 STORE 旁路、固定元数据下多线程字节一致。补 §6.4/§6.6/§7/§9 #20/§10.1 与单测/公开 API/CLI 测试；写窗口预算与单帧预留仍为暂定值（P0 实测未做），P2 tuning/P3/P4 未实现，未推送/发版。 |
| v1.19 | 2026-12-26 | P0 单帧峰值实测冻结 + P2 `pakt_engine::tuning` 设备性能自适应（同分支 `experiment/xz-tuning`）：修正 XZ 编码器工作集估算（`lzma2_get_memory_usage` 仅解码器口径，改用 profile-aware 窗口+Hash234+BT4/HC4 表），抽出 `write_task_reserve_kib_parts` 与 `effective_slot_cap`，冻结写/读预留常数（XZ Max 8 MiB 单任务 112,858 KiB→2 槽、Balanced/Fast 80,090 KiB→3 槽、compete 61,146 KiB→4 槽、PaktLZ 22,228 KiB、Zstd 23,252 KiB；写窗 256 MiB、读窗 96 MiB、读单砖 24,576 KiB）；新增公开模块 `tuning`（`plan_execution`/`DeviceProfile`/`StorageClass`/`WorkloadOperation`/`WorkloadHint`/`ConcurrencyMode`/`ExecutionPolicy`/`PlanReason`/`ExecutionPlan`，`#[non_exhaustive]`+私有字段+getter，纯函数规则见 §6.11）与测试 `tuning_public_api.rs`、Off/Auto/Fixed 字节一致单测；同步 §6.4/§6.6/§6.11/§9 #20/#21/§10.1、README、CHANGELOG、设计草案 §5.4.1 与实施进展。P0 仅单帧短测（2 次采样），未覆盖多帧峰值/阶段耗时/真实媒体；未加 CLI `--threads auto`，默认 `threads=1`，P3/P4 未实现，未推送/发版。 |
| v1.20 | 2026-12-26 | P3 短时阶段剖析与提取自适应集成测试（同分支 `experiment/xz-tuning`）：临时 `PAKT_PROFILE_STAGES` 埋点（已还原、未提交）显示 PaktLZ/Zstd/XZ 写侧编码主导，协调线程 `seal/write/accept` 占比很小；纯 STORE 128 MiB 写入 `seal` 约 31% wall，为唯一明显候选但未实施；读侧 verify 32 MiB 归档 t1→t4 约 1.6–2.0x（含启动）。新增 21 MiB（2 砖）STORE 归档的 `extract_plan_drives_parallel_extract_with_identical_bytes` 验证 `plan.read` 驱动 `extract_archive` 与顺序字节一致（`tuning_public_api` 共 6 项通过）。同步 §6.11/§9 #22/修订记录、CHANGELOG 与设计草案 §10 P3 小节；无生产逻辑/格式/向量/错误码/默认参数/`Cargo.lock` 改动，无新依赖/无 unsafe，未新增 CLI `--threads auto`，未推送/发版。 |
| v1.21 | 2026-12-26 | P3 纯 STORE 封砖并行流水线与 `tuning` 同步（同分支 `experiment/xz-tuning`）：新增内部 `ordered_window.rs` 通用有界有序窗口，`frame_window.rs` 改为薄封装并保留 P0 预留；新增 `seal_window.rs` worker 并行封砖/叶哈希、协调线程顺序 append/观察 FEC，`stream.rs` 在纯 STORE `threads>1` 且预算≥2 槽时启用，新预留 `store_seal_task_reserve_kib=43,600 KiB`（256 MiB→6 槽），`threads=1` 保持同步路径；`tuning` Auto 纯 STORE pack 改为随 `SataSsd`/`Nvme` + 多砖启用、按砖数判单任务、写预留用 43,600 KiB，Fixed 不再特判纯 STORE 但仍受预算/硬上限约束。补 §6.4/§6.11/§7/§9 #23/§10.1、README、CHANGELOG、设计草案与 `lib.rs`/CLI USAGE/tuning 文案；新增/更新单测与 `tuning_public_api`，21 MiB 多砖字节一致 + 小砖 FEC(4,1) 顺序/并行字节一致并全量 verify；短 A/B（128 MiB 随机、5 轮交错中位）`--threads 1` 607.9 ms→`--threads 4` 385.4 ms（约 1.58×，归档均 134,289,263 B，双方 verify 通过）。未跑 workspace 全量/WSL/fuzz，未改格式/向量/错误码/默认参数/`Cargo.lock`，未推送/发版。 |
| v1.22 | 2026-12-26 | P4 单砖多帧并行解码 + 冷盘/HDD/网络盘/移动盘读并发上限（同分支 `experiment/xz-tuning`，未推送/未发版）：`layout.rs` 新增 `select_frame_workers` 与 `parse_brick_frames_parallel_observed`（声明预算约束、纯 STORE 无过滤帧跳过）；`stream.rs` 在单砖 verify 与单砖 run 的 `stream_file_with_options` 启用帧级并行，多砖保持砖级并行；`tuning.rs` 新增 `DeviceProfile::cold_storage`/`with_cold_storage` 与 `PlanReason::DisabledByStorage`，Auto 读操作按 HDD/移动盘热 2 冷 1（`DisabledByStorage`）、网络盘热 4/冷 2、未知热不限流/冷 2、SSD/NVMe 不限流，Pack/Fixed 绕过。更新 §6.4/§6.11/§9 #24/§10.1、README、设计草案 §6/§9.3/§10 P4 与 CHANGELOG；新增/更新 `storage_scenarios` 2 项及 `layout`/`stream`/`tuning_public_api` 定向测试通过，clippy 通过；release CLI 单砖 XZ Fast 8×1 MiB verify 短测 t1/t8 中位 166.2/166.6 ms（含启动，无差异，说明 24 MiB 预算下 XZ 帧级并行回退为 1）。未改冻结格式/向量/错误码/默认参数/`Cargo.lock`，无新依赖/无 unsafe；真实 HDD/网络盘硬件与 P4 端到端加速比尚未实测；未跑 workspace 全量/WSL/fuzz/rustdoc。 |
| v1.23 | 2026-12-26 | CLI 进度条补齐实时速率、已耗时与 ETA（同分支 `experiment/xz-tuning`）：仅在 `crates/pakt-cli/src/progress.rs` 表现层增加 `ProgressTracker` 指数平滑估算、`rate …`/`elapsed …`/`eta …` 输出与单测；`verify` 按 `bricks/s`、`repair` stripe 阶段按 `stripes/s`、其余按字节每秒；不改 `ProgressEvent`/引擎 API/归档字节/依赖，补进度集成断言与 README/CHANGELOG。 |
| v1.24 | 2026-12-26 | 调度服务统一抽离为 `pakt-scheduler` workspace 库 crate（同分支 `experiment/xz-tuning`，未推送/未发版）：读写共用同一 `Core` 状态机，保留 owned `OrderedWindow` 与 scoped `for_each_ordered` 两个适配器，`effective_slot_cap` 迁入；删除 `ordered_window.rs`，`frame_window.rs`/`seal_window.rs` 改为薄引用；`pipeline.rs` 只保留公开读写选项与预算；新增内部 `schedule.rs` 统一 `plan_write`/`plan_read` 路线，`stream.rs`/`layout.rs` 消费路线结果；测试计数器改 thread-local 消除并发测试竞态。同步 §10.1、§9 #25、README、CHANGELOG 与设计草案；新增 `pakt-scheduler` 11 项单测、`pakt-engine --lib` 165 项与写选项/调优/存储场景集成测试通过，fmt/clippy 通过；未改公开引擎 API/CLI/归档字节/错误码/向量；`Cargo.lock` 因新增本地 path crate 更新，`pakt-scheduler` 尚未发布；未跑 workspace 全量/WSL/fuzz/rustdoc/性能复测。 |
| v1.25 | 2026-12-26 | 长期架构收口第一批（同分支 `experiment/xz-tuning`，未推送/未发版）：新增内部 `resources.rs::CodecDescriptor` 统一帧上限与单任务预留，新增 `codec_policy.rs` 分离整帧编码策略；`schedule.rs` 新增 `WriteSchedule`/`write_schedule_from_parts`，公开 `ExecutionPlan` 增量 `route()`/`planned_slots()`/`task_reserve_kib()`/`window_budget_kib()` 与 `ExecutionRoute`；`stream.rs` 拆出 `stream/{manifest,unlock,verify,read}.rs`；新增 `docs/ADR-0001-长期架构边界.md` 与 `tools/check_architecture_guards.py`；同步 §1/§6.11/§9 #26/§10.1、README、CHANGELOG。短门禁通过，未跑 workspace 全量/WSL/fuzz/rustdoc/性能复测。 |
| v1.26 | 2026-12-26 | 可选执行报告与操作上下文（P5，同分支 `experiment/xz-tuning`，未推送/未发版）：新增 `report.rs`（`ExecutionRecorder`/`ExecutionReport`、`within_planned_peak()`/`budget_headroom_kib()`）、`control.rs::OperationContext`、`pack_paths_with_context`/`verify_archive_source_with_context`/`PushArchiveWriter::new_with_context`；旧入口签名不变、默认路径无记录开销；写侧帧/封砖/同步工作单元与 verify 解码砖 guard 接线；新增 `examples/pack_peak_probe.rs`、`tools/run_pack_peak_calibration.py` 与 `docs/Pack-多帧峰值校准记录-v1.md`/原始 JSON，8 组短校准 `within_planned_peak=true`，WS 峰值最高 79.9% 计划且未调整冻结预留；明确报告只记调度预留、不是 RSS/heap，heap 请求字节与 WS 口径分离；同步 §1/§6.12/§9 #27/§10.1、ADR-0001、设计草案、README、CHANGELOG。短门禁通过；未覆盖完整 P0 矩阵/WSL/fuzz/rustdoc，extract 尚未接入记录器。 |
| v1.27 | 2026-12-26 | 可选异步接口 `async` feature（P6，同分支 `experiment/xz-tuning`，未推送/未发版）：新增默认关闭的 `async` feature 与 `future.rs`（std-only `spawn_blocking`/`BlockingTask`、`JoinError`/`AsyncError`、`OwnedSecret`、`AsyncOperationControl`、`pack_paths_async`/`verify_archive_file_async`/`extract_archive_async`）；无 tokio/async-std/全局线程池/新依赖/`unsafe`，同步入口/CLI/归档字节/向量/错误码/默认 `threads=1`/`Cargo.lock` 不变；pack/verify 转发进度取消与执行报告，extract 仅转发进度取消；明确 Future drop detach、`CancelToken` 协作取消与 panic/spawn 映射；同步 §1/§2.2/§6.13/§9 #7/#20/#28/§10.1、ADR-0001、设计草案、README、CHANGELOG；定向测试与短门禁通过（详见 §6.13 与 #28）。 |
| v1.28 | 2026-12-26 | P5b 多帧峰值校准矩阵扩展与 PaktLZ/PaktLZ-HC 预留重校准（同分支 `experiment/xz-tuning`，未推送/未发版）：探针/脚本扩展为 19 用例 full 矩阵，Windows 暖、WSL2 暖、WSL 页缓存冷各 3 轮（171 次）全部 `within_planned_peak=true`/`verified=true`；PaktLZ 工作集 `3×raw+1024`→`4×raw+4096`（单任务 22,228→29,396 KiB），新增 PaktLZ-HC 哈希链索引工作集（单任务 107,220 KiB、过滤 111,317 KiB，256 MiB 下 2 槽）；同步 `codec.rs`/`paktlz.rs`/`resources.rs` 与调度/调优测试断言，50 MiB 预算对 PaktLZ 变为 `DisabledByMemory`/`Sequential`；其余预留/归档字节/API/CLI 不变；新增 v2 记录与三份矩阵 JSON，v1 标为历史，同步 §6.4/§6.12/§9 #29/§10.1、设计草案、ADR-0001、README、CHANGELOG。真实 HDD/网络盘/移动盘、字典/加密/FEC、mixed 上的 XZ Max/compete、Windows 冷缓存、extract 聚合、正式 5 轮基线仍未覆盖；短门禁通过，未跑 workspace 全量/WSL 全量/fuzz/rustdoc。 |
| v1.29 | 2026-12-26 | 发布 `v0.0.0-preview.3`：`experiment/xz-tuning` 已合入 `main`，workspace 与五个库 crate 版本升至 `0.0.0-preview.3`（内部依赖精确 pin 同步），`pakt-scheduler` 首次发布；README/SECURITY/§2.2/§8 与预览文档同步为 `0.0.0-preview.3`，移除当前状态中的“本地实验分支/尚未发布”表述；`tools/check_architecture_guards.py` 的 `pakt-scheduler` pin 检查改为跟随 workspace 版本；历史修订记录保持原貌。 |
| v1.30 | 2026-12-26 | 调度内核合并回 `pakt-engine` 内部 `scheduler` 模块（`main`，未发版）：`pakt-scheduler` 的 `mod.rs`/`ordered.rs`/`scoped.rs`/`limits.rs` 迁入 `crates/pakt-engine/src/scheduler/`，公开项收为 `pub(crate)`；`lib.rs` 增私有 `mod scheduler;`，引擎 6 处引用改 `crate::scheduler::*`；workspace 与 `pakt-engine` 移除 `pakt-scheduler` 成员/依赖，`Cargo.lock` 清理，删除旧目录；`pakt-scheduler 0.0.0-preview.3` 保留不 yank，下一预览版恢复四库发布。`check_publish_metadata.py` 四库集合、`check_architecture_guards.py` 内部模块边界守卫同步；README/ADR-0001/设计草案/路线图/风险报告/CHANGELOG 同步。验证：fmt、clippy（engine+cli `-D warnings`）、workspace check、架构守卫、四库发布元数据预检、`pakt-engine --lib` 184 项、`write_options_public_api` 2、`tuning_public_api` 6、`storage_scenarios` 2、`execution_report_public_api` 3、`pakt-conformance` 29 通过；未改公开 API/CLI/归档字节/错误码/默认 `threads=1`，未跑 workspace 全量/WSL/fuzz/rustdoc/性能复测。 |
| v1.31 | 2026-12-27 | 自动分条带 FEC 档位与自适应砖目标（未发版）：新增 `FecProfile`、`pack_paths_with_fec_profile`/`pack_paths_with_context_and_fec_profile`、CLI `--fec-profile light\|balanced\|strong`（与 `--fec` 互斥）；`light`/`balanced` 自动均分 k≤64 条带并搜索候选帧/砖目标，按校验上界+元数据代价选优，受输入大小下限、最多 4 个大文件 64 KiB 抽样可压保护与字典/固实组跳过约束；`strong`/旧 `--fec` 固定 16,2 不变。只改写侧分块与目录，不改 PAKT-1 格式/读取端/冻结向量。同步 §6.6 表、CLI `pack` 帮助、README、CHANGELOG；实测微信/QQ 轻量/均衡降幅与可压日志保护见 CHANGELOG。 |
| v1.32 | 2026-12-27 | 压缩率正式化与全量共享解码提取（本地提交）：新增 `ZstdProfile`、`PackStrategy`、`pack_paths_with_strategy` 与 CLI `--coalesce`/`--auto-filter`/`--zstd-profile`；共帧写普通 EXTENTS 切片复用并行帧窗口，自动滤器为 128 KiB 分层抽样 PaktLZ 打分 + 2% 滞回，Zstd 档位 L3/L7/L13；全量提取按砖一次解码分发多成员原子临时文件并即时校验提交。同步 §6.6/§9 #31/README/CHANGELOG。 |
| v1.33 | 2026-12-27 | 公开 API 对齐补齐（本地提交）：新增 `pack_paths_with_context_and_strategy`（支持 `ExecutionRecorder`）、`PushArchiveWriter::set_frame_strategy`（`FrameStrategy` 公开推式入口）、`async` feature 下 `pack_paths_with_strategy_async`；引擎层补齐非 Zstd 配非 `Fast` `zstd_profile` 的 `E_ARG` 校验；修正文档将未公开的 `M1StreamingArchive` 写作公开接收者的表述。同步 §6.6、#31 与 CHANGELOG。 |
| v1.34 | 2026-12-27 | 全量解包第一批低风险收口（本地提交 `34eb797`，已随 v1.0.1 推送，未改 PAKT-1 格式/API/默认字节）：`extract_files_shared` 去掉每砖末尾 `StreamFile` 交错进度并统一尾部 `control.check()?`（`Extract` 事件序列与 S4 第 k 个取消契约不变）；引擎缓存已确认父目录跳过重复 `create_dir_all`，新增内部 `host::apply_new_file_archive_mode` 跳过 Windows 新建非只读文件恒为 no-op 的权限写；CLI `print_report` 改 `BufWriter` 输出文本不变。新增 1 项 `strategy_and_shared_extract` 回归测试（进度相位纯净/事件计数单调、隐式父目录与只读/可写 mode 恢复）。小文件（1,200×50 KB）热缓存解包 5 次中位 4,563→3,994 ms（-12.5%），stdout 1,231 行一致。未做第二/第三批（shuffle 分块转置、单遍融合提取）。 |
| v1.35 | 2026-12-27 | 全量解包第二批：SHUFFLE 分块转置（本地提交 `34eb797`，已随 v1.0.1 推送，未改 PAKT-1 格式/API 签名/预算公式）：`pakt-filters` SHUFFLE apply/invert 默认改用 64×64 分块外置转置（临时 scratch = `data.len()`），新增 `invert_bounded`/`invert_chain_bounded`（原地位图环置换，`data.len()/8`）与 `invert_scratch_bytes`；`pakt-engine` 单帧与顺序多帧路径在 `need_kib + scratch ≤ effective_mem_limit` 时用快速转置，否则有界；并行帧 worker 保持有界；`filter_workspace_kib` 公式不变。实测 `--filter shuffle:2` 96 MiB 归档全量提取 839→398 ms、verify 416→179 ms。未做第三批单遍融合提取。 |
| v1.36 | 2026-12-27 | 全量解包第三批：单遍融合提取（本地提交 `34eb797`，已随 v1.0.1 推送，未改 PAKT-1 格式/公开 API 签名/22 错误码/默认字节）：`host::AtomicFile` 新增 `pub(crate)` `seal`/`publish`/`create_pending`（发布 rename 前复查目标不存在，防扫描期间被占用后覆盖）；`stream/verify.rs` 抽出通用 `scan_archive_bricks` 与 `validate_manifest_ranges`，新增 `verify_and_extract_full`（解锁/清单准备一次、数据砖只解码一次；FEC PARITY 砖不整砖解码，仍按旧逻辑流式读两次：Merkle 叶与 `parity_mac`；装配器 `SharedFileAssembler` 在扫描中单遍投递 `Start/Bytes/Finish` 并校验 `size`/`content_hash`，保留 Verify 进度与 S4 取消）；`extract.rs` 新增 `FusedFullSink`/`CreatedDirs`：目标目录内同目录临时文件封存（mtime+fsync+关闭）等待发布，整档通过后按清单顺序 rename 发布并逐个发 `Extract`，失败/取消清理临时文件与本次新建目录、已发布目录条目不被回滚；目录条目占用预检 → `E_PATH`，文件占用由发布前复查捕获；非单调 extent 布局回退旧路径。契约更新：全量提取改为“校验通过前只写临时文件、通过后发布”。实测（Windows x64 release，热页缓存，`--plaintext --threads 4 --no-progress`，基线二进制打包，7 轮交替带 100 ms 间隔，最终二进制）：96 MiB 48×2 MiB `--filter shuffle:2` 提取墙钟中位 355.4→298.1 ms（-16.1%）；59.1 MiB 1,200×约 50 KiB `--codec paktlz --coalesce` 2,600.8→2,839.6 ms（+9.2%，每文件 create/fsync/rename 主导、I/O 波动大）；最终二进制复验输出树 SHA-256 均与源一致，进程 CPU 时间中位（3 轮）u32 578.1→343.8 ms、小文件 1,484.4→1,390.6 ms（均下降）。新增 `fused_extract.rs` 5 项集成测试与 2 项 stream 单元测试。 |
| v1.37 | 2026-12-27 | 全量提取并行写入与 PaktLZ FAST v3（本地提交 `952b0a5`，已随 v1.0.1 推送，未改 PAKT-1 格式/冻结向量/22 错误码/公开 API 签名/默认 `threads=1`/默认 CLI `paktlz`）：`extract.rs` 新增分片写线程池（`logical*2` clamp 2..=16、队列深度 8、全局 32 MiB `ByteBudget` 背压）、并行占用预检与按 `(深度, 路径)` 目录预创建及并行目录元数据回填，发布 rename 仍严格按清单顺序（S4 取消前缀语义不变）；`paktlz.rs` FAST 改用 5 字节哈希链 + 浅链 lazy（`PAKTLZ_FAST_LAZY_CHAIN=4`、lazy 阈值 16），HC/PZL1 位流/解码器不变，oracle 更新为 `348165ba5fd4725793cca9ea1fe7ca40bac88bc4aed85b314b7c1e79d0e30369`。实测 QQ 归档提取 t4 6,446.9→3,352.3 ms（-48.0%）、默认线程 -55.0%、微信 -54.1%、1,200 文本文件 coalesce -49.8%（新二进制并行 I/O 单轮波动较大）；wmp.dll 编码 1,632.9→942.6 ms（-42.3%）/ratio 0.4260→0.4250；315.5 MB 二进制 pack t4 -39.2%/归档 -0.12%（QQ 打包 +0.03%）。同步 §3.1/§4/§9 #32/README/CHANGELOG。 |
| v1.38 | 2026-12-28 | 全量提取写线程池环境变量旋钮（本地提交 `e3b1bad`，已随 v1.0.1 推送，未改 PAKT-1 格式/公开 API/默认行为）：新增进程级环境变量 `PAKT_EXTRACT_WRITE_THREADS`（每次全量提取在 `FusedFullSink::prepare()` 读取一次）：未设/空/`auto` 保持 `logical*2` clamp 2..=16 自动；`off`/`0`/`1` 关闭写线程池、由协调线程内联写临时文件且不派生辅助线程（原先不可达的非池路径正式生效）；`2..=16` 指定 worker 数（受常规文件数限制、>16 截断）；无法识别的值回退 `auto`。规则统一为 `workers <= 1` 不建池：仅 0/1 个常规文件的归档不再派生单 worker，改为协调线程直写。新增 `extract::tests` 2 项（解析保守性、按模式计数）与 `tests/extract_writer_threads.rs` 1 项（默认/`1`/`off`/`0`/`2`/`3`/`24`/`auto`/`banana` 各取值输出树、报告顺序与字节内容一致且无 `.pakt-tmp-*` 残留）。 |
| v1.39 | 2026-12-28 | 发布 `v1.0.1`：workspace 与四个库 crate 版本升至 `1.0.1`（内部依赖精确 pin 同步），`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine` 按序发布到 crates.io，GitHub tag/Release `v1.0.1`；README/SECURITY/§2.2/§8/版本表同步为 `v1.0.1`，`v1.31`–`v1.38` 的未发版内容随本版发布（PAKT-1 字节格式、冻结向量、22 错误码与 `1.x` 兼容不变）。 |
