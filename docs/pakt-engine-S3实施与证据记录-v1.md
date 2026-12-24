# pakt-engine S3 实施与证据记录 v1

> 状态：**S3（签名写入 `sign_archive`、原地 FEC 修复 `repair_*`、换钥 `rekey_archive`/`write_rekey_archive` 与收回 7 组过渡缝）本地完成**；未推送、远端 CI 未运行
> 日期：2026-12-24
> 基线：`main@03dbbe6`（S2 文档完成后，workspace `0.0.0-preview.1`）
> 依据：[`pakt-engine-API化改造参考方案-v1.md`](pakt-engine-API化改造参考方案-v1.md)、[`pakt-engine-开发指南-v1.md`](pakt-engine-开发指南-v1.md)、[`开发节奏与实施计划-v2.md`](开发节奏与实施计划-v2.md) §6、[`backlog.md`](backlog.md)
> 读者：Pakt 维护者、Opakt 接入者

## 1. 决策与范围

用户要求按计划继续推进 Pakt API 化改造。S1 已交付读侧 `pakt-engine`，S2 已交付 `pack_paths`/`extract_archive`/`host`/`EngineError`；本轮按参考方案 S3 小步推进，范围锁定为：

| 小步 | 内容 | 状态 |
|---|---|---|
| S3a | `repair` 从 `pakt-cli` 迁入 engine，公开 `RepairMode`/`RepairOutcome`/`repair_no_key`/`repair_keyed`，返回 `EngineError` | 完成 |
| S3b | `rekey` 从 `pakt-cli` 迁入 engine，公开 `ShredOldSlots`/`RekeyOptions`/`RekeySummary`/`rekey_archive`/`write_rekey_archive`；host 新增 create-if-absent 发布辅助 | 完成 |
| S3c | 新增 `sign.rs`：公开 `SignOptions`/`SignSummary`/`sign_archive`；CLI `sign`/`repair`/`rekey` 薄壳化 | 完成 |
| S3d | 收回 7 组 `#[doc(hidden)]` 过渡缝为 `pub(crate)`；conformance/fuzz 迁至 engine；`s3_public_api.rs`（3 项）与 `--s3-ops` smoke + CI 断言 | 完成 |
| S3e | Windows + WSL 双端门禁、向量复验、同批 A/B 原始 JSON 落盘、本地提交 | 完成（本地提交 `d183aeb`，未推送） |
| S3f | 开发者指南、参考方案、README、CHANGELOG、进度、backlog、实施计划 §6 与本文档同步 | 完成（文档提交紧随代码提交） |

**未做（按范围冻结）**：S4 进度/协作式取消；公开 push 式流写入器（`Read`/迭代器直接喂数据）；`pakt-core`/`pakt-host` 拆分；C ABI/FFI；CLI `--json`；性能优化；D-1 外部发布形态（仍为本地 `path` 原型）；`testutil`/`VerifyPhase`/`verify_archive_source_observed` 等既有非承诺内部辅助未动。

**硬约束核对**：`docs/spec-pakt-1.md`、`vectors/v0..v9`、22 个冻结 `ErrorCode` 及其表、`docs/*勘误*`、`docs/错误码负向覆盖表-v2.md`、`tools/verify_vectors*.py` 均未改；无第三方依赖新增或版本变化（`Cargo.lock` 唯一差异是 `pakt-fuzz` 依赖列表删除 `pakt-cli` 一行）；CLI 命令集/参数/默认值/stdout/退出码/归档字节在既有测试覆盖下保持不变（两个未覆盖失败路径的顺序细节见 §7）。

## 2. 改动清单

**新增（`pakt-engine`）**

- `crates/pakt-engine/src/sign.rs`：`SignOptions { read: ReadOptions }`、`SignSummary { archive_len: u64, key_fingerprint: [u8; 32] }`、`sign_archive(archive, out, secret, signing_key, options) -> Result<SignSummary, EngineError>`。流程：同路径/输入元数据检查 → 复用解锁验证路径完整 `verify` 输入（含签名块）→ `AtomicFile`/`write_new_atomic_stream` 复制 prefix + 新 `SignatureBlock` + 双超块；目标是新建（已存在 `E_PATH`），re-sign 不改变长度。
- `crates/pakt-engine/src/repair.rs`（由 `crates/pakt-cli/src/repair.rs` `git mv`）：`RepairMode { Keyed { verified: bool }, NoKeyStructuralOnly }`、`RepairOutcome { repaired: usize, mode: RepairMode }`、`repair_no_key(path, &[u64])`、`repair_keyed(path, Secret)`。内部 `TempCopy` 改用 `host::TempGuard` 与新增 `pub(crate) host::create_temp_sibling`；无 `unwrap`/`expect`；保留 symlink 拒绝（Unix）、Unix 权限保留、同目录临时副本、`sync_all`、`rename` 原子发布、失败原档不变、keyed 最终整档 verify；错误统一 `EngineError`。
- `crates/pakt-engine/src/rekey.rs`、`rekey/history.rs`、`rekey/tests.rs`（由 `crates/pakt-cli/src/rekey*` `git mv`）：新增 `ShredOldSlots { Keep, Shred }`、`RekeyOptions<'a> { new_secret, signing_key: Option<&'a SigningKeyPair>, drop_signature, shred_old_slots }`（`Debug, Clone, Copy`）、`RekeySummary { superblock: Superblock, archive_len: u64 }`、`rekey_archive(archive, out, old_secret, options)` 与通用 `write_rekey_archive<S: BrickSource + ?Sized, W: Write>(...)`；内部 `prepare_rekey` 仍先整档验证输入；`rekey_archive` 负责同目录临时输出、`sync_all`、`hard_link` create-if-absent 发布（不覆盖、竞态安全、无硬链接 fail-closed）；`write_rekey_archive` 仅写调用方 writer。
- `crates/pakt-engine/src/host.rs`：新增 `pub(crate) create_temp_sibling` 与 `pub(crate) write_new_no_replace_stream`，并从 CLI `fsutil` 迁入 2 个无覆盖发布单测（适配 `EngineError`）。
- `crates/pakt-engine/tests/s3_public_api.rs`：3 项集成测试，只用 `pakt_engine` 根导出调用，仅用 `pakt_spec` 类型解析 fixture：
  1. `sign_archive_summary_resign_and_errors`：首次签名、摘要/指纹、`ReadOptions::with_threads(2)` re-sign 长度不变、同路径 `E_ARG`、目标已存在 `E_PATH`、错误口令 `E_UNLOCK_FAILED`；
  2. `repair_outcomes_typed_keyed_and_no_key`：4×4 MiB + PaktLz + FEC(4,2) 归档，keyed 修复损坏砖得到 `RepairOutcome { repaired: 1, mode: Keyed { verified: true } }`，no-key `[0]` 得到 `repaired: 1, NoKeyStructuralOnly`；
  3. `rekey_archive_typed_options_shred_and_no_overwrite`：keep/shred 选项、重签、`drop_signature`、同路径/已存在/硬链接别名拒绝且原档不变、输出 `Superblock` 与长度摘要、无覆盖发布。
- `crates/pakt-engine/src/error.rs`：新增单测锁定 `From<PaktError>` 走 `from_source_pakt`（源读取 I/O context → `EngineError::Io`，协议错误保留 `Pakt`）。

**修改**

- `crates/pakt-engine/src/lib.rs`：新增 `pub mod rekey; pub mod repair; pub mod sign;`；根导出 `rekey_archive`、`write_rekey_archive`、`RekeyOptions`、`RekeySummary`、`ShredOldSlots`、`repair_keyed`、`repair_no_key`、`RepairMode`、`RepairOutcome`、`sign_archive`、`SignOptions`、`SignSummary`；crate 文档同步 S3 公开面/语义。
- 7 组过渡缝收回为 `pub(crate)` 并删除 `#[doc(hidden)]`：`archive::{DEFAULT_ARGON2, secret_material, unlock_slots, SecretMaterial 字段}`、`signature::{seal_superblock, verify_signed_superblock}`、`stream::{RepairArchive, unlock_for_repair, verify_archive_source_with_options_unlocked}`、`source::is_source_io_error`。残留 `#[doc(hidden)]` 仅 `layout::VerifyPhase`、`stream::verify_archive_source_observed`、`pakt_engine::testutil`（非过渡缝，未处理）。
- `crates/pakt-engine/src/error.rs`：`From<PaktError>` 改用 `from_source_pakt`；`pakt-cli/src/error.rs` 的 `CliError::pakt` 先经 `EngineError::from(PaktError)` 再映射，保持源 I/O exit 2 无 `E_*`、其余协议码退出码不变。
- `crates/pakt-cli/src/cmd/{sign,repair,rekey}.rs`：只做参数解析/安全闸/口令读取/输出；`sign` 保留调用前同路径参数检查顺序；`repair` 打印 `outcome.repaired`；`rekey` 构造 `RekeyOptions`/`ShredOldSlots`、打印 shred/drop 警告并保持 `rekeyed ...` stdout。
- `crates/pakt-cli/src/fsutil.rs`、`lib.rs`、`Cargo.toml`：移除 `ensure_new_output`/`create_unique_temp_sibling`/`write_no_replace_stream` 与 2 个单测（迁 host），移除 CLI 重复 `rekey`/`repair` 模块与 `testutil` re-export，移除 dev-dependency `pakt-engine` 的 `testutil` feature。
- `crates/pakt-conformance/src/{vectors_v8,vectors_v9}.rs`、`crates/pakt-fuzz/src/bin/fuzz_rekey_history.rs`、`crates/pakt-fuzz/Cargo.toml`、`Cargo.lock`：改用 `pakt_engine::{repair_keyed, repair_no_key, RepairMode, write_rekey_archive, EngineError, RekeyOptions, ShredOldSlots}`；`vectors_v9` 仅保留 `pakt_cli::cli::run` 用于 missing-confirmation CLI 断言；`pakt-fuzz` 移除 `pakt-cli` 依赖，`Cargo.lock` 同步 1 行。
- `crates/pakt-engine-smoke/src/main.rs`、`.github/workflows/ci.yml`：新增 `--s3-ops INPUT_DIR WORK_DIR (--plaintext | --password PW)`：`pack_paths` → `sign_archive`（生成密钥）→ `rekey_archive`（重签、`ShredOldSlots::Keep`）→ verify 断言 generation=2 与签名指纹匹配，输出 `pack: ok`/`sign: ok`/`rekey: ok`/`s3-verify: ok`；CI step 增加运行与 3 条 grep 断言（加原有 `pack: ok` 共 4 条）。
- `tools/bench_engine_s1_ab.py`：新增 `--phase s3`（schema `pakt-engine-s3-ab-v1`），复用同一口径与跑器；注释补充 S3 基线 `03dbbe6`。
- 文档：`docs/pakt-engine-开发指南-v1.md`（v1.2，S3 API/语义/错误/过渡缝收回/债务/门禁）、`docs/pakt-engine-API化改造参考方案-v1.md` 状态、`README.md`、`CHANGELOG.md`、`docs/开发进度.md`、`docs/backlog.md`、`docs/开发节奏与实施计划-v2.md` §6 与本文档。

**未改动**：`Cargo.toml` workspace 成员与依赖版本、`crates/pakt-spec`/`pakt-crypto`/`pakt-filters`、冻结规范/向量/错误码、既有 CLI 测试断言与 Python 校验脚本。

## 3. 设计边界与错误映射

- **统一 `EngineError`**：`sign_archive`/`repair_*`/`rekey_archive`/`write_rekey_archive` 协议/认证错误为 `EngineError::Pakt(PaktError)`（22 个冻结码不变），宿主 I/O 为 `Io`（含来自 v0 `FileSource` 的固定源读取 I/O context），动态参数为 `Arg`（`E_ARG`）。`sign_archive` 目标已存在由 `AtomicFile` 返回 `Pakt(E_PATH)`；`rekey_archive` 输出已存在/同路径/输入非普通文件返回 `Arg`（与旧 CLI 文案与退出 2 兼容）。
- **7 组过渡缝收回**：CLI 不再引用任何过渡缝；`pakt-cli`、`pakt-conformance`、`pakt-fuzz` 通过根导出或公开模块调用。源 I/O 识别保留为 engine 内部 `pub(crate) is_source_io_error`，由 `EngineError::from_source_pakt` 与 `CliError` 共享。
- **发布原语复用**：`sign` 用 `host::write_new_atomic_stream`（rename 新建）；`repair` 用 `host::TempGuard` + `create_temp_sibling`（原地 rename 替换，保留 Unix 权限）；`rekey_archive` 用 `host::write_new_no_replace_stream`（`sync_all` + `hard_link` create-if-absent，无硬链接 fail-closed）。库不读环境变量、不打印、不退出进程。

## 4. 语义与 CLI 兼容落实

- **`sign_archive`**：输入完整 verify 通过后才创建输出；同路径（含 canonicalize）`E_ARG`、目标已存在 `E_PATH`；re-sign 长度不变；`SignSummary` 暴露归档长度与签名密钥指纹（不是信任判决）。CLI `sign` 保留参数解析、口令读取、调用前同路径检查顺序与 `signed <out> (<len> bytes, key_fingerprint: <hex>)` 输出。
- **`repair_keyed` / `repair_no_key`**：类型化 `RepairOutcome.repaired` 与 `RepairMode`（`Keyed { verified: true }` / `NoKeyStructuralOnly`）；keyed 修复后临时副本整档 verify 通过才原子替换，失败原档不变且临时文件清理；CLI `repair` 保留 `--confirm`/`--no-key` 语义、日志/输出文案与退出码。
- **`rekey_archive` / `write_rekey_archive`**：支持 `Keep`/`Shred`；签名源要求 `signing_key` 或显式 `drop_signature`（冲突/缺失为 `E_ARG`），CLI 保留 `--shred-old-slot`/`--confirm-shred-old-slot` 配对检查与 warning；路径 API 使用同目录临时文件 + 硬链接无覆盖发布，目标已存在（含硬链接别名）`E_ARG`；通用 writer API 不负责原子发布与临时文件。
- **conformance/fuzz**：`vectors_v8`/`vectors_v9`/`fuzz_rekey_history` 改为 engine 公开 API 并保留原断言；`vectors_v9` 的 missing-confirmation 仍通过 `pakt_cli::cli::run` 验证 CLI 安全闸；fuzz 不再依赖 `pakt-cli`。

## 5. 门禁证据

### 5.1 Windows（x64 MSVC，Rust 1.100.1，本地）

| 检查 | 结果 |
|---|---|
| `cargo fmt --all -- --check` | 通过（最终工作区在 `cargo fmt --all` 后检查通过） |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 通过 |
| `cargo build --release --workspace --locked --offline` | 通过 |
| `cargo test --workspace --locked --offline` | **353 passed, 0 failed**，命令退出码 0（CLI 4+26+2+4+2+6+6+6=56；conformance 29；crypto 40；engine 133+6+3+3=145；filters 7；spec 72+4=76） |
| Rust `pakt-vectors check vectors/v0..v9` | v0 13 / v1 1 / v2 3 / v3 3 / v4 2 / v5 3 / v6 2 / v7 7 / v8 6 / v9 7 组全部 `ALL … OK` |
| Python 独立校验（`.venv`，v0–v9） | 10 个脚本全部通过 |
| `actionlint .github/workflows/ci.yml` | exit 0 |
| `cargo tree -p pakt-engine` / `-p pakt-engine-smoke` / `-p pakt-fuzz`（`--edges normal --locked`） | 均不含 `pakt-cli` |
| 源约束扫描（`crates/pakt-engine/src/**/*.rs`） | 无 `CliError`、无 `println!`/`eprintln!`、无 `std::env::var`、无 `process::exit` |
| `git diff --check` | 通过（仅 `ci.yml`/`source.rs`/`pakt-fuzz/Cargo.toml` 的既有 CRLF 提示） |

**release smoke 实跑**（`target/release/pakt-engine-smoke.exe --s3-ops target\tmp\m3-s4a-a5-20261223 target\tmp\s3-smoke-release --plaintext`）：

```text
pack: ok entries=14 archive_len=78001887
sign: ok archive_len=78007292 key_fingerprint=db9fb4c28b90d31ebe34b24282cfb22a75857621757a0744548fffc088dbec3d
rekey: ok generation=2 archive_len=78014008
s3-verify: ok entries=14 generation=2 signed=true
```

退出 0；同一夹具 debug 实跑与 `s3_public_api` 定向运行均通过。

### 5.2 WSL Ubuntu-26.04（x86_64 GNU，Rust 1.100.1，本地）

同步方式：`rsync -a --delete --exclude target/ --exclude .venv/ --exclude ci-smoke/ /mnt/c/Users/ashes68/Desktop/pakt/ ~/pakt/`；S3 基线 `~/pakt-s3-baseline` 由 `git archive 03dbbe6` 导出并 release 构建。

| 检查 | 结果 |
|---|---|
| `cargo fmt --all -- --check` | 通过 |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 通过 |
| `cargo build --release --workspace --locked --offline` | 通过 |
| `cargo test --workspace --locked --offline` | **358 passed, 0 failed**，命令退出码 0（CLI 5+28+2+4+2+6+7+7=61；conformance 29；crypto 40；engine 133+6+3+3=145；filters 7；spec 72+4=76） |
| Rust `pakt-vectors check vectors/v0..v9` | 全部 `ALL … OK` |
| Python 独立校验（`~/.venv-verify/bin/python`，v0–v9） | 10 个脚本全部通过 |
| release smoke `--s3-ops`（小夹具 2 文件 + 子目录） | `pack: ok entries=4 archive_len=9375` → `sign: ok archive_len=14780` → `rekey: ok generation=2 archive_len=21304` → `s3-verify: ok entries=4 generation=2 signed=true`，退出 0 |
| `actionlint` | WSL 未安装（未跑）；Windows 侧已过 |
| `git diff --check` | 通过 |

> 两端测试数差 5 项，均为既有 `cfg(unix)` 用例；Windows 命令退出码 0 由 `$LASTEXITCODE` 直接确认，WSL 命令退出码 0 由脚本打印 `cargo_test_exit=0` 确认。

## 6. 性能同批 A/B（S3e）

**口径**：同机同批、release 二进制、每个样本全新进程；父进程 `perf_counter_ns` 包住 `subprocess.run`（含进程启动与 I/O，不是纯库或 codec 计时）；verify/pack/extract 各 5 轮交替（单数轮交换先后顺序，每轮每版 1 样本）；`--version` 5 区块 × 10 次交替（每版 50 样本）；不驱逐文件缓存、不控制宿主负载；原始 JSON 与每样本保存在 `docs/bench-results/pakt-engine/s3-ab-windows-20261224.json`、`s3-ab-wsl-20261224.json`，跑器 `tools/bench_engine_s1_ab.py --phase s3`。

**夹具与基线**：

- 13.65 MB 固定语料 `target/tmp/m3-s4a-a5-20261223/corpus.bin`（13,652,786 B）；基线 CLI 打包生成默认 PaktLZ FAST 夹具 `corpus-fast.pakt`（5,674,287 B）。
- 10 GiB STORE 归档 `target/tmp/m3-s4a-a5-10gib-run2/m2-store-10gib.pakt`（10,743,121,055 B），提取成员 `bin/data-000.bin`（4,194,304 B），`--threads 2`。
- 基线：Windows worktree `C:\Users\ashes68\Desktop\pakt-s3-baseline`（`03dbbe6`）release `pakt.exe`（8,707,072 B，SHA-256 `d163dbae…`）；WSL `~/pakt-s3-baseline`（`03dbbe6`）release `pakt`（10,361,736 B，SHA-256 `429be55d…`）。
- 候选：Windows `target\release\pakt.exe`（8,695,808 B，SHA-256 `c0f993af…`）；WSL `~/pakt/target/release/pakt`（10,362,760 B，SHA-256 `93f49d4e…`）。
- 越线口径（沿用参考方案 §8.3）：吞吐 −5% / 耗时 +5% / 体积 +3%。

### 6.1 Windows x64 MSVC

| 场景 | 基线中位 | 候选中位 | Δ中位 | Δ% | 配对Δ中位 | 备注 |
|---|---:|---:|---:|---:|---:|---|
| `--version`（5×10，每版 50 样本） | 43.8740 ms | 43.7807 ms | −0.0933 ms | −0.21% | −0.2024 ms | 两版均有约 4 s 调度离群样本，中位不受影响；stdout 相同 |
| `verify` t1（13.65 MB，5 轮） | 83.9402 ms | 84.4328 ms | +0.4926 ms | +0.59% | +0.2478 ms | 归一化 stdout 相同 |
| `verify` t2（13.65 MB，5 轮） | 78.8568 ms | 73.2117 ms | −5.6451 ms | −7.16% | −5.9516 ms | 归一化 stdout 相同；本轮波动偏大 |
| `extract bin/data-000.bin` t2（10 GiB STORE，5 轮） | 73.9564 ms | 76.7454 ms | +2.7890 ms | +3.77% | +2.7890 ms | 10 次产物均 4,194,304 B，SHA-256 `e44395c1…67bb92` 相同；归一化 stdout 相同 |
| `pack`（13.65 MB，默认 PaktLZ FAST，5 轮） | 1,655.8222 ms | 1,663.1517 ms | +7.3295 ms | +0.44% | −8.6338 ms | 归档均 5,674,287 B；归一化 stdout 相同；双向 cross-verify rc=0 |

**Windows 结论**：5 个场景中最大回归为 extract +3.77%（耗时越线阈值 +5%，配对差与中位差相同；样本区间 73.44–77.10 vs 73.54–81.06 ms，存在宿主噪声），其余场景在 ±1% 内或向快；无场景达到越线阈值；未做 `#[inline]` 尝试或回退。

### 6.2 WSL Ubuntu-26.04 x86_64 GNU

WSL 侧夹具位于 ext4 `~/s2-ab/`，工作目录 `~/s3-ab-wsl`，避免 `/mnt/c` 9p 读放大混入对比。

| 场景 | 基线中位 | 候选中位 | Δ中位 | Δ% | 配对Δ中位 | 备注 |
|---|---:|---:|---:|---:|---:|---|
| `--version`（5×10，每版 50 样本） | 0.7393 ms | 0.7449 ms | +0.0056 ms | +0.76% | +0.0202 ms | 亚毫秒级；stdout 相同 |
| `verify` t1（13.65 MB，5 轮） | 39.9685 ms | 39.4296 ms | −0.5389 ms | −1.35% | −0.5389 ms | 归一化 stdout 相同 |
| `verify` t2（13.65 MB，5 轮） | 31.1670 ms | 31.5239 ms | +0.3569 ms | +1.15% | −0.5372 ms | 归一化 stdout 相同 |
| `extract bin/data-000.bin` t2（10 GiB STORE，5 轮） | 32.4353 ms | 31.6302 ms | −0.8051 ms | −2.48% | −1.1768 ms | 基线首样本 56.86 ms 离群；10 次产物均 4,194,304 B，SHA-256 `e44395c1…67bb92` 相同 |
| `pack`（13.65 MB，默认 PaktLZ FAST，5 轮） | 1,748.8707 ms | 1,755.0953 ms | +6.2246 ms | +0.36% | +3.4113 ms | 归档均 5,674,287 B；归一化 stdout 相同；双向 cross-verify rc=0 |

**WSL 结论**：5 个场景中位差异均在 ±2.5% 内（extract −2.48% 含基线离群样本，pack +0.36%），无场景达到越线阈值；未做 `#[inline]` 尝试或回退。两端结论一致：S3 搬迁/新增 API 在本批 A/B 中未见稳定越线；原始样本波动与单轮差异见 JSON，不把结果外推为库级吞吐或“无回归”的普遍保证。

## 7. 未完成 / 未验证（如实披露）

- 未推送、无远端 CI run；新增 `--s3-ops` smoke/CI 断言与既有 CI step 只经 Windows `actionlint` 与本地双端实跑，未在 GitHub Actions 运行。
- WSL 无 `actionlint`；未重跑 `cargo-deny` / `cargo audit`（无第三方依赖变化）与百万轮 fuzz（本轮未改解析/校验核心；`pakt-fuzz` 依赖变更与 `fuzz_rekey_history` 仅通过 workspace 构建/clippy，未执行百万轮）。
- 公开 push 式流写入器、S4 进度/取消未实现；`VerifyPhase`/`verify_archive_source_observed`/`testutil` 仍为 `#[doc(hidden)]` 非承诺内部辅助。
- **CLI 边缘顺序披露**：
  - `pakt rekey` 的 shred 不可逆警告现由 CLI 在 `rekey_archive` 成功后打印（旧实现为 `prepare_rekey` 成功后、写入前打印）。预检/验证失败时两者都不打印；写入阶段失败时旧实现已打印警告、新实现不再打印；成功路径与 `--drop-signature` 警告顺序不变。
  - `pakt rekey` 的“输出已存在/硬链接别名”检查现在由 `rekey_archive` 执行，晚于 CLI 读取旧/新凭据文件（旧 CLI 在读取凭据前 `ensure_new_output` 预检）。单独触发时退出码与报错文案不变（`E_ARG: rekey output already exists`，exit 2）；两者同时无效时新实现可能先报凭据读取错误。既有 CLI 测试未覆盖该组合。
  - 其余 `sign`/`repair`/`rekey` 参数、安全闸、帮助、未知选项不回显、stdout、退出码与归档字节由既有 CLI 测试与公开 API 测试覆盖并保持。
- A/B 为 CLI 墙钟口径（含启动与 I/O、未控负载/未清缓存），不能外推为库级吞吐；Windows `--version` 存在约 4 s 调度离群，WSL extract 基线首样本离群，原始样本均已保留。
- D-1（crates.io / 公开仓库 + git tag / path）仍未拍板；当前仅支持本地 path 原型。
- `s3_public_api.rs` 中 `repair` fixture 的 `total_bricks` 以 `>= 5` 断言并期望修复 1 块，未绑定具体砖数（实现为 7）；`repair_keyed` 仅在 FEC(4,2) 单损坏砖场景做正向验证，超纠删能力/无 FEC 等负向仍由既有 CLI/单测覆盖。

## 8. 回滚与提交

- **回滚**：S3 无格式/冻结字节变化；可按提交 `git revert`，或回到 `03dbbe6`。回滚后 7 组过渡缝需恢复为 `#[doc(hidden)] pub`，CLI `repair`/`rekey`/`cmd/sign` 与 conformance/fuzz 改动一并回退。
- **本地提交**（推送前须用户确认；未推送）：代码/测试/CI/跑器/基准原始 JSON 提交 `d183aeb` `refactor(engine): add S3 sign/repair/rekey APIs and close transition seams`；文档提交紧随其后（指南、参考方案、本记录、README、CHANGELOG、进度、backlog、计划）。

## 9. 下一步（S4/D-1，未开工）

- **S4（等 Opakt `operation_id`/事件模型冻结）**：`ProgressObserver`/`CancelToken` 以新方法加入，只在砖/条带/64 KiB 边界检查，不破坏 v0/S2/S3 签名；明确取消后哪些输出已提交、临时文件清理与不可续跑。
- **D-1（Opakt 对外前必做）**：拍板 crates.io 发布（按 `pakt-spec`→`pakt-crypto`→`pakt-filters`→`pakt-engine` 顺序）或仓库公开 + git tag；当前原型继续本地 path 并记录依赖 commit。
- 可选后续：公开 push 式流写入器（从调用方 `Read`/迭代器直接打包）；`s3_public_api` 增补 repair 超纠删/无 FEC 负向。