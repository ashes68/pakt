# pakt-engine S1 实施与证据记录 v1

> 状态：**S1（读侧 `pakt-engine` 库化 + 独立消费端 + 开发者文档）本地完成**；已本地提交（代码 `c8882ee` + 本文档所在文档提交），**未推送**、远端 CI 未运行
> 日期：2026-12-24
> 基线：`main@6a2d0de`（package 版本 `0.0.0-preview.1`，`v0.0.0-preview.1` 已发布）
> 依据：[`pakt-engine-API化改造参考方案-v1.md`](pakt-engine-API化改造参考方案-v1.md)、[`pakt-engine-开发指南-v1.md`](pakt-engine-开发指南-v1.md)、[`开发节奏与实施计划-v2.md`](开发节奏与实施计划-v2.md) §6、[`backlog.md`](backlog.md)
> 读者：Pakt 维护者、Opakt 接入者

## 1. 决策与范围

用户询问"计划里有没有 API 化改造、现在做是否合适、是否值得做"，并说明 Opakt（Pakt 的前端实现）后续要开源。研判结论（详见参考方案 §0/§2）：**值得做窄 Rust 库 API，现在适合做 S1 读侧第一刀**；不做 REST/JSON-RPC、CLI `--json`、C ABI/FFI，不把写侧/提取/签名/repair/rekey/进度取消一次性全搬。

用户随后确认：**Pakt 以后也要开源，API 必然对外开放，面向开发者的开发文档要同步写；现在按当前进展开始改造，注意后续可维护性，确保后期增量功能能方便加进去。** 据此 S1 的交付范围锁定为：

| 小步 | 内容 | 状态 |
|---|---|---|
| S1a/S1b | 新建 `crates/pakt-engine`，`git mv` 迁入内核；`pakt-cli` 薄壳化并保留旧路径；`pakt-conformance`/`pakt-fuzz` 改依赖 `pakt-engine` | 完成 |
| S1c | 独立消费端 `crates/pakt-engine-smoke`（只依赖 `pakt-engine`）、公共面集成测试 `tests/v0_public_api.rs`、CI "Engine consumer smoke" 步骤 | 完成 |
| S1d | Windows + WSL 双端门禁、Rust/Python 向量复验、同批性能 A/B（原始 JSON 落盘）、开发者文档/README/CHANGELOG/进度/backlog 同步、本地提交 | 门禁与 A/B 完成；**本地提交尚未做**（见 §8） |

**未做（按范围冻结）**：写侧公开 API、目录提取、`repair`/`rekey`/`sign` 公开接口、进度/取消、`pakt-core`/`pakt-host` 拆分、C ABI/FFI、CLI `--json`、性能优化、D-1 外部发布（crates.io / git tag）。7 组过渡缝见 §3。

**硬约束核对**：`docs/spec-pakt-1.md`、`vectors/v0..v9`、22 个错误码、`docs/*勘误*`、`docs/错误码负向覆盖表-v2.md`、`tools/verify_vectors*.py` 均未改；CLI 命令集/参数/默认 codec/stdout/退出码未改；无新增第三方依赖版本（`Cargo.lock` 仅内部包依赖关系变化，见 §5）。

## 2. 改动清单

**新增**

- `crates/pakt-engine/Cargo.toml`：workspace 版本/edition/license/rust-version 继承；feature `testutil`（空 feature，仅打开 `#[doc(hidden)] pub mod testutil`）；依赖 `pakt-spec`/`pakt-crypto`/`pakt-filters`（path）+ `getrandom =0.2.17`、`zeroize =1.9.2`、`structured-zstd =0.5.0`、`lzma-rust2 =0.27.0`（精确 pin 沿用原 CLI）；dev-dep `sha2 =0.10.9`。
- `crates/pakt-engine/src/lib.rs`：crate 文档（v0 承诺面、非承诺项、安全语义）、`#![forbid(unsafe_code)]`、模块声明与**根 re-export（v0 承诺面）**。
- `crates/pakt-engine/src/rand.rs`：引擎内部 `random_bytes`（`getrandom`，供 `fec_writer` 临时 spool 命名）。
- `crates/pakt-engine/tests/v0_public_api.rs`：3 项集成测试，**只用 crate 根导出**完成 inspect/verify/open/list/stream、`FileSource` 磁盘往返、篡改 payload → `ErrorCode::BrickAuth`（夹具构建用 `archive::build_m1_archive_with_options`，注释声明为实现细节）。
- `crates/pakt-engine-smoke/`（`publish = false`，`Cargo.toml` 只依赖 `pakt-engine`）：`src/main.rs`，命令 `ARCHIVE (--plaintext|--password PW) [--member PATH] [--out FILE] [--expect FILE]`，打印 `inspect: ok …` / `verify: ok …` / `open: ok …` / `extract: ok …` / `match: ok`，错误打印 `error: {err}` 并以 `ErrorCode::code()` 退出。
- `crates/pakt-cli/src/paths.rs`：`open_archive_source`（历史元数据检查 + 错误映射回 `CliError::io`/`CliError::arg`）。
- `docs/pakt-engine-开发指南-v1.md`：面向外部开发者与维护者的开发文档（v0 API 参考、安全四态、错误模型与 22 码表、`ReadOptions`/预算语义、CLI 对应、D-1 形态、已知债务、增量扩展 checklist、迁移纪律、测试门禁、S2–S4 预留）。
- `docs/pakt-engine-S1实施与证据记录-v1.md`（本文件）、`docs/bench-results/pakt-engine/s1-ab-{windows,wsl}-20261224.json`、`tools/bench_engine_s1_ab.py`（A/B 跑器）。

**迁移（`git mv` 保历史）**

- `crates/pakt-cli/src/{archive,codec,fec_writer,hexutil,layout,paktlz,pipeline,signature,source,stream,testutil}.rs` → `crates/pakt-engine/src/`（10 个内核文件约 14,148 行 + `testutil.rs` 590 行；全量扫描仅 `stream.rs` 两处 CLI 残留：`impl From<StreamError> for CliError`、`open_archive_source`，已移回 CLI）。
- `crates/pakt-cli/examples/xz_dict_probe.rs` → `crates/pakt-engine/examples/xz_dict_probe.rs`（直接依赖 `lzma-rust2`，无 `pakt_client` 依赖）。

**修改**

- `crates/pakt-engine/src/stream.rs`：移除 `CliError` 转换与 `open_archive_source`（保留 `Path` 导入）；`RepairArchive`、`unlock_for_repair`、`verify_archive_source_with_options_unlocked` 改 `#[doc(hidden)] pub`（过渡缝）；`lib.rs` re-export `InspectInfo` 等（`InspectInfo` 在 `archive.rs`）。
- `crates/pakt-engine/src/source.rs`：`is_source_io_error` 改 `#[doc(hidden)] pub`（过渡缝）。
- `crates/pakt-engine/src/archive.rs`：`DEFAULT_ARGON2`、`secret_material`、`unlock_slots` 及 `SecretMaterial` 与字段改 `#[doc(hidden)] pub`（过渡缝，`cli::rekey` 需字段访问）。
- `crates/pakt-engine/src/signature.rs`：`verify_signed_superblock`、`seal_superblock` 改 `#[doc(hidden)] pub`（过渡缝）。
- `crates/pakt-engine/src/fec_writer.rs`：`fsutil::random_bytes` → `crate::rand::random_bytes`（去掉最后一个宿主函数依赖）。
- `crates/pakt-cli/Cargo.toml`：仅依赖 `pakt-engine`/`pakt-spec`/`pakt-crypto`/`getrandom`/`zeroize`；dev-dep 启用 `pakt-engine` 的 `testutil` feature（`structured-zstd`/`lzma-rust2`/`pakt-filters` 随内核移出）。
- `crates/pakt-cli/src/lib.rs`：只保留 `cli/cmd/error/fsutil/paths/rekey/repair`；`pub use pakt_engine::{archive,codec,fec_writer,hexutil,layout,paktlz,pipeline,signature,source,stream};` 保旧路径；`#[cfg(test)] pub use pakt_engine::testutil;`。
- `crates/pakt-cli/src/error.rs`：加回 `impl From<StreamError> for CliError`（`CliError::pakt` 内继续靠 `is_source_io_error` 转 exit 2）。
- `crates/pakt-cli/src/cmd/{extract,inspect,list,rekey,sign,verify}.rs` 与 `examples/{archive_rss_probe,archive_threads_probe}.rs`：`open_archive_source` 导入改 `crate::paths`。
- 根 `Cargo.toml`：members 增加 `crates/pakt-engine`、`crates/pakt-engine-smoke`。
- `crates/pakt-conformance/Cargo.toml`、`src/vectors_{v2,v3,v6,v7,v8,v9}.rs`、`crates/pakt-fuzz/Cargo.toml` 与 6 个 `fuzz_*` 入口：增加 `pakt-engine` 依赖；共 63 处 `pakt_cli::{archive,stream,layout,source,codec,paktlz,pipeline,fec_writer,hexutil,signature,testutil}::` 改 `pakt_engine::`，保留 7 处 `pakt_cli::{repair,rekey,cli::run}`。
- `.github/workflows/ci.yml`：在 "CLI smoke" 与 "Deterministic FEC and rekey fuzz smoke" 之间新增 **"Engine consumer smoke (pakt-engine only, no pakt-cli)"**：构建 `pakt-engine-smoke`；`pakt pack` 造夹具；smoke 正向 `--member engine-input/hello.txt --out … --expect … | grep -q '^match: ok$'`；用 `od`+`dd` 翻转归档中点字节要求非零退出且 stderr 含 `E_BRICK_AUTH`；`cargo tree -p pakt-engine --edges normal --locked` 与 `-p pakt-engine-smoke` 均 grep 无 `pakt-cli`。本地 `actionlint` 与 Git Bash 实跑通过。
- `Cargo.lock`：新增 `pakt-engine`、`pakt-engine-smoke` 两个内部包条目，并调整 `pakt-cli`/`pakt-conformance`/`pakt-fuzz` 的依赖列表；**无第三方版本变化**。
- 文档：`README.md`（新增 Rust 库小节 + 文档链接）、`CHANGELOG.md`（未发布条目）、`docs/开发进度.md`（顶部追加）、`docs/backlog.md`（`pakt-engine` 行状态 + smoke 夹具缺口行 + 顶部刷新）、`docs/开发节奏与实施计划-v2.md` §6 状态注、`docs/pakt-engine-API化改造参考方案-v1.md` 顶部状态改为已采纳并完成 S1。

## 3. 过渡缝与未承诺面

以下 7 组符号为 S1 临时公开（`#[doc(hidden)] pub`），仅供留在 `pakt-cli` 的 `rekey`/`repair`/`cmd::sign` 使用，S3 收回为 `pub(crate)`；不在 v0 承诺内，开发指南 §10.2 已写明：

1. `archive::DEFAULT_ARGON2`
2. `archive::secret_material`
3. `archive::unlock_slots`（及返回类型 `SecretMaterial` 的 pub 字段）
4. `signature::seal_superblock`
5. `signature::verify_signed_superblock`
6. `stream::{verify_archive_source_with_options_unlocked, unlock_for_repair, RepairArchive}`
7. `source::is_source_io_error`

其余未进 v0 根导出的项：`archive` 的 legacy M0/M1 内存构建/验证器、`stream::M1StreamingArchive`（写侧 push 模型）、`stream::open_archive_path`、`stream::OwnedManifest`、`layout::VerifyPhase`、`stream::verify_archive_source_observed`（`#[doc(hidden)]`）、`testutil`（feature 开启后 `#[doc(hidden)]`）。

## 4. 设计要点（与参考方案的差异/落实）

- **v0 承诺面**（crate 根 re-export，18 个符号）：`Secret`、`InspectInfo`、`ReadOptions`、`DEFAULT_READ_THREADS`、`DESKTOP_READ_WINDOW_BUDGET_KIB`、`PaktError`、`ErrorCode`、`StreamError`、`BrickSource`、`FileSource`、`MemorySource`、`inspect_archive_source`、`verify_archive_source_with_options`、`verify_archive_source_full`、`ArchiveReader`、`ManifestFileMeta`、`VerifiedSummary`、`VerifiedSummaryEntry`（`ErrorCode`/`PaktError` 来自 `pakt-spec`；参考方案签名草图里的 `verify_archive_source_observed` 最终保持 `#[doc(hidden)]`、未进承诺面——`VerifyPhase` 只是粗阶段，留 S4）。
- **读侧先行 ≠ 按读写劈开 `stream.rs`**：写侧随 `stream.rs` 进 engine（依赖闭包需要），但不进承诺面；反映在文档「未承诺」清单。
- **`pakt-cli` 旧路径兼容**：`pub use pakt_engine::{...}` + 新增 `paths.rs` + `error.rs` 接回 `From<StreamError>`，使 conformance/fuzz/既有测试尽量不改语义；实测 conformance/fuzz 仅机械替换 `use` 路径。
- **`fec_writer` 宿主依赖**：不搬 `fsutil`（S2 才析出 `host`），engine 内加 8 行 `rand::random_bytes`（`getrandom`）。
- **遗留接口债务**（S1 不修，开发指南 §9 披露）：`FileSource::open`/源读 I/O 仍映射 `E_TRUNCATED`+固定 `context`；`verify_*` 返回 `PaktError` 而 `stream_file*` 返回 `StreamError`；`InspectInfo` 字段为 `usize`；`ArchiveReader::open` 不做整档校验；`verify_archive_source_with_options` 的 `expect_root` 需调用方从受信渠道取得。

## 5. 门禁证据

### 5.1 Windows（x64 MSVC，Rust 1.100.1，本地）

| 检查 | 结果 |
|---|---|
| `cargo fmt --all -- --check` | 通过 |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 通过 |
| `cargo build --release --workspace --locked --offline` | 通过 |
| `cargo test --workspace --locked --offline` | **332 passed, 0 failed**（基线 329 + 新增 `v0_public_api` 3；`pakt-engine` 单测 102 随迁不变） |
| Rust `pakt-vectors check vectors/v0..v9` | v0 13 / v1 1 / v2 3 / v3 3 / v4 2 / v5 3 / v6 2 / v7 7 / v8 6 / v9 7 组全部 `ALL … OK` |
| Python 独立校验（`.venv`，v0–v9） | 全部通过：v0 13、v1 1、v2 3（含负向 smoke）、v3 V3.00–V3.02、v4 2、v5 3、v6 2、v7 7、v8 6、v9 7 |
| `tools/verify_content_hash.py ci-smoke/hashed.pakt --input-root ci-smoke` | `OK 1 content hashes` |
| `actionlint .github/workflows/ci.yml` | exit 0 |
| `cargo tree -p pakt-engine --edges normal --locked` / `-p pakt-engine-smoke` | 均无 `pakt-cli` |
| 源约束扫描（`crates/pakt-engine/src/*.rs`） | 无 `CliError`、无 `println!`/`eprintln!`、无 `process::exit`；`std::env::temp_dir`/`process::id` 仅 `fec_writer.rs:94-95`（临时 spool 命名）与 `source.rs:177`（`#[cfg(test)]` 测试内） |
| 快速开始代码段编译 | 临时 example 以 `cargo check -p pakt-engine-smoke` 通过后删除（不留在仓库） |

**独立消费端 smoke 实跑**（`target/release/pakt` 造夹具，`target/release/pakt-engine-smoke` 消费）：

- 明文正向（`--member engine-input/hello.txt --out … --expect …`）：`inspect: ok file_len=9375 generation=1 total_bricks=2 used_mirror=false` → `verify: ok entries=2 …` → `open: ok entries=2 name_policy=1 used_mirror=false` → `extract: ok member=engine-input/hello.txt bytes=18` → `match: ok`，退出 0。
- 口令正向（`pakt pack -p "correct horse"`）：同流程全部 ok，退出 0；错误口令：`inspect: ok …` 后 `error: E_UNLOCK_FAILED (0x09): keyslot unlock failed`，退出码 9。
- 篡改负向：复制夹具并翻转中点字节（`size=9375 mid=4687 old=238 new=17`）→ `inspect: ok …` 后 `error: E_BRICK_AUTH (0x0d): brick AEAD authentication failed`，退出码 13。
- CI 的 "Engine consumer smoke" bash 片段在本地 Git Bash（`C:\Program Files\Git\bin\bash.exe`，`od`/`dd`/`wc` 来自其 `/usr/bin`）整体复跑 `CI engine smoke step: PASS`。

> 说明：smoke 负向目前只有中点字节篡改 → `E_BRICK_AUTH` 进了 CI；`E_HASH_MISMATCH` 负向未单独造 smoke 夹具（`stream::tests`/CLI 测试覆盖），已记入 `docs/backlog.md`。

### 5.2 WSL Ubuntu-26.04（x86_64 GNU，Rust 1.100.1，本地）

同步方式：将 Windows 工作树（未提交、含 staging rename）用 `rsync -a --delete --exclude target/ --exclude .venv/ --exclude ci-smoke/` 同步到 `~/pakt`（旧的 2026-12-23 副本移到 `~/pakt-old-backup-20261223` 保留）。

| 检查 | 结果 |
|---|---|
| `cargo fmt --all -- --check` | 通过 |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 通过（23.17s） |
| `cargo build --release --workspace --locked --offline` | 通过（1m36s） |
| `cargo test --workspace --locked --offline` | **337 passed, 0 failed**（基线 334 + 新增 3） |
| Rust `pakt-vectors check vectors/v0..v9` | 全部 `ALL … OK` |
| Python 独立校验（`~/.venv-verify/bin/python`，v0–v9） | 全部通过（v0 13、v1 1、v2 3、v3 3、v4 2、v5 3、v6 2、v7 7、v8 6、v9 7） |
| `cargo build --profile fuzz --workspace --locked --offline` | 通过（1m05s） |
| `git diff --check` | 通过 |
| `actionlint` | WSL 未安装（未跑）；Windows 侧已过 |

### 5.3 依赖与锁文件

`git diff Cargo.lock` 仅：新增 `pakt-engine`、`pakt-engine-smoke` 两个内部 package；`pakt-cli` 依赖列表由 `getrandom/lzma-rust2/pakt-crypto/pakt-filters/pakt-spec/sha2/structured-zstd/zeroize` 减为 `getrandom/pakt-crypto/pakt-engine/pakt-spec/zeroize`；conformance/fuzz 增加 `pakt-engine`。无第三方新增或版本变化。

## 6. 性能同批 A/B（S1d）

**口径**：同机同批、release 二进制、每个样本全新进程；计时为父进程 `perf_counter_ns` 包住 `subprocess.run`（含进程启动与 I/O，不是纯库或纯 codec 计时）；验证/打包/提取各 **5 轮交替**（单数轮交换先后顺序，每轮每版 1 个样本）；`--version` **5 区块 × 10 次交替**（每版 50 样本）；不驱逐文件缓存、不控制宿主负载；原始 JSON 与每样本保存在 `docs/bench-results/pakt-engine/s1-ab-windows-20261224.json`、`s1-ab-wsl-20261224.json`，跑器 `tools/bench_engine_s1_ab.py`。

**夹具**：

- 13.65 MB 固定语料 `target/tmp/m3-s4a-a5-20261223/corpus.bin`（13,652,786 B，SHA-256 `3fa471ab…b6b1`）；用基线 CLI `pack --plaintext`（默认 PaktLZ FAST）生成 `corpus-fast.pakt`（5,674,287 B）作 verify 夹具。
  - 注：默认 CLI `pack` 的归档元数据（salt/uuid）每次随机，因此不能要求跨运行 SHA-256 相等；改为校验 **归档字节数逐次相等 + 两个版本互相 verify 对方产物均 rc=0**，字节级格式不变性由 v0–v9 黄金向量覆盖。
- 10 GiB STORE 归档 `target/tmp/m3-s4a-a5-10gib-run2/m2-store-10gib.pakt`（10,743,121,055 B），提取成员 `bin/data-000.bin`（4,194,304 B），`--threads 2`（STORE、skip 整档校验按 `extract MEMBER` 现有局部校验语义）。
- 基线：Windows 为 `git worktree` 检出 `6a2d0de` 构建的 release `pakt.exe`（`C:\Users\ashes68\Desktop\pakt-s1-baseline\target\release\pakt.exe`，8,627,712 B，SHA-256 `28e0ff54…8e36`）；WSL 为 `~/pakt-baseline` worktree 构建的 release `pakt`；候选为当前工作树 release 二进制（Windows `target\release\pakt.exe`，8,626,688 B，SHA-256 `dbbcd41f…c9b5`）。
- 越线口径（沿用参考方案 §8.3）：吞吐 −5% / 耗时 +5% / 体积 +3%。

### 6.1 Windows x64 MSVC

| 场景 | 基线中位 | 候选中位 | Δ中位 | Δ% | 配对Δ中位 | 备注 |
|---|---:|---:|---:|---:|---:|---|
| `--version`（5×10，每版 50 样本） | 43.3677 ms | 43.1593 ms | −0.2084 ms | −0.48% | −0.2404 ms | 区块中位：基线 [43.674, 45.172, 43.384, 42.746, 42.719]，候选 [43.367, 44.932, 42.441, 43.316, 42.667]；stdout 相同 |
| `verify` t1（13.65 MB，5 轮） | 81.8840 ms | 81.8346 ms | −0.0494 ms | −0.06% | +0.1618 ms | 归一化 stdout 相同 |
| `verify` t2（13.65 MB，5 轮） | 72.8715 ms | 72.0428 ms | −0.8287 ms | −1.14% | −2.0155 ms | 归一化 stdout 相同 |
| `extract bin/data-000.bin` t2（10 GiB STORE，5 轮） | 73.3694 ms | 73.1568 ms | −0.2126 ms | −0.29% | +0.0961 ms | 10 次产物均 4,194,304 B，SHA-256 `e44395c1…67bb92` 相同；归一化 stdout 相同 |
| `pack`（13.65 MB，默认 PaktLZ FAST，5 轮） | 1,695.6887 ms | 1,703.4354 ms | +7.7467 ms | +0.46% | +3.5876 ms | 归档均 5,674,287 B；归一化 stdout 相同；双向 cross-verify rc=0 |

**Windows 结论**：5 个场景中位差异均在 ±1.2% 内（pack +0.46%，最大单轮样本波动见原始 JSON）；无场景达到越线阈值；未做 `#[inline]` 尝试或回退。

### 6.2 WSL Ubuntu-26.04 x86_64 GNU

### 6.2 WSL Ubuntu-26.04 x86_64 GNU

WSL 侧数据放在 ext4（`~/s1-ab/`：从 Windows 复制的 13.65 MB 语料与 10 GiB STORE 归档副本），避免 `/mnt/c` 9p 读放大混入提取对比；基线为 `~/pakt-baseline` worktree（`6a2d0de`）release 构建（10,256,864 B，SHA-256 `73f44806…9a2d`），候选为 `~/pakt` release 构建（10,278,320 B，SHA-256 `05ce5912…b970`）。verify 夹具在 WSL 内由基线 CLI 生成（5,674,287 B，SHA-256 `07859395…e229d`）。

| 场景 | 基线中位 | 候选中位 | Δ中位 | Δ% | 配对Δ中位 | 备注 |
|---|---:|---:|---:|---:|---:|---|
| `--version`（5×10，每版 50 样本） | 0.7315 ms | 0.7389 ms | +0.0074 ms | +1.02% | +0.0117 ms | 区块中位：基线 [0.741, 0.727, 0.771, 0.728, 0.711]，候选 [0.755, 0.714, 0.785, 0.737, 0.722]；stdout 相同 |
| `verify` t1（13.65 MB，5 轮） | 39.5826 ms | 39.7534 ms | +0.1708 ms | +0.43% | −0.1520 ms | 归一化 stdout 相同 |
| `verify` t2（13.65 MB，5 轮） | 31.7564 ms | 31.6465 ms | −0.1099 ms | −0.35% | −0.2184 ms | 归一化 stdout 相同 |
| `extract bin/data-000.bin` t2（10 GiB STORE，5 轮） | 31.3882 ms | 30.9579 ms | −0.4303 ms | −1.37% | −0.8801 ms | 10 次产物均 4,194,304 B，SHA-256 `e44395c1…67bb92` 相同；归一化 stdout 相同 |
| `pack`（13.65 MB，默认 PaktLZ FAST，5 轮） | 1,773.8727 ms | 1,759.5122 ms | −14.3605 ms | −0.81% | −19.9023 ms | 归档均 5,674,287 B；归一化 stdout 相同；双向 cross-verify rc=0 |

**WSL 结论**：5 个场景中位差异均在 ±1.4% 内（最大 `--version` +0.0074 ms，绝对量亚毫秒级；pack −0.81%）；无场景达到越线阈值；未做 `#[inline]` 尝试或回退。两端结论一致：跨 crate 拆分在本批 A/B 中未见稳定越线（单轮样本波动见原始 JSON，不把本结果外推为库级吞吐或"无回归"的普遍保证）。

## 7. 未完成 / 未验证（如实披露）

- **未本地提交、未推送**，因此**无远端 CI run ID**；`.github/workflows/ci.yml` 的新 step 只经 Windows `actionlint` 与本地 Git Bash 模拟通过，未在 GitHub Actions 实跑（Windows/Ubuntu 两个 runner 的 `od`/`dd` 行为按 Git for Windows/MSYS coreutils 预期可用，仍以首次 CI 为准）。
- WSL 无 `actionlint`，WSL 侧未跑 YAML lint（Windows 已跑）。
- 未重跑 `cargo-deny`/`cargo audit`（无第三方依赖版本变化；如流程要求，提交后补跑）。
- 未重跑百万轮确定性 fuzz 或 coverage-guided fuzz（仅 WSL `--profile fuzz --workspace` 构建通过）；S1 未改解析/校验逻辑，但按"测试绿灯不等于门禁关闭"不把未跑项写成通过。
- `pakt-engine-smoke` CI 只覆盖明文正向与中点篡改 `E_BRICK_AUTH`；口令路径（正确/错误口令）仅在 Windows 本地手动验证；`E_HASH_MISMATCH` 负向未造 smoke 夹具（已记 backlog）。
- A/B 为 CLI 墙钟口径（含启动与 I/O、未控负载/未清缓存），不能外推为库级吞吐；Windows 基线/候选二进制大小差 1,024 B 与代码布局差异属观察事实，未进一步归因。
- D-1（crates.io / 仓库公开 + git tag / 仅原型 path）仍未拍板；当前只支持本地 path 依赖，`pakt-engine` 未发布 crates.io。
- 7 组过渡缝仍在；`FileSource` I/O 错误仍映射 `E_TRUNCATED` 等已知债务未修（S2/S3）。

## 8. 回滚与提交建议

- **回滚**：S1 是单 crate 拆分，无格式/数据变化；`git checkout 6a2d0de -- .` + 清理新增目录即可回到单 crate（或对提交做 `git revert`）。`pakt-cli` 的 `pub use` 与 re-export 使下游无需改动。
- **本地提交**（用户已明确推送前需确认；已按下列两笔拆本地提交，**均未推送**）：
  1. `c8882ee` `refactor(engine): extract pakt-engine read-side library from pakt-cli (S1)`（代码、测试、CI、`Cargo.lock`、`tools/bench_engine_s1_ab.py`、bench-results JSON）；
  2. `docs: add pakt-engine developer guide and S1 evidence record`（开发指南、参考方案状态、S1 记录、README、CHANGELOG、开发进度、backlog、实施计划状态注）。
- 提交并获确认推送后，在 `docs/开发进度.md` 与 `CHANGELOG.md` 回填 CI run ID 与结论；Windows/Ubuntu CI 首次运行后如 `od`/`dd` 行为有差异，仅调整 CI step，不改库代码。

## 9. 下一步（S2–S4，未开工）

- **S2（等 Opakt P1 真调用 pack/extract）**：`PackOptions`（库默认 STORE）、push/路径打包入口、`ExtractReport`、`pakt-engine::host`（从 `fsutil` 析出原子写/临时文件/权限 mtime）与统一引擎 `Io` 错误（解决 `E_TRUNCATED` 债务）；保留 CLI 字节/输出/退出码回归。
- **S3**：签名写入、`RepairOutcome`、`RekeyOptions`/`RekeySummary` 公开化，收回 §3 过渡缝。
- **S4（等 Opakt `operation_id`/事件模型冻结）**：`ProgressObserver`/`CancelToken` 以新方法加入，不破坏 v0。
- **D-1（Opakt 对外前必做）**：拍板 crates.io 发布（推荐：按 `pakt-spec`→`pakt-crypto`→`pakt-filters`→`pakt-engine` 顺序，补元数据、`version + path` 双写、`cargo package --list` / `publish --dry-run`）或仓库公开 + git tag；在此之前 Opakt 只能本地 path 原型并记录所依赖 commit。