# pakt-engine S2 实施与证据记录 v1

> 状态：**S2（写侧 `pack_paths`、目录提取 `extract_archive`、`host` 与统一 `EngineError`）本地完成**；未推送、远端 CI 未运行
> 日期：2026-12-24
> 基线：`main@7bd8a21`（S1 完成后，workspace `0.0.0-preview.1`）
> 依据：[`pakt-engine-API化改造参考方案-v1.md`](pakt-engine-API化改造参考方案-v1.md)、[`pakt-engine-开发指南-v1.md`](pakt-engine-开发指南-v1.md)、[`开发节奏与实施计划-v2.md`](开发节奏与实施计划-v2.md) §6、[`backlog.md`](backlog.md)
> 读者：Pakt 维护者、Opakt 接入者

## 1. 决策与范围

用户要求按计划继续推进 Pakt API 化改造。S1 已完成读侧 `pakt-engine` 库化；本轮按参考方案 S2 小步推进，范围锁定为：

| 小步 | 内容 | 状态 |
|---|---|---|
| S2a | 统一 `EngineError`（`Pakt`/`Io`/`Arg`）+ `pakt-engine::host`（时间/权限映射、CSPRNG、临时文件、原子写） | 完成 |
| S2b | 写侧公共 API `pack_paths` / `PackOptions` / `PackSummary`；CLI `pack` 薄壳化 | 完成 |
| S2c | 提取公共 API `extract_archive` / `ExtractOptions` / `ExtractReport` / `ExtractWarning` / `ExtractFailure`；CLI `extract` 薄壳化 | 完成 |
| S2d | 根导出、公共 API 集成测试 `s2_public_api.rs`、`pakt-engine-smoke --roundtrip` 与 CI step 扩展 | 完成 |
| S2e | 开发者指南、README、CHANGELOG、进度、backlog、实施计划、参考方案与本文档同步 | 完成 |
| S2f | Windows + WSL 双端门禁、向量复验、同批 A/B 原始 JSON 落盘、本地提交 | 门禁与 A/B 完成；已本地提交（`72e0c8a` + 文档提交），未推送 |

**未做（按范围冻结）**：签名写入、`repair`/`rekey` 公开 API 与收回 7 组 `#[doc(hidden)]` 过渡缝（S3）；进度/取消（S4）；`pakt-core`/`pakt-host` 拆分；C ABI/FFI；CLI `--json`；性能优化；D-1 外部发布形态（仍为本地 `path` 原型）。

**硬约束核对**：`docs/spec-pakt-1.md`、`vectors/v0..v9`、22 个冻结 `ErrorCode` 及其表、`docs/*勘误*`、`docs/错误码负向覆盖表-v2.md`、`tools/verify_vectors*.py` 均未改；无第三方依赖新增或版本变化（`Cargo.lock` 无变化）；CLI 命令集/参数/默认 codec/stdout/退出码/归档字节不变（提取元数据告警在 CLI 中继续按历史文案与历史路径输出，见 §4）。

## 2. 改动清单

**新增（`pakt-engine`）**

- `crates/pakt-engine/src/error.rs`：`EngineError::{Pakt(PaktError), Io { context, source }, Arg(String)}`；`arg`/`io`/`code`/`is_io` 辅助；`From<PaktError>`、`From<std::io::Error>`、`From<StreamError>`、`from_source_pakt`/`from_stream` 统一映射；`Display` 与 `std::error::Error::source`。不修改 22 个冻结错误码；`Io`/`Arg` 不新增码。
- `crates/pakt-engine/src/host.rs`：`system_time_to_ns`/`now_ns`/`ns_to_system_time`、`archive_unix_mode`/`archive_mode_readonly`/`apply_archive_mode`、`random_bytes::<N>()`、`TempGuard`、`AtomicFile`（`create`/`file_mut`/`path`/`commit`）、`write_new_atomic`/`write_new_atomic_with_mtime`/`write_new_atomic_stream`。临时文件名 `.pakt-tmp-{pid}-{hex16}`；目标存在拒绝；`commit` 尽力回填 mtime（失败作为告警返回）→ `sync_all` → 原子 `rename`。
- `crates/pakt-engine/src/pack.rs`：`PackOptions`（`codec` 默认 `Store`、`compete`、`content_hash` 默认 true、`filters`、`dict_auto`、`isolate`、`fec`、`name_policy` 默认 portable、`signing_key`；`Default` + 脱敏 `Debug`）、`PackSummary`、`pack_paths(out_path, inputs, secret, options)`；从 CLI 迁入输入遍历/排序/NFC、`dict auto` 训练与回退、FEC/签名配置、`M1StreamingArchive` 流式写入与原子输出；CLI 的默认 PaktLZ FAST 由 CLI 显式覆盖，库默认保持 STORE。
- `crates/pakt-engine/src/extract.rs`：`ExtractOptions`（默认顺序读 `ReadOptions::sequential()`）、`ExtractedKind`、`ExtractedEntry`、`ExtractWarningKind`、`ExtractWarning`（`path` 为归档相对路径）、`ExtractReport`、`ExtractFailure { error, report }`、`extract_archive(archive_path, dest_dir, secret, members, options)`。全量提取先整档 verify 再触碰输出；支持成员选择；复用安全路径 join、Windows loose 大小写/NFC/祖先碰撞检查、不覆盖、同目录临时文件 + 原子 rename、文件/目录 mtime/mode 逐项告警；目录元数据深度逆序回填。
- `crates/pakt-engine/tests/s2_public_api.rs`：6 项集成测试，**只用根导出**：默认 Store 与 PaktLz 对比往返、目标存在拒绝且无临时残留、`dict auto` 64 文件触发与 isolate 回退、4×4 MiB + PaktLz + 4+2 FEC + 口令 + 签名 + `ReadOptions::with_threads(2)` 提取、成员选择/缺失/目录/重复错误不创建输出目录、覆盖拒绝 + 截断归档全量提取失败不创建输出目录 + 选成员提取。
- `crates/pakt-engine/src/{host,error,extract,pack}.rs` 内置单测（host 4、error 2、extract 3、pack 3）。

**修改**

- `crates/pakt-engine/src/lib.rs`：新增 `pub mod error/extract/host/pack`；根导出新增 `EngineError`、`Codec`（`M1Codec` 别名）、`FecParams`、`FEC_DEFAULT_K`/`FEC_DEFAULT_R`、`pack_paths`、`PackOptions`、`PackSummary`、`SigningKeyPair`、`FilterSpec`、`NAME_POLICY_LOOSE`/`NAME_POLICY_PORTABLE`、`extract_archive`、`ExtractedEntry`、`ExtractedKind`、`ExtractFailure`、`ExtractOptions`、`ExtractReport`、`ExtractWarning`、`ExtractWarningKind`；crate 文档同步 S2 公开面与语义。
- `crates/pakt-cli/src/cmd/pack.rs`：只保留参数解析、`PackOptions` 构造（CLI 默认 codec 策略）、调用 `pack_paths`、`dict auto` fallback 与结果打印；`parse_fec_arg`/`parse_filter_arg` 保留。
- `crates/pakt-cli/src/cmd/extract.rs`：只保留参数解析、调用 `extract_archive`、报告打印与 `CliError` 退出码映射；新增 `format_warning` 将库侧归档路径/告警种类映射回 CLI 历史文案与历史目标路径，并加 1 项单测锁定。
- `crates/pakt-cli/src/fsutil.rs`：时间/权限/CSPRNG/原子写辅助改为 `host` 兼容外壳，保留尚未迁出的 `rekey` 无覆盖发布辅助及 2 项单测；移除已在 `host` 覆盖的 mode 单测。
- `crates/pakt-cli/src/error.rs`：新增 `impl From<pakt_engine::EngineError> for CliError`（`Pakt` 透传、`Io` → `CliError::io`、`Arg` → `CliError::arg`）。
- `crates/pakt-engine-smoke/src/main.rs`、`Cargo.toml`：新增 `--roundtrip INPUT_DIR OUT_ARCHIVE OUT_DIR (--plaintext|--password PW) [--expect-member PATH --expect FILE]` 模式，输出 `pack: ok …`/`verify: ok …`/`extract: ok …`/`match: ok`；原读侧模式保留。
- `.github/workflows/ci.yml`：在 "Engine consumer smoke" step 增加 `--roundtrip` 运行与 4 条断言（`pack: ok `、`verify: ok `、`extract: ok `、`match: ok$`），保留中点篡改 → `E_BRICK_AUTH` 与 `cargo tree` 断言。
- `tools/bench_engine_s1_ab.py`：新增 `--phase {s1,s2}`（默认 `s1`，schema 为 `pakt-engine-{phase}-ab-v1`），S1/S2 复用同一跑器与同一口径；S2 原始 JSON 落 `docs/bench-results/pakt-engine/s2-ab-{windows,wsl}-20261224.json`。
- 文档：`docs/pakt-engine-开发指南-v1.md`（S2 状态/API/语义/错误/扩展/门禁）、`README.md`、`CHANGELOG.md`、`docs/开发进度.md`、`docs/backlog.md`、`docs/开发节奏与实施计划-v2.md` §6、`docs/pakt-engine-API化改造参考方案-v1.md` 状态与本文档。

**未改动**：`Cargo.toml` workspace 成员与依赖、`Cargo.lock`、`crates/pakt-spec`/`pakt-crypto`/`pakt-filters`、冻结规范/向量/错误码、既有 7 组 `#[doc(hidden)]` 过渡缝。

## 3. 错误与宿主边界设计

- **`EngineError` 不扩错误码**：归档内容/密码学/结构错误仍走 `PaktError`（22 个冻结 `ErrorCode` 不变）；宿主 I/O 走 `Io { context, source }`；调用参数/前置条件错误走 `Arg(String)`。`EngineError::code()` 对 `Pakt`/`Arg` 返回 `Some(ErrorCode)`，对 `Io` 返回 `None`；`is_io()` 供上层识别可重试/宿主类错误。
- **host 不读环境、不打印**：`pakt-engine::host` 不读取环境变量、不向 stdout/stderr 输出，也不调用 `process::exit`；时间/权限映射、临时文件命名与原子发布全部返回类型化结果或告警。
- **CLI 映射保持兼容**：`pakt-cli::error` 把 `EngineError::Pakt` 透传给既有 `CliError`（保留原退出码），`Io` 映射到 CLI I/O 错误（exit 2），`Arg` 映射 `E_ARG`（exit 2）；`pack`/`extract` 的 stdout 文本、归档字节与成功/失败退出码不变；提取告警由 CLI 兼容层还原历史文案。

## 4. 写侧与提取语义（落实细节）

- **`pack_paths`**：库默认 `Codec::Store`；`!compete && PaktLz|Zstd` 时帧上限设 `M2_FAST_MAX_FRAME_RAW`（4 MiB）；输入遍历/排序/NFC、`dict auto` 训练及 fallback 原因（`PackSummary::dict_auto_fallback`）、可选 FEC 条带、签名、内容哈希、原子输出均与 CLI 旧实现一致；`PackSummary` 暴露归档长度、条目数、砖数、manifest 砖/数量、逻辑输入字节、Merkle 根、字典字节、fallback 与签名状态；`Debug` 对签名密钥脱敏（仅指纹）。
- **`extract_archive`**：全量提取坚持先整档 `verify` 再创建/触碰目标目录；选定成员提取沿用局部校验语义；安全路径 join 与 Windows loose 大小写/NFC/祖先碰撞检查沿用旧规则；目标已存在默认拒绝；单文件写入使用同目录临时文件、`sync_all` 后原子 `rename`，失败自动清理；文件 mtime/mode 与目录 mtime/mode 恢复失败只记 `ExtractWarning`（`path` 为归档路径、`kind` 区分四种来源、`detail` 为底层 I/O 错误文本），不中断其余条目；中途失败返回 `ExtractFailure` 并保留已完成的 `ExtractReport`。
- **CLI 告警兼容**：库侧 `ExtractWarning` 使用归档相对路径便于消费者定位；`pakt-cli` 的 `format_warning` 还原历史输出（`file mtime` 不带路径；`file mode` 用归档路径；目录 mtime/mode 用目标文件系统路径），并用单测锁定。

## 5. 门禁证据

### 5.1 Windows（x64 MSVC，Rust 1.100.1，本地）

| 检查 | 结果 |
|---|---|
| `cargo fmt --all -- --check` | 通过 |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 通过 |
| `cargo build --release --workspace --locked --offline` | 通过 |
| `cargo test --workspace --locked --offline` | **349 passed, 0 failed**，命令退出码 0（CLI 22+26+2+4+2+6+6+6=74；conformance 29；crypto 40；engine 114+6+3=123；filters 7；spec 72+4=76） |
| Rust `pakt-vectors check vectors/v0..v9` | v0 13 / v1 1 / v2 3 / v3 3 / v4 2 / v5 3 / v6 2 / v7 7 / v8 6 / v9 7 组全部 `ALL … OK` |
| Python 独立校验（`.venv`，v0–v9） | 10 个脚本全部通过 |
| `actionlint .github/workflows/ci.yml` | exit 0 |
| `cargo tree -p pakt-engine --edges normal --locked` / `-p pakt-engine-smoke` | 均无 `pakt-cli` |
| 源约束扫描（`crates/pakt-engine/src/*.rs`） | 无 `CliError`、无 `println!`/`eprintln!`、无 `std::env::var`、无 `process::exit`；`temp_dir`/`process::id` 仅 `fec_writer.rs` spool 命名、`host.rs` 临时文件名/测试与 `source.rs` 测试内 |
| `git diff --check` | 通过 |

**release smoke 实跑**（`target/release/pakt-engine-smoke.exe`）：

- `--roundtrip` 明文正向：`pack: ok entries=2 archive_len=9375` → `verify: ok entries=2 signed=false` → `extract: ok entries=2 warnings=0` → `match: ok`，退出 0。
- 中点字节篡改：`inspect: ok …` 后 `error: E_BRICK_AUTH (0x0d): brick AEAD authentication failed`，退出 13。
- 单成员提取 `--member in/hello.txt --out … --expect …`：`match: ok`。

### 5.2 WSL Ubuntu-26.04（x86_64 GNU，Rust 1.100.1，本地）

同步方式：`rsync -a --delete --exclude target/ --exclude .venv/ --exclude ci-smoke/ /mnt/c/Users/ashes68/Desktop/pakt/ ~/pakt/`；基线为 `~/pakt-s2-baseline`（`7bd8a21` clone）release 构建。

| 检查 | 结果 |
|---|---|
| `cargo fmt --all -- --check` | 通过 |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 通过 |
| `cargo build --release --workspace --locked --offline` | 通过 |
| `cargo test --workspace --locked --offline` | **354 passed, 0 failed**，命令退出码 0（CLI 23+28+2+4+2+6+7+7=79；conformance 29；crypto 40；engine 114+6+3=123；filters 7；spec 72+4=76） |
| Rust `pakt-vectors check vectors/v0..v9` | 全部 `ALL … OK` |
| Python 独立校验（`~/.venv-verify/bin/python`，v0–v9） | 10 个脚本全部通过 |
| release smoke `--roundtrip` / 单成员 / 篡改 | 正向 `pack/verify/extract/match: ok`；篡改 `E_BRICK_AUTH` 非零退出 |
| `actionlint` | WSL 未安装（未跑）；Windows 侧已过 |
| `git diff --check` | 通过 |

> 两端测试数差 5 项，均为既有 `cfg(unix)` 用例；Windows 命令退出码 0 由 `$LASTEXITCODE` 直接确认，WSL 命令退出码 0 由脚本打印 `cargo_test_exit=0` 确认。

## 6. 性能同批 A/B（S2f）

**口径**：同机同批、release 二进制、每个样本全新进程；父进程 `perf_counter_ns` 包住 `subprocess.run`（含进程启动与 I/O，不是纯库或 codec 计时）；verify/pack/extract 各 5 轮交替（单数轮交换先后顺序，每轮每版 1 样本）；`--version` 5 区块 × 10 次交替（每版 50 样本）；不驱逐文件缓存、不控制宿主负载；原始 JSON 与每样本保存在 `docs/bench-results/pakt-engine/s2-ab-windows-20261224.json`、`s2-ab-wsl-20261224.json`，跑器 `tools/bench_engine_s1_ab.py --phase s2`。

**夹具与基线**：

- 13.65 MB 固定语料 `target/tmp/m3-s4a-a5-20261223/corpus.bin`（13,652,786 B）；基线 CLI 打包生成默认 PaktLZ FAST 夹具 `corpus-fast.pakt`（5,674,287 B）。
- 10 GiB STORE 归档 `target/tmp/m3-s4a-a5-10gib-run2/m2-store-10gib.pakt`（10,743,121,055 B），提取成员 `bin/data-000.bin`（4,194,304 B），`--threads 2`。
- 基线：Windows `C:\Users\ashes68\Desktop\pakt-s2-baseline`（`7bd8a21`）release `pakt.exe`（8,626,688 B，SHA-256 `bc9396dd…`）；WSL `~/pakt-s2-baseline`（`7bd8a21`）release `pakt`（10,278,320 B，SHA-256 `05ce5912…`）。
- 候选：Windows `target\release\pakt.exe`（8,707,072 B，SHA-256 `39805641…`）；WSL `~/pakt/target/release/pakt`（10,361,736 B，SHA-256 `429be55d…`）。
- 越线口径（沿用参考方案 §8.3）：吞吐 −5% / 耗时 +5% / 体积 +3%。

### 6.1 Windows x64 MSVC

| 场景 | 基线中位 | 候选中位 | Δ中位 | Δ% | 配对Δ中位 | 备注 |
|---|---:|---:|---:|---:|---:|---|
| `--version`（5×10，每版 50 样本） | 43.1877 ms | 43.2134 ms | +0.0257 ms | +0.06% | −0.2202 ms | 存在个别约 4 s 的系统调度离群样本（两版均有，中位不受影响）；stdout 相同 |
| `verify` t1（13.65 MB，5 轮） | 83.0605 ms | 82.7054 ms | −0.3551 ms | −0.43% | +0.3404 ms | 归一化 stdout 相同 |
| `verify` t2（13.65 MB，5 轮） | 72.3700 ms | 72.6941 ms | +0.3241 ms | +0.45% | +0.2803 ms | 归一化 stdout 相同 |
| `extract bin/data-000.bin` t2（10 GiB STORE，5 轮） | 73.2779 ms | 73.7424 ms | +0.4645 ms | +0.63% | +0.4780 ms | 10 次产物均 4,194,304 B，SHA-256 `e44395c1…67bb92` 相同；归一化 stdout 相同 |
| `pack`（13.65 MB，默认 PaktLZ FAST，5 轮） | 1,672.6749 ms | 1,663.2038 ms | −9.4711 ms | −0.57% | −16.0863 ms | 归档均 5,674,287 B；归一化 stdout 相同；双向 cross-verify rc=0 |

**Windows 结论**：5 个场景中位差异均在 ±0.7% 内（pack −0.57%），无场景达到越线阈值；未做 `#[inline]` 尝试或回退。

### 6.2 WSL Ubuntu-26.04 x86_64 GNU

WSL 侧夹具位于 ext4 `~/s2-ab/`，避免 `/mnt/c` 9p 读放大混入对比。

| 场景 | 基线中位 | 候选中位 | Δ中位 | Δ% | 配对Δ中位 | 备注 |
|---|---:|---:|---:|---:|---:|---|
| `--version`（5×10，每版 50 样本） | 0.7245 ms | 0.7149 ms | −0.0097 ms | −1.33% | −0.0077 ms | 亚毫秒级；stdout 相同 |
| `verify` t1（13.65 MB，5 轮） | 38.5630 ms | 38.6817 ms | +0.1187 ms | +0.31% | −0.1806 ms | 归一化 stdout 相同 |
| `verify` t2（13.65 MB，5 轮） | 30.6051 ms | 30.3624 ms | −0.2427 ms | −0.79% | −0.2030 ms | 归一化 stdout 相同 |
| `extract bin/data-000.bin` t2（10 GiB STORE，5 轮） | 31.8173 ms | 31.8585 ms | +0.0412 ms | +0.13% | +0.0321 ms | 10 次产物均 4,194,304 B，SHA-256 `e44395c1…67bb92` 相同；归一化 stdout 相同 |
| `pack`（13.65 MB，默认 PaktLZ FAST，5 轮） | 1,722.1125 ms | 1,737.5085 ms | +15.3960 ms | +0.89% | +15.3960 ms | 归档均 5,674,287 B；归一化 stdout 相同；双向 cross-verify rc=0 |

**WSL 结论**：5 个场景中位差异均在 ±1.4% 内（最大 `--version` −1.33%，绝对量 0.0097 ms；pack +0.89%），无场景达到越线阈值；未做 `#[inline]` 尝试或回退。两端结论一致：S2 写侧/提取/host 搬迁在本批 A/B 中未见稳定越线；单轮样本波动见原始 JSON，不把结果外推为库级吞吐或“无回归”的普遍保证。

## 7. 未完成 / 未验证（如实披露）

- 未推送、无远端 CI run；新增 roundtrip 断言与既有 CI step 只经 Windows `actionlint` 与本地双端实跑，未在 GitHub Actions 运行。
- WSL 无 `actionlint`；未重跑 `cargo-deny` / `cargo audit`（无第三方依赖变化）与百万轮 fuzz（本轮未改解析/校验核心；不把未跑项写成通过）。
- `pakt-engine-smoke` 的 roundtrip 正向在双端 release 实跑；`E_BRICK_AUTH` 篡改负向已实跑；口令路径与 `E_HASH_MISMATCH` 负向未新增 smoke 夹具（仍由 `s2_public_api.rs` / CLI 测试覆盖；口令 roundtrip 在 `s2_public_api.rs` 中由 4×4 MiB + FEC + 签名组合覆盖）。
- A/B 为 CLI 墙钟口径（含启动与 I/O、未控负载/未清缓存），不能外推为库级吞吐；Windows `--version` 有极少数约 4 s 调度离群样本，原始样本已保留。
- 7 组 `#[doc(hidden)]` 过渡缝仍在，待 S3 收回；`FileSource` I/O 仍保留 S1 的 `E_TRUNCATED` 历史映射（S2 新增 `EngineError` 未改既有读侧 `PaktError` 返回签名，避免破坏 v0 承诺）。
- D-1（crates.io / 公开仓库 + git tag / path）仍未拍板；当前仅支持本地 path 原型。
- 提取告警 API 的 `path` 是归档相对路径；CLI 兼容层还原历史路径/文案，但调用方若直接消费 `ExtractWarning` 需按归档路径解释。

## 8. 回滚与提交

- **回滚**：S2 无格式/冻结字节变化；可按提交 `git revert`，或回到 `7bd8a21`。`pakt-cli` 的旧 `fsutil` 外壳与 `From<EngineError>` 在回滚时一并移除即可恢复 S1 状态。
- **本地提交**（推送前须用户确认；未推送）：已按 S1 纪律拆为两笔——代码、测试、CI、跑器与基准原始 JSON：`72e0c8a` `refactor(engine): add S2 pack/extract/host APIs and engine errors`；文档提交（指南、参考方案、本记录、README、CHANGELOG、进度、backlog、计划，含本行）。

## 9. 下一步（S3/S4，未开工）

- **S3**：`sign` 写入、`RepairOutcome`、`RekeyOptions`/`RekeySummary` 公开化；收回 S1 记录 §3 的 7 组 `#[doc(hidden)]` 过渡缝；保持 `EngineError` 与 22 码映射稳定。
- **S4（等 Opakt `operation_id`/事件模型冻结）**：`ProgressObserver`/`CancelToken` 以新方法加入，不破坏 v0。
- **D-1（Opakt 对外前必做）**：拍板 crates.io 发布（按 `pakt-spec`→`pakt-crypto`→`pakt-filters`→`pakt-engine` 顺序）或仓库公开 + git tag；当前原型继续本地 path 并记录依赖 commit。