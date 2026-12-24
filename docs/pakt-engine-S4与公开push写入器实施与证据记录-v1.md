# `pakt-engine` S4 进度/取消与公开 push 流写入器实施与证据记录 v1

> 日期：2026-12-24
> 范围：S4 进度回调 + 协作式取消；公开 push 式流写入器
> 基线：`fbac484`（API 化补遗文档提交，本地 HEAD）
> 适用：workspace `0.0.0-preview.1`，Rust `1.100.1`，MSRV `1.92`
> 状态：本地实现、双端门禁与 A/B 完成；代码提交 `4261447`（本地，未推送）

## 1. 结论与范围

在既有公开签名不变的前提下，补齐两项此前明确留作后续的能力：

1. **公开 push 式流写入器**：`PackEntry` + `PushArchiveWriter<W: Write>`，调用方声明清单后从任意 `Read` 或分块喂数据，不需要输入路径。
2. **S4 进度/协作式取消**：新增 `ProgressPhase`/`ProgressEvent`/`ProgressObserver`/`CancelToken`/`OperationControl` 与 `EngineError::Cancelled`，并为 verify、stream_file、extract、pack、sign、rekey、repair 提供 `*_with_control` 入口。

非目标/边界：

- 不做异步运行时、墙钟超时、强制中断砖解码或系统调用、断点续跑、CLI 进度条/取消接线；
- 不新增或修改 22 个冻结 `ErrorCode`；`EngineError::Cancelled` 是操作层错误变体，`code() == None`，CLI 映射退出码 2；
- `PushArchiveWriter` 不内建 `ProgressObserver`/`CancelToken`：调用方驱动写入，取消即停止 push 并丢弃 writer；sink 临时文件/发布由调用方负责；`dict_auto` 因两遍训练被明确拒绝为 `E_ARG`；
- 不改 `docs/spec-pakt-1.md`、`vectors/v0..v9`、勘误、错误码负向覆盖表、`tools/verify_vectors*.py`；不改 `Cargo.toml`/`Cargo.lock`；不做 FFI/CLI `--json`；D-1 发布形态仍未拍板。

## 2. 新增公共 API（crate 根导出）

### 2.1 控制与取消（`control.rs`）

| 符号 | 形态 | 语义 |
|---|---|---|
| `ProgressPhase` | `Verify` / `StreamFile` / `Extract` / `Pack` / `Sign` / `Repair` / `Rekey` | 事件阶段 |
| `ProgressEvent` | `phase`、`completed_bricks`、`total_bricks`、`processed_bytes`、`total_bytes` | 同步快照；verify/stream/pack 按砖计数，extract 只报字节（`0`/`None`），repair 按 stripe 计数，sign/rekey 不报砖计数 |
| `ProgressObserver` | `fn on_progress(&self, ProgressEvent)`；`Fn(ProgressEvent) + Send + Sync` blanket impl | 协调线程同步调用；应轻量、不阻塞；panic 传回调用方 |
| `CancelToken` | `new()`/`cancel()`/`is_cancelled()`；`Clone` 共享标志 | 粘性取消；只在粗边界检查 |
| `OperationControl<'a>` | `progress`、`cancel` 均可选；`Copy`、`Default` | 传给各 `*_with_control` 入口 |
| `EngineError::Cancelled` | 新变体；`is_cancelled()` | 取消哨兵映射；不占用冻结错误码 |

### 2.2 受控入口（新增函数，不改既有签名）

- `verify_archive_source_with_control(source, file_len, secret, expect_root, ReadOptions, OperationControl)`：每消费一砖发 `Verify`；并行路径只在协调线程消费闭包检查取消，停止派发并等待 worker join。
- `ArchiveReader::stream_file_with_control(entry_index, out, ReadOptions, OperationControl)`：每个 brick run 前检查取消，写完发 `StreamFile`；取消不回滚 `out` 已写字节。
- `extract_archive_with_control(archive, dest, secret, members, &ExtractOptions, OperationControl)`：verify 阶段透传控制；每个条目前检查；取消丢弃当前临时文件，已 rename 成员保留并随 `ExtractFailure.report` 返回；每完成一个条目发 `Extract` 事件。
- `pack_paths_with_control(out, inputs, secret, &PackOptions, OperationControl)`：收集/字典训练/每 1 MiB 读取块检查取消并发 `Pack`；取消由原子写流程清理临时文件、不创建目标。
- `sign_archive_with_control(...)`：verify 透传控制；64 KiB 复制分块发 `Sign`；写完签名/超块后、提交前再做最终取消检查；取消不留下目标。
- `rekey_archive_with_control(...)` / `write_rekey_archive_with_control(...)`：受控 verify、64 KiB 复制发 `Rekey`、提交前最终检查；路径版取消清理临时文件，通用版可能留下部分输出。
- `repair_no_key_with_control(...)` / `repair_keyed_with_control(...)`：临时副本复制、条带前后与 64 KiB 恢复/重算循环检查并发 `Repair`；keyed 最终 verify 受控且提交前检查；取消由 `TempGuard` 清理临时副本，原档不变。
- 既有 `pack_paths`/`extract_archive`/`sign_archive`/`rekey_archive`/`write_rekey_archive`/`repair_no_key`/`repair_keyed` 改为调用对应受控版本并传 `OperationControl::default()`，公开签名与行为不变。

### 2.3 公开 push 写入器（`push.rs`）

| 符号 | 形态 | 语义 |
|---|---|---|
| `PackEntry` | 字段 `path`/`kind`/`size`/`mode`/`mtime_ns`；构造 `file(path, size, mtime_ns)`、`directory(path, mtime_ns)`、`with_mode(mode)` | 清单预先声明；必须按 `path` 字节严格排序；目录 `size == 0` |
| `PushArchiveWriter<W: Write>` | `new(writer, &[PackEntry], secret, &PackOptions)`、`begin_file(idx)`、`push_chunk(&[u8])`、`end_file()`、`push_file<R: Read>(idx, &mut reader)`、`input_bytes()`、`emitted_brick_count()`、`finish() -> Result<(W, PackSummary), EngineError>` | 复用 `M1StreamingArchive::new_with_plan` 与 `PackOptions` 的 codec/compete/content_hash/filters/FEC/name_policy/signing_key；拒绝空 entries、`Secret::Identity`、`dict_auto`（`E_ARG`） |

实现补充：`M1StreamingArchive` 增加 `emitted_brick_count()`；push 写入的归档与路径入口共享同一流式写入与封帧逻辑。

## 3. 兼容性与错误映射

- 既有公开函数签名不变；v0 读 API 返回类型不变。
- `EngineError` 由 `Pakt | Io | Arg` 扩为 `Pakt | Io | Arg | Cancelled`；`Display` 为 `cancelled: operation cancelled`，`code() == None`，`is_cancelled()` 为真。
- CLI `CliError` 将 `Cancelled` 映射为参数类错误（退出码 2，无 `E_*` 文案前缀）；smoke 退出码 2。
- 同步更新穷尽匹配：`pakt-cli/src/error.rs`、`pakt-engine-smoke`、`pakt-conformance/src/vectors_v9.rs`、`pakt-fuzz/src/bin/fuzz_rekey_history.rs`。
- 既有 CLI 默认值、stdout、退出码与归档字节不变；无后缀入口用默认空控制，行为与改动前一致。

## 4. 测试、消费端与 CI

- 新增 `crates/pakt-engine/src/control.rs` 单测 2 项（取消哨兵映射/错误属性）。
- 新增 `crates/pakt-engine/tests/s4_public_api.rs` 6 项，只用 `pakt_engine` 根导出：
  1. push writer 多 entry/目录 + `push_file` → verify + `ArchiveReader` 读回、`dict_auto` 拒绝、短读 `end_file` 失败；
  2. verify 双线程有序进度且事件单调、首事件取消返回 `Cancelled`；
  3. `stream_file_with_control` 取消得到部分输出，`extract_archive_with_control` 取消保留已提交 `a.bin`、丢弃 `b.bin`/临时文件、report 只含已提交；
  4. `pack_paths_with_control` 取消无目标/无 `.pakt-tmp-*`，正常 pack 进度字节正确；
  5. sign/rekey 取消目标不存在且输入不变，sign 正常成功；
  6. FEC(k=4,r=1) 归档上 `repair_no_key_with_control`/`repair_keyed_with_control` 首事件取消后原档字节不变且目录无临时副本。
- `pakt-engine-smoke` 新增 `--s4-ops INPUT_DIR WORK_DIR (--plaintext | --password PW)`：`PushArchiveWriter` 写入 → 受控 verify 观察 `Verify` 进度 → 预取消 token 验证返回 `Cancelled`，打印 `push: ok …` / `progress: ok …` / `cancel: ok`；CI "Engine consumer smoke" step 增加运行与 3 条 grep 断言。
- 未改规范、向量、22 错误码、第三方依赖版本；`Cargo.toml`/`Cargo.lock` 无变化。

## 5. 双端门禁

| 项 | Windows 10 x64 / MSVC | WSL2 Ubuntu-26.04 |
|---|---|---|
| `cargo fmt --all -- --check` | 通过 | 通过 |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 通过 | 通过 |
| `cargo test --workspace --locked --offline` | **365 passed, 0 failed** | **371 passed, 0 failed** |
| `cargo build --release --workspace --locked --offline` | 通过 | 通过 |
| Rust `pakt-vectors check vectors/v0..v9` | 全部通过 | 全部通过 |
| 独立 Python `tools/verify_vectors*.py` v0–v9 | 全部通过 | 全部通过 |
| release smoke `--s4-ops`（push/progress/cancel） | 通过 | 通过 |
| release smoke `--s3-ops` 回归 | 通过 | 通过 |
| `cargo tree`（engine/smoke/fuzz 无 `pakt-cli`） | 通过 | 未另跑（结构未变） |
| `actionlint .github/workflows/ci.yml` | 通过 | 未安装 |
| engine 源约束扫描（无 `CliError`/打印/环境变量/exit，`#![forbid(unsafe_code)]`） | 通过 | — |
| `git diff --check` | 通过（仅提示 `ci.yml` CRLF→LF） | — |

测试分布（Windows）：CLI 56、conformance 29、crypto 40、engine 157（含 control 2、s4_public_api 6）、filters 7、spec 76。WSL 较 Windows 多 6 项 `cfg(unix)` 条件用例。

## 6. 性能同批 A/B

使用 `tools/bench_engine_s1_ab.py --phase s4`（本次仅给工具增加 `s4` phase 值；基线 `fbac484` release CLI，候选为当前工作区 release CLI），同一主机同批 5 次交替，保留原始 JSON：

- Windows：`docs/bench-results/pakt-engine/s4-ab-windows-20261224.json`
- WSL：`docs/bench-results/pakt-engine/s4-ab-wsl-20261224.json`

| 场景（中位） | Windows 基线→候选 | 变化 | WSL 基线→候选 | 变化 |
|---|---|---|---|---|
| `--version` | 43.589→43.302 ms | −0.66% | 0.728→0.730 ms | +0.18% |
| verify t1 | 84.328→82.829 ms | −1.78% | 39.538→39.340 ms | −0.50% |
| verify t2 | 72.833→73.728 ms | +1.23% | 31.008→30.982 ms | −0.08% |
| extract 10 GiB 单成员 t2 | 80.852→75.370 ms | −6.78% | 70.012→69.790 ms | −0.32% |
| pack 13.65 MB corpus | 1624.337→1619.093 ms | −0.32% | 1752.298→1744.390 ms | −0.45% |

两端无场景达到越线阈值（耗时 +5% / 吞吐 −5% / 体积 +3%）。归档均 5,674,287 B、跨版本 cross-verify rc=0；提取成员 SHA-256 双版本全同（`e44395c1…67bb92`）。Windows `--version` 仍有少量 ~4 s 系统调度离群样本（两版均有，中位不受影响）；该 A/B 是 CLI 进程墙钟口径，不单独分离库内可选控制检查的纯开销。

## 7. 文档同步与边界

- 开发指南升至 v1.4（新增 §6.10、更新阶段收敛表、已知债务/限制、smoke 与测试基线）；参考方案状态与 §5.5/§6 S4 改写；同步 README、CHANGELOG、`docs/开发进度.md`、`docs/backlog.md`、`docs/开发节奏与实施计划-v2.md` §6。
- 未推送、无远端 CI；代码提交 `4261447`；未重跑 `cargo-deny`/`cargo audit`（无第三方依赖变化）与百万轮 fuzz；D-1 仍待拍板（当前仅本地 `path` 原型）。
- 当前设计未与用户逐项确认的决策：`PushArchiveWriter` 不内建控制对象；`dict_auto` 对 push writer 明确 `E_ARG`；`EngineError::Cancelled` 为操作层新增变体而非冻结错误码。