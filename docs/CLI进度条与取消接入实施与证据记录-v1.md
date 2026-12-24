# Pakt CLI 进度条与 Ctrl+C 取消接入：实施与证据记录 v1

> 日期：2026-12-24
> 基线：`main@0ac41e9`（S4 进度/协作式取消与公开 push 流写入器文档收口提交）
> 范围：`pakt` CLI 层接入 engine 已交付的 `*_with_control` 与 `CancelToken`（进度条、Ctrl+C/Ctrl+Break 协作取消、退出码与文档）
> 代码提交：`1654c60 feat(cli): add progress bar and cooperative interrupt cancel`（文档与证据单独一笔提交）
> 状态：**本地 Windows 与 WSL2 Ubuntu-26.04 门禁全部通过；未推送、远端 CI 未运行**

## 1. 背景与范围冻结

S4（代码提交 `4261447`、文档提交 `0ac41e9`）已在 `pakt-engine` 交付 `ProgressPhase`/`ProgressEvent`/`ProgressObserver`/`CancelToken`/`OperationControl`、`EngineError::Cancelled`、7 组受控 `*_with_control` 与 `PushArchiveWriter`，但当时 CLI 只是调了非受控兼容入口，`Cancelled` 在 `pakt-cli` 被映射为参数类错误退出码 2，`--s4-ops` smoke 也不调 CLI。本轮按用户“把 CLI 接入进度条/取消功能并更新文档”的要求补齐这一层。

冻结口径：

1. 只改 `pakt-cli`（及测试与文档），**`pakt-engine` 源码零改动**；不改 `docs/spec-pakt-1.md`、`vectors/v0..v9`、22 个冻结 `ErrorCode`、勘误与 Python 向量校验器。
2. **不新增第三方依赖，不改 `Cargo.toml`/`Cargo.lock`**。曾两次尝试拉取 `ctrlc`（含 `cargo info --registry crates-io ctrlc`），镜像源 `rsproxy.cn` 均返回 HTTP 504，故放弃该依赖。
3. 保持 `pakt-engine` 与 `pakt-cli` **库 crate**（`lib.rs`）`#![forbid(unsafe_code)]` 不变。C 运行时 `signal`/`_exit` 的 FFI 声明只放在**独立二进制目标**（`main.rs` crate 根）引用的 `src/signal_handler.rs`，不进入库，也不影响 `pakt_cli::cli::run` 库调用方的信号处置。
4. 不做归档操作的 `--json` 或 FFI/C ABI；不做异步运行时与墙钟超时。

## 2. 关键设计决策

| 决策点 | 本轮口径 | 理由 / 代价 |
|---|---|---|
| 进度接入范围 | `pack`、`extract`、`verify`、`list`、`sign`、`rekey`、`repair` 共 7 个命令 | 全部对应已有 `*_with_control` 入口；`inspect`/`keygen`/`sign-keygen`/`bench` 不接（前三个是快速操作，bench 是开发诊断命令），传 `--progress`/`--no-progress` 报未知选项 `E_ARG`（2） |
| 显示开关与默认 | `--progress`（`Always`）/ `--no-progress`（`Never`）互斥；重复或同时给两者报 `E_ARG` 2。默认 `Auto`：仅 `stderr().is_terminal()` 为真时启用 | 脚本和 CI 管道下 stderr 默认完全干净；交互终端自动有进度条 |
| 输出通道 | **只写 stderr**；stdout 格式逐字节不变 | 保护管道消费方（`extract`/`verify`/`list`/pack 输出文本、既有 `tests/cli.rs` 断言） |
| 渲染与节流 | 纯 ASCII 24 格 `[####----]` + 标签 + 百分比 + 计数；TTY 用 `\r` 原地覆盖并补空格，间隔 ≥100 ms；非 TTY `--progress` 换行快照、间隔 ≥500 ms 且首事件必打；成功 `finish(true)` 补打最终状态并换行，失败/取消只收尾换行 | 不依赖 ANSI 颜色/光标控制码，兼容 Windows cmd/PowerShell/Terminal 与日志采集；不伪造取消后的 100% |
| 计量口径 | `Verify` 用 `completed_bricks/total_bricks` 显示 `a / M bricks`；`Repair` 优先用 stripe 计数显示 `stripes a / b`，否则字节比；其余字节比 | engine 的 `Verify` 事件 `processed_bytes` 是逻辑字节、`total_bytes` 是压缩后归档大小，直接相除可能 >100%；`list` 内部先做全档 verify，因此标签为 `verify` |
| 进程内入口 | 新增 `cli::run_with_cancel(args, &CancelToken)` 与 7 个 `cmd::*::run_with_cancel`；保留 `cli::run` / `cmd::*::run` 原签名，内部创建新 token 委托 | 不破坏 `pakt-conformance`（`vectors_v9` 调 `pakt_cli::cli::run`）与现有测试；`signal_handler::install` 只在 `main.rs` 调用，库调用不会劫持宿主进程信号处理器 |
| 信号行为 | Unix `SIGINT`（2）；Windows `SIGINT`（2）+ `SIGBREAK`（21，Ctrl+Break）。首次信号：handler 重 arm 后只 `AtomicUsize::fetch_add` + `OnceLock::get` + `CancelToken` 原子 store；第二次信号：`_exit(130)` | 首次走引擎粗边界协作取消，让 `TempGuard`/`Drop` 清理临时文件；第二次作为卡死/长系统调用时的逃生通道 |
| 取消退出码 | `pakt` CLI：`EngineError::Cancelled` → `CliError::cancelled()`，stderr 输出 `pakt: cancelled`，退出 **130**（128+SIGINT 惯例），无 `E_*` 前缀。`pakt-engine-smoke` 未接信号处理，仍为 **2** | 取消不是参数错误，也不占冻结错误码；本轮显式覆盖 S4 阶段暂定的“CLI 退出码 2”口径并在文档同步标注 |

## 3. 取消时的状态与边界（持久写语义）

沿用 S4 engine 语义并在真实 CLI 子进程测试中复核：

- **pack / sign / rekey / repair**：在输出同目录（repair 为原档同目录临时副本）工作；首次信号取消返回 130 后不发布目标（`pack`/`sign`/`rekey` 目标文件不存在），不留 `.pakt-tmp-*`；`repair` 为原地修复语义，取消时原档字节不变。
- **extract**：不做整目录回滚——已原子 rename 落盘的成员保留，后续未提取成员不再写盘；CLI 返回 130。
- **`--no-progress` 不影响取消**：进度开关只管渲染，Ctrl+C/Ctrl+Break 始终生效。
- **第二次信号 `_exit(130)` 不执行 Rust Drop**：不会把未完成的临时文件发布为目标，但可能在目录中遗留 `.pakt-tmp-*` 孤儿临时文件，需要用户手动删除。文档已如实披露。
- **未做的墙钟/硬中断**：正在执行的单砖解码或单次系统调用不会被中途打断，取消要等下一个砖/stripe/条目/64 KiB 边界。

## 4. 文件改动清单

- 新增 `crates/pakt-cli/src/progress.rs`：`ProgressMode`、`set_progress_mode`（拒绝重复/冲突）、`ProgressReporter`（实现 `ProgressObserver`，`Mutex` 状态锁毒化恢复，`control(cancel)` 构造 `OperationControl`），格式化函数与 5 个单测。全文件无生产 `unwrap`/`expect`/`panic!`。
- 新增 `crates/pakt-cli/src/signal_handler.rs`（仅 `main.rs` `mod signal_handler;` 引用）：C `signal`/`_exit` 声明与 `unsafe` 调用、`InterruptTracker`（首次 `Cancel`、后续 `ForceExit`）、`install`/`reset` 与 2 个单测。
- 新增 `crates/pakt-cli/tests/progress_cancel.rs`：5 个真实子进程/公共库入口集成测试。
- 修改 `crates/pakt-cli/src/{main.rs,lib.rs,cli.rs,error.rs}` 与 `crates/pakt-cli/src/cmd/{pack,extract,verify,list,sign,rekey,repair}.rs`。
- 未改：`.github/workflows/ci.yml`（既有 `cargo test --workspace --locked` 步骤会自动执行新增测试）、所有 `Cargo.toml`/`Cargo.lock`、`pakt-engine` 源码、`pakt-engine-smoke` 退出码逻辑。

## 5. 测试与门禁证据（实测值）

### 5.1 测试基线

- **Windows**（PowerShell，`1.100.1-x86_64-pc-windows-msvc`）：workspace **378 passed, 0 failed**（S4 365 + 13 净增：`progress.rs` 5、`error.rs` 1、`signal_handler.rs` 2、`progress_cancel.rs` 5；pakt-cli 各 target 为 lib 10、bin 2、`cli.rs` 26、`codec_interop` 2、`fec_pack` 4、`fec_verify` 2、`progress_cancel` 5、`rekey` 6、`repair` 6、`signature` 6，其余 crate 与基线一致）。
- **WSL2 Ubuntu-26.04**（`~/pakt`）：workspace **384 passed, 0 failed**（较 Windows 多 7 项：既有 6 项 `cfg(unix)` 差异 + Unix 的 `sigint_during_pack_cooperatively_cancels_and_cleans_temp_files`；对应地 Windows 的 `ctrl_c_during_pack_cooperatively_cancels_when_console_group_available` 在 Unix 不编译）。
- 两端 `cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` 全过。

### 5.2 新测试覆盖与踩坑记录

1. `pre_cancelled_token_maps_to_130_and_cleans_uncommitted_outputs`：进程内预取消 `CancelToken` 分别调 pack/extract/sign/rekey/repair 的 `run_with_cancel`，验证返回 130、`cancelled` 文案、无目标半成品、原档不变、无 `.pakt-tmp-*`。
2. `progress_is_tty_auto_for_pipes_and_progress_flag_draws_on_stderr_only`：子进程管道下默认 stderr 为空、`--progress` 输出 stderr 进度行且 stdout 与默认一致；`--no-progress` 无进度输出；冲突/重复参数 exit 2；7 个命令 `--help` 含 `--progress`；`inspect`/`keygen`/`sign-keygen`/`bench` 拒绝 `--progress`。
   - **修正**：初版断言两次独立 pack 原始归档字节相等失败——归档 header/salt/uuid 本就随机，改为断言归档长度相等 + 两份归档 `verify` 通过。
3. `sign_and_rekey_progress_preserve_stdout_and_output_bytes`：`sign`/`rekey` 在 `--progress` 与默认下 stdout 一致、进度只走 stderr；rekey 对已签名归档显式传 `--drop-signature`（既有的显式签名处置规则，初版漏传被引擎正确拒绝）。
4. **信号真实子进程测试**：
   - Unix（WSL 实跑）：64 MiB 伪随机输入 + `xz` + `--progress`，从 stderr 读到 `pack [` 首行后向子进程发 `kill -INT <pid>`，断言子进程在时限内退出、exit code = **130**、stderr 含 `cancelled`、不发布输出归档、无 `.pakt-tmp-*` 残留。
   - Windows（实跑通过）：最初用 `CREATE_NEW_PROCESS_GROUP` + `GenerateConsoleCtrlEvent(CTRL_C_EVENT, pid)`，子进程 60 s 未响应取消。原因：**MS Windows 官方语义规定 `CREATE_NEW_PROCESS_GROUP` 创建的进程组默认禁用 `CTRL_C_EVENT`**。改为同时注册 MSVC `SIGBREAK`（21）并在测试中发送 `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT = 1, pid)`（不发送 Ctrl+C 到共享控制台以免误杀测试进程本身），子进程收到后在约 4 s 内协作取消退出 130、无输出半成品和临时文件残留，验证通过。
   - Windows 用户普通交互终端里的 Ctrl+C 走 `SIGINT` 注册项（`signal(SIGINT, ...)` 安装/恢复原 handler roundtrip 单测已覆盖），与已端到端验证的 `SIGBREAK` 共用同一个 `on_sigint` handler 和 `CancelToken`；但**未单独做 Windows 非新进程组 `CTRL_C_EVENT` 端到端投递测试**（避免向测试宿主共享控制台广播 Ctrl+C）。
   - 第二次信号的 `_exit(130)` 分支通过 `InterruptTracker` 单测覆盖，未做真实双信号杀进程测试。

### 5.3 其余门禁

- 双端 `cargo build --release --workspace --locked --offline` 通过。
- 双端 `pakt-conformance --bin pakt-vectors check vectors/v0..v9`（Rust release）与独立 Python `verify_vectors*.py` v0–v9 全部通过（Windows 用 `.venv\Scripts\python.exe`，WSL 用 `~/.venv-verify/bin/python`）。
- 双端 release `pakt-engine-smoke` 基础读侧、`--key-ops`、`--s3-ops`、`--s4-ops` 全部通过（含 `cancel: ok`；smoke 对 `Cancelled` 仍退出 2，未改）。
- 手动 CLI 实测：pack/verify/extract/rekey/sign 进度行样式正常；`repair`（原地修复，无 `-o` 参数；`--missing` 模式不能与 `--plaintext` 叠加）在 FEC 归档上跑 `--progress` 返回 0，输出 stripe 进度；`pakt --help` 与 7 个子命令 `--help` 均含 `--progress` 与取消说明。
- WSL Python `pty` 伪终端测试：不给 `--progress`、stderr 接 PTY，`pack --codec xz` 默认绘制进度条（含 `\r` 与 `[####`），子进程退出码 0。
- Windows `actionlint` 通过（WSL 未安装）；`cargo tree` 确认 `pakt-engine`/`pakt-engine-smoke` 不依赖 `pakt-cli`；`git diff --check` 通过；生产库代码源扫描无 `unwrap/expect/panic!`（仅 `#[cfg(test)]` 单测内出现）。

## 6. 性能 A/B（CLI 非 TTY 默认路径）

- 基线：`0ac41e9`；当前：本轮未提交工作区。测量对象 `pakt` CLI 非交互默认 stderr（管道，进度关闭），语料约 42 MiB（64 组 512 KiB 随机字节 + 重复文本块）。
- **防假阳性核验**：首轮将基线 worktree 构建到共享 `CARGO_TARGET_DIR` 后，发现 Cargo 对主工作区判定 fresh、未把 `target/release/pakt.exe` 拷回，`cur` 二进制实为基线（`--help` 无 `--progress` 断言当场拦截）。随后改为两端**各自独立 `target` 目录**，并以脚本断言基线 `pack --help` 不含 `--progress`、当前含 `--progress`，再以 `base → cur → cur → base` 交错跑每组 10 次有效测量（另 1 次预热丢弃）取中位。

| 平台 | pack 中位（ms）基线 → 当前 | verify（ms）基线 → 当前 | extract（ms）基线 → 当前 | 差幅（pack / verify / extract） |
|---|---|---|---|---|
| Windows | 4461.97 → 4478.76 | 195.89 → 194.50 | 400.14 → 394.41 | +0.38% / −0.71% / −1.43% |
| WSL Ubuntu-26.04 | 4224.83 → 4201.49 | 160.29 → 159.27 | 334.28 → 327.56 | −0.55% / −0.64% / −2.01% |

结论：默认非交互路径无性能回退（差幅在共享机器噪声内）；`pakt-engine` 热路径本轮未改。pack 约 4.2–4.5 s 主要是 Argon2/固定参数开销（测试脚本未显式降低 KDF 档位）加压缩写入。

## 7. 已知边界与后续项

1. **未推送、无远端 CI 结果**：本地提交完成后推送仍需用户确认，CI 由用户自行观察。
2. 第二次 Ctrl+C/Ctrl+Break 强退会遗留孤儿临时文件（见 §3）；若未来要根治可在启动时或退出清理钩子中处理，但清理钩子本身也依赖不执行 `_exit`，故当前只在文档披露。
3. Windows `CTRL_C_EVENT` 未单独做子进程端到端投递测试（仅 `SIGINT` 注册 roundtrip + 同 handler 的 `SIGBREAK` 端到端）。
4. `pakt-engine-smoke` 未接进度条/信号，取消退出码仍是 2；`PushArchiveWriter` 仍按设计不内建进度/取消（调用方停止 push 即取消）。
5. D-1 外部发布形态仍未拍板（当前仅本地 `path` 原型）；本轮未重跑 `cargo deny`/`cargo audit` 与百万轮 fuzz（`Cargo.toml`/`Cargo.lock` 与依赖解析未变）。
