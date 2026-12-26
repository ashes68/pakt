# Pakt 多帧峰值短校准记录 v1（2026-12-26）

> 历史记录：本 v1 仅覆盖最初 8 组单 fixture 单次短测；其列出的未覆盖维度已由 `docs/Pack-多帧峰值校准记录-v2.md` 补测，并据此把 PaktLZ 单任务预留从 22,228 KiB 重校准为 29,396 KiB、新增 PaktLZ-HC 107,220 KiB。以下保留当时口径与数据，不改写历史。

- 状态：本地实验分支 `experiment/xz-tuning` 的短校准证据；未推送/未发版。
- 目的：用真实的**多帧/多任务**打包负载核对 `ExecutionPlan`/`ExecutionReport` 的调度记账与进程工作集峰值，补足 P0 仅单帧、同质静态预留未跨多帧校准的空缺。
- 复现工具：`crates/pakt-cli/examples/pack_peak_probe.rs` + `tools/run_pack_peak_calibration.py`；原始 JSON 见 `docs/pack-peak-calibration-2026-12-26.json`。
- 方法：Windows 本机 x86_64，Rust `1.100.1`，release 构建；每次配置在新进程执行一次；fixture 为 8 个 4 MiB 的结构化可压文本文件（共 32 MiB，确定性生成）；`content_hash` 默认开启、明文、空过滤；`threads=1` / `threads=4`，默认 256 MiB 写窗口预算。
- 口径：
  - `planned/peak_accounted` 来自 `ExecutionRecorder`/`ExecutionReport`：按冻结预留公式的调度记账峰值（`peak_in_flight_slots × task_reserve_kib`），不是进程 RSS。
  - `WS Δ` 是 `PeakWorkingSetSize`（Windows）相对调用前基线的增量，含线程栈/运行时/分配器驻留页。
  - `heap requested Δ` 是示例进程 `GlobalAlloc` 请求字节峰值相对基线的增量，包含已 `Vec::with_capacity` 但未触碰页的最坏情况容量；**不是**驻留内存，也不能直接与工作集口径的预留常数比较。

| 用例 | 路线 | 请求/计划槽 | 单任务预留 KiB | 计划峰值 KiB | 记账峰值 KiB | 峰值在途槽 | WS Δ KiB | WS/计划 | heap requested Δ KiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| store-t1 | sequential | 1/1 | 43,600 | 43,600 | 43,600 | 1 | 34,832 | 79.9% | 33,803 |
| store-t4 | store_seal_parallel | 4/4 | 43,600 | 174,400 | 174,400 | 4 | 51,412 | 29.5% | 50,204 |
| paktlz-t1 | sequential | 1/1 | 22,228 | 22,228 | 22,228 | 1 | 7,212 | 32.4% | 42,762 |
| paktlz-t4 | frame_parallel | 4/4 | 22,228 | 88,912 | 88,912 | 4 | 8,656 | 9.7% | 43,794 |
| zstd-t1 | sequential | 1/1 | 23,252 | 23,252 | 23,252 | 1 | 7,640 | 32.9% | 6,563 |
| zstd-t4 | frame_parallel | 4/4 | 23,252 | 93,008 | 93,008 | 4 | 9,740 | 10.5% | 7,593 |
| xz-fast-t1 | sequential | 1/1 | 80,090 | 80,090 | 80,090 | 1 | 28,300 | 35.3% | 67,171 |
| xz-fast-t4 | frame_parallel | 4/3 | 80,090 | 240,270 | 240,270 | 3 | 79,136 | 32.9% | 203,550 |

## 结论与边界

1. **调度记账一致**：所有多用例都达到计划槽数（`xz-fast-t4` 受 `min(4, 262144 / 80090) = 3` 槽夹取，峰值在途 3 槽；其余 4 线程用例达到 4 槽），`within_planned_peak` 全为 true；`ExecutionReport` 的路线、槽位、单任务预留与 `ExecutionPlan`/`schedule` 口径一致。
2. **现有冻结预留对本次多帧短校准是保守的**：8 组配置的进程工作集增量峰值均低于调度计划峰值（最高为 store-t1 的 79.9%，多线程最高为 xz-fast-t4 的 32.9%）；没有依据调整冻结预留常数。多线程下部分任务的工作集并未同时驻留满，仍以静态预留上限作为安全护栏。
3. **三类“内存”指标不能混用**：PaktLZ 的 heap requested Δ（42,762 / 43,794 KiB）高于 WS Δ（7,212 / 8,656 KiB），说明编码器会预留最坏情况输出容量但未全部触碰为驻留页；因此 `ExecutionReport` 只报告调度记账峰值，不冒充 RSS/堆占用。需要进程级结论时必须使用 `pack_peak_probe` 的 WS 指标。
4. **未覆盖，不能据此关全部 P0 矩阵**：本记录是单 fixture、单次、短校准；`XZ Max/Balanced`、`--compete`、非空过滤、`PaktLZ-HC`、真实媒体/随机不可压混合语料、冷缓存/HDD/网络盘、Linux/WSL 与多轮中位尚未在本轮覆盖。`ExecutionReport` 当前覆盖 pack/push-pack 与 verify；extract 多阶段聚合未在本轮接入记录器。

原始数据见 `docs/pack-peak-calibration-2026-12-26.json`；可用 `python tools/run_pack_peak_calibration.py --json <path>` 复跑（需本地 release 构建）。