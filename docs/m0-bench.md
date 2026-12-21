# 契包 Pakt — M0 基准记录（8 MiB 明文归档）

日期：2026-12-22（UTC+8）
原始数据：`docs/m0-bench-raw.json`（含每轮明细与中位摘要）
脚本：`tools/bench_m0.py`

## 1. 口径

- 被测二进制：`target\release\pakt.exe`（release profile），`pakt 0.0.0-m0 (PAKT-1)`，SHA-256 `063ce9620678686d1c9771b04078482882a0babee0b2dde0b1a4681fd5ed2dfc`。
- 平台：Windows 10（10.0.19045）AMD64，Python 3.15.3，普通系统临时目录，**warm cache**（非持久化冷读、非 tmpfs 隔离）。
- 输入：8,388,608 B 伪随机数据（`random.Random(0x50414B54)` 生成），SHA-256 `0395499606e1a19ef26ce738564e06ef280934ec4aeddd6918e251c288e0ef03`；对应明文 STORE 归档 8,397,983 B。
- 方法：每个类别先执行 1 次不计入的预热，再连续测量 5 次；以 **5 次中位数**为主指标，同时保留 min/max。耗时来自 Python `perf_counter` 包裹整条 CLI 进程；峰值 RSS 用 Windows `GetProcessMemoryInfo` 的 `PeakWorkingSetSize` 读取。
- 门禁（M0 v0.4 §7 / 工程质量标准）：**8 MiB 明文 STORE 解码峰值 RSS ≤ 24,576 KiB（24 MiB）**。吞吐与耗时作为记录项，不在 M0 设硬门槛。

## 2. 实测结果（5 次中位数）

| 场景 | 耗时中位数 | min–max | 峰值 RSS 中位数 | 最大值 | 吞吐中位数 | 门禁 |
|------|-----------:|---------|----------------:|-------:|-----------:|------|
| 8 MiB 明文 pack（`pakt pack --plaintext`） | 47.944 ms | 47.177–51.746 ms | 38,960 KiB | 38,972 KiB | 166.861 MiB/s | 非门禁 |
| 8 MiB 明文 verify（`pakt verify --plaintext`） | 35.040 ms | 34.130–35.614 ms | **22,616 KiB** | 22,628 KiB | 228.311 MiB/s | **PASS**（≤ 24,576 KiB，余量 1,960 KiB ≈ 8.0%） |
| 8 MiB 明文 extract（`pakt extract --plaintext`） | 43.692 ms | 42.769–44.509 ms | 22,732 KiB | 22,752 KiB | 183.100 MiB/s | 参考项，同样 ≤ 24,576 KiB（余量 1,844 KiB） |
| "hello" 口令归档 pack（Argon2id 64 MiB 档） | 104.983 ms | 103.964–105.284 ms | 71,624 KiB | 71,636 KiB | — | 非门禁（含 KDF 预算） |
| "hello" 口令归档 verify | 101.580 ms | 100.644–107.282 ms | 71,588 KiB | 71,616 KiB | — | 非门禁（含 KDF 预算） |

## 3. 解读与边界

- 解码路径（verify/extract）峰值 RSS 约 **22.1 MiB**，低于超块声明的 `max_decoder_mem_kib = 24,576 KiB`，M0 内存门禁通过；verify 与 extract 差距主要来自输出文件缓冲/临时文件操作。
- 打包路径峰值 RSS 约 **38.0 MiB**（含输入缓冲、输出缓冲与进程常驻），M0 未把 pack 内存列为门禁；M1 流水线化/流式写盘时再设目标。
- Argon2 口令场景峰值约 **69.9 MiB**，与 64 MiB 内存档 + 进程/缓冲开销一致；按规格，`max_decoder_mem_kib` 不含解锁 KDF 内存，KDF 内存由本地预算（`E_LOCAL_BUDGET`）单独限制，不能与 24 MiB 解码门禁混算。
- 本结果是当前 Windows 开发机 warm cache、Python 外部计时的 M0 基线，不代表跨平台/持久化冷读性能；M1 起再建立固定语料的 `pakt-bench` 与跨平台对比口径。
- 复现命令（PowerShell，仓库根）：

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;" + $env:PATH
cargo build --release --locked -p pakt-cli
py tools\bench_m0.py --pakt target\release\pakt.exe --runs 5 --out docs\m0-bench-raw.json
```
