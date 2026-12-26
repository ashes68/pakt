# Pakt 多帧峰值校准记录 v2（2026-12-26）

- 状态：本地实验分支 `experiment/xz-tuning` 的扩展校准证据；未推送/未发版。
- 承接：`docs/Pack-多帧峰值校准记录-v1.md` 的 8 组单 fixture 单次短校准；v1 保留为历史记录，本文覆盖其列出的未覆盖维度，并记录由此发现的两项预留重校准。
- 复现工具：`crates/pakt-cli/examples/pack_peak_probe.rs` + `tools/run_pack_peak_calibration.py`。
- 原始 JSON（每份 19 用例 × 3 轮 = 57 次独立进程运行，三份共 171 次）：
  - `docs/pack-peak-calibration-matrix-2026-12-26-windows-warm.json`
  - `docs/pack-peak-calibration-matrix-2026-12-26-wsl-warm.json`
  - `docs/pack-peak-calibration-matrix-2026-12-26-wsl-cold.json`

## 方法与平台

- **Windows 暖缓存**：Windows 10 x64（AMD64，12 逻辑 CPU），Python 3.13.16，Rust `1.100.1`，release 构建，fixture 位于系统临时目录。
- **WSL 暖/冷缓存**：WSL2 Ubuntu-26.04，`6.18.58.1-microsoft-standard-WSL2` x86_64，12 逻辑 CPU，Python 3.14.4，fixture 位于 ext4 的 `/home/ashes68/pakt-pack-peak-fixture-v2`（不是 `/tmp` tmpfs）。
- **冷缓存口径**：每次 probe 前由脚本执行 `os.sync()`，并对每个 fixture 输入文件调用 `posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED)`，只覆盖 Linux 页缓存冷读；不是 HDD/网络盘硬件冷盘，也没有在 Windows 上清空系统文件缓存。
- **轮次口径**：每个用例在全新 probe 进程中运行 3 次，表中为 3 次的中位数；`elapsed` 是单次 pack 调用耗时（不含进程启动与构建）。Windows 与 WSL 的 fixture 摘要一致：`structured` 8 文件 33,554,432 B（sha256 `564b1aa8…f4c01c62cda`）；`mixed` 15 文件 43,798,886 B（sha256 `295f67fe…e4006d597a8`）。
- **fixture 组成**：
  - `structured`：8 × 4 MiB 确定性可压文本（与 v1 相同生成公式）。
  - `mixed`：9 张 Windows 自带壁纸 JPEG（来自 `C:\Windows\Web\Wallpaper` 的 MSI/Spotlight/Theme1/Theme2/Windows，按目录轮转选取，共 18,633,062 B，来源与 SHA-256 记录在 JSON `media_sources`/`files`）+ 2 × 4 MiB SHAKE-256 确定性不可压随机字节 + 2 × 4 MiB LCG u32 数值数据 + 2 × 4 MiB 结构化文本；不含用户个人文件。
- **配置**：默认 `PackOptions`（`content_hash=true`、明文、无字典、空过滤除显式用例）；默认 256 MiB 写窗口预算；每次打包后探针额外执行 `verify_archive_source_with_options`，在峰值捕获之后进行，不影响 pack 峰值；所有 171 次 `verified=true`。
- **探针与脚本扩展**：`pack_peak_probe` 新增 `--codec paktlz-hc`、可重复 `--filter delta:N|shuffle:N|bcj-x86|bcj-arm64`、输出 `filters`/`verified`/`verified_entries`；`run_pack_peak_calibration.py` 保留 `--suite basic` 兼容原 8 组，新增 `--suite full`、`--rounds`、`--fixture-dir`、`--media-dir`、`--fixture`、`--cases`、`--cold-cache`、`--probe`、`--target-dir`。

## 覆盖对照

| v1 未覆盖项 | v2 覆盖方式 |
|---|---|
| XZ Max / Balanced | `xz-max-t1/t4`、`xz-balanced-t1/t4`（structured）；`mixed-xz-balanced-t4` |
| `--compete` | `compete-xz-balanced-t4`、`compete-zstd-t4`（structured）；`mixed-compete-fast-t4` |
| 非空过滤 | `filter-zstd-t4`（delta:2 + shuffle:2）、`filter-xz-fast-t4`（bcj-x86）、`paktlz-hc-filter-t2`（delta:1 + shuffle:2）、`mixed-filter-zstd-t4`（shuffle:2 + delta:1） |
| PaktLZ-HC | `paktlz-hc-t1/t4`、`paktlz-hc-filter-t2`（structured）；`mixed-paktlz-hc-t4` |
| 真实媒体 / 随机 / 数值混合 | 7 个 `mixed-*` 用例（store/paktlz/paktlz-hc/zstd/xz-balanced/compete-fast/filter-zstd） |
| 跨平台与多轮中位 | Windows 暖、WSL 暖、WSL 冷，各 3 轮中位（共 171 次运行） |
| 冷盘 / HDD / 网络盘 | **未真机实测**：本机只有 SSD（ZHITAI TiPlus5000 NVMe、CT240BX500 SATA SSD、ZETTASTONE TS510 SATA SSD），无 HDD/网络盘/移动盘；规则仍由 P4 的 `tests/storage_scenarios.rs` 慢源/慢 sink 模拟测试覆盖，本文不把它们表述为硬件实测 |

## 结果（3 轮中位；`ms / WS Δ KiB / WS 占计划峰值`）

`WS Δ` 为进程峰值工作集相对调用前基线的增量（Windows `PeakWorkingSetSize`；Linux `/proc/self/status` 的 VmHWM 与调用前 RSS 之差）；`WS%` 只作规划预留保守性评估，调度记账口径仍是 `ExecutionReport.within_planned_peak()`。

| 用例 | 路线 | 计划槽 | 单任务 KiB | 计划峰值 KiB | Win 暖 ms / WS KiB / WS% | WSL 暖 ms / WS KiB / WS% | WSL 冷 ms / WS KiB / WS% |
|---|---|---:|---:|---:|---:|---:|---:|
| xz-max-t1 | sequential | 1 | 112858 | 112858 | 6255.7 / 44884 / 39.8% | 6228.1 / 46284 / 41.0% | 6396.8 / 46276 / 41.0% |
| xz-max-t4 | frame_parallel | 2 | 112858 | 225716 | 3192.0 / 91360 / 40.5% | 3366.5 / 139164 / 61.7% | 3558.3 / 137976 / 61.1% |
| xz-balanced-t1 | sequential | 1 | 80090 | 80090 | 293.1 / 28528 / 35.6% | 350.1 / 30020 / 37.5% | 389.9 / 29960 / 37.4% |
| xz-balanced-t4 | frame_parallel | 3 | 80090 | 240270 | 121.0 / 76500 / 31.8% | 161.5 / 111292 / 46.3% | 167.4 / 113340 / 47.2% |
| xz-fast-t4 | frame_parallel | 3 | 80090 | 240270 | 117.5 / 75712 / 31.5% | 150.2 / 113712 / 47.3% | 148.2 / 111216 / 46.3% |
| compete-xz-balanced-t4 | frame_parallel | 4 | 44762 | 179048 | 143.0 / 111812 / 62.4% | 139.6 / 143956 / 80.4% | 161.0 / 135060 / 75.4% |
| compete-zstd-t4 | frame_parallel | 4 | 61146 | 244584 | 1792.6 / 190556 / 77.9% | 1984.6 / 219604 / 89.8% | 1944.5 / 227492 / 93.0% |
| filter-zstd-t4 | frame_parallel | 4 | 27349 | 109396 | 134.8 / 42668 / 39.0% | 125.1 / 42456 / 38.8% | 161.1 / 42420 / 38.8% |
| filter-xz-fast-t4 | frame_parallel | 2 | 88283 | 176566 | 166.2 / 64220 / 36.4% | 203.0 / 113472 / 64.3% | 221.7 / 109508 / 62.0% |
| paktlz-hc-t1 | sequential | 1 | 107220 | 107220 | 91.0 / 39108 / 36.5% | 60.4 / 38948 / 36.3% | 87.6 / 38948 / 36.3% |
| paktlz-hc-t4 | frame_parallel | 2 | 107220 | 214440 | 53.4 / 58892 / 27.5% | 56.0 / 79972 / 37.3% | 64.8 / 79968 / 37.3% |
| paktlz-hc-filter-t2 | frame_parallel | 2 | 111317 | 222634 | 233.1 / 74644 / 33.5% | 228.1 / 82032 / 36.8% | 231.9 / 75424 / 33.9% |
| mixed-store-t4 | store_seal_parallel | 4 | 43600 | 174400 | 109.0 / 57544 / 33.0% | 68.0 / 100548 / 57.7% | 111.3 / 92192 / 52.9% |
| mixed-paktlz-t4 | frame_parallel | 4 | 29396 | 117584 | 380.8 / 89688 / 76.3% | 312.7 / 100944 / 85.8% | 351.3 / 104628 / 89.0% |
| mixed-paktlz-hc-t4 | frame_parallel | 2 | 107220 | 214440 | 1389.7 / 104692 / 48.8% | 1445.5 / 118080 / 55.1% | 1438.2 / 117324 / 54.7% |
| mixed-zstd-t4 | frame_parallel | 4 | 23252 | 93008 | 133.3 / 35620 / 38.3% | 88.9 / 64364 / 69.2% | 134.4 / 58436 / 62.8% |
| mixed-xz-balanced-t4 | frame_parallel | 3 | 80090 | 240270 | 2960.4 / 110708 / 46.1% | 3200.2 / 145696 / 60.6% | 3380.1 / 154944 / 64.5% |
| mixed-compete-fast-t4 | frame_parallel | 4 | 44762 | 179048 | 2422.4 / 93824 / 52.4% | 2509.2 / 141732 / 79.2% | 2602.3 / 151536 / 84.6% |
| mixed-filter-zstd-t4 | frame_parallel | 4 | 27349 | 109396 | 334.7 / 50000 / 45.7% | 242.1 / 78672 / 71.9% | 267.4 / 81804 / 74.8% |

- 三平台 171 次运行全部 `within_planned_peak=true`、`verified=true`。
- **最终配置下所有单轮 WS Δ 均低于计划峰值**：单轮最高为 WSL 冷 `mixed-paktlz-t4` 的 112,316/117,584 KiB（95.5%）；3 轮中位最高为 WSL 冷 `compete-zstd-t4` 的 227,492/244,584 KiB（93.0%）。Windows 暖缓存 3 轮中位最高为 `compete-zstd-t4` 77.9%，WSL 暖最高 89.8%。
- 计划槽位与峰值在途槽位一致：XZ Max t4 为 2 槽、XZ Balanced/Fast 与 mixed-xz-balanced 为 3 槽、竞速用例 4 槽、过滤 XZ Fast 2 槽、PaktLZ-HC 2 槽、纯 STORE 封砖 4 槽；`ExecutionReport` 路线/预留/预算算术与 `ExecutionPlan` 一致。
- 真实媒体中随机/不可压内容使 `mixed-paktlz-t4` 的 WS 明显高于 `structured` 的 `paktlz`（约 88–105 MiB vs 8.6–8.9 MiB），说明混合语料更能暴露最坏情况容量与分配器驻留。

## 校准发现与预留重校准（代码与文档已同步）

1. **PaktLZ-HC 旧预留严重低估（实验性 codec）**：旧公式与 PaktLZ 共用 `22,228 KiB`，但 HC 编码器的 `MatchIndex` 额外分配哈希头表（最多 `2^22 × u32 = 16,384 KiB`）、链接表（按 `window(8 MiB) + 帧(4 MiB)` 输入长度 × 4 B = `49,152 KiB`）以及可选字典拼接副本 `12,288 KiB`，共 `77,824 KiB` 索引工作集。初版矩阵实测 `mixed-paktlz-hc-t4` 4 槽时 WS Δ 达 `175,740–192,604 KiB`，超过原计划峰值 `88,912 KiB` 约 2 倍。修复：仅对 `M1Codec::PaktLzHc` 在 PaktLZ 工作集上叠加索引工作集 `77,824 KiB`；4 MiB 帧工作集 `98,304 KiB`、单任务预留 `107,220 KiB`（非空过滤 `111,317 KiB`），256 MiB 预算下 2 槽（计划峰值 `214,440 KiB`）；最终矩阵 2 槽 WS 中位 `104,692–118,080 KiB`，均低于计划。
2. **PaktLZ 冻结 P1 公式对混合语料略偏紧**：旧 `3 × raw_kib + 1024` 对应 4 MiB 单任务 `22,228 KiB`（4 槽计划 `88,912 KiB`）；初版矩阵 `mixed-paktlz-t4` 的 WS Δ 在 Windows 为 `90,112 KiB`、WSL 暖/冷为 `101,312–103,596 KiB`（最高约超计划 16.5%），分配器请求字节峰值 `105,298 KiB` 也高于计划。重校准为 `4 × raw_kib + 4096`（工作集 `20,480 KiB`、单任务 `29,396 KiB`；4 槽计划 `117,584 KiB`），最终矩阵 WS 最高 `104,628 KiB`（WSL 冷中位）、单轮最高 `112,316 KiB`（95.5%），全部低于计划。固定项从 1 MiB 提高到 4 MiB 是覆盖混合语料最坏情况容量与分配器驻留的保守余量，不是精确 RSS 拟合。
3. **连带影响（已同步测试与文档）**：PaktLZ 4 MiB 4 槽计划峰值由 `88,912` 变为 `117,584 KiB`；默认 256 MiB 下 4 线程仍 4 槽、8 线程仍 8 槽（`8 × 29,396 = 235,168 ≤ 262,144`），9 槽会超出预算；50 MiB 自定义预算不再容纳 2 个 PaktLZ 槽（`tuning_public_api` 更新为 `DisabledByMemory`/sequential）。Zstd `23,252`、XZ Max `112,858`、XZ Balanced/Fast `80,090`、`--compete 4 MiB` `61,146`、STORE 封砖 `43,600` 均未改变；无归档字节、API 签名、CLI 参数或默认线程数变化。
4. **口径重申**：`within_planned_peak` 只比较调度预留记账（峰值在途槽 × 单任务预留）；本文用独立 probe 的 WS Δ 做保守性核对，`heap requested Δ` 是分配器请求字节（含未触碰的最坏容量），不能直接当作工作集或 RSS。

## 仍未覆盖的边界（不得表述为已验收）

- **真实 HDD / 网络盘 / 移动盘硬件**：本机无该类硬件；冷缓存只是 WSL ext4 页缓存冷读，未做 Windows 冷缓存、HDD 寻道、SMB/NFS 延迟实测；对应规划规则仍仅由 P4 进程内慢源/慢 sink 模拟测试锁定。
- **字典 / 固实组**：`--dict auto` 与 solid 组未进入本次矩阵；PaktLZ-HC 预留按最坏 8 MiB 字典窗口计入，但未实测字典路径。
- **加密 / 签名 / FEC**：本次为明文默认配置，未覆盖口令/收件人/签名/FEC 写侧峰值。
- **XZ Max 与 `--compete` 混合语料**：`mixed` 只测了 XZ Balanced 与 fast compete；XZ Max 仅 structured；未追求正式性能基线（本次是 3 轮短校准，不是 5 轮正式 ABBA）。
- **平台与报告边界**：WSL 是虚拟机而非 Linux 裸机；Windows 只测暖缓存；`extract` 多阶段聚合仍未接入 `ExecutionRecorder`；探针的 `GlobalAlloc` 统计仅示例进程内有效。

## 复跑命令

```powershell
# Windows 暖缓存全矩阵（3 轮）
python tools/run_pack_peak_calibration.py --suite full --rounds 3 --no-build `
  --json docs/pack-peak-calibration-matrix-2026-12-26-windows-warm.json

# WSL 暖/冷缓存全矩阵（在仓库根目录；probe 用 WSL 的 CARGO_TARGET_DIR 构建）
wsl bash -lc 'cd /mnt/c/Users/ashes68/Desktop/pakt && \
  CARGO_TARGET_DIR=/home/ashes68/pakt-target-wsl cargo build --release -p pakt-cli --example pack_peak_probe --offline && \
  python3 tools/run_pack_peak_calibration.py --suite full --rounds 3 \
    --probe /home/ashes68/pakt-target-wsl/release/examples/pack_peak_probe \
    --fixture-dir /home/ashes68/pakt-pack-peak-fixture-v2 \
    --json docs/pack-peak-calibration-matrix-2026-12-26-wsl-warm.json && \
  python3 tools/run_pack_peak_calibration.py --suite full --rounds 3 --cold-cache \
    --probe /home/ashes68/pakt-target-wsl/release/examples/pack_peak_probe \
    --fixture-dir /home/ashes68/pakt-pack-peak-fixture-v2 \
    --json docs/pack-peak-calibration-matrix-2026-12-26-wsl-cold.json'
```