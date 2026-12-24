# PaktLZ FAST v2 编码器结构优化实施与证据记录 v1

> 日期：2026-12-24
> 范围：`crates/pakt-engine/src/paktlz.rs` 的 FAST（`0x01`）编码器；解码器、PZL1 位流、`docs/spec-pakt-1.md`、`vectors/v0–v9`、22 个冻结错误码均未改。
> 状态：本记录保留当时 D1C1→v2 的快速对比与定向测试口径。v2 随后落于本地 `48e259eb3bc6ada2a3fc0a43e4c78fad55f54c96`；本记录没有 D1C1→v2 的正式 ABBA 或远端 CI。
> 以该提交为基线的后续三路对比见 [PaktLZ v2 基线三种 codec 复测](PaktLZ-v2基线三种Codec性能与兼容性复测-v1.md)，两批指标不可直接拼接。

## 1. 结论

相对 D1C1 基线（`pakt-final.exe`，SHA-256 `36db1be3…dc3af1`），v2 编码器在 5 个语料上**压缩体积全部不增**，编码耗时下降 **2.2×–13.2×**：

| 语料 | 编码 D1C1 → v2 (ms) | 加速 | 压缩体积 D1C1 → v2 | 体积变化 | 解码 v2 |
|---|---:|---:|---:|---:|---:|
| random (16.78 MB) | 2083.8 → 158.0 | 13.2× | 16,847,058 → 16,811,486 | −0.21% | 31.2 ms / 538 MB/s |
| logs (19.57 MB) | 1297.2 → 459.0 | 2.8× | 3,452,719 → 3,430,517 | −0.64% | 22.1 ms / 888 MB/s |
| code (28.81 MB) | 853.1 → 216.4 | 3.9× | 5,668,162 → 5,530,118 | −2.44% | 19.7 ms / 1463 MB/s |
| mixed (16.78 MB) | 995.7 → 89.2 | 11.2× | 8,431,799 → 8,414,422 | −0.21% | 17.0 ms / 990 MB/s |
| real `m2-codec-v1` (13.65 MB, 55 文件) | 1161.5 → 525.2 | 2.2× | 5,662,132 → 5,659,913 | −0.04% | 25.0 ms / 546 MB/s |

- 合成语料为 `ci-smoke/paktlz-prof/{random,logs,code,mixed}.bin`，`pakt bench codec --codec paktlz --runs 3 --json`，取 median；real 为 `real.bin`（SHA-256 `3fa471ab…6b1`，`bench_real.py` 3 次 median）。
- 解码基线 real 23.9 ms/571 MB/s → 25.0 ms/546 MB/s（−4.4%），超过 3% 观察线但为单批 3 次、共享机噪声；本轮未做交错 A/B 复核，**不将解码回退掩盖为已通过**，列为待复核项。
- 位流前后兼容：旧解码器可解新输出，`paktlz_fast_oracle` 约 90 用例全部 round-trip 通过；新编码器不再保证与 D1C1 逐字节一致。

## 2. 设计（v2 最终参数，全部编译期常量，无运行时开关）

1. **自适应链早停**：哈希链上限 64；前 16 个候选若已找到 ≥16B 匹配则提前结束，兼顾重复数据速度与异构数据长匹配发现。
2. **rep 优先偏置**：哈希候选须比当前 rep 匹配长 `REP_BIAS=1` 字节才替换，保留便宜的距离编码。
3. **最小匹配 5B**（`MIN_MATCH=5`）：丢弃 3–4B 远距离低收益匹配，减少序列流开销。
4. **有界前缀索引**：匹配起点后额外索引 24 个位置（`INSERT_EXTRA=24`），而非仅起点或全跨度插入；在 code 语料上显著发现先前长匹配内部的匹配。
5. **lazy 阈值 48**：长度 <48 的匹配才做 `pos+1` 单步 lazy 检查，且下一匹配须长 `LAZY_GAIN=2` 字节；重匹配仍直接编码。
6. **长字面量跳过上限 256**：`step = min(1 + (literal_run >> 7), 256)`；random/mixed 编码大幅加速且几乎不影响 logs。
7. **rANS 精确倒数除法**：`RANS_DIV_MAGIC[d] = ceil(2^48/d)`（4097 项编译期表，`const fn` 生成、无 `unsafe`），`q = (state as u128 * magic) >> 48`，误差 <2^-17 <1/d 对 `state<2^31` 严格精确；移除每符号硬件除法。压缩字节与改前逐字节一致；random 约 −11ms。
8. **移除 C1 预取**：`head[hash]` 的 `black_box` 缓存预热在所有语料上均为净开销，删除后输出不变且全面加速。
9. **字面量 order-0/order-1**：保留 order-0 回退 + 256×256 计数复用 scratch + 整数熵估计 0.5% 门 + order-1 行归一化；未改变模型语义。

最终常量：`MAX_CHAIN=64`、`CHAIN_FAST=16`、`CHAIN_KEEP=16`、`NICE_LEN=128`、`LAZY_MAX=48`、`INSERT_EXTRA=24`、`REP_BIAS=1`、`MIN_MATCH=5`、`LAZY_GAIN=2`、`SKIP_SHIFT=7`、`MAX_SKIP=256`。

## 3. 试过但未采用（避免重复踩坑）

- **hash8 最近位置辅助表**（16/18/20 位）：real 体积仅再降 0.01–0.02%，编码慢 15–25%，删除。
- **距离-长度收益门**（`len*mul >= slot+over`，多组参数）：体积几乎不变（±0.05%），热循环分支增多，删除。
- **cheap lazy**（只查 1/2/4 个链候选）：logs 快且小，但 real 体积 +0.33–0.53%，不如保留完整 lazy。
- **全匹配跨度插入 / 步长插入**：code 再降 ~0.5%，但 logs/mixed 明显变慢，放弃。
- **lazy 阈值 16 + 前缀 24**：logs 可达 −2.30% 且更快，但 real 体积 +0.27%，与“全部语料不增”目标冲突，未选；如后续更偏好合成 logs 语料可重新评估。
- `lazy_gain`、`lazy_rep_pen`、`step` 组合调参及 `chain_fast=20/24` 等均未同时改善 real 与 logs。

## 4. 验证与未做项（如实）

已做：
- `cargo fmt --all` + `git diff --check` 通过；release `cargo build --locked --offline -p pakt-cli` 无警告（lib 无 dead_code 警告）。
- `cargo test --release --locked --offline -p pakt-engine --lib paktlz`：22 passed。
- `cargo test --release --locked --offline -p pakt-engine --test paktlz_fast_oracle`：1 passed（oracle 摘要更新为 `3fdf1938fa22ba8f03578c34d22d2b1dc3468b9bee540de4106939d10900abd6`，用例全部 round-trip）。
- 快速对比（非正式 ABBA）：`quick_bench.py` 3 次中位（4 合成语料）+ `bench_real.py` 3 次（real，D1C1 与 v2 同机先后测）。

未做（本轮因时间收尾明确留待后续）：
- 正式 5 次交替 ABBA（`ab_runner.py` / `ab_analyze.py`）与原始 JSON 落 `docs/bench-results/pakt-engine/`；`ab_runner.py` 当前可能校验压缩字节一致，需按“编码输出可变”调整。
- 编码峰值内存/RSS、全量 workspace tests、clippy `-D warnings`、release smoke、Rust/Python v0–v9 全量向量、Windows `actionlint`、WSL 交叉复核与远端 CI。
- 解码吞吐 real −4.4% 是否稳定（需多批交错复测，区分共享机噪声 vs 编码后数据布局变化）。
- 当时尚未提交或推送；v2 随后形成了上文所列本地基线提交。

## 5. 后续可选方向

- 解码侧微优化（rANS 解码热循环、表查找）与 bitstream 兼容前提下提升解码吞吐。
- 若可接受 real 轻微 +0.27% 体积，`LAZY_MAX=16` 可将 logs 再降至 −2.30%；或按输入统计自适应择 lazy 阈值，但需避免对合成语料过拟合。
- 若允许未来格式版本升级：可评估把序列长度/距离上下文模型改为更精细概率模型，但必须走 spec 勘误 + `vector_set` 升级流程。