# Pakt — M2 确定性 fuzz 汇总记录 v1

日期：2026-12-23
环境：Windows 10 19045 / AMD64 / rustc 1.100.1 / `--profile fuzz`（`opt-level=2`、`debug-assertions=true`、`overflow-checks=true`）
原始输出：[`docs/fuzz-raw-m2.txt`](fuzz-raw-m2.txt)（11 行，全部 `status=ok`）

## 1. 全量重跑结果

| 入口（bin） | target | 迭代 | seed | elapsed_ms | 结果 |
|---|---|---:|---|---:|---|
| `fuzz-superblock` | superblock | 1,000,000 | `0x50414b5400000001` | 1,484 | ok |
| `fuzz-keyslot` | keyslot | 1,000,000 | `0x50414b5400000002` | 389 | ok |
| `fuzz-brick-frame` | brick-frame | 1,000,000 | `0x50414b5400000003` | 3,019 | ok |
| `fuzz-manifest-directory` | manifest-directory | 1,000,000 | `0x50414b5400000004` | 509 | ok |
| `fuzz-codec-passthrough` | codec-passthrough | 1,000,000 | `0x50414b5400000005` | 483 | ok |
| `fuzz-multiframe` | multiframe | 1,000,000 | `0x50414b5400000006` | 471 | ok |
| `fuzz-paktlz` | paktlz | 1,000,000 | `0x50414b5400000006` | 4,638 | ok |
| `fuzz-manifest-multibrick` | manifest-multibrick | 1,000,000 | `0x50414b5400000007` | 6,164 | ok |
| `fuzz-dict-solid` | dict-solid | 1,000,000 | `0x50414b5400000008` | 747 | ok |
| `fuzz-recipient` | recipient | 1,000,000 | `0x50414b5400000008` | 2,051 | ok |
| `fuzz-filters` | filters | 1,000,000 | `0x50414b540000000d` | 1,211 | ok |

合计 **11 个入口 × 10^6 = 11,000,000 次输入，0 panic**。`fuzz-paktlz` 与 `fuzz-manifest-multibrick` 的种子与既有阶段记录一致；各入口默认种子以 `pakt-fuzz` 源码内固定值为准。

## 2. 口径与边界

- 全部为 `pakt-fuzz` 的**确定性变异驱动**（SplitMix64 固定种子 + 种子语料变异），不是 coverage-guided libFuzzer/cargo-fuzz；本轮未执行 24h coverage-guided，不宣称完成。
- 输入为内存源/内置种子或按运行时参考编码器构造的种子，不覆盖真实文件系统 `read_at`、磁盘 I/O 错误、系统级线程创建资源耗尽与长时压力。
- 多线程受限覆盖另见 [`fuzz记录-m2-s7.md`](fuzz记录-m2-s7.md)：`fuzz-manifest-multibrick` 单线程 10^6、threads=2/4 各 10^5；不冒充 10^6 多线程或覆盖率引导覆盖。
- `fuzz-dict-solid`、`fuzz-filters`、`fuzz-paktlz`、`fuzz-recipient` 等入口的负向/边界细节见各阶段 `docs/开发进度.md` 与 `docs/Pakt-M2-勘误-v0.2.md`；本轮只重跑现有入口与种子，未修改 fuzz 代码、种子、冻结向量或依赖。
