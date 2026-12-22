# Pakt — M2-S7 fuzz 记录

日期：2026-12-23
环境：Windows 10 19045 / AMD64 / rustc 1.100.1 / release 构建
入口：`crates/pakt-fuzz/src/bin/fuzz_manifest_multibrick.rs`（种子含 V1.00 归档、V3.02 字典固实归档、宽松清单与最小清单；确定性变异，无覆盖率引导）

## 参数扩展

- 第 1 参数：迭代数（缺省 `1_000_000`）。
- 第 2 参数：种子（缺省 `0x5041_4B54_0000_0007`）。
- 第 3 参数：可选 `threads`（缺省 `1`，范围截断到 `1..=64`）。`threads=1` 走既有 `verify_and_open` + `verify_archive_source_full` 顺序路径；`threads>1` 使用 `ReadOptions::new(threads, 98_304)` 调用 `verify_archive_source_with_options`。
- 单线程 10^6 次仍作为历史回归门禁保留；多线程只做 `10^5` 量级受限端到端 fuzz，不虚报 10^6 多线程覆盖或覆盖率引导 fuzz。

## 最终 release 运行输出

```text
target=manifest-multibrick iterations=1000000 seed=0x50414b5400000007 elapsed_ms=6033 max_len=32768 status=ok
target=manifest-multibrick iterations=100000 seed=0x50414b5400000008 elapsed_ms=898 max_len=32768 status=ok
target=manifest-multibrick iterations=100000 seed=0x50414b5400000009 elapsed_ms=928 max_len=32768 status=ok
```

- 第 1 行：`threads=1`，10^6 次无 panic。
- 第 2 行：`threads=2`，10^5 次无 panic。
- 第 3 行：`threads=4`，10^5 次无 panic。

## 边界

- fuzz 输入为内存源 `MemorySource`，不覆盖文件系统 `read_at`、磁盘 I/O 错误、线程创建系统级资源耗尽或长时压力。
- `threads>1` 的窗口容量受种子归档砖数与 96 MiB 预算约束；种子多为 1–3 砖小归档，因此覆盖主要是路径正确性、错误处理与取消/回收稳定性，不代表多 worker 高并发吞吐。
- worker panic、槽位顺序与消费取消另有 `pipeline::tests` 与 `stream::tests` 的定向注入测试覆盖。