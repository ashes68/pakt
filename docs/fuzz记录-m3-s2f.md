# Pakt — M3-S2f 确定性 fuzz 记录

日期：2026-12-23
环境：Windows 10 19045 / AMD64 / rustc 1.100.1 / `--profile fuzz`；WSL Ubuntu-26.04 用于 Rust/Python 向量与 workspace 门禁，不将其写成 fuzz 运行平台。
入口：`crates/pakt-fuzz/src/bin/fuzz_fec_table.rs`、`crates/pakt-fuzz/src/bin/fuzz_fec_repair.rs`。固定种子与原始输出见 [`docs/fuzz-raw-m3-s2f.txt`](fuzz-raw-m3-s2f.txt)。

## 可复现命令

```powershell
$env:CARGO_TARGET_DIR = 'target/pakt-fuzz-win'
cargo build --profile fuzz --locked --offline -p pakt-fuzz --bin fuzz-fec-table --bin fuzz-fec-repair
& target/pakt-fuzz-win/fuzz/fuzz-fec-table.exe 1000000 0x50414B540000000D
& target/pakt-fuzz-win/fuzz/fuzz-fec-repair.exe 1000000 0x50414B540000000E
```

## 运行结果

| target / bin | 迭代 | seed | elapsed_ms | max_len | 结果 |
|---|---:|---|---:|---:|---|
| `fec-table` / `fuzz-fec-table` | 1,000,000 | `0x50414b540000000d` | 378 | 1024 | `status=ok` |
| `fec-repair` / `fuzz-fec-repair` | 1,000,000 | `0x50414b540000000e` | 22411 | 256 | `status=ok` |

合计 **2 个入口 × 1,000,000 = 2,000,000 次确定性输入，0 panic**。

## 边界

- 这是固定种子确定性变异/构造测试，不是 coverage-guided fuzz；本步未执行 24h fuzz，也不据此宣称覆盖率。
- 记录的是 Windows 本机实际运行输出；WSL 的双平台证据限 Rust/Python v0–v8 向量、workspace 测试、fmt/clippy/release 和 Unix repair 用例。
- 没有据这些 fuzz 运行声称性能、内存或 coverage 指标；远端 CI 未运行。
