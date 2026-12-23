# Pakt — M3-S3e 确定性 fuzz 记录

日期：2026-12-23。环境：Windows 10 19045 / AMD64 / Rust 1.100.1 / `--profile fuzz`，原始输出见 [fuzz-raw-m3-s3e.txt](fuzz-raw-m3-s3e.txt)。

```powershell
$env:CARGO_TARGET_DIR = 'target/pakt-fuzz-win'
cargo build --profile fuzz --locked --offline -p pakt-fuzz --bin fuzz-rekey-history
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& .\target\pakt-fuzz-win\fuzz\fuzz-rekey-history.exe 1000000 0x50414B540000000F
```

- `rekey-history`：**1,000,000** 次，`status=ok`、0 panic；输入上限 15,917 B；`elapsed_ms=23417` 是该次原始记录，不是性能结论。
- 整档输入 499,940 次（9,932 次接受）；保留当前代、只替换祖先槽/尾部字节的输入 500,060 次（59,309 次接受）。二者均有接受和拒绝。定向组并不表示每个用例都到达历史枚举深层分支。
- 使用小型、固定明文夹具，包含连续轮换和已清零历史。对真实 rekey 写入入口断言：拒绝不写出；成功的字节计数和世代位置一致。口令、收件人、签名、FEC 的互操作由 v9 和 workspace 测试负责，不将其计作本入口 fuzz 覆盖。
- 本次百万轮只在 Windows 运行，不是 coverage-guided/24h fuzz 也不是生产安全审计。CI 配置为各平台 100,000 轮短 smoke；远端运行状态另行记录。
