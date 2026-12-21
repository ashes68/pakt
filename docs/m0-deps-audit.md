# 契包 Pakt — M0 依赖许可证与漏洞审计记录

日期：2026-12-22（UTC+8）
范围：`Cargo.lock` 锁定的 43 个包（38 个 crates.io 依赖 + 5 个 workspace 成员），全部 source 为 `registry+https://github.com/rust-lang/crates.io-index`。
策略文件：`deny.toml`。

## 1. 许可证策略检查（cargo-deny 0.22.3）

- 命令：`cargo-deny check`（在仓库根、锁定依赖图执行）；原始输出：`docs/m0-cargo-deny.txt`。
- 结果：`advisories ok, bans ok, licenses ok, sources ok`，退出码 0。
- 策略：仅允许宽松许可证 `MIT`、`Apache-2.0`、`Apache-2.0 WITH LLVM-exception`、`BSD-3-Clause`、`CC0-1.0`、`MIT-0`；只允许 crates.io registry、禁止 git 源（`unknown-registry = deny`、`unknown-git = deny`）；`multiple-versions = warn`、`wildcards = allow`；`[licenses.private] ignore = true`。
- 唯一告警（不影响通过）：`cpufeatures` 存在两个版本——`0.2.17`（经 `argon2`/`chacha20`/`sha2`）与 `0.3.2`（经 `blake3 1.8.9`），均为 MIT/Apache-2.0 且无已知漏洞；保持 warn，不强行统一版本。

| 许可证表达式 | 包数 |
|--------------|-----:|
| `MIT OR Apache-2.0` | 32 |
| `Apache-2.0 OR MIT` | 5 |
| `MIT` | 1 |
| `BSD-3-Clause` | 1 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 1 |
| `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | 1 |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 1 |
| `MIT/Apache-2.0`（旧式斜杠写法） | 1 |

旧式写法来自 `version_check 0.9.5`；cargo-deny 0.22.3 正确解析为 MIT/Apache 双许可并判定通过，特此记录。
workspace 成员统一声明 `license = "MIT OR Apache-2.0"`（`[workspace.package]`，`pakt-fuzz` 为 `publish = false`）。

## 2. 漏洞审计（cargo-audit 0.23.0）

- 命令：`cargo-audit audit --json`；结果：`docs/m0-cargo-audit.json`。
- Advisory 数据库：RustSec，共 1,667 条，snapshot last-commit `52ec8d597d85924860284d81c7d210cffe204b07`，last-updated `2026-12-21T23:47:14+08:00`。
- 扫描包数：43；`vulnerabilities.found = false`，`count = 0`，`list = []`；`warnings` 各分组为空（无 unmaintained/unsound/notice 告警）。
- 证明命令：`cargo metadata --locked --format-version 1` 成功，所有 43 个包均带许可证字段。

## 3. 工具获取与复现边界

- 本机默认 GNU 工具链缺少可用的 `dlltool`/MSVC `link.exe`，`cargo install cargo-audit --locked` 失败；改从 GitHub 官方 release 下载预编译 Windows MSVC 二进制（`cargo-audit v0.23.0`、`cargo-deny 0.22.3`），放在临时目录执行，不提交二进制到仓库。
- 复现（PowerShell，仓库根；工具路径按本机实际替换）：

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;" + $env:PATH
cargo metadata --locked --format-version 1 > $null
cargo-audit audit --json > docs\m0-cargo-audit.json
cargo-deny check
```

- 边界：审计是 **2026-12-22 时间点**的结果，advisory DB 会继续更新；M1 CI 应固定工具版本并定期重跑。`cargo-deny` 的 duplicate warning 属已知、已审阅项，不构成 M0 阻断。
