# `pakt-engine` 对外发布准备与证据记录 v1

> 日期：2026-12-25
> 基线：`main@c7d7a2c`（Windows 本机 `C:\Users\ashes68\Desktop\pakt`，已与 `origin/main` 同步）；workspace `0.0.0-preview.1`
> 提交状态：本地已提交（**未推送**）
> 性质：D-1 决策落地与发布前证据；**尚未执行实际 `cargo publish`**
> 依据：[`pakt-engine-API化改造参考方案-v1.md`](pakt-engine-API化改造参考方案-v1.md) §7、[`pakt-engine-开发指南-v1.md`](pakt-engine-开发指南-v1.md) §8、[`backlog.md`](backlog.md)

## 1. 决策：D-1 采用方案 A（crates.io）

2026-12-25 拍板：外部发布形态采用 **crates.io 方案 A**。Pakt 仓库可继续私有；Opakt 开源构建通过 crates.io 依赖，不再依赖本地 `path`。

发布集合与顺序（前序发布成功后才能发布后一个）：

| 顺序 | crate | 版本 | `publish` | 内部依赖（精确 pin） |
|---|---|---|---|---|
| 1 | `pakt-spec` | `0.0.0-preview.1` | 可发布 | 无 |
| 2 | `pakt-crypto` | `0.0.0-preview.1` | 可发布 | `pakt-spec = "=0.0.0-preview.1"` |
| 3 | `pakt-filters` | `0.0.0-preview.1` | 可发布 | `pakt-spec = "=0.0.0-preview.1"` |
| 4 | `pakt-engine` | `0.0.0-preview.1` | 可发布 | `pakt-spec` / `pakt-crypto` / `pakt-filters`，均精确 pin |

工作区内部 crate 显式 `publish = false`：`pakt-cli`、`pakt-conformance`、`pakt-fuzz`、`pakt-engine-smoke`。`pakt-cli` 将来如需发布另行评审。

**未采用**：方案 B（公开仓库 + git tag，需重评公开仓库门禁）与方案 C（path/vendored，仅原型期使用，不能支撑 Opakt clean clone）。

## 2. 本次改动

### 2.1 发布元数据

- 根 `Cargo.toml` workspace 继承：`repository = "https://github.com/ashes68/pakt"`、`readme = "README.md"`（打包时复制到各 crate 根为 `README.md`）。未设置与 `repository` 相同的 `homepage`，避免 Cargo `redundant_homepage` 警告。
- 四个库 crate 均补齐 `description`、`documentation = "https://docs.rs/<crate>"`、`keywords`、`categories`，并继承 `repository` / `readme`：
  - `pakt-spec`：描述更新为格式基础类型/常量/校验（去掉旧 `(M0)`）；
  - `pakt-crypto`：补 `description`；
  - `pakt-filters`：描述去掉旧 `M2` 字样；
  - `pakt-engine`：去掉 `description` 里的 `(in progress)`，改为 `read, verify, pack, extract, sign, repair, and rekey Pakt archives`。
- 内部依赖改双写：
  - `pakt-crypto` → `pakt-spec = { version = "=0.0.0-preview.1", path = "../pakt-spec" }`
  - `pakt-filters` → `pakt-spec = { version = "=0.0.0-preview.1", path = "../pakt-spec" }`
  - `pakt-engine` → `pakt-spec` / `pakt-crypto` / `pakt-filters` 同上
  - workspace 内解析仍走 `path`；`cargo package`/`cargo publish` 时 Cargo 去掉 `path`、按精确版本解析。
- 非发布 crate 显式 `publish = false`：`pakt-cli`、`pakt-conformance`（`pakt-fuzz`、`pakt-engine-smoke` 原已设置）；`pakt-cli` 与 `pakt-conformance` 补 `description`。
- 四个库 crate 目录各复制一份与仓库根**字节一致**的 `LICENSE-MIT`、`LICENSE-APACHE`、`NOTICE`，确保 `.crate` 包包含许可证文本。

### 2.2 发布预检脚本与 CI

- 新增 [`tools/check_publish_metadata.py`](../tools/check_publish_metadata.py)（仅 Python 标准库 `tomllib`）：
  - 校验四个可发布 crate 的 `name`/`version`/`description`/`license`/`repository`/`readme`/`documentation`/`keywords`/`categories`；
  - 校验内部依赖集合、精确版本 `=0.0.0-preview.1` 与 `path` 指向；
  - 校验四个 crate 的 `LICENSE-MIT`/`LICENSE-APACHE`/`NOTICE` 与根副本字节一致；
  - 校验四个非发布 crate 的 `publish = false`；
  - 对每个库 crate 运行 `cargo package --list --locked --offline --registry crates-io`，断言包含 `Cargo.toml`/`README.md`/`LICENSE-MIT`/`LICENSE-APACHE`/`NOTICE`/`src/lib.rs`，且不含 `vectors/`、`target/`、`.git/`、`.worktrees/`。
- `.github/workflows/ci.yml` 在 Clippy 后新增步骤 `Publish metadata preflight (library crates)`，在 Ubuntu 用 `python3`、Windows 用 `python` 调用脚本（CI 不传 `--allow-dirty`）。
- 本地 `.venv\Scripts\python.exe tools\check_publish_metadata.py --allow-dirty` 与 WSL `python3 tools/check_publish_metadata.py --allow-dirty` 均可运行。

### 2.3 PaktLZ-HC 定位与文档漂移收敛

- **决策**：`Codec::PaktLzHc` 作为**实验性公开变体**保留（用于 `0x02` 解码兼容与内部实验），但明确不推荐新归档使用、不进入默认/竞速路径、不受公开稳定性承诺保护。
- 代码：`pakt-engine/src/codec.rs`
  - 枚举变体补文档注释（`0x02`、CLI 不暴露、非默认、排除在公开稳定性承诺外、新归档建议用 `PaktLz`/`Zstd`/`Xz`）；
  - `Codec::parse_cli` 不再接受 `"paktlz-hc"`（返回 `None`），与 CLI `pack`/`bench` 已隐藏该入口的口径一致；`Codec::from_codec_id(0x02)` 解码路径与 `PackOptions { codec: Codec::PaktLzHc, .. }` 库内显式打包能力保持不变，归档字节/默认行为不变；
  - 单测断言改为 `parse_cli("paktlz-hc") == None`，并保留 `codec_id() == 0x02` 断言。
- 文档：`pakt-engine/src/lib.rs` crate 文档新增 HC 边界条目；开发指南 §6.6 `Codec` 行、§9 #14、§10.1 `codec.rs` 行同步；README 增加一句 HC 定位。
- 文档漂移修复：
  - 开发指南 §6.4 原句“**不提供**进度回调与取消 token（S4 待……）”已改为指向 §6.10 的 `OperationControl` / `*_with_control` 说明；
  - 开发指南标题状态/日期/参考文档、§2.2 crates.io 依赖示例、§8 D-1 章节、§11.1 门禁列表、§12 修订记录更新到 v1.8；
  - 参考方案标题日期、实施状态、§7、§11 D-1 行更新为已拍板方案 A；
  - README 库使用章节与文档索引更新（明确尚未实际发布，发布前仍用 path）。
- 历史证据记录（S1–S4/补遗/CLI 进度）中“未推送/无远端 CI”保留为当时快照，不改写历史；当前状态由本记录、开发指南与 README 覆盖。

## 3. 验证与证据（2026-12-25，Windows + WSL2 Ubuntu-26.04）

| 检查 | 结果 |
|---|---|
| `cargo fmt --all -- --check`（Windows 与 WSL） | 通过 |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`（Windows 与 WSL） | 通过，无警告（移除冗余 `homepage` 后） |
| `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`（Windows） | 通过 |
| `cargo test --workspace --locked --offline`（Windows） | 通过；`-- --list` 共 **395** 项测试 |
| `cargo test --workspace --locked --offline`（WSL） | 通过；`-- --list` 共 **401** 项测试（含 `cfg(unix)` 用例） |
| `tools/check_publish_metadata.py --allow-dirty`（Windows 与 WSL） | 通过；打包文件清单：`pakt-spec` 23、`pakt-crypto` 19、`pakt-filters` 9、`pakt-engine` 45 个文件；均含 README/LICENSE/NOTICE，无 `vectors/`/`target/` |
| `cargo package -p pakt-spec --offline --locked --allow-dirty --registry crates-io`（完整 verify） | 通过：`Packaged 23 files, 238.0KiB (51.9KiB compressed)`，并在 `target/package/pakt-spec-0.0.0-preview.1` 中编译验证通过 |
| `cargo package -p pakt-crypto --no-verify ...`（发布前） | 预期失败：crates.io 索引中尚无 `pakt-spec 0.0.0-preview.1`（依赖未发布前无法完整打包后序 crate） |
| `actionlint .github/workflows/ci.yml`（Windows） | 本地通过，但本机无 `shellcheck`，未覆盖 ShellCheck 规则。**远端 CI run `51782208010`（提交 `c7d7a2c`）仅 `actionlint` 作业失败**：`Engine consumer smoke` 的 `printf "\\$(printf '%03o' "$new")"` 触发 SC2059；已改为 `octal=$(printf '%03o' "$new"); printf '%b' "\\0$octal"`（字节翻转语义不变），待推送后新 CI 验证 |
| `git diff --check` | 通过（提交前）；提交后工作区干净 |

## 4. 尚未完成 / 边界（不得表述为已完成）

1. **未实际发布到 crates.io**：没有执行 `cargo publish`，没有使用或验证 crates.io token 权限；crate 名在线可用性尚未核对（`pakt-spec`/`pakt-crypto`/`pakt-filters`/`pakt-engine` 是否已被占用需发布前确认）。实际发布须用户明确确认后按 §1 顺序执行。
2. **离线完整打包/验证的固有限制**：离线环境下 `pakt-spec` 已完成完整 `cargo package`（含 verify）；`pakt-crypto`/`pakt-filters`/`pakt-engine` 的完整 `cargo package` 与 `cargo publish --dry-run` 必须在前序 crate 实际发布后按顺序验证（当前尝试 `pakt-crypto --no-verify` 报找不到 crates.io 上的 `pakt-spec 0.0.0-preview.1`）。当前 CI 预检覆盖 manifest 与 `cargo package --list` 文件清单，不替代已发布依赖上的 dry-run。
3. **CI 远端结果未出**：本次改动已本地提交，尚未推送；推送后触发的 GitHub Actions（含新预检步骤）由用户观察，本记录不声称远端 CI 已绿。
4. **docs.rs 页面与 crates.io README 渲染未验证**：要等实际发布后生成。
5. **WSL 未装 `actionlint`**：工作流语法检查只在 Windows 通过；其余 fmt/clippy/test/发布预检在 WSL 实跑通过。
6. **历史证据记录**仍保留“未推送/无远端 CI”字样，属历史快照，不回改。

## 5. 复跑命令与发布前检查清单

```powershell
# 本地（Windows）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
.venv\Scripts\python.exe tools\check_publish_metadata.py --allow-dirty
actionlint .github\workflows\ci.yml
git diff --check

# WSL（Ubuntu-26.04）
rsync -a --delete --exclude target/ --exclude .venv/ --exclude .worktrees/ /mnt/c/Users/ashes68/Desktop/pakt/ ~/pakt/
wsl.exe -d Ubuntu-26.04 -- bash -lc "cd ~/pakt && cargo fmt --all -- --check && cargo clippy --workspace --all-targets --locked --offline -- -D warnings && python3 tools/check_publish_metadata.py --allow-dirty && cargo test --workspace --locked --offline"
```

实际发布（**需用户确认 + crates.io token**；逐条执行并在每条成功后确认 crates.io 可见）：

```powershell
cargo publish --locked -p pakt-spec
cargo publish --locked -p pakt-crypto
cargo publish --locked -p pakt-filters
cargo publish --locked -p pakt-engine
```

发布后：在独立空目录用 `pakt-engine = { version = "=0.0.0-preview.1" }` 建一个最小消费者验证 `cargo build --locked`；确认 docs.rs 四 crate 构建成功；把 README 的“尚未实际发布”改为已发布并记录 crates.io 版本/日期；更新 CHANGELOG。