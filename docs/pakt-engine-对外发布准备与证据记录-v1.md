# `pakt-engine` 对外发布准备与证据记录 v1

> 日期：2026-12-25
> 基线：`main@5bc8728`（Windows 本机 `C:\Users\ashes68\Desktop\pakt`）；workspace `0.0.0-preview.2`（2026-12-25 由 preview.1 升版）
> 提交状态：`50f2199`、`54b02dd`、`5bc8728` 已推送 `origin/main`；`v0.0.0-preview.2` 升版发布提交与 tag 随后推送，发布后验收结果在 §6 回填
> 性质：D-1 决策落地、发布前证据、`v0.0.0-preview.1` 先行发布与 `v0.0.0-preview.2` 实际发布记录
> 依据：[`pakt-engine-API化改造参考方案-v1.md`](pakt-engine-API化改造参考方案-v1.md) §7、[`pakt-engine-开发指南-v1.md`](pakt-engine-开发指南-v1.md) §8、[`backlog.md`](backlog.md)

## 1. 决策：D-1 采用方案 A（crates.io）

2026-12-25 拍板：外部发布形态采用 **crates.io 方案 A**。当时 Pakt 仓库可继续私有；Opakt 开源构建通过 crates.io 依赖，不再依赖本地 `path`。随后按用户指示，Pakt 仓库已于 2026-12-25 开源公开（见 §6.6）。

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
  - README 库使用章节与文档索引更新（发布准备阶段曾标注“尚未实际发布”；2026-12-25 实际发布后已同步改为已发布，见本记录 §3/§4）。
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
| `actionlint .github/workflows/ci.yml`（Windows） | 本地通过，但本机无 `shellcheck`，未覆盖 ShellCheck 规则。**远端 CI 复盘**：run `51782208010`（提交 `c7d7a2c`）仅 `actionlint` 作业失败：`Engine consumer smoke` 的 `printf "\\$(printf '%03o' "$new")"` 触发 SC2059；已改为 `octal=$(printf '%03o' "$new"); printf '%b' "\\0$octal"`（字节翻转语义不变）。修复提交 `54b02dd` 推送后，CI run `51786499301` 六作业全绿（`gate` Ubuntu/Windows、`msrv` Ubuntu/Windows、`supply-chain`、`actionlint`） |
| `git diff --check` | 通过（提交前）；提交后工作区干净 |
| **crates.io 发布**：`cargo publish --locked --registry crates-io -p pakt-spec` | 成功：Packaged 23 files / 238.0 KiB（压缩 51.9 KiB）→ verify → `Published pakt-spec v0.0.0-preview.1`；crates.io API 可见，checksum `cfdb80ddf44f2afbbf22e4b9fa7b981dfa4b2993264ff4075a35dcb3f063834a` |
| **crates.io 发布**：`cargo publish --locked --registry crates-io -p pakt-crypto` | 成功：Packaged 19 files / 138.6 KiB（压缩 37.0 KiB）→ 从镜像下载已发布 `pakt-spec` 完成 verify → `Published`；checksum `3e48e7a76949b3f5d472ce904b6240078f0f8062cdf0452580ec315d44ccb029` |
| **crates.io 发布**：`cargo publish --locked --registry crates-io -p pakt-filters` | 成功：Packaged 9 files / 34.3 KiB（压缩 12.6 KiB）→ verify → `Published`；checksum `a05643e27758e492521c3dbdedfcb960e3217600c703178c4cd72c095bf20305` |
| **crates.io 发布**：`cargo publish --locked --registry crates-io -p pakt-engine` | 成功：Packaged 45 files / 912.7 KiB（压缩 199.3 KiB）→ 从镜像下载已发布 `pakt-crypto`/`pakt-filters` 完成 verify → `Published`；checksum `09c2379b28ca01c57aa41d9716b2ae5a4527681ff437e178a48237f448ab180e` |
| crates.io API 核对（四个 crate） | 四个 `0.0.0-preview.1` 均可查询；`created_at` 依次为 `2026-12-25 12:51:50`、`12:52:14`、`12:52:28`、`12:52:52` |
| 独立空目录消费者验证 | 在仓库外临时目录新建最小二进制项目，仅依赖 `pakt-engine = "=0.0.0-preview.1"`，断言 `Codec::parse_cli("paktlz-hc").is_none()` 与 `parse_cli("paktlz") == Some(Codec::PaktLz)`；`cargo run` 输出 `consumer-ok`，exit 0；临时目录已清理 |
| docs.rs 构建页 | 四个 crate 的 `0.0.0-preview.1` 构建页均显示成功标记（构建耗时约 spec 3s / crypto 8s / filters 3s / engine 9s）；未做浏览器人工视觉巡检 |

## 4. 发布后状态与边界

1. **已实际发布到 crates.io（2026-12-25）**：四个库 crate `0.0.0-preview.1` 均已 `Published`，crate 名与 token 权限已由实际发布验证；token 仅通过进程环境变量 `CARGO_REGISTRY_TOKEN` 传入发布命令，未写入仓库或文档。crates.io 发布不可撤回（只能 yank）；后续版本发布前仍需核对版本号、crate 名占用与 token。
2. **完整打包/verify 已解除限制**：前序 crate 发布后，`pakt-crypto`/`pakt-filters`/`pakt-engine` 均由 Cargo 下载 crates.io 上已发布的内部依赖完成打包 verify 并发布成功。
3. **远端 CI 已绿**：`50f2199`、`54b02dd` 已推送 `origin/main`，run `51786499301` 六作业全绿；preview.1 的发布状态文档同步提交为 `5bc8728`（后续 `v0.0.0-preview.2` 提交 `51b5410` 已推送并 CI 全绿，见 §6）。
4. **docs.rs 与 crates.io 页面**：四个 crate 的 docs.rs 构建页均成功，crates.io API 可见版本与描述；未做浏览器人工视觉巡检与 README 逐段渲染核对。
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

实际发布（**2026-12-25 已按序执行成功**；token 通过进程环境变量传入，不写入仓库）：

```powershell
$env:CARGO_REGISTRY_TOKEN = '<crates.io token>'
cargo publish --locked --registry crates-io -p pakt-spec
cargo publish --locked --registry crates-io -p pakt-crypto
cargo publish --locked --registry crates-io -p pakt-filters
cargo publish --locked --registry crates-io -p pakt-engine
```

注：本机 `%USERPROFILE%\.cargo\config.toml` 将 `crates.io` source 替换为 `rsproxy-sparse`，因此发布命令显式加 `--registry crates-io`；前序 crate 发布后，后序 crate 的 verify 从 `rsproxy-sparse` 镜像下载已发布内部依赖并通过。

发布后验收（已执行）：在独立空目录用 `pakt-engine = { version = "=0.0.0-preview.1" }` 建最小消费者验证 `cargo run`（输出 `consumer-ok`，exit 0，临时目录已清理）；crates.io API 查询四个版本与 checksum；docs.rs 四个 crate 构建页确认成功；README、CHANGELOG、开发指南 v1.9、参考方案、backlog、开发进度与实施计划已同步发布状态。

## 6. `v0.0.0-preview.2` 升版发布与验收（2026-12-25）

### 6.1 版本、提交与远端发布

- **版本升级**：`[workspace.package] version` 由 `0.0.0-preview.1` 改为 `0.0.0-preview.2`；`pakt-crypto`/`pakt-filters`/`pakt-engine` 对内部库的精确依赖 pin 改为 `=0.0.0-preview.2`（保留 workspace `path` 双写）；`cargo metadata --offline` 后 `Cargo.lock` 仅 8 个内部包版本从 preview.1 同步为 preview.2，第三方锁定未变。
- **发布提交**：`51b5410`（`release: publish v0.0.0-preview.2 with refreshed docs`）已推送 `origin/main`；Git 附注标签 `v0.0.0-preview.2` 已创建并推送。
- **GitHub Release**：<https://github.com/ashes68/pakt/releases/tag/v0.0.0-preview.2>（pre-release，无构建资产；首页文案由 `main` 根 `README.md` 渲染）。
- **文档同步**：`README.md` 主页文案（能力概览、快速上手、Rust API 示例、四 crate 职责表、文档索引）、`SECURITY.md` 报告范围、`docs/pakt-engine-开发指南-v1.md`（v1.10）、参考方案、backlog、开发进度、实施计划、预览版功能与风险报告、路线图与 `CHANGELOG.md` 均更新到 `0.0.0-preview.2`。

### 6.2 发布前本地门禁（Windows）

| 检查 | 结果 |
|---|---|
| `cargo fmt --all -- --check` | 通过 |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 通过，无警告 |
| `cargo test --workspace --locked --offline` | 通过；`-- --list` 共 **395** 项测试（与 preview.1 基线一致） |
| `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline` | 通过 |
| `tools/check_publish_metadata.py`（提交后无脏工作区） | 通过；四库打包清单文件数仍为 spec 23 / crypto 19 / filters 9 / engine 45 |
| `cargo build --release --workspace --locked --offline` + `pakt --version` | 通过；输出 `pakt 0.0.0-preview.2 (PAKT-1)` |
| `actionlint .github/workflows/ci.yml` | 通过（exit 0；本机仍无 `shellcheck`） |
| `git diff --check` | 通过 |

### 6.3 crates.io 发布（按依赖顺序）

四条 `cargo publish --locked --registry crates-io -p <crate>` 均完成打包 / verify / `Published`；crates.io API 查询结果如下：

| crate | 版本 | 压缩包体量（打包输出） | checksum | created_at（API 原样） |
|---|---|---|---|---|
| `pakt-spec` | `0.0.0-preview.2` | 23 files / 238.6 KiB（52.1 KiB 压缩） | `bc15fb660573e37baab7be701b1a2a75c8bddce12811d816782db197ebdbc647` | `2026/12/25 13:15:01` |
| `pakt-crypto` | `0.0.0-preview.2` | 19 files / 139.2 KiB（37.2 KiB 压缩） | `0799c4b649691bfcc2a7b310f263e4dabe3f30cb673af0ed2a6e497fae6c9a1c` | `2026/12/25 13:15:28` |
| `pakt-filters` | `0.0.0-preview.2` | 9 files / 35.0 KiB（12.7 KiB 压缩） | `140760df32df0945489118bd98082b55cee0d4c8a4bf36cd13a8981ce3d0e67b` | `2026/12/25 13:15:46` |
| `pakt-engine` | `0.0.0-preview.2` | 45 files（verify 通过） | `d5d7d403c792832fba74dca0c27ecdb28320bb2feb145e55ea887a353260e471` | `2026/12/25 13:16:15` |

四个版本 API 返回 `yanked=False`。发布 token 仅通过进程环境变量 `CARGO_REGISTRY_TOKEN` 传入命令，未写入仓库或文档。

### 6.4 发布后验收与远端 CI

| 项目 | 结果 |
|---|---|
| crates.io API | 四个 crate 的 `0.0.0-preview.2` 均可查询，版本号与 checksum 见 §6.3 |
| 独立空目录消费者 | 仓库外临时目录仅依赖 `pakt-engine = "=0.0.0-preview.2"`；断言 `Codec::parse_cli("paktlz-hc").is_none()` 与 `parse_cli("paktlz") == Some(Codec::PaktLz)`；`cargo run` 输出 `consumer-ok`，exit 0 |
| docs.rs | 四个 crate 构建成功（构建日志均生成 `doc/<crate>/index.html`）：`pakt-spec` build #6183776 耗时约 3s、`pakt-crypto` #6183779 约 9s、`pakt-filters` #6183789 约 3s、`pakt-engine` #6183793 约 10s；未做浏览器人工视觉巡检 |
| 远端 CI（`51b5410`） | run `51790736505` 六作业全绿：`gate` Ubuntu / Windows、`msrv` Ubuntu / Windows、`supply-chain`、`actionlint`；<https://github.com/ashes68/pakt/actions/runs/51790736505> |

### 6.5 边界说明

- 本次升版为版本号与文档 / 主页同步，未改动协议字节、编解码实现与依赖；未在 preview.2 标签上重跑 10 GiB 大语料、24h fuzz、deny/audit 等长期门禁，风险边界沿用 [`预览版功能与风险报告-v1.md`](预览版功能与风险报告-v1.md)。
- `docs/预览版功能与风险报告-v1.md` 主体仍是 preview.1 固定候选 `214952d` 的历史证据，已在顶部注明 preview.2 仅升版重发。
- crates.io 发布不可撤回（只能 yank）；若曾在本对话中暴露过 token，建议按 crates.io 控制台流程轮换，本文不记录任何凭据。

### 6.6 仓库开源（2026-12-25）

- **可见性变更**：`gh repo edit ashes68/pakt --visibility public --accept-visibility-change-consequences` 执行成功；`gh repo view` 回读 `visibility=PUBLIC`、`isPrivate=false`、`isArchived=false`、默认分支 `main`。未认证访问 `https://github.com/ashes68/pakt` 与 `raw.githubusercontent.com/ashes68/pakt/main/README.md` 均返回 HTTP 200，README 已显示开源口径。
- **开源前检查**：按常见凭据模式扫描 HEAD 未发现 GitHub token、crates.io token、私钥或云密钥内容；全量历史搜索聊天中出现过的 crates.io token 值无命中；仓库内仅保留 `<crates.io token>` 环境变量占位符。CI 工作流 `permissions: contents: read`，触发为 `push`（`main`）、`pull_request`、`workflow_dispatch`，无 `secrets.*` 引用。
- **文档提交**：`68779c3`（`docs(open-source): prepare public repository wording and license notes`）已推送 `origin/main`；同步 README、SECURITY、CHANGELOG、backlog、开发指南 v1.11、开发进度、路线图、预览版风险报告与 API 化参考方案。代码、协议字节、向量、依赖与版本号未变，`v0.0.0-preview.2` tag/Release 与 crates.io 四个库 crate 保持不变。
- **边界**：仓库开源不等于预览版或稳定版发布门禁通过；`A5-WIN-STARTUP`、10 GiB / 24h fuzz 等长期门禁、deny/audit 与独立安全审计仍未闭合，按[预览版功能与风险报告](预览版功能与风险报告-v1.md)与[路线图](路线图与预览版退出条件-v1.md)如实披露。