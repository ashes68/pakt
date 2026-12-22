# Changelog

本项目从 M0 起按小步记录；冻结字节变更必须同步勘误与 `vector_set`。

## M1（2026-12-22 ~ ）— 可用归档 MVP

### M1-S3 完整路径安全、`--loose-names` 与落盘元数据（2026-12-22）

- 依赖：`pakt-spec` 精确 pin `unicode-normalization = "=0.1.26"`（`(MIT OR Apache-2.0) AND Unicode-3.0`）与 `caseless = "=0.2.2"`（MIT）；`deny.toml` 白名单加入 `Unicode-3.0`；`pakt-spec` 增加 `extern crate alloc` 并使用迭代器形式避免多余分配；`Cargo.lock` 新增 `caseless`、`unicode-normalization`、`tinyvec`。
- `pakt-spec::name_policy`：按勘误 E06 完整实现：
  - 所有策略继续强制 UTF-8、路径/组件长度与深度、`.`/`..`/空段、尾随空格/点、非法字符与控制字符（U+0000–U+001F、U+007F）、Windows 保留设备名（含扩展名、`CONIN$`/`CONOUT$`、`COM¹²³`/`LPT¹²³`）；`policy=0` 仍拒绝完全相同的重复路径；
  - `policy=1` 要求每个组件已 NFC（`is_nfc_component`），以 `K(c)=NFC(default_case_fold(NFC(c)))` 计算组件键与整条路径键（`path_key`，完整折叠覆盖 `ß→ss`、连字 `ﬃ→ffi`、希腊 sigma 等）；路径键碰撞（含文件/目录）`E_PATH`；
  - 新增 `validate_tree_paths`：在路径策略校验后检查“文件条目为另一条目祖先”的冲突（`policy=1` 用折叠键组件，`policy=0` 用原始组件）；新增 `normalize_component_nfc` / `normalize_path_nfc` 供打包端归一化。
- `pakt-cli` 归档层：`M1PackOptions` 新增 `name_policy`（默认 1，仅接受 0/1）；builder 改用 `validate_tree_paths` 并写入 `META.name_policy`；`verify_and_open` 接受 policy 0/1（移除仅接受 policy=1 的限制）并在 `VerifiedArchive` 暴露 `name_policy`；清单路径校验统一走 `validate_tree_paths`。负向测试覆盖伪造的 `../x`、盘符/ADS/反斜杠/尾点/控制字符/保留名/非 NFC 路径、折叠碰撞、文件祖先冲突与非 1/2 条目类型。
- `pack` CLI：新增 `--loose-names`（帮助文案标注“不承诺跨平台、Windows 默认拒绝解压”），产出 `name_policy=0`；默认 policy1 在收集阶段逐组件 NFC 归一化后再写入（NFD 源名存为 NFC，NFC/NFD 源名碰撞拒绝 `E_PATH`）；目录递归深度上限对齐规范 256。
- `extract` / `fsutil`：
  - Windows 上 policy0 归档在创建输出目录/写任何文件前做路径键相等与文件祖先键碰撞预检，命中返回 `E_PATH`；Linux 允许大小写/NFC 并存名落盘；
  - 目标根目录经 `canonicalize` 得到绝对路径（Windows 为 `\\?\` verbatim），通过路径策略校验后支持 >260 字符长路径落盘（T19）；
  - 文件使用同目录 `.pakt-tmp-*` 临时文件两阶段写入，`sync_all` 前恢复文件 mtime 再原子改名（目标已存在拒绝不覆盖，失败由 `TempGuard` 清理）；目录条目在全部落盘后按深度降序（后序）恢复 mtime；mtime 设置失败仅打印非致命告警。
- 测试补充（+9）：`pakt-spec` 新增 NFC/完整折叠/路径键/文件祖先/重复路径单测；`pakt-cli` 新增 builder policy0/portable 与伪造归档负向单测，CLI 集成新增 policy0 大小写/NFC 碰撞与 Windows 预检拒绝、policy1 NFC 归一化、文件与目录后序 mtime、>260 字符长路径（Windows 实测）、Unix 保留名/冒号/反斜杠与符号链接拒绝（`#[cfg(unix)]`，由 ubuntu CI 执行）。
- 本地门禁（Windows，rustc 1.100.1 / MSVC）：`cargo fmt --check`、clippy `-D warnings`、`cargo test --workspace --locked` **135 passed, 0 failed**（`pakt-cli` 单测 34 + CLI 集成 11 + `pakt-conformance` 10 + `pakt-crypto` 24 + `pakt-spec` 52 + 属性 4）、`pakt-vectors check vectors/v0` 13/13、`vectors/v1` 1/1、release CLI 构建、`cargo deny check`（四种检查 ok，既有 `cpufeatures` 双版本 warning）、`cargo audit --deny warnings`（46 包 0 漏洞）全部通过。
- 兼容与边界：`docs/spec-pakt-1.md`、`vectors/v0/` 与 M0 黄金向量逐字节不变；未新增 `vectors/v1` 条目；本轮未推送，Linux 侧新增断言（目录 mtime / policy0 并存落盘 / 保留名）待 GitHub Actions 验证；zstd/XZ 透传、`--codec` 与 10 GiB 基准留 M1-S4/S5。

### M1-S2 多帧砖、多文件闭环与 EXTENTS 排序修正（2026-12-22）

- `pakt-spec`：新增 `FrameHeader::decode_m1`（强制 `frame_flags=0`/`filter_count=0`/STORE `param_count=0`、`raw_len ∈ [1,max_frame_raw]`、STORE `body_len==raw_len`；0x10/0x11 留 S4）；EXTENTS 规范排序键修正为 `(entry_index, brick_index, raw_offset)` 严格升序（跨砖时 `raw_offset` 可回退），并更新勘误 E03 说明与单测。
- `pakt-cli`：`layout::parse_brick_frames` 实现普通砖多帧 STORE 解析、砖逻辑流拼接与填充边界；`verify_and_open_source` 支持多文件 FILES/EXTENTS 校验（跨帧/重叠/长度/entry_index/目录 extent/空文件/空目录等负向表全拒）；新增确定性 `build_m1_archive(_with_options)`（多文件、共享砖、跨帧/跨砖、空文件/空目录、M1 `pakt-m1` 元数据）；CLI `pack` 支持多输入与目录递归（拒绝符号链接/非普通文件）、新增 `list`、`extract` 创建目录/空目录、`verify` 逐条输出。
- 兼容与边界：M0 黄金向量逐字节不变；`vectors/v0` 与 `docs/spec-pakt-1.md` 未改；未新增依赖/向量；完整 NFC/折叠/保留名、`--loose-names`、zstd/XZ 与按需随机提取端到端验收留后续步骤。
- 测试与门禁：**126 passed, 0 failed**（较 M1-S1 +10）；fmt/clippy `-D warnings`/vectors v0 13/13 + v1 1/1/release CLI/cargo-deny/cargo-audit/actionlint 本地通过；M1-S1 已推送 `9d65211` 且用户确认 GitHub Actions 全绿；M1-S2 尚未推送。

### M1-S1 多砖清单与位置读（2026-12-22）

- `pakt-spec`：新增通用 `decode_manifest`（节 ID 严格升序、重复/乱序 `E_CANON`、未知节按长度跳过、缺必需节或节尾多余字节 `E_FORMAT`）；保留 `decode_manifest_min`。
- `pakt-cli`：新增 `BrickSource` 位置读 trait、`MemorySource`、`FileSource`；新增 `layout` 模块（M1-E02 目录静态校验、固定三步 O(1) 读砖、M1-E07 世代链只读校验、单帧 STORE 解析、M1-E01 多砖清单切片/拼接）；`verify_and_open_source` 接入上述流程并移除 M0 固定单砖清单/末尾限制，保留 `vectors/v0` 与 M0 归档逐字节兼容。
- `pakt-conformance` + `vectors/v1/`：新增 V1.00 向量（281 B 清单跨两砖、3 砖、13,519 B 明文归档，SHA-256 `366f85ae…b0d442e`）及 1 行 `MANIFEST.txt`；`pakt-vectors check` 支持 v0/v1 目录路由；CI Golden vectors 同时检查 v0 与 v1。
- 测试：**116 passed, 0 failed**（较 M0 基线 +16）；fmt/clippy `-D warnings`/cargo-deny/cargo-audit/actionlint 本地通过；独立 Python 复现暂仍只覆盖 v0；推送 `9d65211` 后用户确认 GitHub Actions 三作业全绿（未记录 run ID）。

### 工具链补丁（2026-12-22）

- 新增 `rust-toolchain.toml`：仓库固定 Rust `1.100.1` + rustfmt/clippy；CI `RUST_TOOLCHAIN` 同步为 `1.100.1`。
- Windows 本机 `rustup` 默认宿主切到 `x86_64-pc-windows-msvc`，默认工具链切到 `1.100.1-x86_64-pc-windows-msvc`（并补装 Android targets）；`README.md`、`docs/Pakt-M1-勘误-v0.1.md` E09 与 `docs/开发进度.md` 同步。
- 不涉及格式字节、错误码、依赖、测试或向量变化；本地门禁结果见 `docs/开发进度.md`；CI run `50938095824` 三作业全绿（windows gate / ubuntu gate / supply-chain）。

### M1-S0 范围冻结与 CI

- 新增 `docs/M1范围冻结-v1.md`：范围决定 D-M1-01..10、冻结验收表 M1-A1..A12、小步拆分 M1-S0..S6、非目标与风险。
- 新增 `docs/Pakt-M1-勘误-v0.1.md`：多砖清单、BrickDirectory 位置读/静态校验、多帧与 EXTENTS、zstd/XZ 参数子集与拒绝路径、NFC/大小写折叠、世代链只读、边界与依赖固定。
- 新增 `docs/backlog.md`：暂缓项与归属。
- 新增 `.github/workflows/ci.yml`：ubuntu-latest + windows-latest 矩阵（fmt、clippy `-D warnings`、test `--locked`、`pakt-vectors check`、release CLI 构建 + 冒烟、干净 venv 独立 Python 复现）+ supply-chain job（cargo-deny 0.22.3、cargo-audit 0.23.0 `--deny warnings`）；固定 rustc 1.100.0、Python 3.13 与各 action 版本。
- 新增 `.gitattributes`（`* text=auto eol=lf`）：修复 Windows runner CRLF 检出导致 `vectors/v0` 逐字节校验失败；CI run `50926196535` 三作业全绿。
- 不涉及格式字节、错误码、向量或 crate 依赖变化；测试仍为 100 passed。

## M0（2026-12-21 ~ 2026-12-22）— 首版规格骨架与最小闭环

### Added

- Cargo workspace：`pakt-spec`（`no_std`、`forbid(unsafe_code)`）、`pakt-crypto`、`pakt-conformance`、`pakt-cli`、`pakt-fuzz`。
- PAKT-1 M0 冻结规范草案：`docs/spec-pakt-1.md`（字节表、密钥派生、错误码、向量附录）。
- 13 条黄金向量 `vectors/v0/` + `MANIFEST.txt`；Rust 生成/校验器 `pakt-vectors gen|check`；独立 Python `tools/verify_vectors.py`（`ALL 13 VECTORS OK`）。
- 最小 CLI：`pakt pack/extract/verify/inspect`（单文件；明文、口令、口令+密钥文件槽；两阶段落盘；统一错误码退出）。
- 双 Superblock 副本（末尾 1024 B 主份 + 镜像）及单份损坏自愈选择；`E_LOCAL_BUDGET` 解码内存预检。
- 可复现证据：
  - `docs/错误码负向覆盖表-v1.md`：22 个错误码覆盖（21 运行时 + `0x16` 登记）。
  - `tools/audit_tamper.py`：V0.10a/10b 逐字节篡改审计（9910 次 `pakt verify`，`ALL TAMPER AUDITS OK`）。
  - `crates/pakt-fuzz`：4 入口 × 1,000,000 次确定性变异，0 panic（`docs/fuzz记录-m0.md`）。
  - `tools/bench_m0.py`：8 MiB 明文 verify 峰值 RSS 22,616 KiB（门禁 24,576 KiB）；`docs/m0-bench.md`。
  - 依赖策略 `deny.toml`、cargo-deny 0.22.3（全部 ok）、cargo-audit 0.23.0（0 漏洞）；`docs/m0-deps-audit.md`。
- 签核与交接：`docs/M0签核记录-v1.md`、`docs/M1交接清单-v1.md`。

### Changed

- 项目命名统一为 **Pakt**（不设中文名）：后缀 `.pakt`、规范代号 `PAKT-1`；清理 README、文档与注释中的旧中文名，原设计/勘误文档文件统一改为 `Pakt-*.md`，不涉及格式字节、向量或 API。
- 清单最小长度由文档旧算 85 B 勘误为 84 B（`generator = "pakt-m0"` 为 7 B，勘误 v0.4.1）；归档总长与偏移不变。
- `pakt inspect` 新增 `--all-fields`，输出完整 28 个超块字段与派生偏移，供规范字段核对。
- M0 合计 **100 个 Rust 测试通过**（含新增 4 个无依赖确定性属性测试），fmt/clippy 全绿。

### Known boundaries

- 尚不支持多文件/多砖清单、多帧、随机访问、zstd/XZ 透传、完整路径安全（M1）；`suite 2`、`pakt keygen`/收件人槽、签名、FEC 属后续里程碑。
- 远程仓库与 CI 尚未创建；M0 证据为 Windows 开发机本地记录。
- fuzz 为确定性变异驱动（非 coverage-guided）；属性测试未引入 proptest crate。