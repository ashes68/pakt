# Changelog

本项目从 M0 起按小步记录；冻结字节变更必须同步勘误与 `vector_set`。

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