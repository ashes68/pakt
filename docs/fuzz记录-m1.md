# Pakt — M1 fuzz 记录（M1-S6a）

日期：2026-12-22
执行环境：Windows（`x86_64-pc-windows-msvc`，`rustc 1.100.1`）
原始日志：`docs/fuzz-raw-m1.txt`

## 1. 工具与口径

- 沿用 M0 的 `crates/pakt-fuzz` 确定性语料变异驱动（SplitMix64、固定 seed、`[profile.fuzz]` release + debug assertions + overflow checks、`catch_unwind` 捕获 panic）。
- 本驱动**不是**覆盖率引导的 libFuzzer/cargo-fuzz；本轮未执行 24h coverage-guided fuzz，也不将其表述为已完成。M1-A12 验收口径为确定性变异每入口 `>=10^6` 无 panic。
- M1 在 M0 四个入口基础上新增 3 个入口，共 **7 个入口**：
  - 既有：`fuzz-superblock`、`fuzz-keyslot`、`fuzz-brick-frame`、`fuzz-manifest-directory`。
  - 新增：`fuzz-codec-passthrough`（ZSTD/XZ 透传 `decode_frame_body`，含合法 zstd/xz 种子、随机/边界 raw_len 与预算）、`fuzz-multiframe`（`parse_brick_frames` + `decode_single_frame_raw`，合法多帧 STORE 种子 + M0 砖/帧种子）、`fuzz-manifest-multibrick`（`verify_and_open` + `verify_archive_source_full`，V1.00 多砖清单归档作为种子）。
- 种子：`tools/gen_fuzz_seeds.py` 从 `vectors/v0` 与 `vectors/v1` 生成；新增 `crates/pakt-fuzz/seeds/archive_v100.bin`（13,519 B，来自 V1.00 归档十六进制）。
- `pakt-fuzz` 新增对 `pakt-cli` 的依赖，仅用于复用公开编解码/流式校验入口；无新增第三方 crate。

## 2. 运行命令与结果

构建：

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;" + $env:Path
cargo build --locked --profile fuzz -p pakt-fuzz --bins
```

执行（工作目录仓库根）：

```powershell
.\target\fuzz\fuzz-superblock.exe        1000000 0x50414b5400000001
.\target\fuzz\fuzz-keyslot.exe            1000000 0x50414b5400000002
.\target\fuzz\fuzz-brick-frame.exe        1000000 0x50414b5400000003
.\target\fuzz\fuzz-manifest-directory.exe 1000000 0x50414b5400000004
.\target\fuzz\fuzz-codec-passthrough.exe  1000000 0x50414b5400000005
.\target\fuzz\fuzz-multiframe.exe         1000000 0x50414b5400000006
.\target\fuzz\fuzz-manifest-multibrick.exe 1000000 0x50414b5400000007
```

| target | 迭代次数 | seed | elapsed_ms | 退出码 | 结果 |
|---|---:|---|---:|---:|---|
| `superblock` | 1,000,000 | `0x50414b5400000001` | 1521 | 0 | `status=ok`，无 panic |
| `keyslot` | 1,000,000 | `0x50414b5400000002` | 355 | 0 | `status=ok`，无 panic |
| `brick-frame` | 1,000,000 | `0x50414b5400000003` | 2901 | 0 | `status=ok`，无 panic |
| `manifest-directory` | 1,000,000 | `0x50414b5400000004` | 479 | 0 | `status=ok`，无 panic |
| `codec-passthrough` | 1,000,000 | `0x50414b5400000005` | 466 | 0 | `status=ok`，无 panic |
| `multiframe` | 1,000,000 | `0x50414b5400000006` | 484 | 0 | `status=ok`，无 panic |
| `manifest-multibrick` | 1,000,000 | `0x50414b5400000007` | 3763 | 0 | `status=ok`，无 panic |

合计 **7,000,000 次输入执行**，0 panic，未生成 `fuzz-artifacts/` 崩溃文件。`elapsed_ms` 随机器负载变化，不作为验收门禁。

## 3. 同步补齐的负向测试

- `crates/pakt-cli/src/archive.rs` 新增 `m1_file_content_hash_matches_and_mismatch_are_enforced`：
  - 用 `build_custom_m1_archive` 构造携带 `FILE_FLAG_HASHED` + 正确 `content_hash` 的明文归档，验证 `verify_and_open`、`verify_archive_source_full`、`ArchiveReader::stream_file` 三条路径均接受且内容一致。
  - 翻转 `content_hash` 一字节后，三条路径均返回 `E_HASH_MISMATCH`（流式读取在写出前拒绝）。
- workspace 测试总数由 156 增至 **157**。

## 4. 边界

- 确定性变异驱动没有覆盖率反馈/corpus 进化；本轮只证明固定 seed 下 7 个入口各 1,000,000 次输入无 panic，不宣称覆盖率或 24h coverage-guided 结论。
- `fuzz-manifest-multibrick` 的种子为单个 V1.00 多砖清单归档；其余多文件/压缩形态由 M1 单测与集成测试覆盖，后续可按需扩充种子。