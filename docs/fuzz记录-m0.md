# 契包 Pakt — M0 fuzz 记录（M0-S9b）

日期：2026-12-21
执行环境：Windows（`x86_64-pc-windows-gnu`，`rustc 1.100.0`，stable 工具链）
原始日志：`docs/fuzz-raw-m0.txt`

## 1. 工具与口径说明

本机仅有 stable `x86_64-pc-windows-gnu` 工具链，未安装 `cargo-fuzz`（它依赖 nightly/libFuzzer，Windows GNU 下还需额外构建 libFuzzer runtime）。按 `docs/开发节奏与实施计划-v1.md` M0-S9b 的约定，采用**等价的确定性语料变异驱动**作为 M0 fuzz 证据：

- 新增 workspace crate `crates/pakt-fuzz`（`publish = false`，不引入外部依赖，`#![forbid(unsafe_code)]`）。
- 4 个独立可执行文件分别对应 4 个解析入口；每个进程内循环 N 次，进程级失败即 panic（通过 `catch_unwind` 捕获后保存触发输入到 `fuzz-artifacts/` 并以退出码 101 终止）。
- 随机源：SplitMix64，固定 seed，输入与执行路径完全可复现。
- 运行 profile：`[profile.fuzz]` 继承 release 并开启 `opt-level = 2`、`debug-assertions = true`、`overflow-checks = true`，确保整数溢出与 debug 断言也能暴露。
- 语料：`tools/gen_fuzz_seeds.py` 从冻结黄金向量 `vectors/v0/` 提取 13 个种子文件到 `crates/pakt-fuzz/seeds/`（二进制随仓库提交，可由脚本重新生成）。
- 每轮变异：种子选择（1/100 概率改成纯随机字节）+ 0–12 次随机操作（位翻转、写边界值/随机字节、写 2/4/8 字节边界整数、插入、删除、截断、追加）；约 1/32 保持原始合法种子以持续命中成功解析路径。

**与 cargo-fuzz 的差距（如实披露）**：本驱动不是覆盖率引导的 libFuzzer，无 corpus 进化与 coverage 反馈；它是对 M0 四个解析入口的高强度确定性变异测试。M1 CI 可补充 `cargo-fuzz`（superblock / keyslot / brick+frame / manifest+directory 同名 target）作为增强，不替代本轮证据。

## 2. 四个 target 与覆盖入口

| target | 种子 | 每轮调用 | 最大输入 |
|---|---|---|---|
| `fuzz-superblock` | V0.10a/b 末尾 1024 B 超块双副本 | `Superblock::from_bytes`（两份各 512 B）、`select_from_tail`；约 5/8 轮修复 magic/trailer 并重算 CRC32C 以让深层结构校验看到任意字段组合；`Ok` 时再调 `validate_offsets`；另抽 1/8 轮测截断长度 | 1024 B |
| `fuzz-keyslot` | V0.10a 63 B 明文槽、V0.10b 114 B 口令槽 | `KeySlot::decode`；`Ok` 时校验 `used == slot_len()`，调用 `slot_aad()`，并 encode→decode 往返一致性断言 | 2048 B |
| `fuzz-brick-frame` | V0.08 两块砖、V0.10a 两块明文归档砖、STORE("hello") 帧、STORE(84 B 清单) 帧 | `FrameHeader::decode`（`Ok` 时检查帧后填充零性）；`BrickHeader::decode`（`Ok` 时 `brick_aad()`、`open_brick` 长度校验路径，并以匹配 `stored_len` 的合成头调用 `open_brick` 进入 XChaCha20-Poly1305 认证路径；1/16 轮用完整负载，其余截到 256 B） | 8192 B |
| `fuzz-manifest-directory` | V0.07 最小清单 84 B、V0.13 宽松清单 106 B、V0.10a 目录 32 B | `decode_manifest_min`（`Ok` 时遍历 FILES 条目、对收集到的路径分别跑 `validate_path_list` loose/portable、遍历 EXTENTS）；对输入前 16 个 16 B 块调用 `DirectoryEntry::decode`，`Ok` 时 encode 往返 | 4096 B |

## 3. 运行命令与结果

构建：

```powershell
$env:CARGO_HOME = Join-Path $env:TEMP 'pakt-cargo-home'
cargo build --manifest-path 'C:\Users\ashes68\Desktop\pakt\Cargo.toml' --profile fuzz -p pakt-fuzz --bins --locked
```

执行（工作目录 `C:\Users\ashes68\Desktop\pakt`）：

```powershell
.\target\fuzz\fuzz-superblock.exe        1000000 0x50414b5400000001
.\target\fuzz\fuzz-keyslot.exe            1000000 0x50414b5400000002
.\target\fuzz\fuzz-brick-frame.exe        1000000 0x50414b5400000003
.\target\fuzz\fuzz-manifest-directory.exe 1000000 0x50414b5400000004
```

| target | 迭代次数 | seed | 耗时 (ms) | 退出码 | 结果 |
|---|---:|---|---:|---:|---|
| `superblock` | 1,000,000 | `0x50414b5400000001` | 1478 | 0 | `status=ok`，无 panic |
| `keyslot` | 1,000,000 | `0x50414b5400000002` | 363 | 0 | `status=ok`，无 panic |
| `brick-frame` | 1,000,000 | `0x50414b5400000003` | 2967 | 0 | `status=ok`，无 panic |
| `manifest-directory` | 1,000,000 | `0x50414b5400000004` | 407 | 0 | `status=ok`，无 panic |

合计 **4,000,000 次输入执行**，0 panic，未生成 `fuzz-artifacts/` 崩溃文件。

## 4. 复现方式

```powershell
py tools\gen_fuzz_seeds.py
$env:CARGO_HOME = Join-Path $env:TEMP 'pakt-cargo-home'
cargo build --manifest-path Cargo.toml --profile fuzz -p pakt-fuzz --bins --locked
.\target\fuzz\fuzz-superblock.exe 1000000 0x50414b5400000001
# 其余三个 target 同上表
```

固定 seed 下变异序列与解析结果完全确定；`elapsed_ms` 随机器负载变化，不作为验收门禁。