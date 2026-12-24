# Pakt — M3-S4a 全量回归与证据矩阵 v1

日期：2026-12-23。验证基线：`main` / `aef7d0d7b73064d066511a45262204705c7324e7`（S3d/S3e 已推送）。M2 对照：`f41d33f444c1d862ba5e84dd915bde4c08130082`。原全量门禁开跑前工作树干净；A5 补证开跑时仅有 S4a 证据和勘误文档变更。本文件是 S4a 证据整理，**不是 M3 或 α 签核**。S4a 只记录测试与差异处置；S4b 本地准备见 [M3 签核准备记录](M3签核记录-v1.md)，不代表正式签核或推送。

## 本轮门禁

| 环境 | workspace | 构建门禁 | 向量 |
|---|---|---|---|
| Windows x64 MSVC；Rust 1.100.1、Python 3.15.3 | 328 通过 / 0 失败 / 0 忽略 | fmt、Clippy `-D warnings`、workspace release 通过 | Rust 逐字节检查与独立 Python v0–v9 通过 |
| WSL Ubuntu-26.04 x86_64 GNU；Rust 1.100.1、Python 3.14.4 | 333 通过 / 0 失败 / 0 忽略；含 POSIX 权限/符号链接用例 | 同上 | 同上 |

- 原始记录：[M3-S4a门禁原始输出-v1.txt](M3-S4a门禁原始输出-v1.txt)。Rust 按 v0–v9 返回 13 / 1 / 3 / 3 / 2 / 3 / 2 / 7 / 6 / 7（47 个向量文件，不是子用例数）；`pakt-vectors check` 按字节比较重新生成的向量及 `MANIFEST.txt`。Python 使用工作区既有的锁定验证环境，独立校验发布向量、不调用 Rust/CLI；不把它称为全功能独立实现或审计。
- 本地命令：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo test --workspace --locked --offline`、`cargo build --workspace --release --locked --offline`，随后逐版运行 `pakt-vectors check vectors/vN` 及 `tools/verify_vectors.py` / `tools/verify_vectors_v1.py` 至 `tools/verify_vectors_v9.py`。WSL 复用原 S3e fail-fast 脚本，它读取同一工作区，原输出中的 `LINUX_S3E_GATES_OK` 是沿用的脚本标记；外层核对了 S4a 提交并追加 `WSL_S4A_GATES_OK`。
- Windows `actionlint .github/workflows/ci.yml`、`cargo deny --offline check`、`cargo audit --no-fetch --deny warnings` 均退出 0。deny 四类通过，保留既有重复依赖告警；audit 用本地公告库载入 1,683 条公告、扫描 86 个依赖。本地离线判断仅对该公告库快照有效，不能当实时公告或独立安全审计。
- 远端 [CI #51309452986](https://github.com/ashes68/pakt/actions/runs/51309452986) 的 `headSha` 与本轮基线完全一致。**最终状态：`completed/success`，四作业全部成功。** 触发于 `2026-12-23T10:27:53Z`，最终更新 `10:38:20Z`；`supply-chain` / `actionlint` / `gate (ubuntu-latest)` / `gate (windows-latest)` 分别于 `10:28:24Z` / `10:28:35Z` / `10:32:06Z` / `10:38:19Z` 完成。`gh run watch --exit-status` 返回 0；`actionlint` 作业有找不到 `go.mod` 的 Go 缓存恢复注记，不影响 lint 或作业成功。远端供给链和本地离线供应链分别记录；此 run 对应已推送的实现，不对应未提交的 S4a 文档。

### M3 新解析入口（Windows）

`cargo build --profile fuzz --locked --offline -p pakt-fuzz` 指定下列 4 个 bin；每个以 `1000000 <seed>` 调用。

| 入口 | seed | 迭代 | 本轮结果 |
|---|---|---:|---|
| `fuzz-signature-block` | `0x50414b5400000007` | 1,000,000 | `status=ok`，0 panic |
| `fuzz-fec-table` | `0x50414b540000000d` | 1,000,000 | `status=ok`，0 panic |
| `fuzz-fec-repair` | `0x50414b540000000e` | 1,000,000 | `status=ok`，0 panic |
| `fuzz-rekey-history` | `0x50414b540000000f` | 1,000,000 | `status=ok`，0 panic |

合计 4,000,000 次确定性变异。CI 每平台只跑两个 FEC 入口和 rekey 各 100,000 次 smoke；签名入口的本轮百万次证据来自本地。M2 旧入口的历史百万次证据见 [M2 fuzz 记录](fuzz记录-m2.md)，未计入本轮。以上轮数、接受数和原始用时不是覆盖率、性能或安全结论，也不是 coverage-guided/24h fuzz。

## M3-A1～A6

验收依据：[M3 范围冻结 §4](M3范围冻结-v1.md#4-m3-验收表冻结)、[实施计划 §5](开发节奏与实施计划-v2.md#5-m3-s4-全量回归签核与交接)；功能冻结引用 [E-M3-03/04/05](Pakt-M3-勘误-v0.3.md)。

| 项 | S4a 判断 | 当前证据与边界 |
|---|---|---|
| **A1：M2 兼容及默认字节** | **冻结夹具与当前 CLI 默认回归通过** | `git diff f41d33f HEAD -- docs/spec-pakt-1.md vectors/v0 … vectors/v6 crates/pakt-spec/src/error.rs` 所列冻结路径无差异。v0–v6 双实现复跑；V6.00/V6.01 在固定元数据下逐字节重生成 M2 明文 STORE、无签名/无 FEC 的默认哈希和退出夹具；V3.02 覆盖 DICTS/SOLID 归档。`competition_reproduces_whole_archive_with_fixed_metadata`、`parallel_verify_matches_sequential_across_codecs_filters_and_dict_solid`、`cli_threads_validate_and_match_single_thread_outputs`、`selected_member_extraction_ignores_unrelated_brick_tamper` 通过。M2 的 239 项是历史计数，两端本次执行的是现行整个 workspace，不以新计数冒充对旧测试清单逐名比对。不将 v7 签名夹具当作 M2 默认夹具，也不声称随机元数据的两次生产打包天然字节相同。22 个错误码不变，下表逐码核对。 |
| **A2：SignatureBlock、双签与信任** | **功能/互操作证据齐备** | E-M3-03；v7.00–v7.06、`structural_mutations_map_to_format`、`deterministic_double_signature_verifies_and_both_sigs_are_required`、`cli_pack_sign_key_verify_trust_list_extract_inspect`、`cli_sign_preserves_fields_is_deterministic_and_validates_input`、`cli_signed_tamper_and_error_order`。覆盖 5405 B、算法条目顺序/长度、指纹、双签、任一失败/结构错误区分、signed T22、确定性重签及 `--trust` 不替代验签。Windows 入口百万轮；锁定 `ed25519-dalek=3.0.0` / `ml-dsa=0.1.3`，`cargo metadata` 声明 MSRV 1.85 / 1.87，workspace 声明 1.89；双平台实编是 Rust 1.100.1，未单独用 1.89 编译。签名不防整档回滚或截断。 |
| **A3：FEC/repair** | **功能/互操作证据齐备；正常路径开销见下文** | E-M3-04；`rs_normative_single_byte_vectors_and_matrix`（两个规范例）、`rs_encode_and_erase_decode_round_trip_for_representative_k_r`、`rs_rejects_too_many_erasures_and_bad_shapes`、`fec_verify_rejects_table_canon_and_manifest_cross_field_refs`、`fec_solid_group_is_one_segment_and_excludes_dictionary_brick`、`pack_fec_4_2_layout_parity_mac_signature_and_password_combos`；v8.00–v8.05 及两个入口各百万轮。`repair_no_key_structural_roundtrip_and_failure_matrix` / `repair_keyed_locates_and_restores_every_damage_class` / `repair_keyed_failure_mapping_preserves_original` 核对原地修既有砖、超 r 拒绝、失败保留原档及有密钥认证。FEC 默认关，显式开启；无密钥只处理已定位擦除，不证明真实性或识别静默位翻转；有密钥以 AEAD 定位并验 `parity_mac`，完成后正常校验。预算行为断言通过；下文的体积/耗时只适用于已采样夹具，不外推峰值内存。 |
| **A4：rekey 与历史槽清零** | **功能/互操作证据齐备；未注入系统层故障** | E-M3-05；v9.00–v9.06；`password_rotation_preserves_dek_and_older_credentials_only_open_history`、`recipient_rotation_checks_every_new_slot_and_password_interoperation`、`cli_rekey_requires_explicit_signature_decision_and_preserves_fec`、`cli_rekey_rotates_between_password_and_multiple_recipients`、`shred_zeroes_all_ancestor_slots_and_only_those_bytes`、`shred_rejects_deep_ancestor_damage_before_the_first_write`。验证 DEK 与数据/清单砖不变、复制目录/FEC、签名重签或显式丢弃、旧凭据默认仍可用历史代、双开关仅对新 OUT 的已验证祖先槽写零、新凭据仍可用。显式凭据；同目录临时文件 `sync_all` 后硬链接无覆盖发布；已测试竞争目标和注入写入失败。清零不是物理擦除，不擦源/备份/快照/SSD/COW 残留，不防回滚，不补救已泄露的 DEK。 |
| **A5：默认/性能/资源** | **默认功能回归通过；Windows 启动差异接受延期，A5 不判 PASS** | S4a 原始 STORE fixture、G1（显式 PaktLZ codec-only 基准）、desktop KDF、四项整砖堆峰值等仍按原口径有效；G1 不是无参数 CLI 默认的证据。54.6 MB 默认哈希 PaktLZ 中位未越线；无哈希 PaktLZ/XZ 后续定向复查中，XZ 单成员 t4 历史中位 −7.42%，同批原版/探针复核未再出现该中位降幅，仍有单轮越线。10 GiB 同一重建 STORE 档五轮对照已完成，三项原始提取中位越线；分段复查中单成员 t1 中位不再越线，单成员 t2 的原版墙钟复查仍越线（−5.23%），边界探针及 `--version` 对照把主要差异定位到 Rust `main` 前；全量 t2 分段样本的主要差异在同步段，随后无探针、仅跑全量 t2 的五轮中未复现（+0.11%，0/5 对越线）；新功能正常路径耗时/体积基线已补（55 条）。默认切换后的 CLI 功能回归见 S4a-03；2026-12-24 风险处置见下文 A5-WIN-STARTUP。 |
| **A6：文档/CI/交接** | **已进入 S4b 本地准备；未签核** | [M3 签核准备记录](M3签核记录-v1.md)、交接和 backlog 已同步；候选已分组本地提交，未推送，无对应远端 CI。上文 CI 对应 `aef7d0d`，不能代替候选 CI 或 A5 性能判断。 |

## 22 个冻结错误码：运行时断言

`pakt-spec/src/error.rs` 冻结 `0x01`–`0x16`。下表是**每码至少一个**现行代表测试，已在 Windows 和 WSL 日志中核对 `... ok`；一个测试可覆盖多码。不是所有错误分支穷举，也不把格式码直接等同于 CLI 退出码（如 `E_ARG` 的 CLI 退出为 2）。完整场景及 M3 扩展见 [错误码负向覆盖表 v2](错误码负向覆盖表-v2.md)。

| 码 | 名称 | 代表断言（两个环境均实跑） |
|---|---|---|
| 0x01 | `E_FORMAT` | `pakt-spec` `superblock::tests::structural_validation_rejects_bad_fields` |
| 0x02 | `E_TRUNCATED` | 同上 |
| 0x03 | `E_MAGIC` | 同上 |
| 0x04 | `E_VERSION` | 同上 |
| 0x05 | `E_FLAG_UNKNOWN` | `pakt-cli` `archive::tests::tampering_maps_to_expected_error_codes` |
| 0x06 | `E_CANON` | `pakt-spec` `manifest::tests::files_and_extents_reject_unsorted_tables` |
| 0x07 | `E_SUITE_UNSUPPORTED` | `pakt-spec` `superblock::tests::structural_validation_rejects_bad_fields` |
| 0x08 | `E_KDF_RANGE` | `pakt-crypto` `kdf::tests::argon2_range_validation_rejects_out_of_range` |
| 0x09 | `E_UNLOCK_FAILED` | `pakt-cli` `archive::tests::tampering_maps_to_expected_error_codes` |
| 0x0A | `E_HASH_MISMATCH` | 同上 |
| 0x0B | `E_SB_MAC` | 同上；`pakt-cli/tests/signature.rs` `cli_signed_tamper_and_error_order` |
| 0x0C | `E_BRICK_HEADER` | `pakt-cli` `archive::tests::tampering_maps_to_expected_error_codes` |
| 0x0D | `E_BRICK_AUTH` | 同上 |
| 0x0E | `E_CODEC` | `pakt-cli` `codec::tests::zstd_negative_container_and_length_errors` |
| 0x0F | `E_FRAME` | `pakt-spec` `frame::tests::frame_header_rejects_negative_cases` |
| 0x10 | `E_RAW_LEN` | `pakt-cli` `layout::tests::single_frame_padding_rules_are_enforced` |
| 0x11 | `E_QUOTA` | `pakt-cli` `archive::tests::path_and_size_limits_are_enforced` |
| 0x12 | `E_MERKLE` | `pakt-cli` `archive::tests::expect_root_is_checked_last` |
| 0x13 | `E_PATH` | `pakt-cli` `archive::tests::path_and_size_limits_are_enforced` |
| 0x14 | `E_ARG` | 同上；`pakt-cli/tests/rekey.rs` `cli_rekey_validates_options_without_argv_password_or_env_fallback` |
| 0x15 | `E_LOCAL_BUDGET` | `pakt-cli` `archive::tests::local_decoder_memory_budget_is_enforced_before_unlock` |
| 0x16 | `E_SIGNATURE` | `pakt-crypto` `signature::tests::deterministic_double_signature_verifies_and_both_sigs_are_required`；`cli_signed_tamper_and_error_order` |

M3 补充：`fec_verify_rejects_table_canon_and_manifest_cross_field_refs` 覆盖表排序与清单交叉引用；FEC/repair 的表摘要、砖头与认证、超过擦除上限失败由 `fec_cli_tamper_reports_frozen_error_codes_without_outputs`、`repair_no_key_structural_roundtrip_and_failure_matrix`、`repair_keyed_failure_mapping_preserves_original` 断言。rekey 的必需选项/凭据、截断源与目标冲突、深层祖先结构/哈希/签名及历史超块 MAC 由 `cli_rekey_validates_options_without_argv_password_or_env_fallback`、`cli_rekey_rejects_existing_targets_aliases_and_invalid_source`、`shred_rejects_deep_ancestor_damage_before_the_first_write`、`shred_rejects_invalid_historical_slot_bounds_count_and_mac` 及 V9.06 覆盖。独立 Python 是向量复验，不替代 CLI 运行时断言。

## 口径澄清与签核前的差距

### S4a-01：原始基线事实（仅适用于 `aef7d0d`）

S4a 原全量门禁基线为 `aef7d0d`：当时普通 CLI 未指定 `--codec` 且未启用 `--compete` 会选 STORE；BALANCED 档设计默认是 XZ。代码基线和 V6.00/V6.01 冻结夹具记录的是该历史行为：V6 是固定元数据的明文 STORE fixture，不是无参数 CLI 当前默认的证据。E-M3-01.1 只澄清了当时的口径；用户随后明确要求普通 CLI 默认改为 PaktLZ FAST，变更已登记于 E-M3-01.2 并由 S4a-03 验收。`--compete` 的 STORE 内部基线与 XZ BALANCED 设计档未变。

### S4a-03：普通 CLI 默认切换至 PaktLZ FAST（2026-12-23，本地工作区）

- 变更依据：用户明确选择普通 `pakt pack` 默认采用 PaktLZ FAST；E-M3-01.2 规定仅改 CLI 普通默认。`--codec store` 仍为 STORE；显式 `zstd`/`xz` 不变；`--compete` 未指定 codec 时保留 STORE 内部基线，不因默认切换启用 PaktLZ 字典；库 `M1PackOptions::default()` 不改。
- 实现与回归：`cmd/pack.rs` 将无 codec 默认分为 ordinary PaktLZ / compete STORE；pack 与根帮助同步。新集成测试 `cli_pack_defaults_to_paktlz_fast_and_preserves_overrides` 检查默认与显式 PaktLZ 的首帧一致、4 MiB 帧与压缩、显式 STORE 8 MiB 帧、竞争模式隐式 STORE/字典回退、verify/extract 往返及 help；大归档物理体积测试显式使用 STORE，保留原测试目的。
- **Windows 与 WSL 本地门禁**：Windows fmt、定向 CLI 回归 **1/1**、workspace **329 项通过**、Clippy、release 与 Rust/Python 向量 v0–v9 均通过；Python 使用 `.venv` 按 `tools/requirements.txt` 固定版本运行。WSL fmt、workspace **334 项通过**、Clippy、release 与 Rust/Python 向量 v0–v9 均通过；WSL Python 环境和包仅置于 `target/tmp`。三个既有 CLI 夹具改为显式 `--codec store`，分别保留明文往返、STORE 分帧及实档越过旧内存上限的覆盖，新回归覆盖无参数默认及竞争/显式选择。远端 CI 未运行。A5 读侧性能复查仍未关闭，M3 尚未签核。冻结规范、向量、错误码、依赖与归档读取兼容不变；未提交/推送。

### S4a-04：PaktLZ / Zstd / XZ CLI 横向实测（2026-12-23）

- 使用相同 13,652,786 B 冻结语料（SHA-256 `3fa471ab6c516ef609b0343e48bb3791555306236afefd6e06b20239bd9876b1`）、同一当前 Windows release CLI、明文、`content_hash` 开启、无过滤、每种 codec 显式指定；pack / verify / extract 各 5 轮，三 codec 轮换顺序，每个操作新进程；verify/extract `--threads 1`。全部 15 次提取的 SHA-256 均与源一致。完整原始样本与环境记录：[m3-s4a-codec-compare-20261223.json](bench-results/m3/m3-s4a-codec-compare-20261223.json)。

| Codec | pack 中位 (ms) | verify 中位 (ms) | extract 中位 (ms) | 归档大小 (B) |
|---|---:|---:|---:|---:|
| PaktLZ FAST | 1,642.01 | 78.64 | 137.75 | 5,674,287 |
| Zstd | 112.49 | 63.75 | 98.15 | 5,764,399 |
| XZ | 4,619.03 | 166.93 | 335.35 | 5,280,975 |

- 在这份语料上，Zstd pack 中位约比 PaktLZ 快 **14.6×**，但归档大 **1.59%**；verify/extract 分别快约 **1.23× / 1.40×**。XZ 相比 PaktLZ 归档小 **6.93%**，但 pack 慢约 **2.81×**，verify/extract 慢约 **2.12× / 2.43×**；XZ 相比 Zstd 归档小 **8.39%**，pack 慢约 **41.1×**。
- 这些是含进程启动和 I/O 的 CLI wall time，不是纯 codec 吞吐；未清缓存，宿主负载不受控。结论只针对本机、此语料和显式 codec，不推广到所有数据。基准不启用 `--compete`，也不证明 PaktLZ FAST 的新默认在通用语料上整体最优。

### S4a-02：A5 Windows 性能与资源补证（2026-12-23）

**短套件完成，A5 未关闭。** M3 使用上述源码基线；以下仅覆盖本地 Windows x64 MSVC release，Windows 10 build 19045、Intel64 Family 6 Model 165 Stepping 3（12 逻辑 CPU）、NTFS、Rust 1.100.1 / LLVM 23.1.5、Python 3.15.3。四组基准串行；未清空文件系统缓存，先跑样本可能预热后续读取；共享 VM/宿主负载未控制，无磁盘延迟或后台进程采样。M2 数据仅是历史对照（线程历史用 Python 3.13.16，非本轮并排 A/B）。结论不外推到冷缓存、其他机器、WSL 或移动端。按 [工程质量标准 §7](工程质量标准-v1.md#7-性能与基准口径)，同类体积增加 `>3%` 或吞吐下降 `>5%` 触发复查，不直接定性为代码回归。

构建：`cargo build --release --locked --offline -p pakt-cli --bin pakt --example archive_rss_probe --example archive_threads_probe`。各 JSON 含基线、二进制 SHA-256（线程见 `m3_s4a_a5_environment`）、原始测量与五次中位；短套件进程退出 0。原始文件如下：

| 数据 | M3 原始 JSON | M2 历史对照 |
|---|---|---|
| G1 FAST | [G1](bench-results/m3/m3-s4a-a5-g1-20261223.json) | [G1](bench-results/m2/m2-s4-g1-bench-20261222.json)、[7z -mx9 固定体积](bench-results/m2/7z-baseline-mx9.json) |
| Desktop KDF | [KDF](bench-results/m3/m3-s4a-a5-kdf-20261223.json) | [KDF](bench-results/m2/m2-s6-kdf.json) |
| 整砖 | [整砖](bench-results/m3/m3-s4a-a5-brick-20261223.json) | [常规](bench-results/m2/m2-s6-archive-budget-default.json)、[压力](bench-results/m2/m2-s6-archive-budget-stress.json) |
| 54.6 MB 多线程读 | [线程短测](bench-results/m3/m3-s4a-a5-threads-54mb-20261223.json) | [同档短测](bench-results/m2/m2-s7-threads-local-20261223.json)；另有 [10 GiB 长跑](bench-results/m2/m2-s7-threads-10gib-20261223.json)，不参与短测比较 |

#### G1 FAST 与 desktop KDF

- **G1 FAST 达标**：按 [冻结 manifest](bench-results/m2/corpus-manifest.json) 逐一核对 55 个成员，再按清单顺序拼接为 13,652,786 B，SHA-256 `3fa471ab6c516ef609b0343e48bb3791555306236afefd6e06b20239bd9876b1`。`pakt bench codec --input corpus.bin --codec paktlz --json --runs 5` 计的是 4 个内存帧的热缓存单线程解码，不含归档 I/O。M3 同进程中位 **580.384 MB/s**，M2 **583.480 MB/s**，差 **−0.53%**，未触发 5% 复查；保留同进程单次低点 **375.766 MB/s**，未删样本或归因。另跑五个新进程 `--runs 1`，内部计时中位 **583.727 MB/s**（529.810–590.120），不混入历史同进程比较。两组中位均在 500–1,000 MB/s 目标内。帧压缩体积 **5,662,132 B**，对 M2 **0%**，相对历史 7z `-mx9` 5,279,118 B 为 **1.072553×**（门槛 ≤1.30×；未重跑 7z）。单次明文 `pack → verify → extract` 的解出文件哈希与语料一致，属功能检查，不是端到端跑分。
- **Desktop KDF 达标**：`pakt bench kdf --tier desktop --json --runs N`，公开内置夹具，档位 **256 MiB/t4/p2**。同进程 `--runs 5` 中位 **653.519 ms**（648.682–680.092），另五个新进程 `--runs 1` 的内部计时中位 **651.547 ms**（650.616–671.902），均在 **500–1,000 ms** 目标内，不含 CLI 启动。M2 的 **669.161 ms** 是同一进程先测其他档再测 desktop，仅作参照，不声称提速；不作移动端、低内存或安全强度结论。

#### 整砖：Rust 堆增量与进程工作集分开

明文 XZ、默认内容哈希。固定语料测未过滤和显式 `--filter shuffle:2`；另用 `random.Random(20261222).randbytes(8*1024*1024)` 生成逐字节匹配 M2 的压力输入，SHA-256 `556d108061fb98cd2a13daab0f5074d58481614df7533dd092f31f332040b184`，分别作单 8 MiB 和双 4 MiB。每案打包一次，仅比较大小和布局；生产元数据不同，不比重建整档的字节。`archive_rss_probe` 每案独立进程五次，轮次交替顺序，全量 verify。表中的 Rust 堆列是 verify 前基线上的峰值增量，工作集是 Windows 进程峰值。均为五次中位，括号内为工作集样本最大值。

| 案例 | 归档 B（与 M2 相同） | 数据砖 | Rust 堆峰值增量 KiB（M2 / M3） | 进程峰值工作集 KiB（M3） | verify 墙钟 ms（M3） |
|---|---:|---:|---:|---:|---:|
| 冻结语料，无过滤 | 5,280,975 | 2 | 20,933.28 / 20,933.28 | 25,596（25,596） | 135.009 |
| 冻结语料，SHUFFLE:2 | 6,001,871 | 2 | 21,181.28 / 21,181.28 | 25,832（25,844） | 304.361 |
| 压力单 8 MiB 帧 | 8,397,983 | 1 | 20,553.20 / 20,553.20 | 25,184（25,204） | 52.981 |
| 压力双 4 MiB 帧 | 8,402,127 | 2 | 12,361.52 / 12,361.52 | 17,000（17,016） | 59.065 |

20 次整砖样本的观测堆增量均低于 **24,576 KiB**；四案在该数据上的整档字节数和堆峰值增量均等于 M2，verify 墙钟中位未出现吞吐复查触发。该预算是整砖解码契约，不是进程工作集上限；堆探针不计线程栈、分配器开销及全局 Rust 分配器之外的分配。原始 JSON 行内 `phase_heap_delta_bytes` 字段名不准确：保留的是探针 `PHASES` 原样输出的**绝对阶段堆峰值**，逐值减 `heap_baseline_bytes` 才能与 M2 的阶段增量比较；`heap_delta_bytes` 和上表已经扣除基线。复核确认各案换算后的阶段中位亦与 M2 一致；原始文件不改写。

#### 54.6 MB：读侧功能与槽位通过，默认哈希 PaktLZ 已局部复查

`big.bin` 为 54,611,144 B 的单成员。复用历史三个归档，逐个比对 M2 的归档大小和 SHA-256；PaktLZ 两档各 22,677,263 B、15 砖，XZ 21,120,447 B、8 砖（均含 1 个清单砖）。用 [历史线程采集器](../tools/bench_m2_s7_threads.py)：3 档 × 4 操作 × `--threads` 1/2/4/8 × 5 个新进程 = **240** 条。探针和 CLI verify 成功；全量提取检查输出总字节，按成员提取检查 `big.bin` 存在且大小精确，不把这些检查称作逐文件哈希核对。两种提取都输出整个单成员，不代表小成员随机访问；只测已存在归档的读取与提取，不测打包吞吐或新打包体积。

| 档位 | 操作 | M3 五次中位 ms（t1 / t2 / t4 / t8） | 对 M2 的吞吐差（同顺序） | 超过 5% 降幅的线程值 |
|---|---|---|---|---|
| PaktLZ 默认哈希 | probe verify | 172.27 / 109.80 / 71.92 / 72.12 | +3.68% / −3.35% / +1.49% / +2.19% | — |
| PaktLZ 默认哈希 | CLI verify | 197.07 / 137.32 / 97.71 / 100.30 | +0.88% / −4.63% / +0.16% / −3.59% | — |
| PaktLZ 默认哈希 | 全量提取 | 650.81 / 287.05 / 224.00 / 240.96 | −40.35% / −12.80% / −18.06% / −23.73% | 1/2/4/8 |
| PaktLZ 默认哈希 | 按成员提取 | 415.31 / 169.70 / 130.91 / 130.91 | −44.82% / −6.03% / −4.66% / −3.51% | 1/2 |
| PaktLZ 无哈希（诊断） | probe verify | 164.90 / 99.75 / 69.00 / 61.69 | −2.29% / +0.91% / −5.41% / +6.15% | 4 |
| PaktLZ 无哈希（诊断） | CLI verify | 186.94 / 121.65 / 93.21 / 88.74 | −1.27% / +2.51% / −2.64% / +3.05% | — |
| PaktLZ 无哈希（诊断） | 全量提取 | 428.85 / 284.13 / 214.97 / 229.41 | −15.59% / −16.93% / −19.69% / −26.11% | 1/2/4/8 |
| PaktLZ 无哈希（诊断） | 按成员提取 | 232.85 / 158.74 / 139.84 / 129.18 | −6.57% / −2.85% / −11.37% / −0.74% | 1/4 |
| XZ 默认哈希 | probe verify | 502.51 / 286.82 / 190.61 / 187.49 | +0.72% / −0.47% / −3.03% / −0.25% | — |
| XZ 默认哈希 | CLI verify | 523.01 / 306.81 / 209.92 / 206.04 | +2.50% / +2.71% / −2.31% / +2.72% | — |
| XZ 默认哈希 | 全量提取 | 1,106.91 / 694.20 / 473.11 / 434.29 | −2.14% / −11.83% / −12.62% / −5.05% | 2/4/8 |
| XZ 默认哈希 | 按成员提取 | 662.10 / 401.66 / 294.90 / 302.11 | −9.68% / −12.10% / −20.73% / −21.81% | 1/2/4/8 |

- 同字节数下，吞吐差按 `M2 墙钟中位 / M3 墙钟中位 − 1` 计算。48 个墙钟组合中 **20** 个触发（全量提取 11、按成员提取 8、探针校验 1）；CLI verify **0** 个。单独看探针内部计时，还有 PaktLZ 默认 t2（−7.63%）、无哈希 t1/t4（−5.44%/−13.68%）、XZ 默认 t4（−5.68%）四项触发，不能与墙钟组合相加当作独立失败。PaktLZ 默认 t1 全量提取范围由历史 379.50–401.81 ms 变为本轮 431.45–912.71 ms；无哈希 t1 全量提取单次最高 1,348.15 ms。提取墙钟含启动、读侧、写盘、`sync_all` 和元数据恢复。静态核对发现 M3 在提取后增加 Windows 只读位恢复（[`cmd/extract.rs`](../crates/pakt-cli/src/cmd/extract.rs)、[`fsutil.rs`](../crates/pakt-cli/src/fsutil.rs)）；该步骤与 I/O 波动、读侧变化均未做分段计时，不能归因为其中任何一项，也不能用共享宿主噪声把触发项消掉。
- 请求 1/2/4/8 时三档有效槽均为 **1/2/4/4**，实际 worker 为 **0/2/4/4**；窗口预留上界 **24,576 / 49,152 / 98,304 / 98,304 KiB**。60 条 verify 探针中观察到最大 Rust 堆峰值 **80,559.87 KiB**、最大进程工作集峰值 **81,216 KiB**（均为 XZ t8，未要求出现在同一轮）。线程探针记录的是全局分配活跃字节峰值（未减基线），不是整砖表的堆增量；96 MiB 是桌面并发窗口预算，不含 worker 栈，也不是 RSS 上限。三档 t8 同 t4 都只调度四槽，不从少量耗时差异推出 t8 必然更快或更慢。
- **M2/M3 交替复测（补证）**：同一份 PaktLZ 归档（54,611,144 B 输入；归档 22,677,263 B，SHA-256 `01d956c9f962b42450a5013f216f2c52efc238b28ab76161b320c95c225b120e`）分别由隔离工作树中 M2 `f41d33f` 与 M3 `aef7d0d` 的独立 Windows release `pakt` / probe 读取。五轮按 M2 后 M3 交替；每版每轮对 t1/2/4/8 各跑 probe verify、CLI verify、full extract、member extract，每个样本新进程，`--pairs 1`，不预热、不清 OS 文件缓存。输出提取仅核总字节或成员精确大小，不是逐文件内容哈希。墙钟含进程启动、归档 I/O、输出写入/同步与 stdout/stderr 捕获；共享 Windows 宿主负载未控制。每次基准保存一份原始 JSON，文件名为 `m3-s4a-a5-interleaved-{1..5}-m{2,3}-20261223.json`，位于 `bench-results/m3/`。

| 操作 | 线程 | M2 五轮墙钟中位 ms | M3 五轮墙钟中位 ms | 吞吐变化（M2/M3 − 1） |
|---|---:|---:|---:|---:|
| probe verify | 1 | 179.22 | 180.18 | −0.53% |
| probe verify | 2 | 105.21 | 108.98 | −3.46% |
| probe verify | 4 | 75.19 | 69.14 | +8.75% |
| probe verify | 8 | 70.92 | 68.09 | +4.16% |
| CLI verify | 1 | 195.41 | 196.51 | −0.56% |
| CLI verify | 2 | 127.09 | 128.85 | −1.37% |
| CLI verify | 4 | 93.75 | 98.05 | −4.39% |
| CLI verify | 8 | 91.90 | 94.68 | −2.94% |
| full extract | 1 | 413.37 | 424.96 | −2.73% |
| full extract | 2 | 266.56 | 276.02 | −3.43% |
| full extract | 4 | 207.54 | 201.26 | +3.12% |
| full extract | 8 | 215.32 | 205.30 | +4.88% |
| member extract | 1 | 246.78 | 249.33 | −1.02% |
| member extract | 2 | 159.22 | 165.29 | −3.67% |
| member extract | 4 | 124.22 | 129.10 | −3.78% |
| member extract | 8 | 127.60 | 131.17 | −2.72% |

探针内部校验计时另算：t1/2/4/8 的 M2 中位为 163.88 / 93.48 / 62.75 / 58.57 ms，M3 为 165.70 / 95.77 / 56.29 / 55.16 ms，吞吐差 −1.10% / −2.39% / +11.48% / +6.17%；有效槽位与历史一致。这十次脚本调用均从 `--pairs 1` 起步，所以每次线程顺序均为 t1→t8，版本也固定 M2 先行，未抵消顺序效应。此前同档顺序复查（[M2](bench-results/m3/m3-s4a-a5-recheck-m2-f41d33f-20261223.json)、[M3](bench-results/m3/m3-s4a-a5-recheck-m3-aef7d0d-20261223.json)）仍有五个墙钟中位组合触发复查，分别为 probe t4/t8、CLI verify t8、两种提取的 t8；不与交替样本混算。无哈希 PaktLZ 与 XZ 原触发项未纳入这轮交替复测。

按五轮各版本的中位数比较，16 个组合均未超过 5% 的吞吐下降阈值；但单轮配对有超过 5% 的波动（probe t1 两轮、CLI verify t1 两轮、full extract t2 三轮、member extract t1 三轮等），且 probe t4 汇总显示 M3 快 8.75%。因此本复测未显示稳定的默认哈希提取下降，可将原 54.6 MB 提取差异视为未在交替汇总中复现；不能据此认定一般无回归，也不能剥离只读位恢复、写盘/同步与读侧解码的耗时。该结果不关闭 M3 10 GiB 长跑和签名/FEC/repair/rekey 新功能性能/体积实测，A5 仍开放。

#### 10 GiB：同一重建 STORE 归档的五轮 M2/M3 对照

按冻结 seed `20261222` 重建 `m1-10gib`：743 文件 / 10,737,745,920 B，语料聚合 SHA-256 与历史 `77abad6f14fa02725fcf1cb5ebe0d080412f57196af3ab43be7a2b6e668487d8` 一致。由 M2 release 以明文 STORE、开启 `content_hash` 打包，归档 10,743,121,055 B / 749 条目 / 1,282 砖；整档 SHA-256 `ff52dccce54ad596c1893d7e7eb981aa09a9340a305f4956cea323ac4d0e97c8` 与历史归档不同。两版只比较这同一文件，不把重建档冒充历史档，也不覆盖 PaktLZ/XZ 大档。

Windows/NTFS 上使用隔离 release 构建 M2 `f41d33f`、M3 `aef7d0d`。奇数轮 M2→M3 与 t1→t8，偶数轮 M3→M2 与 t8→t1，轮内串行。共 5 对 × 2 版 × 4 线程 × 4 操作 = **160 个新进程样本**，均跑完，归档 SHA-256 每组一致。采集器不预热、不主动清理 OS 缓存，输入哈希及前序样本可能预热读取；共享宿主负载未控制。全量提取检查总字节，单成员 `probe/p0.txt` 检查存在及 65,536 B；本轮未另做解出树逐文件哈希。原始字段及汇总见 [10 GiB 对照 JSON](bench-results/m3/m3-s4a-a5-10gib-ab-20261223.json)。

| 操作 | 指标单位 | M2 五次墙钟中位（t1 / t2 / t4 / t8） | M3 五次墙钟中位（t1 / t2 / t4 / t8） | M3 吞吐变化（同顺序） |
|---|---|---|---|---|
| probe verify | s | 31.974 / 17.067 / 10.968 / 10.796 | 32.402 / 17.093 / 11.249 / 10.843 | −1.32% / −0.15% / −2.50% / −0.44% |
| CLI verify | s | 31.942 / 16.592 / 10.522 / 10.512 | 31.940 / 16.624 / 10.468 / 10.490 | +0.01% / −0.19% / +0.51% / +0.20% |
| 全量提取 | s | 86.498 / 62.564 / 59.973 / 58.511 | 90.448 / 68.261 / 60.995 / 61.395 | −4.37% / **−8.35%** / −1.67% / −4.70% |
| 单成员提取 | ms | 66.35 / 68.04 / 70.73 / 70.91 | 73.87 / 72.22 / 71.58 / 72.17 | **−10.18%** / **−5.79%** / −1.18% / −1.74% |

- 同档吞吐变化按 `中位墙钟(M2)/中位墙钟(M3)−1`。探针墙钟及内部校验均未越线；CLI 校验最大降幅 0.19%。两版有效槽 1/2/4/4、worker 0/2/4/4；探针工作集五次中位 t1/t2/t4/t8 分别为 M2 24,608 / 41,184 / 70,832 / 71,984 KiB、M3 24,644 / 41,176 / 65,896 / 65,852 KiB。预算是窗口预留上界，不是工作集上限；此处是校验探针而非提取内存。
- **三项触发复查，不直接归因为代码**：单成员 t1 五轮均下降超过 5%；全量 t2 四轮超过 5%；单成员 t2 三轮超过 5%，但有一轮 M2 达 263.12 ms 的异常慢样本，原样保留。全量 t8 虽有三轮配对越线，整体中位变化 −4.70%，未触发中位数复查线。三个触发组合的进一步阶段计时见下节。

#### 10 GiB：三项越线提取的五轮分段复查

同一重建 STORE 文件（SHA-256 `ff52dccce54ad596c1893d7e7eb981aa09a9340a305f4956cea323ac4d0e97c8`）；M2 `f41d33f` / M3 `aef7d0d` 仅在各自隔离工作树的 release CLI 加入计时，原基线二进制不覆盖。奇数轮每个组合 M2→M3，偶数轮 M3→M2，三组合的顺序逐轮轮转；共 **30 条正式样本**，冒烟 2 条不计入。单成员检查文件存在及 65,536 B，全量检查 743 个文件、总计 10,737,745,920 B 及该成员大小；不等于对输出树逐文件重算哈希。未主动清 OS 缓存，采样前归档 SHA-256 和前序样本可预热；未采集同窗磁盘延迟或控制共享宿主负载。没有把此次带探针墙钟与原无探针墙钟混合计算。

[正式原始样本及汇总 JSON](bench-results/m3/m3-s4a-a5-10gib-extract-stages-20261223.json) 保留每段纳秒、调用次数、顺序、逐轮配对差、环境、二进制和探针摘要。已逐条核对报告与采集 JSONL 相同，重算五轮中位数、配对统计和阶段嵌套；版本/轮序、文件数/字节数和调用次数均符合预期，无提取警告。复跑入口在本地 `target/tmp/m3-s4a-a5-10gib-run2/bench_extract_stages.py`；两版探针在 `target/tmp/m3-s4a-a5-m2` / `m3-s4a-a5-m3`，各自用 `cargo build --release --locked --offline -p pakt-cli --bin pakt --target-dir target/a5-extract-stages` 构建。

| 操作 | CLI 墙钟五次中位 M2 → M3 | 吞吐变化 | 配对下降 >5% | M3−M2 墙钟配对差中位 |
|---|---:|---:|---:|---:|
| 单成员 t1 | 54.65 → 54.96 ms | −0.58% | 2/5 | +0.05 ms |
| 单成员 t2 | 49.67 → 52.45 ms | **−5.31%** | 2/5 | +1.88 ms |
| 全量 t2 | 49.126 → 61.031 s | **−19.51%** | 1/5 | +0.866 s |

吞吐按 `中位墙钟(M2)/中位墙钟(M3)−1`；右列是五个同轮 M3−M2 的中位数，并非左右各版中位数之差。各分段中位数也不可相加还原墙钟中位数。`Stream` 含 `Write`，下表扣除实测调用线程写入时间；剩余包含读取、解码、哈希、流水线等待及探针开销，可能与并行 worker 重叠，不是纯 codec 或独立 CPU 用时。“同步＋发布”包含 `sync_all`、关闭临时文件、`rename`；元数据包括文件/目录 mtime 及 M3 mode。

| 阶段（全量 t2） | M2 / M3 各版中位 | M3−M2 配对差中位 |
|---|---:|---:|
| 整档预校验 | 16.892 / 16.945 s | +49.1 ms |
| 流式读取/解码等（扣写入） | 21.790 / 21.775 s | +18.2 ms |
| 写入 | 3.053 / 3.028 s | −35.9 ms |
| 同步＋发布 | 6.801 / 18.946 s | +955.4 ms |
| 其中 `sync_all` | 6.246 / 18.397 s | +942.8 ms |
| 元数据恢复 | 72.0 / 174.2 ms | +100.1 ms |

- **全量 t2：差值主要落在同步段，但未定位同步波动的根因。** 墙钟五个差值为 +1.043、+0.568、+11.905、+0.369、+0.866 s；第三轮 `sync_all` 单段 +12.151 s，另一轮该段反而 −0.276 s。M2 有三个约 48–49 s 的样本，M3 仅两个，其余样本约 61–62 s，使两版中位落在不同区间。没有看到整档校验、扣写后的流式段或写入段跟随墙钟差异同幅变慢；M3 文件/目录 mode 各版中位约 101.5/0.4 ms，直接计到的元数据开销不足以解释秒级差异，也未做只改变 mode 的因果 A/B。
- **单成员 t2：墙钟中位仍越线，差异主要不在已计时的提取函数内。** 函数内 M3−M2 配对差中位 −0.604 ms；函数外 +3.050 ms（五轮均为正），含进程启动、CLI 分发、计时输出、退出与父进程收集，不能归为某一个环节。文件 mode 中位 0.129 ms，扣写流式段配对差中位 +0.003 ms。**单成员 t1：中位不再越线**；第 4 轮 M2 300.11 ms 的长尾原样保留，主要在 `sync_all`（该轮 M3−M2 为 −234.28 ms）。
- **门禁判断：** 这轮把差异定位到值得检查的阶段，但不足以认定代码回归或宣布无回归。不据此改同步语义、权限恢复、默认 codec 或生产实现。全量 t2 的后续无探针及磁盘时序复查见下节；单成员 t2 仍需区分提取函数外开销。短测无哈希 PaktLZ/XZ 和新功能开销缺口仍在。A5 保持开放；旧提交的绿 CI 不覆盖当前未提交改动，S4b 不签核。

#### 10 GiB：全量 t2 无探针与同期物理盘复查

仍用同一份重建明文 STORE 归档，两版原 release 二进制的 SHA-256 均与 160 样本基线对应版本一致。只串行跑 `extract --plaintext --threads 2`，奇数轮 M2→M3、偶数轮 M3→M2；每次提取前要求 C 盘连续三个约 1 s 区间读写合计不超过 8 MiB/s、区间末队列长度不超过 1，样本间在上次采集及清理后固定静置 10 s 再等待下一次起跑条件。未清 OS 缓存、采样前计算输入 SHA-256、未隔离其他进程或宿主。输出检查 743 个文件、10,737,745,920 B、指定成员存在且为 65,536 B，不是输出逐文件哈希。

| 口径 | M2 墙钟中位 | M3 墙钟中位 | 吞吐变化 | 配对降幅 >5% |
|---|---:|---:|---:|---:|
| 原混合负载序列，无探针 | 62.564 s | 68.261 s | −8.35% | 4/5 |
| 三组合轮转，有分段探针 | 49.126 s | 61.031 s | −19.51% | 1/5 |
| 只跑全量 t2，无探针、执行起跑门槛 | 48.092 s | 48.038 s | **+0.11%** | **0/5** |

三组不混算。最新十次为 47.939–48.631 s；五轮配对吞吐变化为 −0.21%、+0.32%、−0.64%、−0.03%、+0.93%，墙钟 M3−M2 的配对差中位 +13.6 ms。此前 61–68 s 一带的慢样本未复现，不能据此反推此前的成因，也不外推到其他语料、机器或冷缓存。

物理盘 `2 C:`（NVMe，C: NTFS）通过 WMIC 读取 `Win32_PerfRawData_PerfDisk_PhysicalDisk`。正式样本共 **463 个完整采样区间**（每次 46–47），无无效区间或需校正的回绕；第 3 轮 M3 的采样间隔曾扩到 2.63 s。各次写延迟区间均值的中位约 0.317–0.365 ms；本轮最大的单区间平均写延迟 44.72 ms 出现在第 1 轮 M2，未伴随此前那种秒级墙钟跳升。盘级计数混合了系统各进程 I/O，不能等同于单次 `sync_all`，也不能把本轮时序用于解释前两轮。首试遇见原始计数器倒退而中断，保留的 M2 单样本不纳入这次五轮；重跑采集器根据字段宽度识别有界 32 位回绕并将其他无效区间标记为缺口。

[原始墙钟、计数器时序与五轮汇总](bench-results/m3/m3-s4a-a5-10gib-full-t2-disk-20261223.json) 已与采集 JSONL 逐条核对；独立复算版本/轮序、二进制摘要、起跑门槛、墙钟、磁盘差分和汇总。复跑与核查入口分别为本地 `target/tmp/m3-s4a-a5-10gib-run2/bench_full_t2_disk.py` 和 `check_full_t2_disk.py`。**全量 t2 的吞吐下降在本轮未复现，不凭此前同步长尾改生产实现；A5 仍开放。** 单成员 t2 的后续 CLI 边界复查见下节；无哈希 PaktLZ/XZ 及新功能性能/体积缺口仍待处理；不进入 S4b。

#### 10 GiB：单成员 t2 CLI 启动与提取边界复查

同一重建 STORE 归档、65,536 B `probe/p0.txt`、`--plaintext --threads 2`。原 M2/M3 二进制 SHA-256 与长跑基线相符；隔离树另建边界探针 release，不覆盖原版和前一轮分段 exe。四个组合为原版/探针版×单成员提取/`--version` 轻量对照。五区块，每区块每组合、每版各五次，组合顺序轮转、同组合 M2/M3 相邻交替首发，共 **200 个新进程**（冒烟 8 次另计）。汇总用每版的五个区块中位数再取中位；配对差另按 25 个相邻样本计算。初始输入 SHA-256 可能预热缓存，无强制逐出，无宿主隔离；输出只检查文件存在、大小与 stdout，不另行哈希。

| 组合 | M2 → M3 CLI 墙钟中位 | 吞吐变化 | 区块配对下降 >5% | M3−M2 样本配对差中位 |
|---|---:|---:|---:|---:|
| 原版单成员 t2 | 43.670 → 46.081 ms | **−5.23%** | 2/5 | +2.427 ms |
| 探针版单成员 t2 | 44.255 → 47.477 ms | −6.79% | 4/5 | +2.853 ms |
| 原版 `--version` | 34.913 → 37.495 ms | −6.89% | 5/5 | +2.790 ms |
| 探针版 `--version` | 34.740 → 37.375 ms | −7.05% | 5/5 | +2.619 ms |

原版提取与原版 `--version` 的 `Popen` 计时配对差中位分别 +2.687 / +2.651 ms。探针版用同一 Windows QPC 对齐父子边界：从父进程准备启动到 Rust `main` 首次计时，提取和 `--version` 的 M3−M2 样本配对差中位分别 **+2.737 / +2.637 ms**。这段包含父进程启动手续、Windows 进程和映像初始化及 Rust `main` 前初始化；`Popen` 耗时与它重叠，不能相加。探针提取的函数内差中位 +0.286 ms，其中同步 +0.039 ms、reader open +0.050 ms；参数收集和提取前分发的差各不足 0.001 ms，最终计时输出/退出/父进程收集的合计差中位 +0.001 ms。各项配对差的中位不可相加还原墙钟。

**判断：** Windows 短命令的端到端开销在原版上仍越线，不能按“未复现”销项；但不读取归档也出现相近毫秒差，主要差异定位到 `main` 前，不应记成提取、解码或权限恢复的同等降幅。尚未区分具体启动组件，不能从二进制尺寸、系统扫描等候选原因推因果；保留原版与探针数据，不用探针代替基线。原版 M2 单次 133.449 ms 长尾保留；本次无提取警告。

[200 条样本与五区块汇总](bench-results/m3/m3-s4a-a5-10gib-member-t2-cli-20261223.json) 已与原始 JSONL 等值核对并独立重算 QPC 边界、嵌套分段、区块统计和 25 对配对差。复跑入口与核查入口在本地 `target/tmp/m3-s4a-a5-10gib-run2/bench_cli_boundaries.py` 与 `check_cli_boundaries.py`，探针构建目标 `target/a5-cli-boundaries`。A5 继续开放，S4b 不签核；如需继续定位这约 2.7 ms，需能拆分 `main` 前的启动追踪，不通过改提取路径来回避该开销。无哈希 PaktLZ/XZ 的后续复查见下节；新功能性能/体积补证见末尾 32 MiB 小节。

#### 54.6 MB：无哈希 PaktLZ / 默认哈希 XZ 交替短测和定向复查

复用原两份归档（无哈希 PaktLZ 22,677,263 B，XZ 21,120,447 B），SHA-256、原 M2/M3 CLI 与线程 probe 摘要均已核对。串行五轮，偶数轮反转版本、归档和线程顺序；每份归档四操作×四线程，每个样本新进程，共 **320 条**。每案取各版五轮墙钟中位，再计算 `M2/M3−1`；探针内部 verify 单列。不清 OS 缓存、不控制共享宿主其他进程；提取检查输出字节数，并未逐文件重算哈希。原始十份报告、40 个汇总组合与旧触发标记见 [短测 A/B JSON](bench-results/m3/m3-s4a-a5-short-ab-20261223.json)。

此前两个档位 14 个墙钟触发项中，10 个在本轮中位不再越线；另外 4 个仍越线，没有新增组合越线。三项旧探针内部 verify 触发均未复现，两个档位全部 8 个内部中位也均未越线。两版有效槽仍为 1/2/4/4。对四个剩余组合，先用前次分段二进制只跑提取，再用原版只跑同四项，两套分别五轮、各 40 条（不混样本，不以探针替代原版）。

| 组合 | 四操作轮转原版：吞吐差（配对降幅 >5%） | 只跑提取原版：吞吐差（配对降幅 >5%） | 只跑提取探针：吞吐差（配对降幅 >5%） |
|---|---:|---:|---:|
| 无哈希 PaktLZ 全量 t1 | −5.15%（2/5） | +0.61%（0/5） | +1.77%（1/5） |
| 无哈希 PaktLZ 全量 t4 | −5.36%（1/5） | −1.27%（2/5） | +3.41%（0/5） |
| XZ 单成员 t2 | −10.77%（4/5） | −4.52%（1/5） | +3.92%（0/5） |
| XZ 单成员 t4 | **−6.08%（3/5）** | **−7.42%（4/5）** | +0.41%（1/5） |

- **XZ 单成员 t4 当批保留触发**：定向原版 235.854→254.746 ms，五轮配对差中位 +16.280 ms。探针组墙钟并未复现该降幅，扣写流式阶段配对差中位 +4.950 ms、`sync_all` −4.138 ms、计时提取函数外 +2.554 ms；不能用不复现的探针组把原版差异归到任一阶段。XZ t2 原版定向中位未越线，但仍有一对超线，不宣布普遍无回归。
- [定向原版 40 条](bench-results/m3/m3-s4a-a5-short-focused-original-20261223.json)、[分段探针 40 条](bench-results/m3/m3-s4a-a5-short-focused-stages-20261223.json) 均与各自 JSONL 核对，并重算版本/轮序、阶段嵌套、五轮中位及配对。诊断下一步以 XZ t4 原版复核为主，先在同一次运行里确认差异和诊断可同时复现；暂不改代码，也不把该现象归给解码、同步或权限恢复。

#### 54.6 MB：XZ 单成员 t4 同批原版 / 分段复核

原归档、两版原 CLI、两版已有分段探针均按 SHA-256 核对。五区块串行、每区块四个新进程，原版与探针各为一对相邻 M2/M3；前四区块均衡组序与版本先后，第五区块重复第一组顺序。没有清 OS 缓存或监控共享宿主负载；每条提取独立目录，计时后将 20 份输出的 SHA-256 逐一与源文件 `big.bin` 比对，全部一致。样本不与历史批次或其他线程组合汇总。

| 构建 | M2 → M3 墙钟中位 | 吞吐差 | 降幅 >5% 的配对 | 配对墙钟差中位（M3−M2） |
|---|---:|---:|---:|---:|
| 原版 | 253.572 → 246.216 ms | +2.99% | 1/5 | −14.207 ms |
| 分段探针 | 253.517 → 247.611 ms | +2.39% | 2/5 | −3.044 ms |

**历史原版 −7.42% 的中位降幅本批未复现**。第三区块两组同时出现降幅 >5%；第二区块仅探针越线，其墙钟多 57.581 ms，其中 `sync_all` 多 46.922 ms。探针五对 `sync_all` 差范围 −18.329 至 +46.922 ms，中位 −0.244 ms；扣写流式段配对差中位 −2.459 ms，计时提取函数外 +3.066 ms。该分段只描述本批探针，不能归因历史原版差异，也不能认定是探针改变结果或普遍无回归。原版与探针结果单列，扣写流式段不是纯解码。

[20 条样本、输出摘要及汇总](bench-results/m3/m3-s4a-a5-xz-t4-interleaved-20261223.json)已与原始 JSONL 核对，独立复算顺序、分段嵌套、各版中位与配对；本地采集、复算入口位于 `target/tmp/m3-s4a-a5-short-ab-20261223/bench_xz_t4_interleaved.py` 及 `check_xz_and_new_features.py`。

#### 32 MiB：签名 / FEC / repair / rekey 正常 CLI 路径基线

当前 Windows 无探针 release（含本地 CLI 默认更改）；四个各 8 MiB 的固定 seed 文件，显式 STORE、开内容哈希、默认不启用签名/FEC。除口令轮换外均用临时测试收件人档；verify 单线程。先跑单轮烟测（不计入样本），再将 11 个案例每轮旋转并交替反序、串行五轮，每条新进程，计 CLI 端到端墙钟。输入构建、损坏夹具复制、密钥生成和输出复校验不计入；不清 OS 缓存，未监控共享宿主负载。体积是文件逻辑字节数，不是分配盘块；verify 不写归档，记录的是所读归档的体积。

| 操作 | 墙钟中位 | 归档字节数 | 体积变化（相对相应基线/输入） |
|---|---:|---:|---:|
| pack，基线 | 190.944 ms | 33,577,411 | — |
| pack，带签名 | 189.856 ms | 33,582,816 | +5,405 B（+0.0161%） |
| pack，FEC(4,2) | 271.318 ms | 50,362,983 | +16,785,572 B（+49.99%） |
| sign，已有未签档 | 155.022 ms | 33,582,816 | +5,405 B |
| verify，基线 | 122.079 ms | 33,577,411 | 只读 |
| verify，带签名 | 121.319 ms | 33,582,816 | 只读 |
| verify，FEC(4,2) | 137.892 ms | 50,362,983 | 只读 |
| repair，无钥显式已定位一砖 | 481.394 ms | 50,362,983 | 0 B |
| repair，有钥定位并校验一砖 | 1,262.736 ms | 50,362,983 | 0 B |
| rekey，单收件人→单收件人 | 164.492 ms | 33,579,750 | +2,339 B |
| rekey，口令文件→口令文件 | 2,185.972 ms | 33,577,508 | +1,218 B |

- 带签名 pack/verify 的墙钟中位差都不到 1%，配对差有正有负，不能读成签名提速或零成本。FEC(4,2) 在这组单条带、4 数据砖/2 parity 砖上，pack/verify 墙钟中位分别高 **42.09% / 12.95%**，五轮配对均更慢；+49.99% 只对应本夹具与配置，不代表所有条带配比、codec 或工作量，也不是与 M2 同类回归比。
- 两种 repair 使用来自同一有 FEC 档的独立相同损坏副本；各五次都恢复归档 SHA-256，并用身份凭据复验。无钥模式只处理显式已定位砖，真实性来自之后单独的有钥复校验，不是无钥 repair 提供的保证。两个 rekey 路径各五次都保留完整首代前缀，经新凭据验证第 2 代；未启用 shred、FEC 或重签。口令模式用默认 KDF，未分段，不能把相对收件人模式的耗时差全归给 KDF。
- [55 条原始样本、40 份计时外检查与统计](bench-results/m3/m3-s4a-a5-new-features-20261223.json)已用 JSONL 独立复算。采集入口为 `target/tmp/m3-s4a-a5-short-ab-20261223/bench_new_features.py`。这是正常路径基线，不是峰值内存、冷缓存、其他平台/容量的结果，也不设新功能通用达标阈值。

#### 10 GiB：Windows 原位 / 同卷交叉放置与进程创建边界（2026-12-24）

沿用原 M2/M3 release、已有 `main` 边界探针和 10 GiB STORE 档。原件不改；另复制同字节、独立文件标识的 exe 到同卷两个等长路径，每区块交换位置。单成员 t2 和 `--version` 均测原位与交叉位置；五区块、每区块每组合每版五次，组合轮转、相邻版本交替先后，共 **400 个新进程**。每区块另运行不计时的 `--version` 预热；不控制 OS 缓存和共享宿主。烟测不混入；首次烟测只因历史 M2 横幅实际为 `0.0.0-m0` 而中止，未产生计时样本，版本身份仍以提交和固定 SHA-256 判定。200 份提取输出的 SHA-256 均与源成员一致。

| 命令（原版） | 路径 | M2 → M3 墙钟中位 | 吞吐差 | 区块降幅 >5% | 配对墙钟差中位 |
|---|---|---:|---:|---:|---:|
| 单成员 t2 | 原位 | 43.653 → 46.325 ms | **−5.77%** | 5/5 | +2.951 ms |
| 单成员 t2 | 同卷复制、换位 | 44.601 → 46.832 ms | −4.77% | 4/5 | +2.670 ms |
| `--version` | 原位 | 34.851 → 37.366 ms | −6.73% | 5/5 | +2.684 ms |
| `--version` | 同卷复制、换位 | 35.111 → 37.483 ms | −6.33% | 5/5 | +2.629 ms |

交叉位置仍有相近的毫秒差，不需要原构建目录才能复现；原位与复制的绝对墙钟和读侧百分比有别，不能认定路径毫无影响。单成员提取即使复制组汇总未越线，仍有 4/5 区块越线；不会用复制组替代原版原位门禁。探针提取函数内的配对差原位 −0.039 ms、复制 +0.072 ms。

计时后由进程句柄读取 Windows `GetProcessTimes` 的创建 FILETIME；用启动前后各一个 `GetSystemTimePreciseAsFileTime` 读数及其 QPC 括号映射到 QPC。400 条通过顺序与映射宽度检查，两次局部映射外包范围最大 6.9 µs；宽度衡量本批映射的局部一致性，**不是**进程创建事件的绝对误差或第一条指令的时刻。探针四组中，父进程起点→系统记录创建时间的估计配对差中位为 −0.019 至 −0.006 ms，记录创建→Rust `main` 则为 **+2.429 至 +2.582 ms**。它仍涵盖 Windows 加载、调度及 Rust 运行时初始化等可能工作；无对应 ETW 事件，不能把差异归给任一组件，`Popen` 也不与该段相加。

[400 条原始样本、时钟和区块统计](bench-results/m3/m3-s4a-a5-10gib-cli-path-crossover-20261224.json)已与原始 JSONL 比对并独立复算。采集与复算入口位于 `target/tmp/m3-s4a-a5-10gib-run2/bench_cli_path_crossover.py`、`check_cli_path_crossover.py`。

#### 10 GiB：WSL Linux 平台对照（2026-12-24）

从精确 M2/M3 提交分别提取干净源码，WSL Ubuntu-26.04 x86_64、Rust 1.100.1 离线构建普通 release ELF。Linux CLI、Python 父进程和命令时钟均在 WSL；exe、同一 10 GiB 重建档和提取目标都位于 `/mnt/c`（本次 `findmnt` 报 `9p`），不是 Linux 原生 ext4。两个命令各五区块、每区块每版五个新进程，串行相邻 A/B，共 **100 条**；未清缓存或隔离宿主。50 份输出均核对原成员 SHA-256。

| 命令 | M2 → M3 墙钟中位 | 吞吐差 | 区块降幅 >5% | 配对墙钟差中位 |
|---|---:|---:|---:|---:|
| 单成员 t2 | 36.041 → 36.751 ms | −1.93% | 0/5 | +0.831 ms |
| `--version` | 8.780 → 8.448 ms | +3.94% | 2/5 | −0.148 ms |

这组 WSL 结果没有复现 Windows 的稳定约 +2.6 ms `--version` 配对差，不能外推到裸机 Linux，也不与 Windows 绝对耗时合并或拿来关闭 Windows 门禁。首次两次构建启动仅分别因环境 PATH、嵌套命令引号中止，未产生样本；正式建档和计时均完成。[原始 100 条样本与汇总](bench-results/m3/m3-s4a-a5-10gib-wsl-launch-20261224.json)已与 JSONL 比对并复算；离线构建、采集和独立复算脚本位于 `target/tmp/m3-s4a-a5-wsl-launch-20261224/`。

#### Windows：直接 CreateProcessW / 受控恢复边界（2026-12-24）

沿用固定摘要的 Windows 原版与边界探针，只跑 `--version`。直接经 CPython `_winapi` 调用 `CreateProcessW`；使用计时前已准备的文件句柄，不含前述 Python `Popen` 的管道设置与回收。对照普通启动和 `CREATE_SUSPENDED`（API 返回后立即 `ResumeThread`），五区块、每组每版每区块五个新进程，共 **200 条**；烟测不混入。

| 构建及启动方式 | `CreateProcessW` 内配对差（M3−M2，中位） | API 返回后对照 |
|---|---:|---|
| 原版，普通 | +2.733 ms | 返回 → 父进程观测退出 −0.148 ms |
| 原版，挂起后恢复 | +2.706 ms | 恢复调用开始 → 父进程观测退出 −0.052 ms |
| 探针，普通 | +2.951 ms | 返回 → Rust `main` +0.074 ms |
| 探针，挂起后恢复 | +2.520 ms | 恢复调用开始 → Rust `main` +0.009 ms |

此处是各独立配对差的中位，不能相加还原另一列。原版和探针在子主线程未恢复时均保留主要差异，因此**不需要子主线程恢复后的用户态初始化或提取代码即可复现**。结合上节进程创建 FILETIME 的独立估计，主要差异落在系统记录进程创建之后、`CreateProcessW` 返回之前的启动工作；两批不是同一条样本的事件联测。WPR 未开启，尚不能区分 Windows 内部组件，也没有证据归因于映像大小、签名依赖或安全扫描。挂起模式是定位实验，不替代原版提取的 A5 口径。[原始 200 条样本和汇总](bench-results/m3/m3-s4a-a5-cli-native-api-20261224.json)已与 JSONL 比对并独立复算；入口为 `target/tmp/m3-s4a-a5-10gib-run2/bench_cli_native_api.py` 和 `check_cli_native_api.py`。

#### 10 GiB：当前本地 Windows release 三臂对照（2026-12-24）

同一批加入 `target/release/pakt.exe`（本地普通 CLI 默认 codec 变更已构建，SHA-256 `10a6fc02510a9e94ecaecc38607d3dcc095687a4fd3d92c265120de2578ae69c`），与保存的 M2、已提交 M3 原版并排。五区块、每区块每命令各版五次，按三臂轮序串行、皆为新进程，共 **150 条**，不与二臂样本混算。75 份提取输出 SHA-256 均与源成员一致；当前版单次 365.683 ms 长尾保留，未借 `Popen` 数据给该长尾作阶段归因。

| 命令 | M2 / 已提交 M3 / 当前版墙钟中位 | 已提交 M3 相对 M2 | 当前版相对 M2 | 当前版相对已提交 M3 |
|---|---:|---:|---:|---:|
| 单成员 t2 | 46.702 / 49.592 / 48.540 ms | −5.83%（2/5） | −3.79%（2/5） | +2.17%（0/5） |
| `--version` | 35.280 / 37.999 / 37.992 ms | −7.16%（4/5） | −7.14%（5/5） | +0.02%（0/5） |

括号为区块配对降幅 >5% 的次数。当前版提取的本批汇总中位未越线，但两区块越线；`--version` 与 M2 的配对差中位仍为 +2.550 ms。当前版与已提交 M3 的这批差异不能证明默认 codec 变更修复了读取或启动。此处只覆盖当前 Windows CLI 工件，不代替对应远端 CI。[三臂 150 条原始样本与汇总](bench-results/m3/m3-s4a-a5-10gib-current-release-20261224.json)已用 JSONL 独立复算；入口 `target/tmp/m3-s4a-a5-10gib-run2/bench_cli_current_release.py`、`check_cli_current_release.py`。

#### Windows：同一进程联测 FILETIME 与 CreateProcessW（2026-12-24）

同一 Win32 `--version` 诊断另跑五区块、200 个新进程；每条既有父进程 QPC API 进出时间，也从同一个子进程句柄读取创建 FILETIME，并用前后两个 UTC/QPC 锚点映射。全部 200 条的估计创建点落在 API 调用内，双锚点外包宽度最大 16.5 µs（仅说明本地映射一致性，不是系统记录事件的绝对误差）。本批不与上一批独立测量混算。

| 构建与启动方式 | API 入口 → 记录创建（配对差中位） | 记录创建 → API 返回（配对差中位） |
|---|---:|---:|
| 原版，普通 | −0.029 ms | +2.673 ms |
| 原版，挂起后恢复 | −0.030 ms | +2.493 ms |
| 探针，普通 | −0.034 ms | +2.678 ms |
| 探针，挂起后恢复 | −0.048 ms | +2.683 ms |

探针挂起组的恢复调用开始→Rust `main` 配对差为 −0.040 ms，原版挂起组恢复→父进程观测退出为 −0.062 ms。这次在同一进程上复现主要差异，缩在**系统记录的进程创建时间至 `CreateProcessW` 返回**之间；记录创建时间不是映像完成映射、主线程首次运行或任何具体组件的起点。本机 WPR `CPU.Light` 只读核对含 `ProcessThread`、`Loader`、`CSwitch`、`ReadyThread`；下一阶段需有适当权限，先核对无其他采集占用，再做短时专用跟踪，按 PID 对齐父进程等待、子进程/映像/调度事件和 QPC；保留追踪掉事件率和未追踪的对照，不把系统级原始跟踪当公开附件。本轮未开启跟踪。[200 条联测原始数据](bench-results/m3/m3-s4a-a5-cli-native-api-linked-20261224.json)已与 JSONL 比对，独立复算时钟映射、逐样本分段与五轮统计；入口 `target/tmp/m3-s4a-a5-10gib-run2/bench_cli_native_api_linked.py`、`check_cli_native_api_linked.py`。

**凌晨实测结束时的门禁快照（处置见下）：** 新功能正常路径性能/体积缺口已补，XZ t4 的历史中位降幅在同批复核未复现。Windows 10 GiB 单成员 t2 的已提交原版三批仍越线（**−5.23% / −5.77% / −5.83%**）；当前版三臂提取中位 −3.79%，但 `--version` 启动差仍在；WSL `/mnt/c` 未出现同类稳定差异。Windows 同进程联测把主要差异缩到系统记录的进程创建时间至 `CreateProcessW` 返回（+2.493～+2.683 ms），具体组件仍待具备适当权限的短时系统追踪；本轮未开启。A5 保持开放，当前未提交改动没有对应远端 CI，不进入 S4b 签核。

#### A5-WIN-STARTUP：已知差异，接受延期（2026-12-24）

- **处置**：用户确认停止当前排查，保留此项跟踪，不再以该差异阻塞进入 M3-S4b 本地签核准备。A5 未修复、未判通过，冻结验收标准及 `>5%` 复查线不变。当前未开启系统追踪，本次处置不以补做 ETW 为前置条件，也不改生产实现。
- **适用范围**：只接受本机 Windows x64 MSVC 短时 CLI 的启动差异。已提交 M3 单成员 t2 三批触发；当前 release 三臂提取中位 −3.79%（2/5 区块越线），`--version` 配对中位仍 +2.550 ms。联测只能定位时间区间，不能归给具体组件或提取/codec；不外推到其他 Windows 主机、裸机 Linux 或其他工作负载，不把历史触发或单次长尾抹掉。
- **最小复现**：用上文与原始 JSON 标识的精确 M2/M3 工件（按提交和 SHA-256 确认身份），在同一 Windows 主机上交替启动 `pakt --version`，比较新进程的配对墙钟；需复核端到端时，再用同一重建 STORE 档的 `probe/p0.txt`、`--threads 2`，保留五轮原始输出和提取校验。参见[三臂对照](bench-results/m3/m3-s4a-a5-10gib-current-release-20261224.json)和[同进程联测](bench-results/m3/m3-s4a-a5-cli-native-api-linked-20261224.json)。
- **跟踪与复查**：由 Pakt 维护方在 M3 出口评审复核影响范围与是否继续延期；列入下一发布候选前的门禁检查，不要求无新证据就重复跑分。若有常用 Windows 调用场景受影响的报告、其他主机复现稳定差异、候选版本较当前样本显著扩大，或有证据指向提取主体/正确性，提前重开排查。见 [backlog](backlog.md) 和 [M3 签核准备记录](M3签核记录-v1.md)。

### 未验证 / 不纳入本轮

- 未注入 `sync_all` 实际故障、系统强制终止或不支持硬链接的文件系统；不是对任意故障的原子性、耐久性或物理擦除保证。
- Android、macOS/iOS、Windows ARM64、Linux musl、32 位 wasm、本轮 Rust 1.89 实编未覆盖。coverage-guided/24h fuzz、独立安全审计（含 ML-DSA 依赖和集成）尚未完成；参考现行[预览版退出条件](路线图与预览版退出条件-v1.md#preview-gates)。
- Shamir、硬件槽、CHUNKS/去重（`--dedupe` 仍 no-op）、增量快照、历史世代视图、COVER、Android 发布工程及拆 crate 不因本轮回归自动立项。
