# Pakt — M2 勘误与实施约定 v0.2

日期：2026-12-22
状态：持续更新（M2-S0 建立）；未注明的 v0/v1 冻结字节不变，M2 新增字节以本文件后续冻结条目为准
依据：`docs/Pakt-格式项目规划与技术规格-v0.7.md`、`docs/M2范围冻结-v1.md`、`docs/M1签核记录-v1.md`、`docs/Pakt-M1-勘误-v0.1.md`

## 0. 变更记录

- 2026-12-22 M2-S0：建立本文件；登记 M2 范围决定/边界（E-M2-01..10）；PaktLZ 位流逐字节定义明确列为 **待 M2-S1 冻结**，在冻结前不得写 PaktLZ 编解码实现或生成 v2 向量。

## 1. 基线与适用范围

- M1 已关闭（`main@33102e3`，用户确认 CI 全绿，未记录 run ID）；M1 字节级口径见 `docs/Pakt-M1-勘误-v0.1.md`（E01–E10），本文件不重复修改。
- `docs/spec-pakt-1.md`、`vectors/v0/`、`vectors/v1/` 保持不动；M2 新向量进 `vectors/v2`、`vectors/v3`、`vectors/v4`。
- 本文件在实现期间只记录**不改变既有冻结字节**的 M2 口径、字节布局冻结、默认策略和实测结论；若需要改 v0/v1 字节，必须另行升规范版本并附迁移/新向量说明（原则上不允许）。

## 2. M2 实施边界条目

### E-M2-01 M1 基线关闭与 CI 证据

M1 最终提交 `33102e3` 已于 2026-12-22 推送，用户确认 GitHub Actions 双平台 + supply-chain 三作业全绿；未记录 run ID，后续不得补造。M1 签核表中 A10 据此改为 PASS。M2 每次推送后必须补记 run ID/结论（见 R-M2-09）。

### E-M2-02 PaktLZ（0x01 / 0x02）位流与解码边界

- 0x01 PaktLZ 与 0x02 PaktLZ-HC **共用同一解码实现**；0x02 仅编码策略不同，编码器可选；两者均为 1.0 必选解码。
- 帧体（frame `body`）必须是独立自描述 PaktLZ 流，解码只依赖帧头 `raw_len`/codec 与帧体本身；不允许依赖前帧窗口状态或外部字典（未知/不支持时按规格拒绝）。FAST 档 0x01 使用 ≤8 MiB 窗口、帧原始大小默认 ≤4 MiB（受超块 `max_frame_raw` 约束）。
- 解码必须验证输出恰为 `raw_len` 字节、`body_len` 全部消耗且无尾部多余字节；截断/表非法/越界距离/输出越界等按 `E_CODEC`/`E_RAW_LEN`/`E_LOCAL_BUDGET`/`E_FRAME` 映射（具体错误码随 M2-S1 位流规范逐项列表冻结）。
- **待 M2-S1 冻结**：PaktLZ 头部/块结构、LZ77 token 编码（偏移/长度/字面量）、rANS 阶 0/1 概率表表示与重排/序列化、窗口/块边界规则、结束条件。冻结前不写实现、不生成向量；冻结后只允许新增版本，不原地改 v2 向量。

### E-M2-03 必选过滤器与帧头

- 必选 ID：`NONE=0x00`、`DELTA=0x01`（param=log2(stride) ∈ {0,1,2,3} → 1/2/4/8）、`SHUFFLE=0x02`（param=log2(width) ∈ {1,2,3,4} → 2/4/8/16）、`BCJ-X86=0x10`（param=0）、`BCJ-ARM64=0x11`（param=0）；`BCJ-RISCV=0x12` 可选、M2 不要求实现。
- 过滤器链长度 ≤8；编码按帧头顺序应用，解码逆序还原；`NONE` 只允许作为无操作占位（若出现须在链中不改变语义），每项 `(id,param)` 校验非法组合拒绝。
- M2-S3 须把每个过滤器的伪代码、参数语义与测试向量写入本文件（或独立附件）后再实现；未知/未实现且不在必选集的过滤器返回 `E_FRAME`。过滤器逆变换失败/长度不符不得 panic，按对应错误码拒绝。

### E-M2-04 帧级竞争编码与默认档

- 候选集仅限必选 codec（STORE/PaktLZ/PaktLZ-HC(若启用编码)/ZSTD-PASSTHRU/XZ-PASSTHRU）；小帧全试，大帧可按样本预估后对候选复验；任何情况下不得选出超过 `max_frame_raw`/`stored_len` 限额的体。
- tie-break（规范 v0.5 D19）：体积相同取 `codec_id` 较小者；仍相同取过滤器链按 `(id,param)` 字典序较小者。归档必须可在固定 `archive_uuid`/`created_ns`/随机源测试注入下逐字节复现。
- BALANCED 1.0 默认仍为 `0x11 XZ-PASSTHRU`（单流 XZ、仅 LZMA2 filter、空 `codec_params`）；PaktLZ-HC 仅在同一固定语料上**体积与单核解码吞吐双胜**并留下原始 JSON 后，才可讨论切换默认档（切换须在 M2 勘误或 1.0 签核记录明确记录）。

### E-M2-05 DICTS / SOLID / 字典与隔离

- DICTS 节（按规格 v0.5 补全）：`varint dict_count`；每项 `u8 codec_id ‖ varint brick_index`；`dict_ref = 序号 + 1`；字典为普通加密砖。帧 `codec_params[0] = dict_ref`（`param_count=0` 等价无字典）；0x11 必须无参数（带参 `E_FRAME`）；STORE 不得使用非零字典引用。
- SOLID 节：`varint group_count`；每组 `varint member_count(≥1) ‖ member_count×varint file_entry_index（严格升序、互异） ‖ varint first_brick ‖ varint brick_count(≥1)`；组占用连续砖号 `[first_brick, first_brick+brick_count)`；成员文件按路径顺序拼逻辑流并按帧边界切分，单文件提取最多解 1 帧。
- `--dict auto` 默认关，阈值严格用规格 §6.4（≥64 个单文件、单文件 ≤1 MiB、这些文件总原始 ≥1 MiB、占清单条目 ≥30%，且输入可 seek）；不满足静默回退无字典并输出一行说明；`--isolate` 禁用共享字典/固实组/去重；CLI 拒绝 `--isolate --dedupe` 为 `E_ARG`。
- 认证边界：按成员提取不重算整档 Merkle 根、不检测未选砖篡改（M1 E10 延续）；固实组下若成员与其他文件共享帧，提取需解码该帧；这些边界必须写进 README/签核与测试说明，不静默弱化语义。

### E-M2-06 收件人槽与 `PAKTKEY1`（M2-S2 实现）

- `pakt keygen --secret-out FILE [--public-out FILE]`：私钥文件固定 2448 B：`magic[8]="PAKTKEY1" ‖ version u16=1 ‖ kind u16=1 ‖ reserved u32=0 ‖ x25519_sk[32] ‖ ml_kem_768_dk[2400]`（小端）；`ml_kem_768_dk` 必须是 FIPS 203 完整展开的解封装私钥，不得只写 64 B 种子；POSIX 权限 0600、不覆盖已存在文件、拒绝符号链接。
- 公钥文本：标准 bech32，HRP `pakt`、仅接受小写、标准校验和；解码后公钥 1216 B（X25519+ML-KEM-768 拼接布局按规格 §5.1 实现并在 M2-S2 冻结成测试向量）；坏校验和/大小写违规/长度不符报 `E_ARG`。
- `slot_kind=4`：`kdf_id=0`、`wrap_id=3`、`kdf_flags=0`、`m=t=p=0`、`salt=0^32`、`payload_len=1168`；payload=`eph_x25519_pk[32] ‖ mlkem768_ct[1088] ‖ wrapped_dek[32] ‖ tag[16]`；AAD 沿用 `"pakt/keyslot/v1" ‖ record[0..58+label_len]`。
- 解包：正确私钥成功；错误私钥/篡改槽返回 `E_UNLOCK_FAILED`（不泄露细节）；T32 向量进 `vectors/v4` 并由独立 Python 校验（至少覆盖 PAKTKEY1 布局、bech32 编解码、槽封装/解封与错误路径）。密码库只用成熟实现（候选 `x25519-dalek`、`ml-kem`、`bech32`），精确 pin 后跑 deny/audit；不自研原语。

### E-M2-07 多线程与 CLI

- CLI 增加 `--threads <N>`（N≥1）；M2 默认 `1`（显式多线程）；读取只用 `BrickSource::read_at`/既有位置读接口，不使用共享 seek 游标、不引入全局锁。工作队列并发数受内存预算限制（单砖峰值×队列 ≤ 本地配置/声明预算），额外并发 RSS 作为单独指标记录。
- 同一归档单线程与 N 线程解出内容/校验结果必须逐字节一致；线程数不得改变归档字节、Merkle 校验结果或错误码（错误按确定性顺序返回/聚合）。若顺序不确定，按首次发现错误的砖号/错误码优先级固定并测试。
- 默认值改动（如 1.0 前启用自动线程数）须记录到勘误/签核并重跑内存与确定性证据。

### E-M2-08 `content_hash` 默认与预算/默认档收口

- M2 起官方编码器新归档默认写 `content_hash`（FILES 条目 flags bit0，每文件 +32 B；解码器 M1 已支持并负向验证）；v0/v1 向量与旧夹具保持原字节不重算；实现后补默认写出/校验/篡改负向测试与独立 Python 校验更新。
- XZ 32 MiB 字典实测：若解码工作集 >64 MiB 或体积目标 1.02–1.08×7z 明显不达，默认字典降到 16 MiB 并更新 `max_decoder_mem_kib` 声明/文档；只改档位参数与声明，不改冻结字节。
- KDF 标定：`bench kdf` desktop 240.602 ms 低于 [500,1000] ms；M2 收口前复测候选档位并在 M2 签核/勘误写明“调参或调整目标”的结论；未定前不改 `pack` 默认 KDF（64 MiB/t2/p1）。
- `max_decoder_mem_kib` 保持单砖峰值契约；解锁后复核清单 META 与超块的 `pad_unit`/`max_decoder_mem_kib` 一致性（已有）；多线程总 RSS 单独报告。

### E-M2-09 向量、独立校验与测试纪律

- 新能力不原地改 v0/v1：`vectors/v2` 放 PaktLZ/必选过滤器最小向量；`vectors/v3` 放 DICTS/SOLID/固实组；`vectors/v4` 放 T32 keygen/收件人。各目录带 `MANIFEST.txt`；独立 Python 脚本分别校验（可命名 `verify_vectors_v2.py` 等），不复用 Rust 代码。
- 每步继续 60–120 分钟小步、一步一提交；本地/CI 门禁：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`、Rust 向量 v0/v1（新增 v2/v3/v4）、独立 Python 全部向量、release CLI 构建、`cargo deny check`、`cargo audit --deny warnings`、`actionlint`。
- 新解码面必须补确定性 fuzz 入口（≥10^6 无 panic，记录命令与结果）；coverage-guided fuzz 未做则不得宣称完成；错误码覆盖表只增不减，新增错误路径同步登记。

### E-M2-10 基准证据与降级触发

- 所有门禁数据用 `docs/bench-results/m2/` 原始 JSON + 5 次中位；必须写清语料版本/聚合 SHA-256、机器、工具链、档位参数、单线程/多线程、冷/热缓存；速度/体积/内存指标按 `M2范围冻结-v1.md` §6。
- PaktLZ FAST 门禁（G1）：0x01 在固定语料达到 500–1000 MB/s 单核解码与 1.15–1.30×7z `-mx9` 体积；若在规格 6 周硬门禁内未达标，触发 D-M2-01：记录实测与差距，FAST 暂用 `0x10 ZSTD-PASSTHRU`，优先独立验收 keygen/收件人槽，PaktLZ 必选解码仍须在 1.0 冻结前补齐；不得以降低安全/测试门禁换进度。
- 每次推送后补记 CI run ID（拿不到就写“用户确认全绿 + 日期，未记录 run ID”），不得编造。