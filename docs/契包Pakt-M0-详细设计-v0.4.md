# 契包 Pakt M0 详细设计（规格骨架 + 密码层）

> 版本：v0.4（M0 任务书，已同步规格 v0.7） · 2026-12-21
> 上游：`契包Pakt-格式项目规划与技术规格-v0.7.md` §11（M0 里程碑：3 人周）与 §4–§5
> **v0.3→v0.4 同步项（规格 v0.7 超块镜像等决议）**：① 文件末尾由单份 512 B 超块改为 **1024 B = 主 Superblock（512 B）+ SuperblockMirror（镜像，512 B，与主份逐字节相同）**；② **修正手算误差**：按 §2 字节表实算，v0.1–v0.3 的最小归档应为 **8863 B**（不是 v0.2/v0.3 写的 8864 B；清单应为 **85 B** 而不是 83 B——v0.2 加 `name_policy`、v0.3 把 generator 从 7 B 改为 8 B，但砖 1 始终填充到 4096 B，故文件总长不变）；v0.4 加 512 B 镜像后总长 **9375 B**（主超块偏移 8351、镜像偏移 8863）；③ `inspect`/`verify`/向量生成器按镜像规则读取与校验；④ V0.03/V0.07/V0.10/V0.11/V0.12 同步镜像语义与 85 B 清单（仅当坏份被 CRC `[0,140)`、CRC 字段 `[140,144)` 或 trailer `[504,512)` 的校验检出时由另一份自愈；若坏份落在 `[144,504)`，两份都过 CRC 但字节不同 → `E_FORMAT`）；⑤ 0x11 已定为 XZ-PASSTHRU、`pakt keygen`/收件人槽排 M2，均不进入 M0 实现范围。
> **v0.2→v0.3 同步项（品牌重命名）**：随 Pakt 改名同步所有标识符——`docs/spec-pakt-1.md`、crate/CLI/二进制 `pakt` 与 `pakt-*`；文件 magic `PAKTARCH`、尾 magic `PAKTSB01`（均 8 B，不变）；域分离标签 `hva/*`→`pakt/*`，长度各 +1 B（§2.1/§2.3/§2.5 已更新）；测试串改为 `pakt-test-password`（18 B）、`pakt-test-keyfile`（17 B）、generator `pakt-m0`；**黄金向量须按新标签重生成**（V0.03 标签长度、V0.04/V0.05/V0.06/V0.08–V0.10 期望值均受影响），旧标签向量作废。
> **v0.1→v0.2 同步项**：META 末尾新增 `name_policy` u8（v0.3）；超块偏移 36 由 `reserved0=0` 改为 `pad_unit=4096`（v0.5）；KeySlot 按 v0.5 每类槽合法字段表（kind 3 salt 随机是合法例外）；错误码补 `0x15 E_LOCAL_BUDGET`、`0x16 E_SIGNATURE`；新增 64 位编译期守卫；新增向量 V0.13/V0.14；引用版本号更新
> 用途：把 M0 从"路线图一行字"拆到**可直接开工、可验收、可复核**的粒度。本文件里标 **[冻结]** 的字节级细节，在黄金向量 v0 产出后即视为 M0 冻结项，M1 不得无版本号变更。

---

## 0. M0 定义

| 项 | 内容 |
|----|------|
| 目标 | 冻结 §4–§5 的字节级规范；交付 `pakt-spec`、`pakt-crypto` 两个 crate；交付单数据砖 STORE 最小归档的读写 CLI；产出黄金向量 v0 并可由独立 Python 脚本复现 |
| 端到端对象 | **最小归档 = 恰含 2 块砖**：砖 0 为数据砖（STORE 帧），砖 1 为清单砖（STORE 帧，仅 META/FILES/EXTENTS 三节，单条目）＋ BrickDirectory ＋ 1 个 KeySlot ＋ Superblock（主，512 B）＋ SuperblockMirror（镜像，512 B，逐字节相同）。对应路线图里"单砖 STORE 读写 CLI"的落地解释：一个归档只装 1 块数据砖；不开清单的裸砖格式只存在于砖级 API 与向量中 |
| 模式 | 明文模式（`slot_kind=0`）与口令模式（`slot_kind=1`，Argon2id + XChaCha20-Poly1305）；口令+密钥文件（`slot_kind=2`）只做 KeySlot 层与向量，不做进 CLI |
| 明确不做 | 多文件/多砖清单、zstd/XZ 透传（0x10/0x11）、多帧、增量、FEC 生成与修复、签名生成（布局冻结、解析函数在有）、收件人槽、suite 2 实现、去重、字典、固实组、WASM、完整路径安全（M0 只做 basename 合法性检查）；`pakt keygen` 不进入 M0 |
| 交付物 | ① `docs/spec-pakt-1.md`（冻结草案 + 向量附录）② `crates/pakt-spec` ③ `crates/pakt-crypto` ④ `crates/pakt-cli`（bin `pakt`：`pack/extract/inspect/verify`）⑤ `crates/pakt-conformance` + `vectors/v0/*` ⑥ `tools/verify_vectors.py` ⑦ CI 与基准记录 |
| 周期 | 15 个工作日（3 周）；预算见 §5 WBS |

---

## 1. 环境与依赖（含本机探测结论）

**Rust 侧（D1 需要先就绪）**：`rustup` 稳定版工具链（≥ 2025 年的 stable 即可）；workspace 开启 `cargo fmt`、`clippy -D warnings`、`cargo test`。依赖（版本在 D1 以 `cargo add` 实际解析并锁进 `Cargo.lock`）：

| crate | 用途 |
|-------|------|
| `argon2` | Argon2id（RFC 9106），`Params::new(m_kib, t, p, Some(32))` |
| `chacha20poly1305` | `XChaCha20Poly1305`（24 B nonce，输出 `ct‖tag16`） |
| `hkdf` + `sha2` | `Hkdf::<Sha256>::from_prk(dek).expand(info, out)`（原语层无 Extract） |
| `blake3` | `hash()` / `keyed_hash()` / `derive_key()` |
| `crc32c` | Castagnoli CRC-32C（校验值 `CRC32C("123456789") = 0xE3069283`） |
| `zeroize`、`hex`、`rand_core`+`getrandom` | 秘密清零、hex、随机源（向量模式用注入字节，不走真随机） |
| `serde`/`serde_json`（仅 conformance）、`thiserror`（cli） | 向量文件与错误 |
| `aes-gcm`（可选，M1 再启用） | suite 2 |

**Python 独立复现侧（已在本机实测）**：

- `Python 3.12.11`，`pycryptodome 3.20.0`：实测 `ChaCha20_Poly1305.new(key=32B, nonce=24B)` 支持 XChaCha20-Poly1305（带 AAD、16 B tag）✓
- `argon2-cffi 25.1.0`：实测 `hash_secret_raw(pw, salt32, time_cost=2, memory_cost=65536, parallelism=1, hash_len=32, type=ID)` 用时 **0.15 s** ✓（M0 向量用 m=64 MiB 下限档，时长可接受）
- `blake3` 与 `crc32c` 的 pip 模块**本机缺失**：方案 A `pip install blake3 crc32c`（锁版本）；方案 B（推荐，保底）在 `verify_vectors.py` 内置纯 Python 版 BLAKE3 参考实现（约 250 行，按官方 spec 附录）与 30 行查表 CRC32C。HKDF-SHA-256 用标准库 `hmac`/`hashlib`。
- **本 VM 未安装 rustc/cargo**，`crates.io` 可达性未验证 → D0 前置事项：装 rustup 并 `cargo fetch` 一次；若网络受限则走离线 vendor。本 VM 内存 3.9 GiB，足够跑 64 MiB Argon2 向量（128 MiB 默认参数不用于向量）。

---

## 2. 字节级冻结清单（M0 核心产出）

> 约定：多字节整数一律小端（LE）；varint = 无符号 LEB128 **最短编码**、最长 10 字节；保留/未用字节必须为 0；所有 ASCII 标签**不带 NUL 结尾**；拼接符号 `‖` 表示字节串直接相连。

### 2.1 常量与域分离标签 [冻结]

| 名称 | 值 | 长度 |
|------|----|------|
| 文件 magic | ASCII `PAKTARCH` | 8 B |
| 尾 magic（主超块 504..512 与镜像超块 504..512） | ASCII `PAKTSB01` | 8 B |
| 超块副本（v0.4 新增） | `SB_MIRROR_LEN = 512`；文件末尾 1024 B = 主 Superblock（512 B）+ SuperblockMirror（512 B，逐字节相同）；镜像无独立字段/CRC/MAC，trailer magic 同为 `PAKTSB01` | 1024 B |
| `format_version` | `0x0001` | u16 |
| `suite_id` | 1 = XChaCha20-Poly1305 系；2 = AES-256-GCM 系（M0 只实现 1；遇 2 报 `E_SUITE_UNSUPPORTED`） | u16 |
| 标签 `L_BRICK` | ASCII `pakt/brick/v1` | 13 B |
| 标签 `L_KEYSLOT` | ASCII `pakt/keyslot/v1` | 15 B |
| 标签 `L_KEK` | ASCII `pakt/kek/v1` | 11 B |
| 标签 `L_KEYFILE` | ASCII `pakt/keyfile/v1` | 15 B |
| 标签 `L_RCPT` | ASCII `pakt/recipient-kek/v1` | 21 B |
| 标签 `L_CHUNK` | ASCII `pakt/chunk-id/v1` | 16 B |
| 标签 `L_FHASH` | ASCII `pakt/file-hash/v1` | 17 B |
| 标签 `L_SBMAC` | ASCII `pakt/sb-mac/v1` | 14 B |
| 标签 `L_FEC` | ASCII `pakt/fec/v1` | 11 B |
| 上限 | `MAX_FRAME_RAW = 16777216`（16 MiB）；`MAX_BRICK_STORED = 20971520`（20 MiB）；`MAX_SLOT_LEN = 2048`；KeySlot 区 ≤ 65536 B；`pad_unit ∈ {1024,2048,4096,8192,16384,32768,65536}` | — |
| Argon2id 合法范围 | m_kib ∈ [65536, 4194304]；t ∈ [2,16]；p ∈ [1,16]；v = 0x13；输出 32 B | — |
| 枚举 | `slot_kind`: 0 明文 / 1 口令 / 2 口令+密钥文件 / 3 密钥文件 / 4 收件人；`tier_id`: 0 STORE / 1 FAST / 2 BALANCED / 3 MAX；`codec_id`: 0x00 STORE（M0 唯一实现）；`section_id`: 0x01 META / 0x02 FILES / 0x03 EXTENTS / 0x04 SOLID / 0x05 CHUNKS / 0x06 DICTS / 0x07 XATTR | — |

### 2.2 基本原语规范 [冻结]

- **varint 向量**：`0→00`，`127→7f`，`128→80 01`，`300→ac 02`，`16383→ff 7f`，`16384→80 80 01`，`2^32→80 80 80 80 10`，`u64::MAX→ff×9 01`。**拒绝**：`80 00`（overlong）、截断、第 10 字节 > 0x01、超过 10 字节。
- **CRC32C**：Castagnoli（反射多项式 0x82F63B78，init 0xFFFFFFFF，xorout 0xFFFFFFFF）；校验值 `"123456789" → 0xE3069283`。
- **BLAKE3**：标准 32 B 输出；`derive_key(context, material)` 的 context 即上表 ASCII 标签；`keyed_hash(key32, msg)`。
- **HKDF-SHA-256**：只用 `Expand`（PRK 直接为 DEK/32 B 均匀随机键），`T(1)=HMAC(PRK, info‖0x01)`；`info = 标签 ‖ 附加字节`（附加字节的宽度与字节序见 2.3）。

### 2.3 密钥派生总表 [冻结]

| 派生 | 公式 | 附加字节 |
|------|------|----------|
| 砖子密钥 `K_brick(i)` | `HKDF-Expand(DEK, L_BRICK ‖ u64_le(i), 32)` | 8 B 砖号 |
| 去重/块 ID 键 | `HKDF-Expand(DEK, L_CHUNK, 32)` | 无 |
| 文件哈希键 | `HKDF-Expand(DEK, L_FHASH, 32)` | 无 |
| 超块 MAC 键 `K_sb` | `HKDF-Expand(DEK, L_SBMAC, 32)` | 无 |
| FEC 键 `K_fec(s)` | `HKDF-Expand(DEK, L_FEC ‖ u32_le(stripe_id), 32)` | 4 B |
| 口令槽 KEK | `HKDF-SHA-256(salt = slot.salt, ikm = Argon2id(pw, slot.salt, m, t, p, 32), info = L_KEK)` | — |
| 口令+密钥文件 KEK | `kf = BLAKE3.derive_key(L_KEYFILE, 文件全部字节)`；`HKDF(salt = slot.salt, ikm = argon_out(32) ‖ kf(32), info = L_KEK)` | ikm 64 B |
| 密钥文件槽 KEK | `HKDF(salt = slot.salt, ikm = kf, info = L_KEK)` | — |
| 收件人 KEK（布局冻结，M2 实现） | `ss = X25519(eph_sk, pk) ‖ ML-KEM-768.Decaps(dk, ct)`；`HKDF(salt = 0³², ikm = ss, info = L_RCPT ‖ eph_pk ‖ mlkem_ct)` | info 21+32+1088 B |
| 明文模式 DEK | 恒为 `32 × 0x00` | — |

### 2.4 KeySlot 字节布局 [冻结]

```
偏移  长度  字段
0     2    slot_len        u16 LE，= 58 + label_len + payload_len（含自身 2 字节），> 2048 拒绝
2     1    slot_kind       0/1/2/3/4（M0 实现 0/1/2）
3     1    kdf_id          1=Argon2id；0=无（kind 0 与 kind 3 用）
4     1    wrap_id         0=明文；1=XChaCha20-Poly1305（M0 唯一实现）；2=AES-256-GCM；3=KEM 混合
5     1    kdf_flags       kind 1/2 允许 bit0 弱口令告警、bit1 建议硬件绑定；kind 0/3/4 必须为 0；bits2–7 必须 0
6     4    argon2_m_kib    u32 LE（kdf_id=0 时全 0）
10    4    argon2_t        u32 LE（kdf_id=0 时全 0）
14    1    argon2_p        u8    （kdf_id=0 时 0）
15    7    pad0            = 0
22    32   salt            （按 v0.7 §4.4 表：kind 0/4 = 0³²；kind 1/2/3 = 任意 32 B，编码器用 CSPRNG）
54    2    label_len       u16 LE ≤ 64
56    L    label           UTF-8（参与 AAD，仅展示）
56+L  2    payload_len     u16 LE
58+L  P    payload:
             kind 0 : P = 0
             kind 1/2/3 : P = 48 = wrapped_dek[32] ‖ tag[16]
             kind 4 : P = 1168 = eph_pk[32] ‖ mlkem_ct[1088] ‖ wrapped_dek[32] ‖ tag[16]
```

- **槽 AAD** = `L_KEYSLOT ‖ record[0 .. 58+L]`（从 `slot_len` 到 `payload_len` 末尾，**不含** payload）。
- 包装/解包：`(wrapped_dek‖tag) = AEAD.Seal(key = KEK, nonce = 全 0, AAD = 槽 AAD, pt = DEK(32 B))`；`wrap_id=1` 时 nonce 为 24×0x00（suite 与其无关，按槽的 `wrap_id` 选算法）。
- 解包失败（口令错或槽被篡改）一律 `E_UNLOCK_FAILED`，无区分信息。
- **每类槽合法字段表以规格 v0.7 §4.4 为准**：kind 0 → kdf_id=0、wrap_id=0、m=t=p=0、salt=0³²、payload 0；kind 1/2 → kdf_id=1、wrap_id∈{1,2}、m/t/p 合法范围、salt 随机；kind 3 → kdf_id=0、wrap_id∈{1,2}、m=t=p=0、salt 随机（HKDF 盐）；kind 4 → kdf_id=0、wrap_id=3、m=t=p=0、salt=0³²。未列组合 `E_FORMAT`。
- **明文模式等价条件**：`flags.bit3=1` ⇔ 唯一槽为 kind 0 且 wrap_id=0、salt=0³²、m=t=p=0；`flags.bit3=0` 时出现 kind 0 槽 → `E_FORMAT`。超块 `flags` bit2 自 v0.5 起必须为 0。

### 2.5 砖与帧头 [冻结]

**BrickHeader（16 B，明文，同时进入 AAD）**

| 偏移 | 长度 | 字段 |
|------|------|------|
| 0 | 8 | `brick_index` u64 LE |
| 8 | 4 | `stored_len` u32 LE（payload 总长 = 密文+tag16；PARITY 砖例外） |
| 12 | 2 | `flags` u16 LE（bit0 = PARITY，其余必须 0） |
| 14 | 2 | `reserved` = 0 |

- `AAD_brick = L_BRICK(13 B) ‖ BrickHeader(16 B)`（共 29 B）。
- 砖 payload = `AEAD.Seal(key = K_brick(index), nonce = 24×0x00, AAD = AAD_brick, pt = FrameHeader ‖ body ‖ 0x00 填充)`，输出 `ct ‖ tag(16)`；`stored_len = len(pt) + 16`；pt 长度必须是 `pad_unit` 的整数倍（`pad_unit` 取自清单 META；M0 归档固定 4096）。
- 帧解码约束：解出后 `raw` 必须**恰好** `raw_len` 字节；padding 区必须全 0；`body_len` 必须等于实际消耗的 body 字节数。

**FrameHeader（位于密文内；M0 只用 STORE 且无过滤器）**

```
u8  codec_id       (0x00 = STORE)
u8  frame_flags    (必须为 0)
u8  filter_count   (0)
[filter_count × (u8 filter_id, u8 filter_param)]   (无)
varint param_count (0)
[param_count × varint]                             (无)
varint raw_len
varint body_len     (STORE 时 == raw_len)
```

M0 帧头字节例：`00 00 00 00 [varint raw_len] [varint body_len]`。

### 2.6 清单最小节编码 [冻结]

清单字节流 = 若干「节」顺序拼接：`u8 section_id ‖ varint section_len ‖ bytes[section_len]`。**节按 ID 升序、各至多一次**；M0 归档恰含 `0x01 META`、`0x02 FILES`、`0x03 EXTENTS`。

**META（0x01）body**

| 偏移 | 长度 | 字段 |
|------|------|------|
| 0 | 16 | `archive_uuid` |
| 16 | 8 | `created_ns` i64 LE（Unix 纳秒） |
| 24 | 1 | `gen_len`；紧随 `generator[gen_len]` UTF-8 |
| 25+n | 2 | `tier_id` u16 LE |
| … | 4 | `pad_unit` u32 LE |
| … | 4 | `max_decoder_mem_kib` u32 LE（复核值，须等于超块同名字段） |
| … | 2 | `cover_ratio_bp` u16 LE（0–2000，M0 = 0） |
| … | 1 | `dedupe_id` u8（0 关 / 1 开，M0 = 0） |
| … | 1 | `name_policy` u8（v0.3 起，紧接 `dedupe_id`；0 = 宽松 UTF-8，1 = 可移植档；**M0 固定 = 1**）——比 v0.1 文档多 1 B |

**FILES（0x02）body**：`varint count`，后接按路径字节升序的条目：

```
u8 kind(1 文件 / 2 目录) ‖ varint path_len ‖ path[path_len]（UTF-8，无前导/尾随 "/"）
‖ u16 mode ‖ i64 mtime_ns ‖ u64 size ‖ u8 flags（bit0 = 带 32 B 内容哈希，其余 0）
[可选 32 B：BLAKE3.keyed(K_filehash, 原始文件内容)]
```

**EXTENTS（0x03）body**：`varint count`，后接 `(varint entry_index, varint brick_index, varint raw_offset, varint length)`，按 `entry_index` 升序、同条目内 `raw_offset` 升序；空文件 count = 0。

**M0 清单长度实算（v0.4 修正）**：`META` body = 16+8+1+8(`pakt-m0`)+2+4+4+2+1+1 = **47 B** → 节 49 B；`FILES` body = 1(count)+1+1+5(`a.txt`)+2+8+8+1 = **27 B** → 节 29 B；`EXTENTS` body = 1+4 = **5 B** → 节 7 B。合计 **85 B**，故 V0.07 清单帧头应为 `00 00 00 00 55 55`（不是旧稿的 83 B / `53 53`）。

### 2.7 M0 最小归档布局（固定参数） [冻结]

```
[0]                       砖 0：数据砖（index 0，STORE，raw = 文件内容）
[off1]                    砖 1：清单砖（index 1，STORE，raw = META‖FILES‖EXTENTS 字节流）
[brick_dir_offset]        BrickDirectory：2 × 16 B 条目（i=0/1：offset u64、stored_len u32、flags u16、reserved u16）
[key_slots_offset]        KeySlot 区：1 条（明文模式 kind 0；口令模式 kind 1）
[文件末尾 − 1024]         Superblock（主，512 B）
[文件末尾 − 512]          SuperblockMirror（镜像，512 B，与主超块逐字节相同）
```

- **v0.4 总长（实算，修正 v0.2/v0.3 的 8864 B 手算误差）**：**9375 B** = 砖 0 4128（16 砖头 + 4096 密文填充 + 16 标签）+ 砖 1 4128 + BrickDirectory 32 + KeySlot 63（kind 0、label `"plain"` 5 B：58+5+0）+ 主超块 512 + 镜像 512。主超块偏移 **8351**（=8863−512），镜像偏移 **8863**，文件尾 **9375**；`brick_dir_offset=8256`、`key_slots_offset=8288` 不变。相对 v0.3 的 8863 B 仅在末尾多 512 B。**权威值以 `pakt-vectors gen` 输出为准。**

- **超块写入与读取（v0.4）**：编码器写完主超块 512 B 后，原样复制一份作为镜像紧随其后；读取器一次读末尾 1024 B，对主/镜像分别校验 trailer magic 与 `sb_crc32c`：仅一份有效用有效份；两份都有效但字节不同 → `E_FORMAT`；两份都无效 → magic/trailer 不符报 `E_MAGIC`、CRC 不符报 `E_FORMAT`；`format_version` 用选定份校验。其余字段与 MAC/签名均按选定份 512 B 计算，镜像不另算。
- 超块字段取值（M0）：`suite_id=1`；偏移 36 **`pad_unit=4096`**（v0.5：原 reserved0，**必须写 4096**，META 里同名字段为复核值须相等）；`flags` 仅 bit3（明文模式）或 0（口令模式），bit2 必须 0；`total_bricks=2`；`manifest_brick=1`；`manifest_brick_count=1`；`prev_superblock=0`；`generation=1`；`fec_table_offset=0/len=0`；`signature_offset=0/len=0`；`fec_table_hash=32×0`；`max_frame_raw=8388608`（8 MiB）；`max_decoder_mem_kib=24576`（24 MiB）；其余字段与保留区（含 272..504）全 0；尾 8 B `PAKTSB01`。
- `brick_dir_hash = BLAKE3(目录 32 B)`；`key_slots_hash = BLAKE3(槽区字节)`；`sb_crc32c = CRC32C(SB[0..140])`；`sb_mac = BLAKE3.keyed(K_sb, SB[0..240])` 写入 240..272。
- Merkle：`leaf_i = BLAKE3(0x00 ‖ BrickHeader_i(16) ‖ payload_i)`；N=2 时 `root = BLAKE3(0x01 ‖ leaf_0 ‖ leaf_1)`，写入 56..88。
- 口令模式额外规定（仅向量/测试用）：`m_kib=65536, t=2, p=1, salt=固定向量, label="password", wrap_id=1`。

### 2.8 错误码表 [冻结]

| 码 | 名称 | 含义 |
|----|------|------|
| 0x01 | `E_FORMAT` | 结构非法 / 长度不符 / 越界 |
| 0x02 | `E_TRUNCATED` | 文件过短 |
| 0x03 | `E_MAGIC` | magic 或 trailer_magic 不符 |
| 0x04 | `E_VERSION` | format_version 不支持 |
| 0x05 | `E_FLAG_UNKNOWN` | 未知关键 flag 或保留位非 0 |
| 0x06 | `E_CANON` | 非规范编码（overlong varint、表无序、节重复） |
| 0x07 | `E_SUITE_UNSUPPORTED` | suite 未实现 |
| 0x08 | `E_KDF_RANGE` | 槽 KDF 参数越界（< 下限或 > 上限） |
| 0x09 | `E_UNLOCK_FAILED` | 口令错 / 槽被篡改 / 无可用槽（统一） |
| 0x0A | `E_HASH_MISMATCH` | 目录 / FEC 表 / 槽区 hash 与超块不符 |
| 0x0B | `E_SB_MAC` | `sb_mac` 校验失败 |
| 0x0C | `E_BRICK_HEADER` | 砖头与目录不符：偏移越界、index/stored_len/flags/保留位异常 |
| 0x0D | `E_BRICK_AUTH` | 砖 AEAD 标签失败 |
| 0x0E | `E_CODEC` | 未知或未实现 codec |
| 0x0F | `E_FRAME` | FrameHeader 非法（flags/filter、字段不一致） |
| 0x10 | `E_RAW_LEN` | 解码产出 ≠ `raw_len`（或 padding 非 0） |
| 0x11 | `E_QUOTA` | 超尺寸/膨胀配额 |
| 0x12 | `E_MERKLE` | Merkle 根不符 |
| 0x13 | `E_PATH` | 路径非法（M1 全面启用） |
| 0x14 | `E_ARG` | CLI 参数错误（含互斥选项同用） |
| 0x15 | `E_LOCAL_BUDGET` | （v0.5 新增）本地资源预算不足：KDF 内存超设备/调用方上限、`max_decoder_mem_kib` 超调用方上限、内存令牌失败等；非归档格式错误 |
| 0x16 | `E_SIGNATURE` | （v0.5 新增）签名块验签失败（M0 不产生签名，错误码先登记） |

CLI 进程退出码约定：成功 0；`E_ARG`=2；其余错误直接以码值为退出码（1–22）。库层返回 `Error { code, context: &'static str }`。

---

## 3. 黄金向量 v0 设计

**生成原则**：所有随机量（DEK、salt、uuid、mtime、label）在向量模式下由固定种子材料给出；生成器 `pakt-vectors gen` 一次写出 `vectors/v0/*.json` + `MANIFEST.txt`（列出每个文件的 SHA-256），任何改动必须升 `vector_set` 版本号。

**固定种子材料（向量专用，禁止用于生产）**

| 名称 | 值 |
|------|----|
| `DEK_pw` | `000102…1f`（32 B 递增） |
| `DEK_plain` | `00 × 32` |
| `salt_vec` | `a0 a1 a2 … bf`（32 B 递增） |
| `uuid_vec` | `00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff` |
| `created_ns` / `mtime_ns` | `1700000000000000000` |
| `password` | `"pakt-test-password"`（UTF-8，18 B） |
| `keyfile_vec` | `"pakt-test-keyfile"`（UTF-8，17 B） |
| `file` | 内容 `"hello"`（5 B），路径 `"a.txt"`，mode `0o644` |
| `generator` | `"pakt-m0"` |
| 口令槽 Argon2 参数 | `m=65536, t=2, p=1` |
| 档位/max 值 | `tier_id=0`，`pad_unit=4096`，`max_frame_raw=8388608`，`max_decoder_mem_kib=24576` |

**向量清单**

| ID | 内容 | 输入 → 期望输出 |
|----|------|-----------------|
| V0.01 | varint 编解码 | 合法 8 例 hex + 非法 4 例（期望 `E_CANON`/`E_FORMAT`） |
| V0.02 | CRC32C | `"123456789" → 0xE3069283`；空串 `0x00000000`；`"hello"` 值 |
| V0.03 | 常量/标签 | 每个标签的 len+hex（防实现抄错）；并断言 `SB_MIRROR_LEN=512`、末尾 1024 B 双副本规则 |
| V0.04 | HKDF 子密钥 | `DEK_pw` × {`L_BRICK‖u64(0)`, `L_BRICK‖u64(1)`, `L_BRICK‖u64(5)`, `L_CHUNK`, `L_FHASH`, `L_SBMAC`, `L_FEC‖u32(0)`} → 各 32 B |
| V0.05 | Argon2id | (a) RFC 9106 官方 Argon2id 测试向量（验证库接线）；(b) Pakt：`password,salt_vec,m=65536,t=2,p=1` → 32 B；(c) 口令槽 KEK |
| V0.06 | KeySlot | kind 0（label `"plain"`）、kind 1（label `"password"`, `DEK_pw`）、kind 2（label `"pw+keyfile"`, `DEK_pw`, `keyfile_vec`）、kind 3（label `"keyfile"`, 随机 salt）：完整 record hex + AAD hex + wrapped_dek/tag + 解包 round-trip；非法：m=65535、t=1、p=0 → `E_KDF_RANGE`；kind 0 带 wrap_id=1 → `E_FORMAT` |
| V0.07 | FrameHeader | `STORE("hello")` → `00 00 00 00 05 05`；`STORE(85 B 清单)` → `00 00 00 00 55 55`（v0.4 修正：旧稿 83 B/`53 53` 漏算 `pakt-m0` +1 B 与 `name_policy` +1 B） |
| V0.08 | 砖 | `DEK_pw`，index 0/1，给定帧明文 → BrickHeader hex、密文+tag hex、stored_len |
| V0.09 | Merkle | 两块砖的 `leaf_0/leaf_1/root` |
| V0.10a | 最小归档·明文模式 | `"hello"`，`DEK_plain` → 整档 hex（按 §2.7 实算 **9375 B** = 8863 B + 末尾 512 B 镜像；主超块偏移 8351、镜像偏移 8863、文件尾 9375；`brick_dir_offset=8256`、`key_slots_offset=8288`；**权威值以生成器为准**）+ 各段 offset 表（含 `superblock_offset`、`mirror_offset`）+ `sb_mac` + root；断言 `SB[8351..8863) == SB[8863..9375)` |
| V0.10b | 最小归档·口令模式 | 同上 + `DEK_pw/salt_vec/Argon2(65536,2,1)` → 整档 hex **9426 B**（比明文模式多 51 B：kind 1、label `"password"` 8 B、payload 48 B → `slot_len = 58+8+48 = 114`，而明文 kind 0 为 63；主超块偏移 8402、镜像偏移 8914、文件尾 9426；`brick_dir_offset=8256`、`key_slots_offset=8288` 仍不变；**权威值以生成器为准**）+ offset 表（含镜像偏移）；断言 `SB[8402..8914) == SB[8914..9426)` |
| V0.11 | 篡改用例集（v0.4 镜像更新） | 对 V0.10a 的变异 → 期望错误码：翻转砖密文任一字节→`E_BRICK_AUTH`；翻转砖头 index→`E_BRICK_HEADER` 或 `E_BRICK_AUTH`；翻转目录→`E_HASH_MISMATCH`；**同时**翻转主/镜像超块同一相对字节：`[0,144)`→`E_FORMAT`（双份 CRC 失败），`[144,272)`（含 `merkle_root`/`sb_mac`）→ 解锁后 `E_SB_MAC` 或 `E_MERKLE`，`[272,504)` 保留区→`E_FLAG_UNKNOWN`，`[504,512)`→`E_MAGIC`；**仅翻主份或仅翻镜像一份超块**：落在 `[0,144)`（CRC 数据或 CRC 字段）或 `[504,512)`（trailer）→ 该份被 CRC/trailer 拦截，另一份完好并恢复、verify 成功（自愈）；落在 `[144,504)` → 两份均过 CRC/trailer 但字节不同 → `E_FORMAT`；翻转槽字节→`E_UNLOCK_FAILED`；截断末尾 1 B→`E_MAGIC`；截去末尾 512 B→结构失败；砖互换→失败 |
| V0.12 | 整档逐字节翻转审计（v0.4 更新） | 不是固定期望表，而是脚本（CI 里跑）：对 V0.10a **除主/镜像超块区间外的每个字节** XOR 0x01 后 verify 必须非 0 退出；对主超块或镜像**单独**翻 1 字节：相对偏移在 `[0,144)`（CRC 数据 0..140 + CRC 字段 140..144）或 `[504,512)`（trailer）→ verify 必须成功（坏份被 CRC/trailer 检出，另一份自愈；每份 152 个偏移，两副本共 **304 次成功**）；相对偏移在 `[144,504)` → 两份都过 CRC/trailer 但字节不同，verify 必须失败 `E_FORMAT`（每份 360 个偏移，两副本共 **720 次失败**）；对主/镜像**同一相对偏移**同时 XOR 0x01 → 512 个偏移必须全部失败（错误码分布：`[0,144)` `E_FORMAT`、`[144,272)` `E_SB_MAC`/`E_MERKLE`（有签名时 `E_SIGNATURE`）、`[272,504)` `E_FLAG_UNKNOWN`、`[504,512)` `E_MAGIC`）。脚本记录错误码分布与自愈次数（必须恰为 304） |
| V0.13（v0.2） | `name_policy` 名称策略（v0.3 同步） | `name_policy=1` 打包 `CON.txt`、`COM¹`、`A.txt`+`a.txt`、非 UTF-8 字节名 → `E_PATH`；`name_policy=0` 打包 `A.txt`+`a.txt` 成功（vector 中 `name_policy` 字节 = 0） |
| V0.14（v0.2） | RS 规范向量（规格 §4.7，v0.5 新增；M3 复用） | k=4,r=2：`(01,02,03,04)` → `(D6,36)`；`(FF,00,AA,55)` → `(58,BD)`；擦除 2 块可恢复原数据 |

**独立复现**：`tools/verify_vectors.py` 只依赖 `argon2-cffi`、`pycryptodome`（+ 可选 `blake3`/`crc32c`，缺失则用内置纯 Python 参考实现），按本文件 §2 的公式**从零**重算 V0.01–V0.10、V0.13、V0.14 并与 JSON 比对；它不调用任何 Pakt 自己的代码。通过即满足"M0 退出标准：向量能被独立 Python 脚本复现"。

---

## 4. 工程结构与接口

```
pakt/
├─ Cargo.toml                      # workspace
├─ rust-toolchain.toml             # 固定 stable 版本
├─ docs/spec-pakt-1.md              # 冻结草案（= v0.7 §4–§5 + 本文件 §2 字节表 + 向量附录）
├─ crates/
│  ├─ pakt-spec/    (no_std + alloc)
│  │   ├─ lib.rs                   # 顶部 64 位编译期守卫（v0.4/v0.5）：#[cfg(not(target_pointer_width = "64"))] compile_error!("Pakt 不支持 32 位环境");
│  │   ├─ consts.rs                # §2.1 全部常量/枚举/上限/标签
│  │   ├─ varint.rs                # encode / decode(最短校验)
│  │   ├─ crc32c.rs
│  │   ├─ error.rs                 # ErrorCode(0x01..0x16) + Error
│  │   ├─ superblock.rs            # struct Superblock; to_bytes()->[u8;512]; from_bytes(&[u8;512])（只做结构校验）；select_from_tail(&[u8;1024]) 主/镜像分别验 trailer+CRC 并选有效份（仅一份有效用有效份，都有效但不同 E_FORMAT）
│  │   ├─ keyslot.rs               # struct KeySlot + encode/decode + aad()
│  │   ├─ brick.rs                 # BrickHeader + encode/decode + aad() + frame_header 包装
│  │   ├─ frame.rs                 # FrameHeader encode/decode（过滤器/参数 varint 列表）
│  │   ├─ directory.rs             # BrickDirectoryEntry encode/decode
│  │   ├─ fec.rs / sig.rs          # 仅布局 struct + 解析（M0 不生成、不校验语义）
│  │   ├─ manifest.rs              # Section 帧 + META/FILES/EXTENTS 的 encode/decode（有序性校验）
│  │   └─ merkle.rs                # leaf_hash(); merkle_root(&[[u8;32]])
│  ├─ pakt-crypto/
│  │   ├─ kdf.rs                   # argon2id(pw,&salt,m,t,p)->[u8;32]；参数范围检查（E_KDF_RANGE）
│  │   ├─ derive.rs                # hkdf_expand(prk,info) + 全部 §2.3 子密钥函数
│  │   ├─ aead.rs                  # xchacha_seal/open（nonce=0）；suite 2 留 trait 占位
│  │   ├─ keyslot.rs               # wrap_slot(kind,...) / unwrap_slot(&KeySlot, secret)->[u8;32]
│  │   └─ brick.rs                 # seal_brick(dek, idx, plaintext_with_pad)->Vec<u8>；open_brick(...)
│  ├─ pakt-cli/  (bin pakt)
│  │   └─ cmd/{pack,extract,inspect,verify}.rs   # 仅 M0 最小归档；错误→退出码
│  └─ pakt-conformance/ (lib + bin pakt-vectors)
│      ├─ vectors.rs               # 向量 struct + 固定种子
│      └─ bin/{gen.rs, check.rs}
├─ vectors/v0/*.json, MANIFEST.txt, README.md
└─ tools/verify_vectors.py
```

**M0 CLI（`pakt`）**

```
pakt pack    -o out.pakt (--plaintext | -p PASS | --password-file F) INPUTFILE
pakt extract ARCHIVE -C DIR (--plaintext | -p PASS | --password-file F)
pakt inspect ARCHIVE                 # 无需密钥：打印主/镜像超块字段、目录/槽区偏移（未认证提示），不写任何文件；可显示 used_mirror 布尔
pakt verify  ARCHIVE (--plaintext | -p PASS | --password-file F) [--expect-root HEX]
```

- `pack` 约束：输入文件 ≤ 8 MiB；路径取 basename 并做最基础校验（非空、≤ 4096 B、无 `/` `\` NUL `..`）；输出按 §2.7 顺序写出；口令来自参数/环境变量/文件，**不落日志**，DEK 用完 `zeroize`。
- `extract`：只写目标目录内单个文件，两阶段落盘（临时名→rename），先全砖验证再落盘。
- `verify`：按序执行：**末尾 1024 B 双超块选择（§2.7）** → 解锁 → `sb_mac` → 3 个结构 hash → 目录↔砖头一致 → Merkle → 逐砖 AEAD + 帧头 + `raw_len` 精确校验；`--expect-root` 存在时最后比对 Merkle 根。镜像不单独做 MAC/签名，验证的是选定超块 512 B。

---

## 5. WBS：15 个工作日

| 日 | 任务 | 产出 / 完成判定 |
|----|------|-----------------|
| D1 | 工具链就绪（`rustup` + `cargo fetch`，锁 `Cargo.lock`）；建 workspace、lint/deny、CI 骨架；把 §2 字节表录入 `docs/spec-pakt-1.md` | `cargo test` 能跑；CI 绿 |
| D2 | `pakt-spec`：consts、error、varint、crc32c + 单测（V0.01/V0.02） | 单测全绿 |
| D3 | `pakt-spec`：superblock（512 B + 主/镜像双副本选择）、keyslot、brick、frame、directory、manifest 最小节、merkle 的 encode/decode + AAD 函数 + 单测 | 编解码 round-trip 与镜像选择单测全绿 |
| D4 | `pakt-crypto`：derive（HKDF 子密钥表）、aead（XChaCha，nonce=0） | 与 V0.03/V0.04 手算一致 |
| D5 | `pakt-crypto`：kdf（Argon2id + 范围校验）、keyslot wrap/unwrap（kind 0/1/2）、brick seal/open、`sb_mac` | 周检：`cargo test --all` 全绿 |
| D6 | `pakt-conformance`：向量 struct + 种子 + `gen` 写出 V0.01–V0.06 | `vectors/v0` 初版落盘 |
| D7 | 补 V0.07–V0.10（帧头、砖、Merkle、两份最小归档 hex 含镜像超块；V0.10a 9375 B、V0.10b 9426 B；清单 85 B）+ MANIFEST（SHA-256 清单） | V0.10a/0.10b 生成且 `check` 通过；镜像逐字节等于主超块 |
| D8 | `pakt-cli`：`pack/extract/inspect/verify` + 退出码映射 + 两阶段落盘 + `zeroize` | 手工跑通 hello 归档 |
| D9 | `tools/verify_vectors.py`（独立实现 §2 公式）跑通 V0.01–V0.09、V0.10a/V0.10b、V0.13、V0.14（共 13 条） | 脚本输出 `ALL 13 VECTORS OK` |
| D10 | 测试矩阵：round-trip 尺寸集 × 两种模式；V0.11 篡改用例；V0.12 逐字节翻转审计 | 全部通过；周检 |
| D11 | 负向用例补全：overlong varint、保留位非 0、m<64 MiB、目录与砖头不符、未知 codec、suite 2、截断等，逐项断言错误码 | 错误码断言表 100% 覆盖 §2.8 |
| D12 | `cargo-fuzz` 4 个 target（superblock / keyslot / brick+frame / manifest+directory），seed=向量；各跑 ≥ 10^6 次 | 无 panic、无超配 |
| D13 | 基准记录：STORE 解码吞吐、峰值 RSS vs `max_decoder_mem_kib`、Argon2 实测（64 MiB 档）写入 `docs/m0-bench.md` | 数据落盘作 M1 基线 |
| D14 | 规范冻结：`docs/spec-pakt-1.md` 逐字段核对实现（checklist 打勾）；README/CHANGELOG | 字段 diff 工具 `pakt inspect --all-fields` 输出与规范表一致 |
| D15 | 独立复现复核（Python 全套，含镜像选择）+ M0 评审：逐项签核 §7；写 M1 交接清单 | 签核表全绿；M1 输入明确 |

---

## 6. 测试矩阵（M0 验收范围）

1. **Round-trip**：文件尺寸 {0, 1, 5, 4095, 4096, 4097, 65536, 8388608} B × {明文, 口令} → `pack → extract` 字节级相等；8 MiB 用例顺带验证 `stored_len ≤ 20 MiB` 与 4 KiB 填充算术。
2. **逐字节篡改（T4/T5/T7/T8 在 M0 的落地；v0.4 镜像更新）**：V0.10a（9375 B）除主/镜像超块区间（各 `[8351,8863)`、`[8863,9375)`）外，全部偏移逐一 XOR 0x01 → `verify` 必须失败；对主/镜像**单独**翻 1 字节：相对偏移 `[0,144)` 或 `[504,512)` 的 152×2=304 次必须成功（坏份被 CRC/trailer 拦截，另一份自愈）；相对偏移 `[144,504)` 的 360×2=720 次必须失败 `E_FORMAT`（坏份仍过 CRC/trailer，两份均有效但字节不同）；主/镜像**同一相对偏移同时** XOR 0x01 的 512 次必须全部失败。统计错误码分布，只允许上述预期内的成功。
3. **负向用例**：见 §2.8 每一条至少一个触发用例（V0.11 + D11）。
4. **属性测试（proptest）**：随机 `Superblock` 字段 encode→decode 相等；随机双副本（相同/单份坏/双份不同）选择结果符合 §2.7；随机 KeySlot label 长度下 slot_len 公式成立；varint 任意 u64 往返。
5. **不依赖实现的复现**：`verify_vectors.py` 在干净 venv 中通过（依赖锁定在 `tools/requirements.txt`）。
6. **fuzz**：4 个入口各 ≥ 10^6 execs 无 panic；任何拒绝都必须映射到 §2.8 的码。

---

## 7. M0 退出标准（逐项签核）

- [ ] `cargo build --release`、`cargo test --all`、`clippy -D warnings`、`fmt --check` 全绿（CI 记录可查）
- [ ] `docs/spec-pakt-1.md` 冻结草案完成：§2 全部字节表 + 公式 + 错误码表 + 向量附录，评审签核
- [ ] `vectors/v0/MANIFEST.txt` 固化（含 SHA-256），`pakt-vectors check` 通过
- [ ] `python3 tools/verify_vectors.py` 在仅安装 `argon2-cffi`、`pycryptodome`（其余走内置参考实现）的环境下通过 V0.01–V0.09、V0.10a/b、V0.13、V0.14（13 条）
- [ ] round-trip 尺寸集 × 两模式全过；0 字节文件也过
- [ ] V0.10a（9375 B）逐字节翻转：仅 304 次"预期自愈"通过（`[0,144)`/`[504,512)` 单份翻转），其余全部失败（含 `[144,504)` 单份 720 次 `E_FORMAT` 与双份同翻 512 次）；错误码分布已记录
- [ ] §2.8 错误码表每条至少 1 个用例命中
- [ ] fuzz 4 targets × ≥10^6 execs 无 panic（日志/语料保留）
- [ ] 基准记录：STORE 8 MiB 帧解码峰值 RSS ≤ 24576 KiB（声明值）
- [ ] M1 交接清单写完（多砖清单、BrickDirectory 随机访问、多帧、zstd/XZ 透传、路径安全）

---

## 8. M0 特有风险与对策

| 编号 | 风险 | 对策 |
|------|------|------|
| M0-R1 | 字节级细节在实现期被悄悄改动（表与代码漂移） | 所有表先进 `spec-pakt-1.md` 再写代码；D14 用 `inspect --all-fields` 逐字段 diff；向量 MANIFEST 带 hash |
| M0-R2 | Rust 工具链/网络在本机不可用（已探明 VM 无 rustc/cargo） | D0 前置：装 rustup + fetch；不行则换机或预先 vendor 依赖，并把 `Cargo.lock` 入库 |
| M0-R3 | Python 复现依赖缺包（本机缺 `blake3`/`crc32c`） | 脚本内置纯 Python BLAKE3（按官方 spec）与 CRC32C 查表，仅把 `argon2-cffi`/`pycryptodome` 作为硬依赖（已实测存在） |
| M0-R4 | Argon2 向量拖慢 CI | 向量参数固定用下限 64 MiB/0.15 s；CI 只跑 2 次 Argon2 相关用例；RFC 向量一次 |
| M0-R5 | 范围蔓延（顺手做 zstd/多文件/FEC/签名） | §0 非目标表写死；评审时任何超出项直接拒收进 M1 |
| M0-R6 | 手算的归档偏移/总长与实现不一致（本文实算 V0.10a 9375 B、V0.10b 9426 B、清单 85 B；旧文档误为 8864/9376 B、83 B） | 以 `pakt-vectors gen` 输出为权威；文中标注"实算，待生成器确认"，D14 时把权威值回填规范附录；校验明文模式主超块偏移 8351、镜像偏移 8863、文件长 9375 |
| M0-R8（v0.4） | 遗留旧 8864/9376 B 总长、`file_len−512` 单超块或 83 B 清单假设；逐字节翻转测试把镜像行为误判（误以为全部单份翻转都自愈） | 全仓 grep 清理旧常量/偏移；`superblock.rs` 唯一入口 `select_from_tail(1024 B)`；按 CRC 覆盖 `[0,140)` + CRC 字段 `[140,144)` 精确划定：单份翻 304 次自愈、720 次 `E_FORMAT`、双份同翻 512 次全失败；D14 字段核对逐项打勾 |
| M0-R7 | "统一错误"与排障体验冲突 | `E_UNLOCK_FAILED` 下附加可选 `--debug` 日志仅限本地明确指定时输出细分原因（不进标准输出） |

---

## 9. 交接给 M1 的输入

1. 冻结的 `docs/spec-pakt-1.md` 与 `vectors/v0`（回归基线，M1 不得改）。
2. `pakt-spec` 的目录/清单/FEC 表/签名块解析函数与 `superblock::select_from_tail`（M0 已写、未接完整流程的按原计划）→ M1 接上多砖清单、随机访问读与 §4.10 全部静态校验。
3. `pakt-cli` 的退出码与错误码映射 → M1 新增命令沿用。
4. M0 基准数据（STORE 吞吐、RSS、Argon2 用时）→ M1 基准对比基线。
5. fuzz 语料与 harness → M1 直接把 zstd/XZ（0x10/0x11，XZ 单流与字典上限）透传路径加进管线 fuzz。
6. 遗留实现（v0.7 排期）：`suite 2 (AES-256-GCM)` 可选实现与向量（M1，CLI 默认不产出）；`pakt keygen`、`PAKTKEY1`、bech32 `pakt1…` 与 `kind 4` 收件人槽解封（M2，spec v0.7 §5.1）；`slot_kind=5` 硬件密钥（M3）。

---

*— 契包 Pakt M0 任务书 v0.4 完 —*
