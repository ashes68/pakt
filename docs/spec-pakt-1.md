# 契包 Pakt 规范 PAKT-1（M0 冻结草案）

| 项 | 值 |
|----|----|
| 规范代号 | `PAKT-1`（`format_version = 0x0001`） |
| 状态 | **M0 冻结草案（2026-12-22 签核）**：冻结 M0 已实现子集；后续里程碑按版本化勘误/新 profile 扩展 |
| 后缀 / magic | `.pakt` / `PAKTARCH` |
| 权威来源 | 本文件 = M0 冻结字节口径；未覆盖的未来特性（suite 2、FAST/BALANCED/MAX、PaktLZ、XZ、FEC、签名、KDF 多槽等）以 `契包Pakt-格式项目规划与技术规格-v0.7.md` 为设计参考，尚未冻结 |
| 勘误吸收 | 已吸收 `契包Pakt-M0-勘误-v0.4.1.md`（清单 84 B）、`v0.4.2`、`v0.4.3`（name_policy）、`v0.4.4`（本地预算预检 / `0x16` 登记口径） |
| 变更规则 | 任何已冻结字节/偏移/公式变更必须新增勘误并提升 `vector_set`；黄金向量 MANIFEST 以 SHA-256 固化 |

---

## 1. 约定与 M0 范围

- 多字节整数一律**小端（LE）**；`varint` = 无符号 LEB128 **最短编码**、最长 10 字节；保留/未用字节必须为 0；ASCII 标签**不带 NUL 结尾**；`‖` 表示字节串拼接。
- 本 M0 冻结档仅实现：`suite_id = 1`（XChaCha20-Poly1305 系）、`codec_id = 0x00 STORE`（无过滤器/无参数）、每档单块清单砖、明文模式与口令/口令+密钥文件槽（kind 0/1/2）。遇到 `suite_id = 2`、未知 codec、签名/FEC 标志返回 `E_SUITE_UNSUPPORTED`。
- 所有数值为规范硬上限：`MAX_FRAME_RAW = 16777216`（16 MiB）；`MAX_BRICK_STORED = 20971520`（20 MiB）；`MAX_SLOT_LEN = 2048`；KeySlot 区 ≤ 65536 B；`pad_unit ∈ {1024,2048,4096,8192,16384,32768,65536}`；M0 归档固定 `pad_unit = 4096`。

## 2. 字节表、公式与错误码

### 2.1 常量与域分离标签 [冻结]

| 名称 | 值 | 长度 |
|------|----|------|
| 文件 magic | ASCII `PAKTARCH` | 8 B |
| 超块尾 magic（主份与镜像份） | ASCII `PAKTSB01` | 8 B |
| `format_version` | `0x0001` | u16 |
| `suite_id` | `1` = XChaCha20-Poly1305 系；`2` = AES-256-GCM 系（M0 未实现） | u16 |
| `L_BRICK` | ASCII `pakt/brick/v1` | 13 B |
| `L_KEYSLOT` | ASCII `pakt/keyslot/v1` | 15 B |
| `L_KEK` | ASCII `pakt/kek/v1` | 11 B |
| `L_KEYFILE` | ASCII `pakt/keyfile/v1` | 15 B |
| `L_RCPT` | ASCII `pakt/recipient-kek/v1` | 21 B |
| `L_CHUNK` | ASCII `pakt/chunk-id/v1` | 16 B |
| `L_FHASH` | ASCII `pakt/file-hash/v1` | 17 B |
| `L_SBMAC` | ASCII `pakt/sb-mac/v1` | 14 B |
| `L_FEC` | ASCII `pakt/fec/v1` | 11 B |
| Argon2id 合法范围 | m_kib ∈ [65536, 4194304]；t ∈ [2,16]；p ∈ [1,16]；v = 0x13；输出 32 B | — |
| 枚举 | `slot_kind`: 0 明文 / 1 口令 / 2 口令+密钥文件 / 3 密钥文件 / 4 收件人；`tier_id`: 0 STORE / 1 FAST / 2 BALANCED / 3 MAX；`codec_id`: 0x00 STORE；`section_id`: 0x01 META / 0x02 FILES / 0x03 EXTENTS / 0x04 SOLID / 0x05 CHUNKS / 0x06 DICTS / 0x07 XATTR | — |

### 2.2 基本原语 [冻结]

- **varint 向量**：`0→00`，`127→7f`，`128→80 01`，`300→ac 02`，`16383→ff 7f`，`16384→80 80 01`，`2^32→80 80 80 80 10`，`u64::MAX→ff×9 01`。拒绝 overlong（`80 00`）、截断、第 10 字节 > 0x01、超过 10 字节。
- **CRC32C**：Castagnoli（反射多项式 `0x82F63B78`，init `0xFFFFFFFF`，xorout `0xFFFFFFFF`）；校验值 `CRC32C("123456789") = 0xE3069283`。
- **BLAKE3**：标准 32 B 输出；`derive_key(context, material)` 的 context 即上表 ASCII 标签；`keyed_hash(key32, msg)`。
- **HKDF-SHA-256**：只用 `Expand`（PRK 直接为 32 B 均匀随机 DEK）；`T(1) = HMAC-SHA256(PRK, info ‖ 0x01)`；`info = 标签 ‖ 附加字节`。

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
| 收件人 KEK（仅布局冻结，M2） | `ss = X25519(eph_sk, pk) ‖ ML-KEM-768.Decaps(dk, ct)`；`HKDF(salt = 0³², ikm = ss, info = L_RCPT ‖ eph_pk ‖ mlkem_ct)` | info 21+32+1088 B |
| 明文模式 DEK | 恒为 `32 × 0x00` | — |

### 2.4 KeySlot 字节布局 [冻结]

```
偏移  长度  字段
0     2    slot_len        u16 LE，= 58 + label_len + payload_len（含自身 2 字节），> 2048 拒绝
2     1    slot_kind       0/1/2/3/4（M0 实现 0/1/2）
3     1    kdf_id          1=Argon2id；0=无（kind 0 与 kind 3 用）
4     1    wrap_id         0=明文；1=XChaCha20-Poly1305（M0 唯一实现）；2=AES-256-GCM；3=KEM 混合
5     1    kdf_flags       kind 1/2 允许 bit0 弱口令告警、bit1 建议硬件绑定；其余情况与 bits2–7 必须 0
6     4    argon2_m_kib    u32 LE（kdf_id=0 时全 0）
10    4    argon2_t        u32 LE（kdf_id=0 时全 0）
14    1    argon2_p        u8    （kdf_id=0 时 0）
15    7    pad0            = 0
22    32   salt            （kind 0/4 = 0³²；kind 1/2/3 = 任意 32 B，编码器用 CSPRNG）
54    2    label_len       u16 LE ≤ 64
56    L    label           UTF-8（参与 AAD，仅展示）
56+L  2    payload_len     u16 LE
58+L  P    payload:
             kind 0 : P = 0
             kind 1/2/3 : P = 48 = wrapped_dek[32] ‖ tag[16]
             kind 4 : P = 1168 = eph_pk[32] ‖ mlkem_ct[1088] ‖ wrapped_dek[32] ‖ tag[16]
```

- **槽 AAD** = `L_KEYSLOT ‖ record[0 .. 58+L]`（从 `slot_len` 到 `payload_len` 末尾，**不含** payload）。
- 包装/解包：`(wrapped_dek‖tag) = AEAD.Seal(key = KEK, nonce = 全 0, AAD = 槽 AAD, pt = DEK(32 B))`；`wrap_id=1` 时 nonce 为 24×0x00（按槽 `wrap_id` 选算法）。
- 解包失败（口令错或槽被篡改）统一 `E_UNLOCK_FAILED`，不泄露区分信息。
- 合法组合：kind 0 → kdf_id=0、wrap_id=0、m=t=p=0、salt=0³²、payload 0；kind 1/2 → kdf_id=1、wrap_id∈{1,2}、m/t/p 合法范围、salt 随机；kind 3 → kdf_id=0、wrap_id∈{1,2}、m=t=p=0、salt 随机；kind 4 → kdf_id=0、wrap_id=3、m=t=p=0、salt=0³²；未列组合 `E_FORMAT`。
- 明文模式：`flags.bit3=1` ⇔ 唯一槽 kind 0 且 wrap_id=0、salt=0³²、m=t=p=0；`flags.bit3=0` 时出现 kind 0 槽 → `E_FORMAT`；`flags.bit2` 自 v0.5 起必须为 0。

### 2.5 Superblock 512 B 布局 [冻结]

文件末尾固定 1024 B = 主 Superblock（`[file_len−1024, file_len−512)`）+ 镜像 Superblock（`[file_len−512, file_len)`），两份逐字节相同；镜像无独立字段/CRC/MAC。读取时分别验尾 magic 与 `sb_crc32c`：仅一份有效采用之；两份有效但字节不同 → `E_FORMAT`；都无效 → magic/trailer 不符 `E_MAGIC`、否则 CRC 不符 `E_FORMAT`。

| 偏移 | 长度 | 字段 | 说明 |
|-----|-----|------|------|
| 0 | 8 | magic | ASCII `PAKTARCH` |
| 8 | 2 | format_version | `1` |
| 10 | 2 | suite_id | `1`（M0 唯一实现） |
| 12 | 4 | flags | bit0 已签名 ⇔ `signature_offset != 0`；bit1 含 FEC 表 ⇔ `fec_table_offset != 0`；bit2 必须 0；bit3 未加密（明文模式）；bits4–31 必须 0 |
| 16 | 8 | total_bricks | 砖总数 N（含全部类型） |
| 24 | 8 | manifest_brick | 清单起始砖号 |
| 32 | 4 | manifest_brick_count | 清单占用砖数 ≥ 1 |
| 36 | 4 | pad_unit | 砖明文填充单位（M0 = 4096；合法值为 1024–65536 的 2 的幂） |
| 40 | 8 | prev_superblock | 上一代主超块偏移，0 = 首版（M0 = 0） |
| 48 | 8 | generation | 单调递增版本号（M0 = 1） |
| 56 | 32 | merkle_root | 全部 N 块砖的 Merkle 根 |
| 88 | 8 | brick_dir_offset | BrickDirectory 起始偏移 |
| 96 | 8 | key_slots_offset | KeySlot 区起始偏移 |
| 104 | 2 | key_slot_count | ≥ 1 |
| 106 | 2 | reserved1 | 0 |
| 108 | 4 | max_decoder_mem_kib | 单砖解码峰值工作内存上界（KiB，不含 KDF 内存与清单解析）；M0 = 24576 |
| 112 | 4 | max_frame_raw | 最大帧原始字节数（M0 = 8388608，≤ 16 MiB） |
| 116 | 8 | fec_table_offset | FEC 表偏移，0 = 无（M0 = 0） |
| 124 | 4 | fec_table_len | FEC 表字节数，无则 0 |
| 128 | 8 | signature_offset | 0 = 无签名（M0 = 0） |
| 136 | 4 | signature_len | 无签名则 0 |
| 140 | 4 | sb_crc32c | 覆盖 `SB[0..140]` 的 CRC32C（仅传输损坏初筛，不承担认证） |
| 144 | 32 | brick_dir_hash | `BLAKE3(BrickDirectory 全部字节)` |
| 176 | 32 | fec_table_hash | `BLAKE3(FEC 表字节)`，无 FEC 时全 0 |
| 208 | 32 | key_slots_hash | `BLAKE3(KeySlot 区全部字节)` |
| 240 | 32 | sb_mac | `BLAKE3.keyed(K_sb, SB[0..240])`，解锁后验证 |
| 272 | 232 | reserved | 全 0；不受 `sb_mac` 覆盖 |
| 504 | 8 | trailer_magic | ASCII `PAKTSB01` |

### 2.6 BrickHeader、BrickDirectory 与 FrameHeader [冻结]

**BrickHeader（16 B，明文且进入 AAD）**

| 偏移 | 长度 | 字段 |
|------|------|------|
| 0 | 8 | `brick_index` u64 LE |
| 8 | 4 | `stored_len` u32 LE（payload 总长 = 密文+tag16；PARITY 例外） |
| 12 | 2 | `flags` u16 LE（bit0 = PARITY，其余必须 0） |
| 14 | 2 | `reserved` = 0 |

`AAD_brick = L_BRICK(13 B) ‖ BrickHeader(16 B)`（共 29 B）。砖 payload = `AEAD.Seal(key = K_brick(index), nonce = 24×0x00, AAD = AAD_brick, pt = FrameHeader ‖ body ‖ 0x00 填充)` → `ct ‖ tag(16)`；`stored_len = len(pt) + 16`；`len(pt)` 必须是 `pad_unit` 整数倍。

**BrickDirectory 条目（16 B × total_bricks）**

| 偏移 | 长度 | 字段 |
|------|------|------|
| 0 | 8 | `brick_offset`（砖头绝对偏移） |
| 8 | 4 | `stored_len`（必须等于砖头同名字段） |
| 12 | 2 | `flags`（必须等于砖头同名字段） |
| 14 | 2 | `reserved` = 0 |

目录长度 = `total_bricks × 16`，条目 i 对应砖号 i；条目区间不得越界/重叠，且不覆盖本版结构区。

**FrameHeader（密文内）**

```
u8     codec_id       (0x00 = STORE)
u8     frame_flags    (必须为 0)
u8     filter_count   (M0 = 0)
[filter_count × (u8 filter_id, u8 filter_param)]
varint param_count
[param_count × varint]
varint raw_len
varint body_len       (STORE: body_len == raw_len)
```

M0 帧头例：`00 00 00 00 [varint raw_len] [varint body_len]`。解码后 `raw` 必须恰好 `raw_len` 字节，`body_len` 必须等于实际消耗 body 字节数，填充区必须全 0。

### 2.7 清单最小节编码 [冻结]

清单字节流 = 若干「节」顺序拼接：`u8 section_id ‖ varint section_len ‖ bytes[section_len]`。节按 ID 升序、各至多一次；M0 归档恰含 `0x01 META`、`0x02 FILES`、`0x03 EXTENTS`。

**META（0x01）body**

| 偏移 | 长度 | 字段 |
|------|------|------|
| 0 | 16 | `archive_uuid` |
| 16 | 8 | `created_ns` i64 LE（Unix 纳秒） |
| 24 | 1 | `gen_len`；紧随 `generator[gen_len]` UTF-8 |
| 25+n | 2 | `tier_id` u16 LE |
| … | 4 | `pad_unit` u32 LE（复核值，须等于超块） |
| … | 4 | `max_decoder_mem_kib` u32 LE（复核值，须等于超块） |
| … | 2 | `cover_ratio_bp` u16 LE（0–2000，M0 = 0） |
| … | 1 | `dedupe_id` u8（0 关 / 1 开，M0 = 0） |
| … | 1 | `name_policy` u8（0 宽松 UTF-8 / 1 可移植档，M0 固定 = 1） |

**FILES（0x02）body**：`varint count`，后接按路径字节升序的条目：

```
u8 kind(1 文件 / 2 目录) ‖ varint path_len ‖ path[path_len]（UTF-8，无前导/尾随 "/"）
‖ u16 mode ‖ i64 mtime_ns ‖ u64 size ‖ u8 flags（bit0 = 带 32 B 内容哈希，其余 0）
[可选 32 B：BLAKE3.keyed(K_filehash, 原始文件内容)]
```

**EXTENTS（0x03）body**：`varint count`，后接 `(varint entry_index, varint brick_index, varint raw_offset, varint length)`，按 `entry_index` 升序、同条目内 `raw_offset` 升序；空文件 count = 0。

**M0 实算（勘误 v0.4.1）**：`generator = "pakt-m0"` 为 7 B → META body = 46 B，META 节 48 B；`FILES` 节 29 B；`EXTENTS` 节 7 B；最小清单合计 **84 B** → 清单帧头 `00 00 00 00 54 54`。`STORE("hello")` 帧头 `00 00 00 00 05 05`。

### 2.8 M0 最小归档布局与认证链 [冻结]

```
[0]                       砖 0：数据砖（index 0，STORE，raw = 文件内容）
[off1]                    砖 1：清单砖（index 1，STORE，raw = META‖FILES‖EXTENTS 84 B）
[brick_dir_offset]        BrickDirectory：2 × 16 B 条目
[key_slots_offset]        KeySlot 区：1 条（kind 0 label "plain" 63 B / kind 1 label "password" 114 B）
[文件末尾 − 1024]         主 Superblock（512 B）
[文件末尾 − 512]          镜像 Superblock（512 B，与主份逐字节相同）
```

- 两种固定向量归档总长：明文 `V0.10a = 9375 B`（主超块偏移 8351，镜像 8863）；口令 `V0.10b = 9426 B`（主 8402，镜像 8914）。两者 `brick_dir_offset = 8256`、`key_slots_offset = 8288`（口令槽 114 B 比明文槽 63 B 长 51 B，差异顺延到超块）。
- `Merkle`：`leaf_i = BLAKE3(0x00 ‖ BrickHeader_i(16) ‖ payload_i)`；N = 2 时 `root = BLAKE3(0x01 ‖ leaf_0 ‖ leaf_1)`。
- 认证链：解锁 → 验 `sb_mac` → 信任超块 `[0,240)` 字段 → 复核三个结构 hash → 逐砖 AEAD → Merkle 根摘要。`sb_crc32c` 与尾 magic 仅用于未解锁前后的结构/传输损坏初筛。
- M0 本地预算预检（勘误 v0.4.4）：`verify`/`extract` 在选定超块后、解锁前若 `max_decoder_mem_kib > 24576` 返回 `E_LOCAL_BUDGET`。

### 2.9 错误码表 [冻结]

| 码 | 名称 | 含义 |
|----|------|------|
| 0x01 | `E_FORMAT` | 结构非法 / 长度不符 / 越界 |
| 0x02 | `E_TRUNCATED` | 文件过短 |
| 0x03 | `E_MAGIC` | magic 或 trailer_magic 不符 |
| 0x04 | `E_VERSION` | format_version 不支持 |
| 0x05 | `E_FLAG_UNKNOWN` | 未知关键 flag 或保留位非 0 |
| 0x06 | `E_CANON` | 非规范编码（overlong varint、表无序、节重复） |
| 0x07 | `E_SUITE_UNSUPPORTED` | suite 未实现 |
| 0x08 | `E_KDF_RANGE` | 槽 KDF 参数越界 |
| 0x09 | `E_UNLOCK_FAILED` | 口令错 / 槽被篡改 / 无可用槽（统一） |
| 0x0A | `E_HASH_MISMATCH` | 目录 / FEC 表 / 槽区 hash 与超块不符 |
| 0x0B | `E_SB_MAC` | `sb_mac` 校验失败 |
| 0x0C | `E_BRICK_HEADER` | 砖头与目录不符或砖头异常 |
| 0x0D | `E_BRICK_AUTH` | 砖 AEAD 标签失败 |
| 0x0E | `E_CODEC` | 未知或未实现 codec |
| 0x0F | `E_FRAME` | FrameHeader 非法（flags/filter、字段不一致） |
| 0x10 | `E_RAW_LEN` | 解码产出 ≠ `raw_len`（或 padding 非 0） |
| 0x11 | `E_QUOTA` | 超尺寸/膨胀配额 |
| 0x12 | `E_MERKLE` | Merkle 根不符 |
| 0x13 | `E_PATH` | 路径非法（M1 全面启用） |
| 0x14 | `E_ARG` | CLI 参数错误 |
| 0x15 | `E_LOCAL_BUDGET` | 本地资源预算不足（非归档格式错误） |
| 0x16 | `E_SIGNATURE` | 签名块验签失败（M0 仅登记，不产生签名） |

CLI 退出码：成功 0；`E_ARG` = 2；其余错误直接以码值为退出码（1–22）。库层返回 `Error { code, context: &'static str }`。覆盖映射见 `docs/错误码负向覆盖表-v1.md`。

## 3. 黄金向量附录（vector_set = v0）

目录 `vectors/v0/`，`MANIFEST.txt` 固化以下 SHA-256；独立 Python 复现脚本 `tools/verify_vectors.py` 输出 `ALL 13 VECTORS OK`。

| 文件 | SHA-256 |
|------|---------|
| `v001_varint.json` | `1ed5a34436135f30f29fd766e6ed1ba91d20031840dd56cbc84342b02a0606ad` |
| `v002_crc32c.json` | `88a8724b839a6b9a27faef2dd32dacfc340c3d70ff412e22bfcaaf968b77482b` |
| `v003_constants.json` | `1ce38d21507d09dbe728ea2cb2d9d0106f6e702d0f0f23587962c4e2ce478730` |
| `v004_hkdf.json` | `4570c96d526c8434b3e0fb5d9db327101ab7a5a6ed8cba8d7e58203056bdfdfc` |
| `v005_argon2id.json` | `8a45cc91379e5e82032879f1287cadbf12fda6f527078338a10b02ce1c4bd162` |
| `v006_keyslot.json` | `af4e72990bd7b7858dd2ee4cb5c1bae8e298d8c92387630715b85cc489077fd6` |
| `v007_frame.json` | `3d311bd9067a05a5bba017d8415358d995c55544e6e8f91a2a550f9656cb4ecf` |
| `v008_brick.json` | `65f127c15295c1b38dc35992e88ef8a8c385584e1e07db145fd9281c06eb0a20` |
| `v009_merkle.json` | `676c9d075e1ec5d1bde461208da8a0d863f5a7b5dcf3642b5eec0f5bd524e881` |
| `v010a_archive_plaintext.json` | `6fc913986d0e28075e67bda6b26c160bcde9388246a4753abe741f8215f1983b` |
| `v010b_archive_password.json` | `be73c8c80e4c32c6b6743b2438ebe8290ff41010889faa04b198e5cecd5ee7b4` |
| `v013_name_policy.json` | `5aa05eace4ed10a380f9967d1e1a0a76bc814f4d0194f71000a17c3bdfe4a0d5` |
| `v014_rs.json` | `d6c7a2129bb59c948a18fe7bb8686ca34f7016a20e0bbf3cf98a6fc24bc8639f` |

固定向量种子：`DEK_pw = 00..1f`、`DEK_plain = 00×32`、`salt_vec = a0..bf`、`uuid = 00112233445566778899aabbccddeeff`、`created_ns = mtime_ns = 1700000000000000000`、`password = "pakt-test-password"`、`keyfile = "pakt-test-keyfile"`、文件内容 `"hello"` / 路径 `"a.txt"` / mode `0o644`、口令槽参数 `m=65536,t=2,p=1`。以上材料仅用于向量与测试，禁止用于生产。