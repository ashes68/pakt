# Pakt — Backlog（暂缓项与演进想法）

规则：不在当前里程碑范围、但需要留痕的想法与决定先记到这里；要进入某里程碑必须在对应范围冻结文档里显式立项，并遵守“冻结字节变更同步勘误 + 升 `vector_set`”。

| 项 | 来源 / 决定 | 归属 | 备注 |
|---|---|---|---|
| `suite_id=2`（AES-256-GCM） | M0 v0.4 §9 曾列 M1 可选；M1-S0 决定推迟（D-M1-01） | M2 评估 | M1 遇 `suite_id=2` 仍返回 `E_SUITE_UNSUPPORTED`；不半实现 |
| 过滤器 DELTA / SHUFFLE / BCJ | 规格 v0.7 §6.2 | M2 | M1 `filter_count > 0` → `E_FRAME` |
| PaktLZ / PaktLZ-HC / PaktCM | 规格 v0.7 路线 | M2 / M5 | 1.0 前按规格把 BALANCED 默认切到 XZ-PASSTHRU，M1 默认仍 `store` |
| DICTS / SOLID / CHUNKS / XATTR、`--dict auto`、`--dedupe`、`--isolate` | 规格 v0.7 | M2 / M3 | M1 不产出；未知节跳过不影响解码；引用 DICTS 的帧参数 → `E_CODEC` |
| 追加世代写入、`list --generation N` 历史视图 | 规格 v0.7 §4.1 / CLI | M3 | M1 仅做当前世代链只读校验（E07） |
| `--on-unsafe-name=skip\|rename` | 规格 T28（可选） | M2 / M3 | M1 Windows 默认 `E_PATH`，Linux 落盘 |
| `pakt-core` / `pakt-host` 拆 crate | 规格 §10 架构表 | M2 多线程/库化前 | M1 的 `BrickSource` 位置读与平台实现留在 `pakt-cli`（D-M1-04） |
| proptest 属性测试 | M0 口径 | 待议 | M1 继续无依赖 SplitMix64 确定性循环（D-M1-03） |
| coverage-guided `cargo-fuzz` 进 CI | M0 遗留建议 | 待议 | M1 保持 4+ 新入口 ×10^6 确定性变异；CI 可后补 |
| CBOR / msgpack 清单编码 | M0 v0.4 §9 已放弃 | 不排期 | 清单固定为自定义二进制节框架 |
| 整包加密、多卷、repair、轮转/保留策略 | 规格 v0.7 路线 | 1.1+ | 1.0 前不做 |
| `zstd` C 绑定（`zstd-sys`）回归 | 勘误 E09 回退路径 | M1-S4 视 spike 结果 | 若 `structured-zstd` 不满足窗口/单帧字节级校验则回退，并补本机 C 工具链 |
| XZ liblzma 绑定回退 | 勘误 E09 回退路径 | M1-S4 视 spike 结果 | 若 `lzma-rust2` 不满足单 Block/禁尾部填充/dict 读取则回退 |
| 压缩级别/字典档位 CLI 开关（`--level`、`--xz-dict` 等） | M1-S0 范围收紧 | M1 之后按需 | M1 只保留默认参数与 `--codec` 三选一 |
| 口令 KDF 档位标定（desktop 目标 500–1000 ms）与 `pack` 默认档切换 | M1-S5 `bench kdf`：本机 desktop 中位 240.602 ms 低于目标下限；CLI `pack` 仍用 M0 兼容 64 MiB/t2/p1 | 1.0 签核前决策 | 调整需同步规格/勘误、CLI 默认与回归证据；不得低于规范下限，M1-S5 未擅改 |
| 清单 `content_hash` 构造型负向用例 | M1-S5 错误码覆盖表 v2 登记缺口 | M1-S6 或 1.0 前 | 解码器已实现内容哈希不符 `E_HASH_MISMATCH`，缺携带 `content_hash` 的清单负向测试；当前编码器不写该可选字段 |