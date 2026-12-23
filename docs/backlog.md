# Pakt — Backlog（暂缓项与演进想法）

规则：不在当前里程碑范围、但需要留痕的想法与决定先记到这里；要进入某里程碑必须在对应范围冻结文档里显式立项，并遵守“冻结字节变更同步勘误 + 升 `vector_set`”。

> 2026-12-23 M2-S8 刷新：M2 已实现项不在此重复；M3 仅为 `docs/M3交接清单-v1.md` 的候选草案，具体首批与实现顺序由 M3-S0 范围冻结决定。M2 已签核并关闭（`f41d33f` 已推送；CI run `51217081319` 三作业全绿，M2-A11 闭合）。

| 项 | 来源 / 决定 | 归属 | 备注 |
|---|---|---|---|
| `suite_id=2`（AES-256-GCM） | M0 v0.4 §9 曾列 M1 可选；M1-S0 推迟，M2 未纳入 | M3 评估（默认不得产出） | 官方 CLI 仅在显式 `--suite aes` 时产出；当前遇 `suite_id=2` 仍 `E_SUITE_UNSUPPORTED`；不半实现 |
| PaktLZ-HC（0x02）编码器 / PaktCM | 规格 v0.7 路线；M2 仅实现 0x01 FAST 编码与 0x02 必选解码 | M3 评估 / 远期 | 0x02 HC 编码器需固定语料体积+解码吞吐双胜证据才允许替换 BALANCED 默认；PaktCM 不在 1.0 前堆叠 |
| CHUNKS / `--dedupe` 去重、XATTR、`--on-unsafe-name=skip\|rename` | 规格 v0.7；M2 `--dict auto`/`--isolate`/DICTS/SOLID 已落地，`--dedupe` 为 no-op | M3 候选 | 去重与 `--isolate` 冲突 `E_ARG`；跨信任域禁止去重；新增字节须勘误+新向量 |
| 追加世代写入、`list --generation N` 历史视图、增量快照 | 规格 v0.7 §4.1 / CLI；M1 仅只读世代链校验，M2 未扩展 | M3 候选 | 历史区不得被新砖引用、分区重叠校验与 `--shred-old-slot` 权衡需设计审查 |
| FEC 表/校验砖、`repair` 自愈、密钥轮换 `rekey`、Shamir、硬件密钥槽 `slot_kind=5` | 规格 v0.7；M2 仅保持编号预留 | M3 候选 | 不新增/不改冻结错误码；FEC 恢复不得绕过认证边界；硬件槽实际验证范围需冻结 |
| `pakt-core` / `pakt-host` 拆 crate | 规格 §10 架构表；M2 多线程仍留在 `pakt-cli` | M3 候选 | 目标核心不依赖 `std::fs`/线程池；Android JNI/SAF 复用位置读抽象 |
| Android 8+ arm64-v8a 原型（JNI/SAF FD、16 KB 页对齐、移动端单砖上限/宿主预算/KDF 档位） | 规格 v0.7 T1/L2 路线；M2 仅源级可移植未编译未实机 | M3 候选 | 当前 desktop KDF 256 MiB/t4/p2 与 24 MiB 单砖/96 MiB 窗口不能直接照搬低内存设备 |
| coverage-guided / 24h fuzz、独立实现/外部审查、安全审计 | M0 遗留建议；M2 仍为 11 入口确定性变异各 10^6 | M3 / 1.0 前 | 不宣称已完成 coverage-guided；新解析面先补确定性 fuzz 与负向表 |
| proptest 属性测试 | M0 口径 | 待议 | 当前继续无依赖 SplitMix64 确定性循环（D-M1-03） |
| CBOR / msgpack 清单编码 | M0 v0.4 §9 已放弃 | 不排期 | 清单固定为自定义二进制节框架 |
| 多卷、整包压缩、长期保留/轮转策略 | 规格远期路线 | 1.1+ | 1.0 前不做 |
| 压缩级别/字典档位 CLI 开关（`--level`、`--xz-dict` 等） | M1-S0 范围收紧；M2 XZ 字典维持 8 MiB 生产默认 | 按真实需求 | 新增档位需同步预算/证据，不静默改默认 |
| 冻结 `m2-codec-v1` 跨 SQLite 版本重建 | M2-S8 发现 `structured/records.sqlite` 随 SQLite 版本变化（E-M2-13） | 不原地改 | 既有 `corpus-manifest.json` 是唯一契约；新结构化语料须冻结生成物或升 `m2-codec-v2` |
| F5 并行 `content_hash` | M2-S7 实验回退（ABBA 噪声内约 −1%，带哈希仍慢 70–74 ms） | 条件触发 | 仅当 10 GiB/低压缩档确认协调线程哈希为稳定瓶颈时重立项，优先独立哈希阶段+显式预算 |
| 10 GiB 全 codec 回归 / 默认 BALANCED/XZ/PaktLZ 大归档 | M2 10 GiB 仅明文 STORE 默认哈希 + S6 off/on A/B | M3 / 1.0 前按风险补测 | 不把 STORE 结果外推到其他 codec |
| `zstd` C 绑定/XZ liblzma 回退 | M1 勘误 E09 回退路径 | 已评估保留现有 Rust 实现 | 若未来出现容器/性能阻断再评估；当前 `--locked` 依赖不回退 |
| 清单 `content_hash` 构造型负向 / KDF 默认档 | M1-S5/S6a 历史缺口 | **已关闭** | S6a 已补 `E_HASH_MISMATCH` 三条读取路径负向；S6 已把 desktop/`pack` 默认 KDF 调为 256 MiB/t4/p2 中位 669.161 ms；保留此行使旧引用可追溯 |