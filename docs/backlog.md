# Pakt — Backlog（暂缓项与演进想法）

规则：不在当前里程碑范围、但需要留痕的想法与决定先记到这里；要进入某里程碑必须在对应范围冻结文档里显式立项，并遵守“冻结字节变更同步勘误 + 升 `vector_set`”。

> 2026-12-23 M3-S0 刷新：M3 首批范围已由 `docs/M3范围冻结-v1.md` 冻结为 **M3-S1 双算法签名（SignatureBlock）+ M3-S2 FEC/repair + M3-S3 rekey（含 `--shred-old-slot`）**，字节/CLI/错误映射分别待 E-M3-03/04/05 在实现前冻结。M2 已签核并关闭（`main@3dd4fcd` 已推送；`f41d33f` 的 CI run `51217081319` 与 `3dd4fcd` 的 CI run `51218341102` 三作业全绿）。下表未列入 M3 首批的项目均为**暂缓/后续里程碑**，不阻塞 M3 首批签核，不把旧候选草案当已批准范围。
>
> 2026-12-23 M3-S1 更新：**M3-S1 已按 E-M3-03 冻结并完成实现/推送**（`19c800b` + `d6324db`）——SignatureBlock 5405 B、`PAKSIGN1`、`sign-keygen`/`pack --sign-key`/`sign`/`verify --trust`、`vectors/v7` + 独立 Python + 负向 + `fuzz-signature-block`、`E_SIGNATURE` 22/22 运行时覆盖；CI run `51231463344` 三作业全绿，文档闭合提交 `39b4710` 的 CI run `51235744354` 三作业全绿；M3-S2（FEC/repair，E-M3-04、`vectors/v8`）与 M3-S3（rekey，E-M3-05、`vectors/v9`）尚未开始，下表暂缓项不变。
>
> 2026-12-23 M3-S2 更新：**E-M3-04 已冻结；S2a–S2f 已完成本地验收**（Windows/WSL workspace 304/309 tests，Rust 与独立 Python v0–v8 均通过；FEC/repair 两入口各 10^6 次确定性 fuzz `status=ok`；远端 CI 未运行，本次收口改动未提交/未推送）。下表暂缓项不变。
>
> M3-S3a–S3b：E-M3-05 已冻结；S3b 内部追加世代核心已完成本地 Windows/WSL Rust 门禁，保留 DEK/砖/清单并复制目录/FEC。Windows 316 tests、WSL 321 tests、Rust v0–v8 通过；WSL Python 缺少 `argon2`，远端 CI 未运行。S3c 已接入 CLI 与无覆盖发布；S3d 已实现新 OUT 的祖先槽清零。S3e 已完成 v9、独立 rekey Python 与百万轮确定性 fuzz，本地 Windows/WSL 门禁通过；下一步 S4a 证据矩阵，S4b 签核及远端 CI 另记。下表暂缓项维持既定范围。
>
> 2026-12-24 pakt-engine 更新：用户决定启动 **S1 读侧库化** 并明确 Pakt 后续开源、API 与开发者文档同步维护。S1 已本地完成：`crates/pakt-engine` v0 读侧承诺面（`Secret`/`BrickSource`/`Source`/`ReadOptions`/`inspect`/`verify`/`ArchiveReader`）、`pakt-cli` 薄壳化（`pakt_cli::*` 旧路径 re-export 保留）、独立消费端 `crates/pakt-engine-smoke`、`v0_public_api.rs` 集成测试、CI "Engine consumer smoke" 步骤、开发者文档 [`pakt-engine-开发指南-v1.md`](pakt-engine-开发指南-v1.md) 与实施记录 [`pakt-engine-S1实施与证据记录-v1.md`](pakt-engine-S1实施与证据记录-v1.md)（证据与未做项以该记录为准）。S2（写侧/提取/host 错误统一）、S3（签名/repair/rekey 与收回过渡缝）、S4（进度/取消）**未开工**，按触发条件暂缓；D-1 外部发布形态（crates.io / git tag / path）待拍板。
>
> 2026-12-24 pakt-engine S2 更新：**S2 写侧/目录提取与 host 已本地完成**（`pack_paths`/`PackOptions`/`PackSummary`、`extract_archive`/`ExtractReport`/`ExtractWarning`/`ExtractFailure`、`pakt-engine::host`、统一 `EngineError`；CLI `pack`/`extract` 薄壳化，`pakt-engine-smoke --roundtrip` + CI 断言）。Windows 349 tests / WSL 354 tests 全过，Rust/独立 Python v0–v9、双端 release smoke 与 `actionlint`（Windows）通过；同批 S2 A/B 两端中位差 ±1.4% 内、无稳定越线；证据见 [`pakt-engine-S2实施与证据记录-v1.md`](pakt-engine-S2实施与证据记录-v1.md)。**未推送、远端 CI 未运行**；S3（签名/repair/rekey 与收回 7 组过渡缝）、S4（进度/取消）仍未开工；D-1 待拍板。
>
> 2026-12-24 pakt-engine S3 更新：**S3 签名/修复/换钥与收回 7 组过渡缝已本地完成**（`sign_archive`/`SignOptions`/`SignSummary`、`repair_keyed`/`repair_no_key`/`RepairOutcome`/`RepairMode`、`rekey_archive`/`write_rekey_archive`/`RekeyOptions`/`RekeySummary`/`ShredOldSlots`；CLI `sign`/`repair`/`rekey` 薄壳化，conformance/fuzz 改调 engine，`pakt-fuzz` 去掉 `pakt-cli` 依赖；`pakt-engine-smoke --s3-ops` + CI 断言）。Windows 353 tests / WSL 358 tests 全过，Rust/独立 Python v0–v9、双端 release `--s3-ops` smoke 与 `actionlint`（Windows）通过；同批 S3 A/B 两端无越线（Windows extract +3.77% 未达 +5% 阈值，WSL 最大 +1.15%）；证据见 [`pakt-engine-S3实施与证据记录-v1.md`](pakt-engine-S3实施与证据记录-v1.md)。**未推送、远端 CI 未运行**；公开 push 式流写入器与 S4（进度/取消）未实现；D-1 待拍板。
>
> 2026-12-24 pakt-engine API 化补遗更新：**查缺补漏完成**——逐文件审计 `pakt-cli` 后新增 `keygen_identity`/`keygen_signing_key`/`read_identity_key`/`read_signing_key`、`IdentityKeySummary`/`SigningKeySummary` 与 `Identity` 根导出，CLI `keygen`/`sign-keygen` 与密钥文件读取薄壳化；`pakt-engine-smoke --key-ops` + CI 断言。Windows 357 tests / WSL 363 tests 全过，双端 Rust/独立 Python v0–v9、release smoke、`cargo tree`、源约束与 Windows `actionlint` 通过；代码提交 `151b90a`，证据见 [`pakt-engine-API补遗实施与证据记录-v1.md`](pakt-engine-API补遗实施与证据记录-v1.md)。**未推送、远端 CI 未运行**；`bench`、`--trust`、口令解析与安全闸有意留 CLI；公开 push 式流写入器与 S4 仍未实现；D-1 待拍板。
>
> 2026-12-24 pakt-engine S4/push 更新：**S4 进度/协作式取消与公开 push 流写入器已本地完成**——新增 `control.rs`（`ProgressPhase`/`ProgressEvent`/`ProgressObserver`/`CancelToken`/`OperationControl`、`EngineError::Cancelled`）与 `push.rs`（`PackEntry`/`PushArchiveWriter`），verify/stream/extract/pack/sign/rekey/repair 提供 `*_with_control`；既有签名/错误码/归档字节不变。`pakt-engine-smoke --s4-ops` + CI 3 条断言，`s4_public_api.rs` 6 项。Windows 365 tests / WSL 371 tests 全过，双端 Rust/独立 Python v0–v9、release smoke、`cargo tree`、源约束与 Windows `actionlint` 通过；同批 A/B 无越线（证据 `s4-ab-{windows,wsl}-20261224.json`），详见 [`pakt-engine-S4与公开push写入器实施与证据记录-v1.md`](pakt-engine-S4与公开push写入器实施与证据记录-v1.md)。**未推送、远端 CI 未运行**；D-1 待拍板。
>
> 2026-12-24 CLI 进度/取消接入更新：**`pakt` CLI 进度条与 Ctrl+C 取消已本地完成**——`pack`/`extract`/`verify`/`list`/`sign`/`rekey`/`repair` 支持 `--progress`/`--no-progress`（默认仅 TTY stderr 显示，管道下默认关闭，stdout 不变），首次 Ctrl+C（Windows 另支持 Ctrl+Break）协作取消并退出 **130**、第二次立即 `_exit(130)`。`pakt` CLI `Cancelled` 退出码由 S4 暂定的 2 改为 130（smoke 仍为 2）。零新增依赖、未改 `Cargo.toml`/`Cargo.lock`、库 crate `forbid(unsafe_code)` 不变（C `signal`/`_exit` 仅在 bin 专属 `signal_handler.rs`）。Windows 378 tests / WSL 384 tests 全过，双端 v0–v9、smoke 与 CLI 非 TTY 交错 A/B（无越线）通过，证据见 [`CLI进度条与取消接入实施与证据记录-v1.md`](CLI进度条与取消接入实施与证据记录-v1.md)。**未推送、远端 CI 未运行**；D-1 待拍板。

| 项 | 来源 / 决定 | 归属 | 备注 |
|---|---|---|---|
| Shamir 门限恢复（DEK 拆分，GF(256)） | 规格 v0.7 §5.1 仅给方向；M3-S0 决定不纳入首批 | 后续里程碑（按真实需求立项） | 份额槽/文本格式、错误码、与 rekey/硬件槽交互未定义，先不冻结；M3 首批不做 |
| 硬件密钥槽 `slot_kind=5`（FIDO2 hmac-secret / TPM 2.0 密封） | 规格 v0.7 §4.4/§5.2 仅预留编号；M3-S0 决定不纳入首批 | 后续里程碑 / 1.0 前评估 | 保持 `slot_kind=5..15` 拒绝/预留路径，不做接口占位或未验证驱动；实际硬件范围未定 |
| CHUNKS / `--dedupe` 实际去重、块 ID/引用计数、跨信任域禁止深化 | 规格 v0.7 §4.6/§6.4；M2 仅 `--isolate` 与 `--dedupe` no-op；M3-S0 决定不纳入首批 | 后续里程碑 | M3 首批 `--dedupe` 仍为 no-op（不改变字节），`--isolate --dedupe` 仍 `E_ARG`；去重与 `--isolate`/字典/固实组边界需专项设计；T29 去重部分留后续 |
| 追加新砖的增量快照写入、`list --generation N` 历史世代视图、COVER 迷雾砖、XATTR、`--on-unsafe-name=skip\|rename` | 规格 v0.7 §4.1/§4.6/§4.5；M1 仅只读世代链；M3 首批只做 rekey 元数据新世代 | 后续里程碑 | rekey 不新增数据砖、不做增量快照；历史区引用/分区重叠/`--shred-old-slot` 权衡中与 rekey 相关的边界在 E-M3-05 冻结 |
| `suite_id=2`（AES-256-GCM） | M0 v0.4 §9 曾列 M1 可选；M1-S0 推迟，M2/M3-S0 未纳入首批 | 后续评估（默认不得产出） | 官方 CLI 仅在显式 `--suite aes` 时产出；当前遇 `suite_id=2` 仍 `E_SUITE_UNSUPPORTED`；不半实现 |
| PaktLZ-HC（0x02）编码器 / PaktCM | 规格 v0.7 路线；M2 仅实现 0x01 FAST 编码与 0x02 必选解码；M3-S0 不纳入首批 | 后续评估 / 远期 | 0x02 HC 编码器需固定语料体积+解码吞吐双胜证据才允许替换 BALANCED 默认；PaktCM 不在 1.0 前堆叠 |
| `pakt-engine`：CLI 与 Opakt 共用归档库 | 2026-12-23 已确认方向；2026-12-24 用户决策启动 S1（后续开源、API 对外开放、开发者文档同步）；S2 写侧/提取/host、S3 签名/修复/换钥、密钥补遗、S4 进度/取消与公开 push 写入器及 CLI 进度/取消接入均已本地验收（未推送） | **S1–S4 + API 化补遗 + CLI 进度/取消已全部完成（本地，未推送）** | 公开面见[开发指南](pakt-engine-开发指南-v1.md)、[S2 记录](pakt-engine-S2实施与证据记录-v1.md)、[S3 记录](pakt-engine-S3实施与证据记录-v1.md)、[API 补遗记录](pakt-engine-API补遗实施与证据记录-v1.md)、[S4/push 记录](pakt-engine-S4与公开push写入器实施与证据记录-v1.md)与[CLI 进度/取消记录](CLI进度条与取消接入实施与证据记录-v1.md)；7 组 `#[doc(hidden)]` 过渡缝已收回为 `pub(crate)`；CLI `bench`/`--trust`/口令解析/安全闸有意保留，进度/取消已接入 7 个长命令（`--progress`/`--no-progress`、Ctrl+C/Ctrl+Break，退出码 130）；不做 C ABI/FFI 与归档 `--json`。D-1 外部发布形态待拍板（当前为本地 path 原型）。 |
| `pakt-engine-smoke` 负向夹具未覆盖 `E_HASH_MISMATCH`、口令错误路径与 S3/S4 负向 | 2026-12-24 S1c/S2d/S3d/S4 验收记录 | 后续小补充（不阻塞） | 独立消费端当前覆盖正向 inspect/verify/open/list/extract、S2 `--roundtrip`、S3 `--s3-ops`（pack→sign→rekey→verify）、补遗 `--key-ops`（keygen/load/pack/verify/sign）与 S4 `--s4-ops`（push 写入→受控 verify 进度→预取消返回 `Cancelled`）；口令由本地手动与 `s2_public_api.rs` 覆盖，CI 仅跑明文正向 + 中点字节篡改 → `E_BRICK_AUTH`；`E_HASH_MISMATCH` 与 S3/S4 错误/取消负向尚无 smoke 夹具，已有 `stream::tests`/CLI 测试/`s3_public_api.rs`/`s4_public_api.rs` 覆盖。补夹具时同步 CI step |
| Android 8+ arm64-v8a 原型（JNI/SAF FD、16 KB 页对齐、移动端单砖上限/宿主预算/KDF 档位） | 规格 v0.7 T1/L2 路线；M2 仅源级可移植未编译未实机；M3-S0 明确不纳入首批 | 后续里程碑 / 1.0 前评估 | 当前 desktop KDF 256 MiB/t4/p2 与 24 MiB 单砖/96 MiB 窗口不能直接照搬低内存设备；无 Android 工具链/实机验证条件时不宣称支持 |
| coverage-guided / 24h fuzz、独立实现/外部审查、安全审计、发布工程（含 Windows ARM64/musl、商店上架） | M0 遗留建议；M2 仍为 11 入口确定性变异各 10^6；M3-S0 不纳入首批 | 预览版门禁与后续专项分别核对 | M3 新解析面只完成确定性 fuzz 与负向表；预览版仍须满足路线图的解析稳健性、安全和发布运维条件。额外平台等不因更名自动加入首发范围。 |
| proptest 属性测试 | M0 口径 | 待议 | 当前继续无依赖 SplitMix64 确定性循环（D-M1-03） |
| CBOR / msgpack 清单编码 | M0 v0.4 §9 已放弃 | 不排期 | 清单固定为自定义二进制节框架 |
| 多卷、整包压缩、长期保留/轮转策略 | 规格远期路线 | 1.1+ | 1.0 前不做 |
| 压缩级别/字典档位 CLI 开关（`--level`、`--xz-dict` 等） | M1-S0 范围收紧；M2 XZ 字典维持 8 MiB 生产默认 | 按真实需求 | 新增档位需同步预算/证据，不静默改默认 |
| 冻结 `m2-codec-v1` 跨 SQLite 版本重建 | M2-S8 发现 `structured/records.sqlite` 随 SQLite 版本变化（E-M2-13） | 不原地改 | 既有 `corpus-manifest.json` 是唯一契约；新结构化语料须冻结生成物或升 `m2-codec-v2` |
| F5 并行 `content_hash` | M2-S7 实验回退（ABBA 噪声内约 −1%，带哈希仍慢 70–74 ms） | 条件触发 | 仅当 10 GiB/低压缩档确认协调线程哈希为稳定瓶颈时重立项，优先独立哈希阶段+显式预算 |
| `A5-WIN-STARTUP`：Windows CLI 启动差异 | 2026-12-24 用户接受延期；本地 `--version` 相对 M2 配对中位 +2.550 ms，具体组件未定位；固定候选 `9480f9c` 复测单成员提取 −7.927%、`--version` +3.2153 ms | 已知差异，暂且搁置；不作为私有源码预览阻塞项，不等于 A5 PASS | 保留原始证据并在预览报告披露；公开发布或下一候选前复核；常用场景受影响、其他主机稳定复现、候选版差异扩大或涉及提取主体/正确性时提前重开。[原始证据与最小复现](M3-S4a回归证据-v1.md#a5-win-startup已知差异接受延期2026-12-24) |
| Rust 最低版本声明与依赖不一致 | 2026-12-24：正式依赖 `structured-zstd =0.5.0` 自 M2 已锁定，声明 Rust `1.92` | workspace 已对齐 `1.92`；Windows/WSL Rust `1.92.0` 实编及冒烟通过；`214952d` 的 CI run `51512045275` 六作业全绿（含 Windows/Ubuntu MSRV） | 开发和完整 CI 保持 `1.100.1`；不宣称支持 Rust `1.89`。 |
| 预览版发布门禁 | 阶段已更名；M3 签核不等于发布许可 | 预览版；已发布私有源码预发行版 `v0.0.0-preview.1` | 固定候选 `214952d` 的 CI 与源码 ZIP 已复核，标签/Release 已创建并回读核对（pre-release、无附加资产，ZIP 350 文件、SHA-256 `82783005…53214686b`）；负责人决定 A5 暂行搁置、漏洞邮箱端到端收件与回滚演练不做且不作为本次私有源码预览阻塞项；见[预览版功能与风险报告](预览版功能与风险报告-v1.md)。 |
| 10 GiB 全 codec 回归 / 默认 BALANCED/XZ/PaktLZ 大归档 | M2 10 GiB 仅明文 STORE 默认哈希 + S6 off/on A/B | M3 后 / 1.0 前按风险补测 | 不把 STORE 结果外推到其他 codec；M3 首批仍以既有基线回归为主 |
| PaktLZ FAST 编码吞吐优化 | 2026-12-23 S4a 同语料 CLI 测得 PaktLZ pack 1,642.01 ms、Zstd 112.49 ms；不是纯 codec 测量 | 后续按基准立项 | 当前不改默认；先建立 codec-only 五次交替基线并 profile 匹配搜索/字面量编码，再按实测热点优化，保留原始 JSON 与压缩体积对照；该优化与 S4a-02 A5 读侧复查分开 |
| `zstd` C 绑定/XZ liblzma 回退 | M1 勘误 E09 回退路径 | 已评估保留现有 Rust 实现 | 若未来出现容器/性能阻断再评估；当前 `--locked` 依赖不回退 |
| 清单 `content_hash` 构造型负向 / KDF 默认档 | M1-S5/S6a 历史缺口 | **已关闭** | S6a 已补 `E_HASH_MISMATCH` 三条读取路径负向；S6 已把 desktop/`pack` 默认 KDF 调为 256 MiB/t4/p2 中位 669.161 ms；保留此行使旧引用可追溯 |
| 文件源权限采集与 umask 查询（规格 §7.2/T17） | 2026-12-23 差异核查：解包已按清单 mode best-effort 映射；打包端保持固定 `0o644/0o755` 规范缺省，不采集源权限位/不查 umask | 当前决定保持固定缺省 | 保持 v0–v7 字节、跨平台确定性与无 libc/unsafe 依赖；解包 Unix `chmod(mode & 0o777)`，Windows 仅只读位；若将来保留源权限须走格式默认变更（勘误 + 升 vector_set） |
| 过滤器按内容自动检测（规格 v0.7 §6.2） | 2026-12-23 差异核查：当前官方编码器仅显式 `--filter`，默认空链，`--compete` 不隐式猜链 | 后续里程碑（当前明确不实现） | 保持无过滤默认字节；若恢复自动检测，需单独冻结选择器/阈值/预算/测试向量与收益证据，不静默改默认行为 |
| 符号链接/硬链接/设备与 `--allow-links` | 规格 v0.7 §7.2 可选开关；当前清单仅 kind 1/2，打包拒绝符号链接与非普通文件 | 暂缓 | 链接语义、清单 kind、安全策略与目标平台映射未冻结前不打开该口子；当前不提供 `--allow-links` |
| 私有实验 KeySlot `slot_kind=16..255` / `--allow-private` | 规格草案提到；`docs/spec-pakt-1.md` 冻结枚举仅 0–4 | 不排期 | 当前解码器拒绝所有 `>4` 的 kind，不提供 `--allow-private`；若后续引入需先升勘误/向量，不混入正式路径 |

> M3 首批已立项（不在 backlog 重复）：签名（`M3-S1`，`E-M3-03`、`vectors/v7`）、FEC 表/RS 条带/原地 `repair`（`M3-S2`，`E-M3-04`、`vectors/v8`）、`rekey`/`--shred-old-slot`（`M3-S3`，`E-M3-05`、`vectors/v9`）。