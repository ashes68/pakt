# `pakt-engine` API 化补遗（密钥与密钥文件）实施与证据记录 v1

> 日期：2026-12-24
> 范围：S1/S2/S3 完成后的查缺补漏；代码提交 `151b90a`（本地，未推送）
> 基线：`40e5a3f`（S3 文档提交）
> 适用：workspace `0.0.0-preview.1`，Rust `1.100.1`，MSRV `1.92`

## 1. 结论与范围

对 `pakt-cli` 全部源文件逐项审计后，**唯一仍留在 CLI 的现有功能实现是密钥生成/密钥文件写出与密钥文件加载**：

- `cmd/keygen.rs`：身份密钥生成、`PAKTKEY1` 独占写出、可选公钥文件、失败清理、路径预检；
- `cmd/sign_keygen.rs`：签名密钥生成、`PAKSIGN1` 独占写出、可选指纹文件、失败清理；
- `cmd/mod.rs`：`PAKTKEY1`/`PAKSIGN1` 文件读取与 symlink/普通文件检查。

本次将它们迁入 `pakt-engine::keys` 并从 crate 根导出，CLI 只保留参数解析、stdout 与退出码映射。

**有意留在 CLI、不属于漏迁**：

| 能力 | 原因 |
|---|---|
| `pakt bench kdf` / `bench codec` | 开发诊断工具，不属于归档/密钥引擎承诺面（参考方案明确留给 CLI） |
| `pakt verify --trust` 的指纹比较与信任结论 | 信任锚决策由调用方负责；引擎只返回已验签指纹 |
| 口令文件、`PAKT_PASSWORD`、`--confirm`/`--no-key` 等安全闸 | 环境/交互/CLI 策略；引擎不读环境变量、不打印、不交互 |
| `inspect`/`list`/`verify`/`pack`/`extract`/`sign`/`repair`/`rekey` 的选项解析与文本输出 | S1–S3 已完成 API 化，CLI 仅剩参数、默认值策略、输出与退出码 |

**未实现的新能力（不是漏迁，未顺手实现）**：公开 push 式流写入器、S4 进度/协作式取消（等待 Opakt 事件模型）、D-1 外部发布形态（仍为本地 `path` 原型）。

## 2. 新增公共 API（crate 根导出）

| 符号 | 签名 / 字段 | 语义 |
|---|---|---|
| `Identity` | re-export `pakt_crypto::identity::Identity` | 收件人身份；`Secret::Identity` 可直接使用从 engine 加载的 `Identity` |
| `IdentityKeySummary` | `public_key: String` | 小写 bech32 `pakt1...` 公钥，不含私钥 |
| `keygen_identity` | `fn(secret_out: &Path, public_out: Option<&Path>) -> Result<IdentityKeySummary, EngineError>` | 生成 X25519+ML-KEM 身份；`PAKTKEY1` 2448 B，独占创建、POSIX `0600`、`sync_all`；可选公钥文件 `0644`（公钥+`\n`） |
| `read_identity_key` | `fn(path: &Path) -> Result<Identity, EngineError>` | 拒绝 symlink/非普通路径后读取并校验 `PAKTKEY1` |
| `SigningKeySummary` | `fingerprint: [u8; 32]` | 签名公钥指纹（与验签结果同字节形式） |
| `keygen_signing_key` | `fn(secret_out: &Path, fingerprint_out: Option<&Path>) -> Result<SigningKeySummary, EngineError>` | 生成签名密钥对；`PAKSIGN1` 80 B，独占创建、POSIX `0600`、`sync_all`；可选指纹文件 `0644`（64 位小写 hex+`\n`） |
| `read_signing_key` | `fn(path: &Path) -> Result<SigningKeyPair, EngineError>` | 拒绝 symlink/非普通路径后读取并校验 `PAKSIGN1` |

### 2.1 错误与写入语义

- 写入前先检查全部输出路径：已存在或 symlink → `EngineError::Arg`；两个输出相同路径 → `EngineError::Arg`（`--public-out must differ from --secret-out` / `--fingerprint-out must differ from --secret-out`）；stat 失败（非 NotFound）→ `EngineError::Io`。
- 生成密钥后用独占 create-new 写私钥；写失败/权限设置失败/同步失败返回 `EngineError::Io` 并删除本次已创建文件；可选侧文件写失败同样删除本次私钥文件。已存在目标永不被覆盖。
- 读取前拒绝 symlink 与非普通文件（`Arg`）；stat/读失败为 `Io`；magic/格式错误透传 `pakt-crypto` 的 `PaktError`（经 `EngineError::Pakt`）。
- 生成摘要只含公钥/指纹；生成过程使用 `Zeroizing` 缓冲，不把私钥放入结果类型。
- POSIX 权限 `0600`/`0644` 不宣称 Windows ACL 隔离；不实现 KMS/硬件槽/口令派生，也不提供“仅返回内存私钥”的 API。
- 两文件不是跨文件事务：并发观察可能在可选侧文件出现前看到私钥文件；侧文件失败会删除私钥，但不回滚并发观察（指南 §9 已披露）。

## 3. CLI 迁移与兼容

- `cmd/keygen.rs` 与 `cmd/sign_keygen.rs` 删除本地生成/`ensure_absent`/`write_new_file` 及 Unix 单测（迁至 `crates/pakt-engine/src/keys.rs`），只调用 engine 并打印 `summary.public_key` / `hex(summary.fingerprint)`。
- `cmd/mod.rs` 删除本地 `read_identity_file`/`read_signing_key`，改调 `pakt_engine::read_identity_key`/`read_signing_key`；`pack`/`sign`/`rekey` 直接使用 engine 加载函数。口令文件与 `PAKT_PASSWORD` 解析仍留 CLI。
- 参数、默认值、stdout、stderr 文案与退出码保持；既有 CLI 测试全部通过。唯一不可触发差异：生成结果长度自检（正常加密实现永不触发）由 `CliError` 通用错误改为 `EngineError::Pakt(E_FORMAT)`，退出码仍为 1。
- 未改 `docs/spec-pakt-1.md`、`vectors/v0..v9`、22 个错误码、`docs/*勘误*`、错误码覆盖表、Rust/Python 校验脚本；未改 `Cargo.toml`/`Cargo.lock`、无新增/变更第三方依赖。

## 4. 测试、消费端与 CI

- 新增 `crates/pakt-engine/tests/keys_public_api.rs`（Windows 4 项；Unix 另 1 项 symlink 用例），只使用 `pakt_engine` 根导出：
  1. `keygen_identity` 写 `PAKTKEY1` 2448 B、公钥文件 1957 B+换行、Unix 0600/0644、加载后用收件人公钥打包并身份解锁整档 verify、`public_out=None` 路径；
  2. 身份生成拒绝覆盖已有私钥/侧文件、侧文件已存在时不留私钥、同路径 `Arg`；
  3. `keygen_signing_key` 写 `PAKSIGN1` 80 B、64 hex 指纹+换行、加载后签名并用指纹验证、`fingerprint_out=None`、拒绝覆盖与同路径；
  4. 读取 API 的缺失文件 `Io`、畸形文件 `Pakt`、目录路径 `Arg`；
  5. Unix：生成与读取均拒绝 symlink 且不修改目标。
- `keys.rs` 保留原 CLI 的 Unix 独占创建/0600 单测 1 项。
- `pakt-engine-smoke` 新增 `--key-ops INPUT_DIR WORK_DIR`：仅依赖 `pakt-engine` 完成身份/签名密钥生成与读取、收件人加密打包、身份解锁 verify、加载的签名密钥签名并验证指纹；依次输出 `keygen: ok …` / `pack: ok …` / `verify: ok …` / `sign: ok …` / `key-verify: ok …`。
- CI “Engine consumer smoke” 增加 `--key-ops` 运行与 5 条 grep 断言；`actionlint` 通过（Windows，退出 0；WSL 未装 `actionlint`）。

## 5. 门禁与证据

代码候选 `151b90a`；测试在提交前工作树运行，提交仅包含同一内容。

| 门禁 | Windows | WSL Ubuntu-26.04 |
|---|---|---|
| `cargo fmt --all -- --check` | 通过 | 通过 |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 通过 | 通过 |
| `cargo test --workspace --locked --offline` | **357 passed, 0 failed** | **363 passed, 0 failed** |
| `cargo build --release --workspace --locked --offline` | 通过 | 通过 |
| Rust `pakt-vectors check vectors/v0..v9` | 全过（47 向量） | 全过（47 向量） |
| 独立 Python `verify_vectors.py` + `v1..v9` | 全过 | 全过 |
| release `pakt-engine-smoke --key-ops`（小夹具） | 通过（`entries=2`、`archive_len=10547`、签名归档 `15952`） | 通过（同尺寸） |
| release `pakt-engine-smoke --s3-ops ... --plaintext` | 通过（`generation=2`、`signed=true`） | 通过（同） |
| `cargo tree`（`pakt-engine`/`pakt-engine-smoke`/`pakt-fuzz` 无 `pakt-cli`） | 通过 | 通过 |
| 源约束扫描（engine 无 `CliError`/打印/`env::var`/`process::exit`） | 通过 | 通过 |
| `actionlint .github/workflows/ci.yml` | 通过 | 未安装 |

测试构成：

- Windows **357** = CLI 56（lib 4、cli 26、codec 2、fec_pack 4、fec_verify 2、rekey 6、repair 6、signature 6）+ conformance 29 + crypto 40 + engine 149（unit 133、keys_public_api 4、s2_public_api 6、s3_public_api 3、v0_public_api 3）+ filters 7 + spec 76（unit 72、properties 4）。
- WSL **363** = CLI 60（cli 28、repair 7、signature 7，其余同 Windows）+ conformance 29 + crypto 40 + engine 151（unit 134 含迁入的 Unix 独占写单测、keys_public_api 5 含 symlink 用例、其余同 Windows）+ filters 7 + spec 76；比 S3 基线 353/358 各 +4/+5，WSL 相对 Windows +6 为 `cfg(unix)` 条件用例。
- `git diff --check` 通过；仅出现既有 CRLF 提示，无空白错误。
- `Cargo.lock` 与 `Cargo.toml` 无改动；未新增第三方依赖。
- 未重跑 `cargo-deny`/`cargo audit`/百万轮 fuzz（无依赖与解析核心变化）；未推送、无远端 CI run。

### 5.1 性能口径

本次未改归档读写热路径（`stream.rs`、`pack.rs`、`extract.rs`、`host.rs` 原子写、`codec`/`paktlz`、`pipeline` 均未改；`keys.rs` 为新增冷路径，CLI `keygen`/`sign-keygen` 与密钥文件加载只做调用转发），因此**不跑 A/B，也不声明性能提升/回退结论**。归档字节不变性由 v0–v9 向量与既有归档回归覆盖。

## 6. 文档同步

- `docs/pakt-engine-开发指南-v1.md` 升至 **v1.3**：§1 边界、§2.2 密钥依赖、§3.3 密钥生成/加载示例、§4 密钥边界、§5 错误矩阵、§6.2/§6.9 符号表、§7 CLI 对应与有意留在 CLI 项、§9 债务 6/13、§10.1 结构、§10.5 阶段表、§11 测试与 smoke、§12 变更记录。
- `docs/pakt-engine-API化改造参考方案-v1.md` 状态与 §2.3/§4.1 更新为补遗完成。
- `README.md`、`CHANGELOG.md`、`docs/开发进度.md`、`docs/backlog.md`、`docs/开发节奏与实施计划-v2.md` §6 同步。

## 7. 边界与未做

- 未推送，无远端 CI；D-1 发布形态待拍板，当前仅本地 path。
- 未实现公开 push 式流写入器、S4 进度/取消；未改 CLI `bench`、`--trust`、口令解析与安全闸。
- 密钥文件 API 不提供跨文件事务、Windows ACL 保证、KMS/硬件槽或内存私钥导出。