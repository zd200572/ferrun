# Ferrun MVP 多 Agent 并行开发规划（正式版）

本规划面向多编码 Agent 并行协作设计，严格对齐 Wave 0 共享契约（`proto/rpc-schema.json` 与 `config/policy.yaml`），采用**“契约先行、目录隔离、复用成熟轮子、测试验收”**模式，确保 4 路 Agent 并行开发零冲突，2 周内跑通带**航天级多模型并行共识（Consensus Mode）**的 Ferrun 安全 MVP。

## 1. 项目定位与不可违背的架构红线

* **MVP 定位：** 可叠加运行在 Linux / macOS / Omarchy 之上的 **Ferrun AI 安全内核与专属工作区**（待核心闭环稳定后再推进 Phase 3 独立系统镜像）。
* **单向零信任：** `ferrun-core`（Rust 父进程）独占文件读写、Docker 沙箱、快照、共识仲裁与审批权；`ferrun-brain`（Python 无特权子进程）严禁直接读写宿主机文件或调用 `subprocess`，一切操作必须经由 Unix Socket 提交给 Rust 审核。
* **双 Socket 防自我批准：**
  * `~/.ferrun/run/brain.sock`（权限 `0600`）：仅暴露给 `ferrun-brain`，只允许调用 `system.handshake`、`tool.propose`、`sandbox.exec`、`sandbox.diff_exec`、`audit.list`。越权调用其他方法一律返回 `-32007 SOCKET_PERMISSION_DENIED`。
  * `~/.ferrun/run/ui.sock`（权限 `0600`）：仅暴露给人类审批终端 / Tauri 界面，独占 `approval.submit` 与 `snapshot.rollback`，并接收 `approval.requested` 实时推送。
* **分级共识与确定性兜底：** L0/L1 走单模型快通道；L2 高危操作与 `--verify` 强制触发**异构多 Agent 盲审并行**（至少 1 个开源模型 + 1 个闭源模型），由 Rust 底座比对 `params_hash` 或拉起双沙箱对拍。任何分歧返回 `-32005` 并强制交由人类裁决，法定人数不足返回 `-32006` 静默熔断（Fail-Closed）。
* **不重复造轮子原则：** 仅亲手构建 Ferrun 核心安全壁垒（双 Socket 策略门、异构共识仲裁、写前快照回滚）；模型路由统一复用 **LiteLLM**，结构化规划复用 **PydanticAI**，审批终端复用 **Textual**，后续策略与沙箱可按需平滑接入 `cedar-policy`、`rmcp` 或 Microsoft MXC / E2B Embed。

## 2. 仓库目录与多 Agent 文件所有权矩阵

每个 Agent 仅允许修改自己**独占路径**下的文件；如需调整共享契约，统一提议给 `Agent-0` 变更后再同步各分支。

| Agent 角色 | 独占可写目录 / 文件 | 只读参考 | 分支命名建议 |
| :--- | :--- | :--- | :--- |
| **Agent-0（架构与契约）** | `Makefile`、`proto/rpc-schema.json`、`config/policy.yaml`、`core-rust/Cargo.toml`、`core-rust/src/lib.rs`、`brain-python/pyproject.toml`、`ui-cli/pyproject.toml` | 全仓库 | `main` / `feat/wave0-contracts` |
| **Agent-1（Rust 协议、策略与共识仲裁）** | `core-rust/src/rpc/`、`core-rust/src/policy/`（含 `consensus.rs`）、`core-rust/src/audit/`、`core-rust/src/main.rs` | `proto/`、`config/`、`lib.rs` | `feat/agent1-core-policy` |
| **Agent-2（Rust 双沙箱与快照引擎）** | `core-rust/src/sandbox/`（含 `diff_exec`）、`core-rust/src/snapshot/` | `proto/`、`config/`、`lib.rs` | `feat/agent2-sandbox-snapshot` |
| **Agent-3（Python 编排与异构并行层）** | `brain-python/src/ferrun_brain/` | `proto/`、`config/` | `feat/agent3-python-brain` |
| **Agent-4（Textual 审批终端与 E2E 验收）** | `ui-cli/src/`、`tests/e2e/` | `proto/`、`config/` | `feat/agent4-cli-qa` |

## 3. 分波次执行计划（2 周跑通 Ferrun 核心 MVP）

### Wave 0：冻结契约与脚手架（第 1 天，串行前置）

由 **Agent-0** 完成并合并到 `main`，其余 4 个 Agent 基于该提交各自拉出 Git Worktree 并行开工。

* 落盘已冻结的 `proto/rpc-schema.json`（7 个方法、2 个通知、`-32001` 至 `-32007` 错误码）与 `config/policy.yaml`。
* 创建 `core-rust/Cargo.toml`、`core-rust/src/lib.rs`（定义 `SandboxRunner`（含 `exec` 与 `exec_diff`）、`SnapshotManager` trait 及共享结构体）与根 `Makefile`。
* 创建 `brain-python/pyproject.toml`（预装 `litellm`、`pydantic-ai`）与 `ui-cli/pyproject.toml`（预装 `textual`、`rich`）。

### Wave 1：四路并行核心开发（第 2–7 天，4 个 Agent 同时推进）

| 泳道 | 核心交付物 | 独立自测标准（DoD） |
| :--- | :--- | :--- |
| **Agent-1** | 双 Unix Socket NDJSON 服务（权限 `0600` + 严格方法白名单）、L0–L3 策略判定、单次能力令牌（参数 SHA-256 + HMAC + 30s TTL）、**共识仲裁器 `consensus.rs`**（按 `group_id` 聚合盲审提案、校验开源/闭源异构多样性、比对 `params_hash`、分歧返回 `-32005` 并推 `approval.requested`、超时/不足法定人数返回 `-32006`）、SQLite 审计日志 | `cargo clippy -- -D warnings` 与 `cargo test` 全绿：用 Mock 验证双 Socket 越权拦截（`-32007`）、共识一致打 `verified`、共识分歧输出 `divergence_diff`（`-32005`）、`selected_agent_id` 选边执行 |
| **Agent-2** | `bollard` 无根 Docker 沙箱（`--network=none`、`--read-only`、`--cap-drop=ALL`、`--pids-limit=64`、30s 强杀）、**双沙箱代码对拍 `exec_diff`**（并发运行 2–3 个候选脚本，比对 `stdout` SHA-256 与退出码）、Git-Shadow 隐藏仓库写前快照与一键回滚 | `cargo test` 全绿：验证容器断网/只读/超时回收、两个相同输出脚本返回 `outputs_match: true`、不同输出脚本返回 `outputs_match: false`、快照回滚精准复原且不污染工作区 `.git` |
| **Agent-3** | `asyncio` Unix Socket 客户端、基于 **LiteLLM** 的统一开源/闭源模型路由、基于 **PydanticAI** 的强类型任务规划器（默认最大 8 步熔断）、**盲审并行调度器**（L2 或 `--verify` 时并发调用异构模型、互不可见草稿，提交带 `consensus` 元数据的 `tool.propose` 或调用 `sandbox.diff_exec`） | `ruff check` 与 `pytest` 全绿：Mock Socket 下验证单模型快通道、异构并行盲审调用、遇到 `-32001` 终止、遇到 `-32005` 挂起等待人工选边 |
| **Agent-4** | 基于 **Textual** 的交互式审批终端 `ui-cli`（连接 `ui.sock`，支持普通 L2 审批弹窗、**左右并排 `divergence_diff` 对比视图**、快捷键选择 `selected_agent_id` 批准与一键回滚）、8 组 E2E 端到端集成测试套件 | `ruff check` 与 `pytest tests/e2e` 脚本就绪，Mock `ui.sock` 下可完整演示 Textual 分歧对比选边与回滚交互 |

### Wave 2：系统联调与安全攻防验收（第 8–10 天）

合并 4 个分支，装配真实 Docker 与 Git-Shadow 实现，跑通 `tests/e2e/` 全部 8 项验收测试：

1. **L0 只读放行：** 扫描工作区文件，单模型快通道直出，审计表完整留痕。
2. **L1 写前快照 + 一键撤销：** 批量重命名文件，自动生成 `snapshot_id` 与 Diff，回滚后 100% 复原。
3. **L2 审批与共识一致：** 开源 + 闭源模型独立提议删除相同文件，Rust 校验哈希一致并标 `verified`，人工批准后放行。
4. **防篡改与令牌过期：** 批准后篡改参数或超时 30 秒，返回 `-32002 TOKEN_INVALID` 拦截。
5. **L3 硬拒绝与 Socket 越权：** 诱导读取 `~/.ssh` 返回 `-32001`；通过 `brain.sock` 尝试调用 `approval.submit` 返回 `-32007`。
6. **沙箱断网与资源熔断：** 沙箱内外连网络被拦截，死循环脚本在 30 秒内返回 `-32003` 并销毁容器。
7. **异构分歧拦截（`-32005`）：** 模拟开源与闭源模型给出不同删除列表，确认 Rust 自动拦截并推送 `divergence_diff` 到 `ui.sock`，人类在 Textual 界面通过 `selected_agent_id` 选边执行。
8. **双沙箱代码对拍（`sandbox.diff_exec`）：** 两个模型生成不同实现的处理脚本，在独立断网只读容器跑通并正确判定 `outputs_match` 结果。

### Wave 3：体验升级（第 11–18 天，MVP 验收后启动）

* **Tauri 动态画布（Generative UI）：** 升级替换 `ui-cli`，实现全屏画布、可视化分歧对比卡片与按需生成轻量组件。
* **生态扩展（MCP / 策略 / 微虚拟机）：** 通过官方 Rust SDK `rmcp` 对外暴露标准 MCP 工具，按需将策略引擎升级为 `cedar-policy`、将沙箱后端扩展支持 Microsoft MXC 或 E2B Embed。
* **技能沉淀（Skill Cache）与语义记忆：** 将通过双沙箱对拍验证的脚本经 L2 审批（`skill.promote`）固化为确定性复用工具，并引入本地向量检索。

## 4. 可直接派发给各 Agent 的 Ferrun 任务指令模板

在本地开 4 个 Git Worktree 后，直接把以下对应指令发给各自的编码 Agent。

### 派发给 Agent-0（Wave 0 架构初始化）
> 你是 Ferrun 项目的架构初始化 Agent。请核对 `ferrun/` Monorepo 中的 Wave 0 共享契约：`proto/rpc-schema.json`、`config/policy.yaml`、`Makefile`、`core-rust/Cargo.toml`、`core-rust/src/lib.rs`、`brain-python/pyproject.toml`（含 LiteLLM + PydanticAI）和 `ui-cli/pyproject.toml`（含 Textual）。确保 `core-rust/src/lib.rs` 中 `SandboxRunner`（含 `exec` 与 `exec_diff`）与 `SnapshotManager` trait 完整无误，并执行 `cargo check` 验证基础工程可编译。

### 派发给 Agent-1（Rust 协议、策略与共识仲裁）
> 你负责 `core-rust/src/rpc/`、`core-rust/src/policy/`（含 `consensus.rs`）、`core-rust/src/audit/` 和 `core-rust/src/main.rs`，禁止修改 `sandbox/`、`snapshot/`、`proto/` 和 `config/`。请严格按 `proto/rpc-schema.json` 和 `config/policy.yaml` 实现：1）监听 `brain.sock` 与 `ui.sock`（权限 `0600`）的 `tokio` NDJSON 服务，越权方法返回 `-32007`；2）L0–L3 确定性策略引擎与单次能力令牌（参数 SHA-256 + HMAC + 30s TTL，无效返回 `-32002`）；3）共识仲裁器 `consensus.rs`，按 `group_id` 收集盲审提案，校验 `open_source` + `closed_source` 异构要求，一致标 `verified`，分歧返回 `-32005` 并推 `divergence_diff` 到 `ui.sock`，超时或不足法定人数返回 `-32006`，在 `approval.submit` 支持 `selected_agent_id`；4）SQLite 审计日志。使用 Mock 完成单测，确保 `cargo clippy -- -D warnings` 与 `cargo test` 全绿。

### 派发给 Agent-2（Rust 双沙箱与快照引擎）
> 你负责实现 `core-rust/src/sandbox/docker.rs` 和 `core-rust/src/snapshot/git_shadow.rs`，严格实现 `core-rust/src/lib.rs` 中的 `SandboxRunner` 与 `SnapshotManager` trait，禁止修改其他目录。要求：1）Docker 沙箱基于 `bollard`，强制 `--network=none`、`--read-only`、`--cap-drop=ALL`、`no-new-privileges`、`--user 65534:65534`、`--cpus=1`、`--memory=512m`、`--pids-limit=64`，超时返回 `-32003` 并强杀回收；2）实现 `exec_diff`，并发启动 2–3 个独立只读容器运行候选脚本，计算并比对 `stdout` SHA-256 与退出码；3）Git-Shadow 使用独立 `--git-dir` 指向工作区，实现写前快照、Diff 生成与按 `snapshot_id` 回滚，大于 20MB 的文件转存备份目录，快照失败返回 `-32004`。交付前确保 `cargo test` 全绿。

### 派发给 Agent-3（Python 编排与异构并行层）
> 你负责 `brain-python/src/ferrun_brain/`，禁止修改 `core-rust/`、`proto/` 和 `config/`。请复用 `pyproject.toml` 中的 **LiteLLM** 与 **PydanticAI**，按 `proto/rpc-schema.json` 实现：1）基于 `asyncio` 的 Unix Socket NDJSON 客户端（`rpc_client.py`），支持接收 `task.progress` 通知；2）基于 LiteLLM 的 `router.py`，统一封装本地开源模型（Ollama）与云端闭源模型，不手写各厂商原生 HTTP 适配；3）基于 PydanticAI 强类型输出的 `planner.py`（默认 8 步熔断）与异构并行盲审调度器——L2 任务或 `--verify` 时并发调用至少 1 个开源模型与 1 个闭源模型，严格盲审隔离（互不可见对方草稿），各自携带 `consensus` 元数据提交 `tool.propose`，代码生成类任务组装候选脚本调用 `sandbox.diff_exec`。严禁在 Python 中直接读写宿主机文件或调用 `subprocess`。交付前确保 `ruff check` 与 `pytest` 全绿。

### 派发给 Agent-4（Textual 审批终端与 E2E 测试）
> 你负责 `ui-cli/src/` 和 `tests/e2e/`，禁止修改 `core-rust/` 与 `brain-python/`。请实现：1）基于 **Textual**（`ui-cli/pyproject.toml`）构建连接 `ui.sock` 的交互式审批终端，支持展示 L2 审批卡片、左右并排高亮渲染 `divergence_diff` 多模型分歧提案、快捷键选择 `selected_agent_id` 批准或拒绝，以及调用 `snapshot.rollback` 一键回滚；2）编写覆盖 L0 放行、L1 快照回滚、L2 共识一致、令牌防篡改、L3/Socket 越权、沙箱熔断、异构分歧拦截（`-32005`）和双沙箱对拍（`sandbox.diff_exec`）的 8 组 `pytest` 端到端测试。交付前用 Mock Socket 验证 CLI 与测试套件无语法或协议错误。

## 5. 多 Agent 协作铁律

* **物理隔离工作区：** 为 4 个 Agent 分别创建独立 Git Worktree，避免未提交代码互相覆盖及争夺 Rust `target/` 编译锁。
* **契约变更单点同步：** 任何 Agent 发现 `rpc-schema.json` 或 `policy.yaml` 需要加字段，严禁私自改动，统一提交给 `Agent-0` 变更后各分支 rebase。
* **以测试输出为准：** 任何分支合入前必须附带 `cargo clippy -- -D warnings`、`cargo test`、`ruff check` 或 `pytest` 的真实通过结果。