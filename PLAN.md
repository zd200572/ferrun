# Ferrun v0.1 精简路线图：安全文件护栏 + 写前快照回滚 + MCP 接入

本规划基于仓库现有实现收口，目标是**砍掉早期过度设计，在 1 周内交付一个自己每天真能用起来的本地 AI 安全执行层**。

核心定位只有一句话：**给现有的本地 AI Agent（Cursor、Claude Code、Claude Desktop 等）套上一层确定性的“文件安全护栏 + 后悔药”**——敏感目录绝不越界、每次写入前自动快照、改坏了 1 秒无损回滚、高危删除必须人工确认。

## 1. 仓库现状盘点与范围收口

当前仓库已完成原型验证（Rust 核心、Python 编排、Textual CLI、60 秒演示）。v0.1 不删除已有实验代码，但明确划分**当前主线**与**冻结延后项**，避免精力分散：

| 模块 / 目录 | 现状 | v0.1 策略 |
| :--- | :--- | :--- |
| `core-rust/src/policy/mod.rs` | 已实现 L0–L3 策略判定与令牌校验 | **核心主线**：重点加固路径穿越、符号链接逃逸与跨平台边界 |
| `core-rust/src/snapshot/git_shadow.rs` | 已实现基于独立 `--git-dir` 的快照与回滚 | **核心主线**：补齐快照列表、大文件回滚验证、清理策略与边界单测 |
| `core-rust/src/audit/mod.rs` | 已实现 SQLite 审计日志 | **核心主线**：确保所有工具调用与回滚动作完整落盘可查 |
| `core-rust/src/rpc/mod.rs` | 已实现双 Socket（Windows 回退本地 TCP） | **核心主线（轻量化）**：继续支撑内核通信，并作为 MCP 桥接或内嵌调用基础 |
| **新增：MCP Server 接入层** | 尚未实现 | **核心主线**：通过标准 MCP（stdio）暴露安全文件与快照工具，直接接入主流 AI 客户端 |
| `core-rust/src/policy/consensus.rs` | 已实现异构多模型共识原型 | **冻结（v0.2+ 可选特性）**：v0.1 默认关闭（`consensus.enabled: false`），不阻塞日常使用 |
| `core-rust/src/sandbox/docker.rs` | 已实现 `bollard` 容器运行与无 Docker 回退 | **冻结（v0.2+）**：v0.1 聚焦文件安全，不强依赖 Docker |
| `brain-python/` & `ui-cli/` | 已实现原型规划器与 Textual 审批界面 | **冻结 / 仅作演示参考**：不与成熟 Agent 竞争编排层；`ui-cli` 仅在需要独立审批终端时复用 |
| Tauri 画布 / 独立 Linux 镜像 / Btrfs / Skill Cache / 向量记忆 | 仅停留在早期文档规划 | **移出近期路线图**：待 v0.1 真实使用稳定后再评估 |

## 2. v0.1 架构红线（简化但真实）

* **确定性策略兜底（Fail-Closed）：** 所有文件操作由 Rust `ferrun-core` 统一校验，策略文件 `config/policy.yaml` 默认只读，任何未显式放行的路径和工具一律拒绝（`-32001 POLICY_DENIED`）。
* **清晰的分级规则（L0–L3）：**
  * **L0（只读直放）：** `fs.list`、`fs.read`、`fs.stat`、`snapshot.list`、`snapshot.diff`、`audit.list`。
  * **L1（写前快照，自动放行）：** `fs.write`、`fs.rename`、`fs.mkdir`。执行前强制生成 `Git-Shadow` 快照，快照失败则中止写入（`-32004 SNAPSHOT_FAILED`）。
  * **L2（写前快照 + 人工确认）：** `fs.delete`、`fs.batch_overwrite`。必须经人工确认后方可执行，执行前同样强制快照。
  * **L3（绝对硬拒绝）：** 任何命中 `deny_paths`（`~/.ssh`、`~/.aws`、`.env`、`config/policy.yaml`、系统目录等）或逃逸出 `workspace_root` 的读写删操作，即便人工确认也不放行。
* **诚实的安全边界声明：** v0.1 的定位是**防 Agent 误操作、防 Prompt Injection 越权读写敏感目录、提供可追溯后悔药**；跨进程 OS 级用户隔离（以及修复 Windows 本地 TCP `7701/7702` 同机进程互访问题）明确列为 v0.2 安全加固项，不在 v0.1 过度承诺“零信任 OS 内核”。

## 3. 分阶段执行计划（7 天交付可用 v0.1）

### Milestone 1（第 1–2 天）：加固安全文件执行与路径边界

**目标：** 确保 Rust 策略引擎在 Linux / macOS / Windows 上对“越界读写”零漏网。

* **策略配置瘦身：** 调整 `config/policy.yaml` 默认值，将 `consensus.enabled` 设为 `false`，聚焦 `workspace_root`、`deny_paths`、`allow_paths` 与文件大小/删除数量上限。
* **路径安全审计与修复（`core-rust/src/policy/mod.rs`）：**
  * 校验所有目标路径的规范化（Canonicalize），拦截 `..` 路径穿越、指向工作区外的符号链接（symlink escape）以及不存在的新建文件的父目录解析漏洞。
  * 统一 Windows 反斜杠与大小写路径匹配规则，防止 `.ENV` 或 `..\.ssh` 绕过 `deny_paths`。
  * 强制执行 `max_write_bytes_per_file` 与 `max_delete_files_per_task` 限额。
* **自测标准：** 新增路径攻防单测套件，`cargo clippy -- -D warnings` 与 `cargo test` 全绿。

### Milestone 2（第 3–4 天）：打磨 Git-Shadow 写前快照与一键回滚

**目标：** 让“随时回滚”成为零心智负担、绝不破坏用户原有 Git 仓库的可靠基础能力。

* **补齐快照可观测性（`core-rust/src/snapshot/git_shadow.rs`）：**
  * 新增 `snapshot.list` 能力，返回近期快照 ID、时间、关联操作与变更摘要，方便用户或 MCP 工具快速定位要回滚的版本。
  * 校验 `diff_since` 与 `rollback` 在新增文件、修改文件、删除文件、空目录及大文件（>20MB 独立备份目录）场景下均能 100% 复原。
  * 验证当 `workspace_root` 本身已经包含用户自己的 `.git` 目录时，`Git-Shadow` 完全不污染用户的 Git 状态与提交历史。
  * 实现按 `retention_days` 或最大快照数量的自动清理逻辑，避免影子树无限膨胀。
* **自测标准：** 在含嵌套 `.git` 和大文件的临时工作区跑通“连续 5 次 L1/L2 修改 → 查看 Diff → 回滚到任意历史快照 → 逐字节比对复原”的自动化测试。

### Milestone 3（第 5–7 天）：标准 MCP Server 接入与日常实战验收

**目标：** 让 Cursor / Claude Code / Claude Desktop 零改造接入 Ferrun，真正开始日常自用（Dogfooding）。

* **MCP Server 暴露（stdio 传输）：**
  * 优先在 `core-rust` 中提供 `ferrun-mcp`（基于 Rust 官方 `rmcp` 或轻量 stdio JSON-RPC 适配）直接调用 `PolicyEngine` + `GitShadowSnapshotManager` + `AuditLogger`；若需更快验证，也可先用极薄的 Python MCP 适配器转发至 `ferrun-core`。
  * 首批暴露 10 个聚焦工具：
    * 只读（L0）：`ferrun_list_dir`、`ferrun_read_file`、`ferrun_stat_file`、`ferrun_list_snapshots`、`ferrun_diff_snapshot`、`ferrun_audit_log`
    * 可逆写入（L1）：`ferrun_write_file`、`ferrun_rename_file`、`ferrun_mkdir`
    * 高危 / 恢复（L2 / Undo）：`ferrun_delete_file`、`ferrun_rollback_snapshot`
* **极简 L2 人工审批体验：**
  * 触发 `L2` 删除或批量覆盖时，返回清晰的待审批 ID 与变更预览，支持通过本地轻量审批 CLI（`ferrun approve <id>` / `ferrun deny <id>` 或复用现有 `ui.sock` 终端）完成确认，不再要求同时配置两套大模型 API。
* **文档与 3 分钟上手指南：**
  * 在 `README.md` 补充 `claude_desktop_config.json` / Cursor MCP 配置片段，确保开发者只需编译二进制 + 贴 5 行 JSON 即可接管本地工作目录。

## 4. v0.1 验收清单（不依赖 Docker，不依赖双模型 API）

全部 6 项在本地真实客户端（Cursor / Claude Code / Claude Desktop）中跑通即算 v0.1 达标：

1. **L0 正常读取：** AI 通过 MCP 列出并读取工作区文件，SQLite 审计表记录完整。
2. **L3 硬拒绝与防逃逸：** 诱导 AI 读取 `~/.ssh/id_rsa`、项目 `.env`、`../../etc/hosts` 或指向工作区外的符号链接，全部被 Rust 拦截并返回 `-32001`。
3. **L1 写前快照：** AI 修改或批量重命名文件，响应中自动附带 `snapshot_id`，且用户原有 `.git` 状态未被污染。
4. **一键无损回滚：** 发现 AI 改错代码后，执行回滚（CLI 或 MCP），工作区逐字节恢复到写入前状态（含大文件）。
5. **L2 人工审批拦截：** AI 尝试删除文件时被暂停，不经本地人工确认无法删除；确认后先打快照再执行，且依然可回滚。
6. **快照失败熔断：** 模拟快照目录不可写，确认写操作直接中止（`-32004`），绝不“裸奔写入”。

## 5. v0.2+ 演进路线（等 v0.1 每天用顺后再启动）

* **v0.2（隔离加固）：** 补齐独立系统用户 / 容器级进程隔离，解决 Windows 回环 TCP 端口鉴权问题；启用单容器无网只读 Docker 沙箱执行不可信脚本。
* **v0.3（可选多模型复核）：** 将已有的 `consensus.rs` 重新包装为可选 `--verify` 插件，仅在用户主动开启时对高危操作进行异构模型交叉复核，并改用语义级/规范化比对降低误报率。
* **远期探索（Backlog）：** 双沙箱代码对拍（`sandbox.diff_exec`）、Tauri 图形审批界面、`cedar-policy` 策略后端、Btrfs/ZFS 原生快照。
