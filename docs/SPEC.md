# NetSafe 规格说明（SPEC）

> 版本：**v0.7.0**（2026-12-29，Rust 实现）。取代 2026-08-18 的 PowerShell 排查规范（v1.0.1）。
> 定位：**单机、离线、只读体检 + 可记账回滚的加固工具**；不替代 EDR / 杀毒 / 防火墙 / 企业多机治理 / 合规认证证据链。
> 代码仓库：`netsafe-rs/`（MIT，私有仓库 `https://github.com/BeAIcoder/netsafe`）。

---

## 1. 目的与范围

**做什么**：在一台 Windows 10/11 上，把分散在注册表、WMI、防火墙、服务、计划任务、事件日志、文件系统、浏览器配置、安装软件与安全策略中的安全风险集中检查、量化评分、生成可读报告，并对选定风险执行**先记账、再修改、回读复验、可逆序回滚**的本地修复。

**不做什么**：实时拦截/杀毒/内存扫描/内核防护；企业多机 Agent、服务端与集中治理；等保/ISO/CIS 等合规认证的唯一证据；自动删除用户文件、结束进程、封禁账号；绕过/屏蔽正版检测；未经确认的共享/打印/登录类变更；对 ERP 发 HTTP 探测/做漏洞利用或口令爆破/安装补丁（v0.7.0 的 AI Agent 供应链检查仅基于本地文件与内置时点清单，不执行代码、不联网核验）。

---

## 2. 运行环境与交付形态

| 项 | 规格 |
|---|---|
| 系统 | Windows 10 1809+ / Windows 11（x64）。按 API 兼容；**实机验证于 Windows 11 IoT Enterprise LTSC 25H2 build 26200，未在真实 Windows 10 硬件回归** |
| 权限 | 清单声明 `requireAdministrator`；非提权时部分检查标记跳过/不可读，修复/回滚需提权 |
| 交付 | 两个单文件 EXE：`NetSafe.exe`（GUI 子系统，双击进 GUI，参数进 CLI）与 `netsafe-cli.exe`（console 子系统，供 cmd/PowerShell/脚本） |
| 离线 | 除 `missing_updates`（Windows Update Agent 搜索）、`defender_update`（病毒库更新）、`updates_install`（更新安装）外不联网；无遥测 |
| 语言 | 内置中/英文案；默认跟随 Windows UI 语言，`--lang zh\|en` 覆盖；GUI 顶栏即时切换 |
| 签名 | 仓库 Release 可配置 PFX 签名；本机 `dist/` 为自签名（仅信任该自签根证书的机器显示 Valid） |

---

## 3. 数据模型（`src/model.rs`，`report.json` 序列化）

### 3.1 Domain（15）

`defender` / `patches` / `firewall` / `ports` / `smb` / `remote` / `accounts` / `persistence` / `processes` / `events` / `audit` / `system_security`（id `system`）/ `software` / `erp`（业务系统（用友 / 金蝶））/ `ai_agent`（AI 编程 Agent 安全）。

### 3.2 Severity（8，按严重度降序）

`critical`（严重）、`high`（高危）、`medium`（中危）、`low`（低危）、`info`（提示）、`ok`（通过）、`skipped`（跳过）、`error`（出错）。

### 3.3 Tier（2）

- `confirmed`（确定）：直接观测到的风险配置/状态；按全额扣分；
- `review`（需确认）：启发式信号，需要人工认领；按 **半分** 扣分，UI/HTML 显示“需确认”。

旧版 `report.json` 无 `tier` 字段时反序列化为 `confirmed`。

### 3.4 Finding / CheckResult / ScanReport

- `Finding { id, check_id, domain, severity, tier, title, detail, evidence[], advice, fix?, manual[] }`
- `CheckResult { id, domain, title, weight, findings[], elapsed_ms, error? }`
- `ScanReport { meta, results[] }`
- `Meta { run_id, tool_version, started, finished, elapsed_ms, computer, user, elevated, os, os_display_version, os_build, install_date, last_boot, ui_language, lookback_days, canceled, schema_version, score_version, score, score_confirmed, review_count }`
  - v0.7.0 新增字段全部 `#[serde(default)]`（旧报告缺省为 0）：`schema_version=2`、`score_version=1`、`score`（固化总分）、`score_confirmed`（仅 Confirmed 口径）、`review_count`（Review 且 `is_issue()` 的条目数）。
- 约束：所有非 Info 的发现必须至少提供 `fix` / `advice` / `manual` 之一；启发式发现必须 `tier=review` 并在 `detail`/`advice` 说明需人工认领。

### 3.5 评分（详见 `算法.md`）

```text
points(f) = severity.penalty()                   若 tier=confirmed   (Critical 25/High 12/Medium 5/Low 1/其余 0)
          = (penalty + 1) / 2                    若 tier=review
domain_score = max(0, 100 - Σ points(domain))
score = round(0.4 × mean(15 domain_scores) + 0.6 × min(15 domain_scores)) ∈ [0, 100]

confirmed_score = 同一公式，但 tier=review 的发现按 0 分计（仅用于并列展示）
ScoreBreakdown { score, confirmed_score, review_points, review_count }
```

等级：≥90 良好 / 75–89 尚可 / 60–74 需改进 / <60 风险较高。`ScanReport::finalize()` 在报告完成时写入 `schema_version` / `score_version` / `score` / `score_confirmed` / `review_count`；`stored_score()` 仅在 `score_version` 与当前版本一致时使用固化 `score`，否则按当前公式重算（旧报告兼容）。

---

## 4. 检查域与检查项（15 域、91 项；`--fast` 84 项）

| 域 | 项数 | 检查 id（`*` = slow，`--fast` 跳过） |
|---|---|---|
| 杀毒与防护 | 8 | `defender_status` `defender_policy` `defender_services` `defender_history` `smartscreen` `other_av` `defender_firewall_blocks` `defender_protection` |
| 系统补丁与更新 | 5 | `os_support` `update_policy` `recent_update` `pending_reboot` `missing_updates*` |
| 防火墙 | 3 | `fw_profiles` `fw_public_inbound` `fw_logging` |
| 端口与协议防护 | 5 | `ports_public_exposure` `ports_malware_activity` `ports_discovery_protocols` `ports_listeners` `ports_blocked_log` |
| SMB 与局域网共享 | 5 | `smb1` `smb_signing` `smb_server_params` `smb_lsa_ntlm` `shares*` |
| 远程访问 | 5 | `rdp` `remote_assistance` `winrm` `ssh_vnc` `remote_tools` |
| 账户与安全策略 | 8 | `guest_account` `local_accounts` `admin_members` `password_policy` `uac` `autorun` `screen_lock` `autologon` |
| 自启动与驻留排查 | 10 | `run_keys` `startup_folders` `winlogon` `ifeo` `services` `scheduled_tasks` `wmi_subscription` `hijack_misc` `fim_changes` `masquerade_files*` |
| 进程与网络连接 | 5 | `proc_signature` `proc_cmdline` `ports_listen` `outbound_conns` `net_config` |
| 安全事件 | 4 | `failed_logons` `remote_logons` `account_changes` `sysmon_status` |
| 审计与日志 | 4 | `audit_policy` `log_capacity` `ps_logging` `log_coverage` |
| 系统安全特性 | 10 | `secure_boot` `bitlocker` `tpm` `vbs_hvci` `credential_caching` `test_mode` `activation` `legacy_features` `app_control` `managed_policy` |
| 应用软件与浏览器 | 6 | `installed_software` `browsers` `browser_extensions*` `path_writable` `dotnet_framework` `license_compliance` |
| 业务系统（用友 / 金蝶） | 6 | `erp_inventory` `erp_public_exposure` `erp_service_account` `erp_web_component` `erp_plaintext_secret` `erp_patch_staleness` |
| AI 编程 Agent 安全 | 7 | `agent_inventory` `agent_autostart_hooks*` `agent_ioc_files` `agent_skill_audit*` `agent_credential_files` `agent_npm_supplychain*` `agent_runtime_risk` |

要点：
- `managed_policy`（新）：域加入 / MDM 注册（排除 Windows 占位 Enrollments）→ 受管为 Info 提示，否则 Ok。
- `password_policy`：按 NIST SP 800-63B / 微软当前基线判定（≥14 位、不强制过期、不强制复杂度、历史 ≥24、锁定 10 次/15 分钟、无可逆存储、无匿名查询）。
- `browser_extensions`：按风险等级合并展示（高权限→1 条 High+Review；广泛敏感权限→1 条 Medium+Review；清单 Info）。
- 启发式发现（无签名/用户可写/伪装文件名/扩展权限，以及 v0.7.0 的 ERP/Agent 启发式）使用 `review`；`scheduled_tasks` 的隐藏窗口/绕过执行策略启发式在 v0.7.0 由 Confirmed 改为 Review。
- 浏览器扩展/共享敏感文件/伪装文件/在线更新与 3 个 Agent 深度扫描为 slow（`--fast` 跳过共 7 项：`missing_updates`、`shares`、`masquerade_files`、`browser_extensions`、`agent_autostart_hooks`、`agent_skill_audit`、`agent_npm_supplychain`；84 = 91 − 7）。
- `erp`：6 项全部 fast；无 ERP 时全部 Ok；证据包含 `情报快照 2026-12-29`；不发送 HTTP 探测、不安装补丁。`erp_public_exposure` 仅在 Public 配置文件开启且端点可达时评估：默认入站允许，或默认阻止但存在全局端口级 Allow 规则（程序/服务级与 UWP Any/Any 规则忽略，全局 Block 规则抑制）→ High Confirmed；并关联修复 `erp_block_public_web`。
- `ai_agent`：3 项 slow；有界扫描默认深度 4、≤8000 文件（npm 锁文件枚举深度 5），跳过 `node_modules/.git/target/dist/.venv/AppData` 等；默认根为当前目录、`%USERPROFILE%`、文档/桌面/下载（User Shell Folders）+ `settings.json` 的 `scan_roots`（最多 20 条）；IoC/恶意包清单 `SNAPSHOT_DATE = 2026-12-29`（Wiz Shai-Hulud-2 795 行 → 1,089 个 name@version 对 + ChainDrop 载体包；OpenClaw 最低安全版本 `2026.2.23`）。IoC 哈希/大小/内容特征命中（含 `.claude/.vscode` 下的 `setup.mjs`）、lockfile 恶意包版本与 `node_modules` IoC 为 Confirmed；仅同名但哈希/大小不匹配的 IoC、`%TEMP%` 临时产物、启停钩子、MCP、指令注入、技能审计、凭据权限、危险参数/OpenClaw 版本与非回环绑定为 Review。
- `--deep` 放大共享敏感文件上限（5,000 → 40,000 项）；`--days` 默认 14（事件回看）。

---

## 5. 修复动作（39 个）

- **推荐组（21，默认勾选）**：`defender_enable` `defender_update`† `defender_pua` `smartscreen_restore` `audit_policy` `ps_logging` `log_capacity` `updates_unpause` `updates_install`† `fw_profiles` `fw_logging` `firewall_scope` `rdp_off` `remote_assist_off` `winrm_off` `autorun_off` `screen_lock` `uac_prompt` `risky_services_off` `name_resolution_harden` `wdigest_off`
- **需确认组（18，默认不勾选）**：`hvci_on` `lsa_ppl_on` `firewall_remote_tools` `block_highrisk_ports_public` `block_highrisk_ports_all` `discovery_services_off` `disable_edr_block_rules` `smb_signing` `smb_no_guest` `smb1_remove` `share_protect_files` `password_policy` `uac_admin_approval` `autologon_remove` `spooler_off` `erp_block_public_web` `agent_quarantine_iocs` `agent_strip_autostart_hooks`
- **† 单向操作（2）**：`defender_update`（Defender 病毒库更新）、`updates_install`（Windows 更新搜索/下载/安装）不写 undo journal，**不可回滚**；其余 **37 个可回滚**。
- `password_policy`：最短 14、`MaximumPasswordAge=-1`、`PasswordComplexity=0`、历史 24、锁定 10 次/15 分钟（需确认组）。
- `erp_block_public_web`（需确认组、可回滚）：对 `erp_public_exposure` 判定的公用网络放行 ERP 端口创建 Public 配置文件入站阻止规则 `NetSafe Block ERP Web Ports Public`（TCP，端口为命中的 ERP Web 端口），仅影响 Public，不影响专用/域网络局域网访问；写 `UndoOp::FwRuleRemove`；无暴露端口 → 无需处理。
- `agent_quarantine_iocs`（需确认组、可回滚）：仅对 Confirmed IoC 文件，移动到 `<undo_dir>\quarantine\<bucket>\<name>`（不删除），记录 `UndoOp::FileMove { from, to, sha256 }`；undo 移回并校验 SHA-256；`dry-run` 只计划。
- `agent_strip_autostart_hooks`（需确认组、可回滚）：对仓库级 `.claude/settings*.json` 的 hooks 或 `.vscode/tasks.json` 的 `folderOpen` 任务，先备份原文件到 `<undo_dir>\backups\`，再写入清洗后的 JSON（保留其他键/任务），记录 `UndoOp::FileRestore { path, backup }`；undo 恢复原文件。
- 高权限端口阻止规则名/组来自 `catalog::ports`，按名称可回滚删除；远控软件规则不自动改动（`firewall_remote_tools` 属确认组）。

### 5.1 修复安全模型

1. `--dry-run` 只计划，不改系统、不写 journal、`changed=0`；
2. 每处修改前把原状态写入 `journal.jsonl` 并 `flush`（注册表原字节/类型、服务启动类型、防火墙规则身份+旧状态、ACL 原 SDDL+protected、审计旧模式、日志容量、防火墙日志、secpol 备份、DISM 功能、账户标志、Note）；
3. 修改后回读复验，不一致记 `Failed`；
4. 幂等：已满足则 `AlreadyOk`；
5. 回滚：`undo` 按逆序重放 journal；全部成功才改名 journal 并写 `undone.txt`；失败保留 journal 可重试；
6. 秘密不落账：`DefaultPassword` 删除只记 `Note`，不保存原值；
7. 取消：GUI 停止按钮在当前步骤完成后生效，剩余步骤记 `Skipped`，`FixRunReport.canceled=true`，已做修改仍可回滚；
8. 只有存在可回滚修改时 `undoable=true` 并显示回滚编号；
9. v0.7.0 文件动作：`quarantine_file` 先将 `UndoOp::FileMove` 写入 journal 再将文件移动到隔离目录（跨卷回退为复制 + SHA-256 校验 + 删除源）；`replace_file_with_backup` 先备份原字节并写 `UndoOp::FileRestore`，再写入新内容并回读；二者在 dry-run 下只计划，不改文件、不写 journal；
10. v0.7.0 封存：修复结束时 `seal_journal` 计算 `journal.jsonl` 的 SHA-256 并写入 `journal.sha256`；`run_undo` 在读取 journal 前校验目录可信与封存。

### 5.2 恢复/回滚数据位置

`%ProgramData%\NetSafe\undo\<run id>\`（保护 DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`，仅 SYSTEM + Administrators）：`journal.jsonl`、`journal.sha256`、`manifest.json`、`secpol_before.inf`、`password_policy.inf/.sdb` 等临时文件；AI Agent 隔离文件位于 `quarantine\<bucket>\<name>`，钩子备份位于 `backups\<hash>.bak`。全部完成后 journal 改名 `journal.undone-<时间>` 并写 `undone.txt`。`run_undo` 要求目录属主为 SYSTEM/Administrators 且无普通用户写权限，否则拒绝（v0.6.0 及更早继承 ProgramData 可写 ACL 的旧 run 会被拒绝，需管理员先收紧属主/ACL）。

---

## 6. 安全与信任边界

- **run_id**：仅 `[A-Za-z0-9][A-Za-z0-9_-]{0,95}`；报告目录与回滚目录的 join 前校验；`undo --id` 在确认提示前拒绝非法值；GUI `start_undo` 先校验再重定向日志。
- **环境变量**：提权进程（且非单测构建）忽略 `NETSAFE_REPORT_DIR` / `NETSAFE_FIM_DIR`；`data_root` 使用 `FOLDERID_ProgramData` Known Folder，不信任 `%ProgramData%`；`config_dir` 使用 `FOLDERID_RoamingAppData`。
- **私有目录与信任边界（v0.7.0）**：`security::ensure_private_dir` 为 undo 运行目录、FIM 目录应用保护 DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`，创建时校验属主 ∈ {SYSTEM, Administrators}（异常属主非提权或接管失败即拒绝使用）；`run_undo` 与 `fim::load_baseline` 读取前用 `dir_is_trusted` 校验属主与无普通用户写权限，不满足拒绝。修复结束写 `journal.sha256`，回滚前校验：缺失视为旧 run 仅警告，空封存/不匹配拒绝。
- **隔离与备份**：AI Agent 隔离文件只移动到 undo 运行目录 `quarantine`，不删除；钩子文件改写前备份到 `backups`；两者均可通过 `undo` 还原。
- **受管环境**：`managed_status()` 只读注册表检测域加入与 MDM（排除 Deploy/Cloud/Local Authority 占位）；修复前在 action.log 提示可能被 GPO/MDM 覆盖。
- **文件完整性基线**：`baseline` 才写 `%ProgramData%\NetSafe\fim\baseline.json`（`NETSAFE_FIM_DIR` 仅非提权/测试有效）；FIM 检查只读对比 SHA-256；加载前校验目录可信。
- **许可合规**：只读；不修改激活、不屏蔽正版检测。
- **不自动删除/结束**：伪装文件、可疑进程、远控软件等只报告 + 建议；AI Agent IoC 只隔离（可回滚），不自动修改 lockfile 或删除 `node_modules`。
- **报告 PII**：主机名/用户名/路径/IP 明文；提供 `--redact` 脱敏导出。

---

## 7. 命令行规范

```text
NetSafe.exe / netsafe-cli.exe scan  [--fast] [--deep] [--days N] [--json] [--out DIR] [--quiet] [--verbose] [--fail-on-risk] [--redact]
NetSafe.exe / netsafe-cli.exe fix   [--dry-run] [--group recommended|confirm|all] [--only id1,id2] [--report report.json] [--yes]
NetSafe.exe / netsafe-cli.exe undo  [--list] [--last | --id RUN_ID] [--yes]
NetSafe.exe / netsafe-cli.exe report --json report.json [--out DIR] [--redact]
NetSafe.exe / netsafe-cli.exe baseline
NetSafe.exe / netsafe-cli.exe gui
NetSafe.exe / netsafe-cli.exe --lang zh|en ... | --version
```

- 无参数或 `gui`（含 GUI 的构建）启动图形界面。
- `scan` 默认报告写入 `Documents\NetSafe\reports\<run-id>\`（`--out DIR` 在其下建运行子目录）。
- 退出码：0 成功；1 `--fail-on-risk` 发现风险、fix/undo 有失败项；2 参数/运行错误。
- `report --redact` 写 `report.redacted.json` + `report.redacted.html`（默认与输入同目录）；`scan --redact` 直接写脱敏后的 `report.json/html`。
- `--json` 与 `--out` 可组合；`--fast` 跳过 7 个 slow 检查；days 1–90。
- v0.7.0 未提供 `--intel` 与 `--roots` 参数；AI Agent 额外扫描根仅通过 `%APPDATA%\NetSafe\settings.json` 的 `scan_roots` 配置（trim、去重、最多 20 条，展开环境变量；GUI 暂无设置界面）。

### 7.1 报告文件

| 文件 | 内容 |
|---|---|
| `report.json` | 完整结构化数据（含 `tier`、`canceled`、`schema_version=2`、`score_version=1`、`score`、`score_confirmed`、`review_count` 等） |
| `report.html` | 自包含 HTML（内联 CSS/SVG/JS，无外部请求）：评分环、确认项口径、严重度/需确认筛选、15 域卡片、证据/建议、修复汇总 |
| `action.log` | 面向使用者的过程日志（每项结论、修复动作、受管提示等） |
| `debug.log` | 调试级：API 调用、原始值、耗时、错误 |
| `fix_report.json` | 修复运行结果（`steps[]`、`undoable`、`canceled`、`reboot_required` 等） |
| `report.redacted.*` | `report --redact` 输出（不覆盖原报告） |

---

## 8. 图形界面规范（`ui/app.rs`，egui/eframe glow）

- 顶栏：品牌、页签（体检 / 修复 / 回滚 / 历史）、`v0.7.0`、管理员/未提权、中/English 即时切换。
- 体检页：开始体检、快速/深度/天数、停止扫描；进度条 + 权重 + 当前检查 + 已用/ETA；已取消提示；得分/风险汇总（同时显示“确认项口径：XX 分 · 需确认 N 项（主评分按半分计）”）、打开 HTML/目录；严重度筛选、显示通过项、搜索；发现折叠面板（`[需确认]` 标记、建议、修复编号、“在修复页勾选”）。
- 修复页：依据报告、演练/执行、停止修复；步骤进度、已用/ETA、当前步骤；结果（按 `undoable` 显示回滚编号、重启提示、已取消提示）；推荐/需确认分组与勾选；单向操作标注；确认弹窗（含单向操作提醒）。
- 回滚页：刷新、运行列表（条目数、可回滚/已回滚、来源）、确认弹窗、结果提示。
- 历史页：最近 60 份报告（运行号/时间/得分/风险数/停止标记/是否有 HTML）→ 查看（载入体检页）/打开 HTML（缺失则重建）/打开目录。
- 设置：`%APPDATA%\NetSafe\settings.json`（fast/deep/days/lang/show_ok/scan_roots），启动加载、变更保存，days clamp 1..=90，坏文件回退默认；`scan_roots` 为 AI Agent 额外扫描根（trim、去重、最多 20 条）仅在该 JSON 中手工配置，GUI 暂无设置界面。
- 字体：优先加载系统 `msyh.ttc/msyh.ttf/simhei.ttf/simsun.ttc/Deng.ttf`；全部缺失时顶部警告并建议 `netsafe-cli.exe --lang en`。
- 日志面板：底部可调高度，实时显示 action 日志。

---

## 9. 质量保证

- 单元测试：**142 项通过**（`cargo test --no-default-features`），覆盖解析器、评分/tier/双轨分与版本固化、run_id 校验、慢检查列表（7 项）、单向步骤、37 步 dry-run 安全、取消行为、脱敏、设置往返（含 `scan_roots` 规范化）、NIST 常量、MDM 占位过滤、undo 校验、私有目录 DACL/归属与 journal 封存、ERP 6 检查逻辑与防火墙暴露判定、Agent 7 检查/锁文件解析/隔离与钩子恢复等。
- 静态检查：`cargo fmt --all -- --check`；`cargo clippy --all-targets -- -D warnings` 与 `--no-default-features` 同；零 warning；无全局 `#![allow(dead_code)]`。
- CI：fmt、两套 clippy、check、test、release 构建、双 EXE artifact；独立 RustSec audit job。
- Release：双 EXE（可选签名）、SPDX JSON SBOM、`SHA256SUMS.txt`。
- 实机验证（2026-12-29，Win11 25H2 26200，debug build `netsafe-cli 0.7.0`）：快速 84/84 检查、0 错误；全量 91/91 检查、0 错误、约 2.4 秒；全量得分 66 / 确认项口径 87 / Review 26 项（仅该机结果）；ERP 域全 Ok（未安装 ERP）、AI Agent 域 5 个 Agent 清点为 Info、1 条 MCP Medium Review、2 条凭据文件 Medium Review、技能/npm/IoC/运行时检查 Ok；单测 142 passed（`cargo test --no-default-features`），fmt 与两套 clippy 均通过。

---

## 10. 已知限制与边界

1. **Windows 10 未实机回归**；Windows Server 不按客户端生命周期表判定；ARM64 未构建。
2. 无实时/内存/内核检测，不替代 EDR，也不是 Web 漏洞扫描器；不覆盖 WFP 过滤器级 EDR 屏蔽；第三方防火墙不在覆盖内；对 ERP 不发 HTTP 探测、不做利用/爆破/补丁安装。
3. 受管环境只提示不改写 GPO/MDM；第三方 AV 接管时部分 Defender 检查跳过；结论不完整。
4. 启发式（扩展权限、无签名、可写目录、伪装文件名、RAT 名、命令行组合规则，以及 v0.7.0 的 ERP/Agent 多数检查）可能误报，已按 Review 半权与合并呈现，仍需人工认领。
5. 取消在步骤之间生效；`updates_install`、`smb1_remove` 等单步耗时可能数分钟且不可中途打断。
6. 文件扫描有上限（伪装文件每根目录 3,000；共享遍历默认 5,000 / `--deep` 40,000；ERP 组件扫描深度 4 / 2,000 文件、配置文件最多 200 个 / 单文件 2 MB；AI Agent 默认深度 4 / ≤8,000 文件、npm 锁文件枚举深度 5、锁文件 ≤200 / `package.json` ≤500 / `node_modules` 目录 ≤200 / 技能目录 ≤200），可能截断并在证据中提示。
7. 静态目录（端口、软件版本、生命周期、RAT 名单、审计推荐表、ERP 产品特征）需随版本更新；v0.7.0 的 AI Agent IoC/恶意包清单与 ERP 目录 `SNAPSHOT_DATE = 2026-12-29`（Wiz Shai-Hulud-2 795 行 → 1,089 个 name@version 对 + ChainDrop 载体包；OpenClaw 最低安全版本 2026.2.23，6 个 CVE），会随时间过期且无在线更新；`--intel` 未实现。
8. 报告与日志含 PII；外发前使用 `--redact` 或手工脱敏；脱敏仅覆盖主机名/用户名/合法 IPv4，IPv6、MAC、自定义路径需人工复核。
9. 不能替代等保/ISO/CIS 审计证据链；无采集完整性签名链。
10. Release 未使用公网受信任 CA 证书时，SmartScreen 仍会提示。
11. AI Agent 检查不读取/输出凭据文件内容（`.npmrc` 仅判断是否含 `_authToken`），不执行技能/安装脚本，不连接 MCP，不联网核验，不自动修改 lockfile 或删除 `node_modules`。
12. v0.7.0 的 `run_undo` 拒绝属主/ACL 不可信的回滚目录：v0.6.0 及更早创建的 undo 目录继承 ProgramData 的 `Users` 可写 ACL，会被拒绝；需管理员先收紧属主/ACL 为仅 SYSTEM + Administrators。
13. v0.7.0 未提供 `--intel` / `--roots` CLI 参数；`scan_roots` 仅通过 `%APPDATA%\NetSafe\settings.json` 配置（最多 20 条），GUI 无对应设置界面。
