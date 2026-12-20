# NetSafe 规格说明（SPEC）

> 版本：**v0.6.0**（2026-12-20，Rust 实现）。取代 2026-08-18 的 PowerShell 排查规范（v1.0.1）。
> 定位：**单机、离线、只读体检 + 可记账回滚的加固工具**；不替代 EDR / 杀毒 / 防火墙 / 企业多机治理 / 合规认证证据链。
> 代码仓库：`netsafe-rs/`（MIT，私有仓库 `https://github.com/BeAIcoder/netsafe`）。

---

## 1. 目的与范围

**做什么**：在一台 Windows 10/11 上，把分散在注册表、WMI、防火墙、服务、计划任务、事件日志、文件系统、浏览器配置、安装软件与安全策略中的安全风险集中检查、量化评分、生成可读报告，并对选定风险执行**先记账、再修改、回读复验、可逆序回滚**的本地修复。

**不做什么**：实时拦截/杀毒/内存扫描/内核防护/供应链检测；企业多机 Agent、服务端与集中治理；等保/ISO/CIS 等合规认证的唯一证据；自动删除用户文件、结束进程、封禁账号；绕过/屏蔽正版检测；未经确认的共享/打印/登录类变更。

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

### 3.1 Domain（13）

`defender` / `patches` / `firewall` / `ports` / `smb` / `remote` / `accounts` / `persistence` / `processes` / `events` / `audit` / `system_security`（id `system`）/ `software`。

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
- `Meta { run_id, tool_version, started, finished, elapsed_ms, computer, user, elevated, os, os_display_version, os_build, install_date, last_boot, ui_language, lookback_days, canceled }`
- 约束：所有非 Info 的发现必须至少提供 `fix` / `advice` / `manual` 之一；启发式发现必须 `tier=review` 并在 `detail`/`advice` 说明需人工认领。

### 3.5 评分（详见 `算法.md`）

```text
points(f) = severity.penalty()                   若 tier=confirmed   (Critical 25/High 12/Medium 5/Low 1/其余 0)
          = (penalty + 1) / 2                    若 tier=review
domain_score = max(0, 100 - Σ points(domain))
score = round(0.4 × mean(13 domain_scores) + 0.6 × min(13 domain_scores)) ∈ [0, 100]
```

等级：≥90 良好 / 75–89 尚可 / 60–74 需改进 / <60 风险较高。

---

## 4. 检查域与检查项（13 域、78 项；`--fast` 74 项）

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

要点：
- `managed_policy`（新）：域加入 / MDM 注册（排除 Windows 占位 Enrollments）→ 受管为 Info 提示，否则 Ok。
- `password_policy`：按 NIST SP 800-63B / 微软当前基线判定（≥14 位、不强制过期、不强制复杂度、历史 ≥24、锁定 10 次/15 分钟、无可逆存储、无匿名查询）。
- `browser_extensions`：按风险等级合并展示（高权限→1 条 High+Review；广泛敏感权限→1 条 Medium+Review；清单 Info）。
- 启发式发现（无签名/用户可写/伪装文件名/扩展权限）使用 `review`。
- 浏览器扩展/共享敏感文件/伪装文件/在线更新为 slow（`--fast` 跳过）。
- `--deep` 放大共享敏感文件上限（5,000 → 40,000 项）；`--days` 默认 14（事件回看）。

---

## 5. 修复动作（36 个）

- **推荐组（21，默认勾选）**：`defender_enable` `defender_update`† `defender_pua` `smartscreen_restore` `audit_policy` `ps_logging` `log_capacity` `updates_unpause` `updates_install`† `fw_profiles` `fw_logging` `firewall_scope` `rdp_off` `remote_assist_off` `winrm_off` `autorun_off` `screen_lock` `uac_prompt` `risky_services_off` `name_resolution_harden` `wdigest_off`
- **需确认组（15，默认不勾选）**：`hvci_on` `lsa_ppl_on` `firewall_remote_tools` `block_highrisk_ports_public` `block_highrisk_ports_all` `discovery_services_off` `disable_edr_block_rules` `smb_signing` `smb_no_guest` `smb1_remove` `share_protect_files` `password_policy` `uac_admin_approval` `autologon_remove` `spooler_off`
- **† 单向操作（2）**：`defender_update`（Defender 病毒库更新）、`updates_install`（Windows 更新搜索/下载/安装）不写 undo journal，**不可回滚**；其余 **34 个可回滚**。
- `password_policy`：最短 14、`MaximumPasswordAge=-1`、`PasswordComplexity=0`、历史 24、锁定 10 次/15 分钟（需确认组）。
- 高权限端口阻止规则名/组来自 `catalog::ports`，按名称可回滚删除；远控软件规则不自动改动（`firewall_remote_tools` 属确认组）。

### 5.1 修复安全模型

1. `--dry-run` 只计划，不改系统、不写 journal、`changed=0`；
2. 每处修改前把原状态写入 `journal.jsonl` 并 `flush`（注册表原字节/类型、服务启动类型、防火墙规则身份+旧状态、ACL 原 SDDL+protected、审计旧模式、日志容量、防火墙日志、secpol 备份、DISM 功能、账户标志、Note）；
3. 修改后回读复验，不一致记 `Failed`；
4. 幂等：已满足则 `AlreadyOk`；
5. 回滚：`undo` 按逆序重放 journal；全部成功才改名 journal 并写 `undone.txt`；失败保留 journal 可重试；
6. 秘密不落账：`DefaultPassword` 删除只记 `Note`，不保存原值；
7. 取消：GUI 停止按钮在当前步骤完成后生效，剩余步骤记 `Skipped`，`FixRunReport.canceled=true`，已做修改仍可回滚；
8. 只有存在可回滚修改时 `undoable=true` 并显示回滚编号。

### 5.2 恢复/回滚数据位置

`%ProgramData%\NetSafe\undo\<run id>\`：`journal.jsonl`、`manifest.json`、`secpol_before.inf`、`password_policy.inf/.sdb` 等临时文件；全部完成后 journal 改名 `journal.undone-<时间>` 并写 `undone.txt`。

---

## 6. 安全与信任边界

- **run_id**：仅 `[A-Za-z0-9][A-Za-z0-9_-]{0,95}`；报告目录与回滚目录的 join 前校验；`undo --id` 在确认提示前拒绝非法值；GUI `start_undo` 先校验再重定向日志。
- **环境变量**：提权进程（且非单测构建）忽略 `NETSAFE_REPORT_DIR` / `NETSAFE_FIM_DIR`；`data_root` 使用 `FOLDERID_ProgramData` Known Folder，不信任 `%ProgramData%`；`config_dir` 使用 `FOLDERID_RoamingAppData`。
- **受管环境**：`managed_status()` 只读注册表检测域加入与 MDM（排除 Deploy/Cloud/Local Authority 占位）；修复前在 action.log 提示可能被 GPO/MDM 覆盖。
- **文件完整性基线**：`baseline` 才写 `%ProgramData%\NetSafe\fim\baseline.json`（`NETSAFE_FIM_DIR` 仅非提权/测试有效）；FIM 检查只读对比 SHA-256。
- **许可合规**：只读；不修改激活、不屏蔽正版检测。
- **不自动删除/结束**：伪装文件、可疑进程、远控软件等只报告 + 建议。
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
- `--json` 与 `--out` 可组合；`--fast` 跳过 4 个 slow 检查；days 1–90。

### 7.1 报告文件

| 文件 | 内容 |
|---|---|
| `report.json` | 完整结构化数据（含 `tier`、`canceled` 等） |
| `report.html` | 自包含 HTML（内联 CSS/SVG/JS，无外部请求）：评分环、严重度/需确认筛选、域卡片、证据/建议、修复汇总 |
| `action.log` | 面向使用者的过程日志（每项结论、修复动作、受管提示等） |
| `debug.log` | 调试级：API 调用、原始值、耗时、错误 |
| `fix_report.json` | 修复运行结果（`steps[]`、`undoable`、`canceled`、`reboot_required` 等） |
| `report.redacted.*` | `report --redact` 输出（不覆盖原报告） |

---

## 8. 图形界面规范（`ui/app.rs`，egui/eframe glow）

- 顶栏：品牌、页签（体检 / 修复 / 回滚 / 历史）、`v0.6.0`、管理员/未提权、中/English 即时切换。
- 体检页：开始体检、快速/深度/天数、停止扫描；进度条 + 权重 + 当前检查 + 已用/ETA；已取消提示；得分/风险汇总、打开 HTML/目录；严重度筛选、显示通过项、搜索；发现折叠面板（`[需确认]` 标记、建议、修复编号、“在修复页勾选”）。
- 修复页：依据报告、演练/执行、停止修复；步骤进度、已用/ETA、当前步骤；结果（按 `undoable` 显示回滚编号、重启提示、已取消提示）；推荐/需确认分组与勾选；单向操作标注；确认弹窗（含单向操作提醒）。
- 回滚页：刷新、运行列表（条目数、可回滚/已回滚、来源）、确认弹窗、结果提示。
- 历史页：最近 60 份报告（运行号/时间/得分/风险数/停止标记/是否有 HTML）→ 查看（载入体检页）/打开 HTML（缺失则重建）/打开目录。
- 设置：`%APPDATA%\NetSafe\settings.json`（fast/deep/days/lang/show_ok），启动加载、变更保存，days clamp 1..=90，坏文件回退默认。
- 字体：优先加载系统 `msyh.ttc/msyh.ttf/simhei.ttf/simsun.ttc/Deng.ttf`；全部缺失时顶部警告并建议 `netsafe-cli.exe --lang en`。
- 日志面板：底部可调高度，实时显示 action 日志。

---

## 9. 质量保证

- 单元测试：**86 项通过**（`cargo test --no-default-features`），覆盖解析器、评分/tier、run_id 校验、慢检查列表、单向步骤、34 步 dry-run 安全、取消行为、脱敏、设置往返、NIST 常量、MDM 占位过滤、undo 校验、既有 WMI/注册表/防火墙/事件日志测试等。
- 静态检查：`cargo fmt --all -- --check`；`cargo clippy --all-targets -- -D warnings` 与 `--no-default-features` 同；零 warning；无全局 `#![allow(dead_code)]`。
- CI：fmt、两套 clippy、check、test、release 构建、双 EXE artifact；独立 RustSec audit job。
- Release：双 EXE（可选签名）、SPDX JSON SBOM、`SHA256SUMS.txt`。
- 实机验证（2026-12-20，Win11 25H2 26200）：快速 74/74 完成、0 错误、2 秒、72 分；全量 78 项、0 错误、2 秒、71 分；脱敏与 undo 校验、dry-run 演练已实测。

---

## 10. 已知限制与边界

1. **Windows 10 未实机回归**；Windows Server 不按客户端生命周期表判定；ARM64 未构建。
2. 无实时/内存/内核检测，不替代 EDR；不覆盖 WFP 过滤器级 EDR 屏蔽；第三方防火墙不在覆盖内。
3. 受管环境只提示不改写 GPO/MDM；第三方 AV 接管时部分 Defender 检查跳过；结论不完整。
4. 启发式（扩展权限、无签名、可写目录、伪装文件名、RAT 名、命令行组合规则）可能误报，已按 Review 半权与合并呈现，仍需人工认领。
5. 取消在步骤之间生效；`updates_install`、`smb1_remove` 等单步耗时可能数分钟且不可中途打断。
6. 文件扫描有上限（伪装文件每根目录 3,000；共享遍历默认 5,000 / `--deep` 40,000），可能静默截断并给出提示。
7. 静态目录（端口、软件版本、生命周期、RAT 名单、审计推荐表）需随版本更新。
8. 报告与日志含 PII；外发前使用 `--redact` 或手工脱敏；脱敏仅覆盖主机名/用户名/合法 IPv4，IPv6、MAC、自定义路径需人工复核。
9. 不能替代等保/ISO/CIS 审计证据链；无采集完整性签名链。
10. Release 未使用公网受信任 CA 证书时，SmartScreen 仍会提示。
