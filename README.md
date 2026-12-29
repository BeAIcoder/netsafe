# NetSafe

**Windows 10 / 11 网络安全体检与加固工具** — 用 Rust 编写的单文件 EXE：离线运行、图形界面 + 命令行、输出 HTML 图形化报告，除 2 个单向操作外所有修复可回滚。

> NetSafe 做的是只读检查和“先记账、再修改、改完复验”的可回滚加固，不能替代 EDR / 杀毒软件，也不是 Web 漏洞扫描器；体检结果中的“无签名”“权限较大”“需确认”等提示需要人来认领。

---

## 功能概览

### 体检：15 个域、91 项检查（`--fast` 为 84 项）

| 域 | 检查内容 |
|---|---|
| 杀毒与防护 | Windows Defender 实时防护 / 行为监控 / IOAV、防篡改、病毒库时效、禁用 Defender 的策略与排除项、服务与驱动启动类型、威胁历史、SmartScreen 与下载来源标记、第三方杀软注册、**Defender 接口不可用（被移除/禁用）告警**、**阻止安全软件（Defender/EDR）进程的防火墙规则（疑似 EDR 屏蔽）**、**Defender ASR 攻击面缩减规则 / 云保护 / 样本提交 / 网络保护 / 受控文件夹访问配置** |
| 系统补丁与更新 | 系统版本支持周期（Windows 10/11 生命周期表）、更新暂停/禁用策略、最近一次成功安装更新、待重启、联机搜索缺失更新（Windows Update Agent） |
| 防火墙 | 三个配置文件状态与默认入站、默认出站动作（只读展示）、对公用网络生效的入站放行规则（远控软件 / 共享发现 / 投屏 / 开发工具 / 用户可写目录程序 / 全端口规则）、拦截日志 |
| 端口与协议防护 | 依据内置高危端口目录（CISA KEV / #StopRansomware Guide / Microsoft KB832017 / MS17-010 / NVD 整理）：公用网络被防火墙放行的高危端口（445 SMB、139/137/138 NetBIOS、135 RPC、3389 RDP、23 Telnet、5985 WinRM、数据库/VNC 等，区分端口级放行与程序级规则）、木马/后门默认端口（4444、31337、12345、27374 等）的监听与外联、发现协议服务（SSDP/UPnP/WS-Discovery/mDNS）、高危端口监听清单、**防火墙拦截日志分析（`pfirewall.log` 中公网来源的端口扫描/暴力破解尝试聚合）** |
| SMB 与局域网共享 | SMBv1、SMB 签名与来宾登录、空会话限制、匿名访问与 NTLM 设置；每个共享的共享权限 + NTFS ACL + 共享内敏感文件（`.env`、私钥、证书、`id_rsa`…） |
| 远程访问 | RDP（开关 / NLA / 安全层）、远程协助、WinRM、SSH/VNC 服务、第三方远控软件（ToDesk、向日葵/AweSun、TeamViewer、AnyDesk、RustDesk、WorkBuddy Remote 等） |
| 账户与安全策略 | Guest / 系统默认账户、启用的本地账户与 UF_PASSWD_NOTREQD、管理员组成员、密码与锁定策略、UAC、AutoRun、自动锁屏、自动登录明文密码 |
| 自启动与驻留排查 | Run/RunOnce、启动文件夹快捷方式、Winlogon、IFEO 调试器劫持、服务（路径/签名/高风险服务/未加引号路径）、计划任务（可疑命令行 / 用户可写目录 / 隐藏任务）、WMI 永久事件订阅、AppInit/AppCert/BootExecute/Winsock LSP/PortProxy/Netsh 助手/打印监视器/Active Setup/组策略脚本（命令行可疑特征已扩展：凭据转储、Defender 篡改、日志/卷影清除、持久化等组合规则）、**文件完整性基线对比（hosts/启动文件夹/计划任务，`NetSafe.exe baseline` 建立，SHA-256）**、**伪装文件检查（启动文件夹/桌面/下载目录的双扩展名文件与仿冒系统进程名，如 `发票.pdf.exe`、`exp1orer.exe`，思路来自火绒社区规则 Ransom.DoubleExt / FakeSysProc）** |
| 进程与网络连接 | 运行中进程签名与来源、可疑命令行（含 LSASS 转储 / Mimikatz / Set-MpPreference 篡改 / 防火墙关闭 / cmstp INF 执行等组合规则，以及 Nanocore / Remcos / AgentTesla 等远控窃密家族进程名检测）、监听端口及属主、对外连接、hosts / DNS / 代理 / LLMNR / NetBIOS |
| 安全事件 | 登录失败与外部 IP 爆破、远程登录成功（公网 IP）、账户/组/审计策略变更、新服务安装、日志清空（回看天数可调，默认 14 天）、**Sysmon 遥测部署状态** |
| 审计与日志 | 60 个高级审计子类别对照推荐表、安全/系统/PowerShell 日志容量、脚本块日志与 4688 命令行、安全日志回溯范围 |
| 系统安全特性 | Secure Boot、BitLocker、TPM、VBS / 内存完整性 (HVCI) / Credential Guard、LSA 保护、**WDigest 明文凭据缓存**、测试签名模式、激活状态、遗留组件（PowerShell 2.0 / Telnet）、**应用控制基线（AppLocker / SRP / WDAC 策略文件统计）**、**域 / MDM 受管状态（`managed_policy`）** |
| 应用软件与浏览器 | 已装软件对照陈旧/停服目录（7-Zip、WinRAR、VMware、VirtualBox、.NET、Python、Node.js、Git、OpenSSH、PuTTY、EasyConnect 等）、浏览器版本、Chromium/Firefox 扩展权限（debugger / nativeMessaging / 全站 + 敏感权限；银行 UKey 扩展单独识别；**v0.6.0 按风险类别合并为 High/Medium + 需确认条目，证据列明每个扩展**）、系统 PATH 可写目录、.NET Framework 版本、软件许可合规（Office 激活状态 / Adobe / Autodesk 安装与许可组件清单，只读审计） |
| 业务系统（用友 / 金蝶） | 用友（NC / NC Cloud / YonBIP、U8+、U8 Cloud、U9 / U9 Cloud、畅捷通 T+、政务 GRP-U8 / A++、分析云）与金蝶（云星空 / K3Cloud、EAS Cloud / s-HR Cloud、KIS 云·专业版、AI 苍穹 / 星瀚 / 套件）的本机清点（卸载注册表 / 服务 / IIS 站点物理路径 / 常见目录特征）；ERP Web 端口的公用网络暴露（仅 Public 配置文件的全局端口级放行规则计入，程序/服务级与 UWP 规则忽略，全局阻止规则抑制）；服务运行账户（LocalSystem → 中危需确认）；Web 高危组件（`bsh.servlet.BshServlet` / `bsh-*.jar` → 高危需确认，其他已知高危 Servlet 名称仅作提示清单）；配置文件明文口令（证据脱敏为前 2 字符 + `***`，中危需确认）；补丁 / 文件更新时间 >180 天（启发式，中危需确认）；**无 ERP 时全部通过；不发送 HTTP 探测、不安装补丁** |
| AI 编程 Agent 安全 | Claude Code / Codex CLI / Cursor / VS Code（含 Cline / Roo / Copilot）/ Windsurf / OpenClaw / Qoder / Trae / Gemini CLI / Aider 清点；自动执行钩子（`.claude/settings*.json` hooks 与 `bypassPermissions`、`.vscode/tasks.json` `folderOpen`、`.mcp.json` 未固定版本启动器 / 远程 URL / 本地脚本）与指令文件注入特征（Review）；ChainDrop 木马 IoC 文件 / SHA-256 / 大小 / 内容特征（Confirmed，情报快照 2026-12-29）与 `%TEMP%` 临时产物 `bun-dl-*` / `tmp.dpkg-*.lock`（中危需确认）；技能目录静态审计（`SKILL.md` + 同目录脚本，≥2 类危险模式 → 高危需确认，1 类 → 中危）；凭据文件存在性与 ACL（不读内容，非属主可读/写 → 中危需确认）；npm 供应链（`package-lock.json` v1/v2/v3、`pnpm-lock.yaml`、`yarn.lock`、`bun.lock` 对照 Wiz Shai-Hulud-2 清单 + ChainDrop 载体包 → 严重；`package.json` 可疑安装脚本 → 高危需确认；`node_modules` 内 IoC 文件 → 严重）；危险运行参数、OpenClaw < 2026.2.23（6 个 CVE）与 `gateway.bind` 非回环（高危需确认）；有界扫描（深度 4、≤8000 文件） |

> **评分与“需确认”**：v0.6.0 起逐条发现扣分（严重 25 / 高危 12 / 中危 5 / 低危 1），标为「需确认」的启发式发现（扩展权限、无签名、用户可写目录、伪装文件名等）按半分计；域分最低 0，总分 = 40% × 15 域均值 + 60% × 最弱域（0–100 全范围可达）。v0.7.0 起报告同时显示“确认项口径”（仅 Confirmed 项计分、Review 按 0 分），并在 `meta` 固化 `schema_version=2`、`score_version=1`、`score`、`score_confirmed`、`review_count`；旧报告（无版本字段）仍可加载，用当前公式重算。详见 [算法说明](docs/算法.md)。

### 修复：39 个修复动作（37 个可回滚 + 2 个单向）

- **推荐（默认勾选，21 项）**：恢复 Defender 实时防护、**更新 Defender 病毒库（单向，不可回滚）**、PUA 拦截、恢复 SmartScreen、按推荐表设置审计策略、PowerShell 脚本块日志与 4688 命令行、扩大事件日志容量、解除更新暂停、**下载并安装缺失更新（单向，不可回滚）**、启用防火墙并设为默认阻止入站、开启防火墙拦截日志、把共享/发现/投屏/开发工具规则移出“公用”网络、关闭 RDP / 远程协助 / WinRM、禁用 AutoRun、自动锁屏、恢复 UAC 安全桌面提示、停用高风险服务（远程注册表 / 路由与远程访问 / LPD / Telnet / FTP）、禁用 LLMNR 与 NetBIOS、**禁用 WDigest 明文凭据缓存（`wdigest_off`）**。
- **需确认（默认不勾选，18 项）**：开启内存完整性 (HVCI，需重启)、**开启 LSA 保护（`lsa_ppl_on`，需重启）**、禁用远控软件入站规则、**在“公用”网络阻止高危端口入站（`block_highrisk_ports_public`，含 445/139/135/3389 等，可能影响公用网络下的局域网共享）**、**在全部网络阻止高危端口入站（`block_highrisk_ports_all`，影响共享/打印/远程管理）**、**停止并禁用发现协议服务并关闭 mDNS（`discovery_services_off`）**、**禁用阻止安全软件进程的防火墙规则（`disable_edr_block_rules`，疑似 EDR 屏蔽；企业受管策略勿用）**、强制 SMB 签名、禁用来宾/匿名访问并收紧 NTLM、移除 SMBv1（需重启）、把共享目录内的敏感文件收紧为仅 SYSTEM + 管理员可读、**应用推荐密码与锁定策略（最短 14 位、不强制过期、不强制复杂度、历史 24、锁定 10 次/15 分钟，NIST SP 800-63B）**、对内置 Administrator 启用 UAC 提示、关闭自动登录并删除注册表明文密码、**在公用网络阻止业务系统（用友 / 金蝶）Web 端口入站（`erp_block_public_web`，仅 Public 配置文件，规则名 `NetSafe Block ERP Web Ports Public`，不影响专用/域网络的局域网访问）**、禁用打印后台处理程序、**隔离已确认的 AI Agent 木马 IoC 文件（`agent_quarantine_iocs`，移入回滚目录的 `quarantine`，不删除、可撤销）**、**禁用仓库中可疑的 Agent 自动执行钩子（`agent_strip_autostart_hooks`，先备份 `.claude/settings*.json` hooks / `.vscode/tasks.json` folderOpen 任务，再移除，可回滚）**。

> **单向操作**：`defender_update` 与 `updates_install` 不写回滚记录、无法 `undo`；只有存在可回滚修改时报告/界面才显示回滚编号。其余 37 个动作均“先记账、再修改、改完复验、可逆序回滚”（文件隔离/钩子恢复通过 `UndoOp::FileMove` / `UndoOp::FileRestore` 还原）。

### 进度、日志与报告

- 图形界面与命令行都实时显示**进度条、已完成/总检查数、当前正在处理的检查项、已用时间与预计剩余时间**和滚动处理日志；图形界面可**停止扫描 / 停止修复**（当前项完成后停止）。
- 每次体检生成 `文档\NetSafe\reports\<运行号>\`：

  | 文件 | 内容 |
  |---|---|
  | `report.html` | 自包含图形化报告（内联 CSS/SVG/JS，无外部请求）：评分环、确认项口径、严重度与“需确认”筛选、15 域卡片、可筛选/搜索/展开的证据与建议、可修复项汇总 |
  | `report.json` | 完整结构化数据（含 `tier`、`canceled`、`schema_version=2`、`score_version=1`、`score`、`score_confirmed`、`review_count`） |
  | `action.log` | 面向使用者的处理过程：每项结论、每个修复动作与结果 |
  | `debug.log` | 详细调试：API 调用、原始值、耗时、错误堆栈 |

- 修复运行生成 `fix_report.json` 与同目录日志；回滚记录位于 `%ProgramData%\NetSafe\undo\<修复运行号>\`（`journal.jsonl`、`journal.sha256` 封存、`manifest.json`；目录使用仅 SYSTEM + Administrators 可访问的保护 DACL）。AI Agent IoC 隔离文件位于同一运行目录的 `quarantine\` 下。
- **脱敏导出**：`scan --redact` 直接写脱敏报告；`report --json <report.json> --redact [--out DIR]` 生成 `report.redacted.json/html`（不覆盖原报告）。主机名→`<HOST>`、用户名/用户路径→`<USER>`、合法 IPv4→`<IP>`。

---

## 使用

双击 `NetSafe.exe` 以管理员身份启动（清单声明了 `requireAdministrator`），界面分四页：

- **体检**：选择快速模式 / 深度扫描 / 事件回看天数 → 开始体检（可“停止扫描”）→ 查看得分、发现列表（按严重度筛选、搜索、展开证据与建议；发现项可一键“在修复页勾选”）→ 打开 HTML 报告。
- **修复**：勾选要执行的项 → “演练”查看每处将修改什么（不动系统）→ “执行所选修复…” 经确认后逐项执行并复验（可“停止修复”）；结果里给出回滚编号（仅可回滚修改）。
- **回滚**：列出每次修复运行（可回滚 / 已回滚），一键按逆序还原。
- **历史**：最近 60 次报告，可查看（载入体检页）、打开 HTML（缺失时重建）、打开目录。
- 顶部可即时切换 **中文 / English**；快速/深度/天数/语言/显示通过项保存在 `%APPDATA%\NetSafe\settings.json`。AI Agent 检查的额外扫描根 `scan_roots`（最多 20 条）目前只能在该 JSON 中手工配置（GUI 暂未提供设置界面）。

### 命令行

`NetSafe.exe` 与 `netsafe-cli.exe` 命令完全一致；脚本/终端推荐使用 **`netsafe-cli.exe`**（console 子系统：shell 会等待、输出进入当前控制台、退出码可靠）。

```text
NetSafe.exe / netsafe-cli.exe scan  [--fast] [--deep] [--days 14] [--json] [--out DIR] [--quiet] [--verbose] [--fail-on-risk] [--redact]
NetSafe.exe / netsafe-cli.exe fix   [--dry-run] [--group recommended|confirm|all] [--only id1,id2] [--report report.json] [--yes]
NetSafe.exe / netsafe-cli.exe undo  [--list] [--last | --id RUN_ID] [--yes]
NetSafe.exe / netsafe-cli.exe report --json report.json [--out DIR] [--redact]
NetSafe.exe / netsafe-cli.exe baseline
NetSafe.exe / netsafe-cli.exe --lang zh|en ... | --version
```

示例：

```powershell
# 快速体检（跳过联机更新搜索与深度文件扫描，84 项），控制台逐项输出进度与结论
.\netsafe-cli.exe scan --fast

# 根据最新体检报告演练“推荐”组修复
.\netsafe-cli.exe fix --dry-run

# 只执行某几项并跳过交互确认
.\netsafe-cli.exe fix --only name_resolution_harden,ps_logging --yes

# 演练/执行高危端口阻止（需确认组；公用网络规则可能影响公用网络下的局域网共享）
.\netsafe-cli.exe fix --dry-run --only block_highrisk_ports_public
.\netsafe-cli.exe fix --only block_highrisk_ports_public --yes

# 在确认系统干净时建立/更新文件完整性基线（之后每次 scan 由 fim_changes 对比变化）
.\netsafe-cli.exe baseline

# 列出可回滚的修复运行 / 撤销最近一次
.\netsafe-cli.exe undo --list
.\netsafe-cli.exe undo --last --yes

# 脱敏导出：scan 直接写脱敏报告，或从旧报告生成脱敏副本（不覆盖原报告）
.\netsafe-cli.exe scan --fast --redact
.\netsafe-cli.exe report --json .\report.json --redact --out .\safe
```

**开发文档**：[v0.7.0 开发计划](docs/开发计划-v0.7.0.md)、[v0.7.0 开发进展](docs/开发进展-v0.7.0.md)、[用友 / 金蝶与 AI 编程 Agent 威胁调研报告](docs/调研报告-用友金蝶与AI编程Agent威胁-2026-12.md)、[v0.6.0 开发计划](docs/开发计划-v0.6.0.md)、[v0.6.0 开发进展](docs/开发进展-v0.6.0.md)、[算法说明](docs/算法.md)、[规格说明](docs/SPEC.md)、[使用说明](docs/使用说明.md)、[开发计划（v0.2）](docs/开发计划.md)、[开发进展（v0.2）](docs/开发进展.md)、[开源安全工具调研报告](docs/调研报告-开源安全工具.md)、[v0.3.0 开发计划](docs/开发计划-v0.3.0.md)、[v0.3.0 开发进展](docs/开发进展-v0.3.0.md)、[v0.4.0 开发计划](docs/开发计划-v0.4.0.md)、[v0.4.0 开发进展](docs/开发进展-v0.4.0.md)、[火绒论坛规则调研报告](docs/调研报告-火绒论坛规则.md)、[v0.5.0 开发计划](docs/开发计划-v0.5.0.md)、[v0.5.0 开发进展](docs/开发进展-v0.5.0.md)。

> `NetSafe.exe` 为窗口子系统程序：在交互式 cmd/PowerShell 提示符下直接运行时，提示符可能先于程序返回；脚本中请用 `netsafe-cli.exe`，或 `Start-Process -Wait` / 管道（如 `.\NetSafe.exe scan | Out-Host`），Git Bash / 批处理会正常等待。可用 `--lang en` 切换英文。

---

## 安全模型（修复为什么可以放心）

1. **先演练**：`--dry-run` 或界面“演练”只列出“将要把哪个值从什么改成什么”，不改动系统。
2. **先记账、再修改**：每个修改动作在动手前先把原状态追加写入 `journal.jsonl`（`flush` 落盘）：注册表原值（含类型与原始字节）、服务启动类型、防火墙规则的启用/配置文件/远程地址、文件 ACL 原 SDDL、审计子类别原模式、事件日志原容量、安全策略备份文件、账户标志位、Windows 功能名。
3. **改完立即回读复验**：每一步都会重新读取被修改的对象并与期望值比对，不一致即判“失败”并汇报。
4. **幂等**：重复执行同一修复时，已经符合期望的项报告“无需处理”。
5. **回滚逆序还原**：`undo` 按写入的逆序重放 journal；全部成功才把 journal 重命名并写 `undone.txt`，有失败则保留 journal 供重试。
6. **秘密不落账**：删除自动登录明文密码（`DefaultPassword`）时不会把密码写进回滚记录（只记一条说明）。
7. **不改变非目标项**：同名但不同配置文件的防火墙规则（Windows 自带规则常见成对出现）通过 COM 对象身份 + 新状态精确匹配，不会误改“双胞胎”规则。
8. **新建防火墙阻止规则可回滚**：`block_highrisk_ports_public` / `block_highrisk_ports_all` 创建的 `NetSafe Block High-Risk Ports …` 规则在创建前先写入“按名称删除”的回滚记录，`undo` 按名称删除并回读确认；不会触碰远控软件（ToDesk / 向日葵 / WorkBuddy Remote）的规则与配置。
9. **许可检查只读**：软件许可合规检查不修改激活状态、不拦截厂商许可域名、不删除正版验证组件；不提供“屏蔽正版检测”能力。
10. **文件完整性基线只由显式命令写入**：`scan` 只读对比，`NetSafe.exe baseline` 才写入 `%ProgramData%\NetSafe\fim\baseline.json`（`NETSAFE_FIM_DIR` 仅在非提权/测试时有效）；基线加载会忽略 UTF-8 BOM；不写入系统目录或注册表。
11. **路径与信任边界（v0.6.0）**：运行号只允许 `[A-Za-z0-9][A-Za-z0-9_-]{0,95}`，`make_run_dir`/`find_run_dir`/`run_undo`/`list_undo_runs`/`cli_undo`/GUI 回滚均校验；提权进程忽略 `NETSAFE_REPORT_DIR` / `NETSAFE_FIM_DIR` 环境变量覆盖，`%ProgramData%` 改由 Known Folder 获取；`undo --id` 在确认提示前拒绝非法编号。
12. **受管环境提示（v0.6.0）**：`managed_policy` 检查与修复日志提示域加入 / MDM 注册（排除 Windows 占位 Enrollments 误报）；受管设备执行修复前请确认 GPO/MDM 策略。
13. **单向与可回滚口径（v0.6.0 起；v0.7.0 更新计数）**：39 个修复中 37 个记账可回滚；`defender_update` 与 `updates_install` 是单向操作，不写 journal、不可 undo，界面/CLI/HTML 均明示；只有存在可回滚修改时才显示回滚编号。v0.7.0 新增的文件隔离（`FileMove`）与钩子备份恢复（`FileRestore`）两类动作同样走 journal、可回滚。
14. **undo / FIM / 隔离目录信任边界（v0.7.0）**：新建 `%ProgramData%\NetSafe\undo\<run-id>`、`fim` 等敏感目录使用保护 DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`（仅 SYSTEM + Administrators）；创建时校验属主为 SYSTEM/Administrators，属主异常且非提权时拒绝使用，提权时先尝试接管。`run_undo` 与 `fim::load_baseline` 在读取前校验目录属主与“无普通用户写权限”，不满足即拒绝。修复结束时写 `journal.sha256` 封存 journal，`run_undo` 校验封存：缺失视为旧 run 仅警告，空封存或不匹配拒绝回滚。**v0.6.0 及更早创建的 undo 目录继承了 ProgramData 的 Users 可写 ACL，v0.7.0 的 `run_undo` 会拒绝回滚这些旧 run**（需管理员先把目录属主/ACL 收紧为仅 SYSTEM/Administrators 后重试）。
15. **双轨评分与版本固化（v0.7.0）**：主评分（Review 半分）旁同时给出“确认项口径”（仅 Confirmed 项计分，Review 按 0 分）；`meta` 固化 `schema_version=2`、`score_version=1`、`score`、`score_confirmed`、`review_count`；旧报告（无版本字段）仍可读取，`stored_score()` 用当前公式重算（不信任缺失/过期的固化分）。
16. **AI Agent 与 ERP 检查边界（v0.7.0）**：ERP 检查只读本机注册表 / 服务 / IIS 配置 / 目录与防火墙规则，不发送 HTTP 探测、不做漏洞利用或口令爆破、不安装补丁；AI Agent 检查为静态有界扫描（默认深度 4、≤8000 文件），不执行技能/安装脚本、不修改 lockfile 或 `node_modules`、不读取或输出凭据文件内容；IoC 与恶意包清单为 2026-12-29 时点快照；除直接观测到的 IoC 文件/哈希/内容特征或 lockfile 恶意包命中（Confirmed）外，钩子、技能、MCP、凭据权限、危险参数等启发式均为 Review。

---

## 已知限制

- **GitHub Release 的 EXE 未做“受信任的”代码签名**：仓库没有公网 CA 证书，Release 里的 `NetSafe.exe` / `netsafe-cli.exe` 是未签名构建，首次在其他电脑运行会出现 SmartScreen 提示（“更多信息 → 仍要运行”）。本机上的 `dist\` 是自签名版本（仅在本机/手动信任该证书的电脑上验证为 Valid，见“代码签名”）。
- **报告含敏感信息**：主机名、账户名、路径、IP；提供 `scan --redact` 与 `report --redact` 脱敏导出（覆盖主机名/用户名/合法 IPv4，IPv6/MAC/自定义名称需人工复核）；原始报告外发前仍建议复核。
- **系统范围**：按 API 兼容 Windows 10 1809+ / Windows 11；在 Windows 11 IoT Enterprise LTSC 2024（25H2，build 26200）上实测，**未在真实 Windows 10 硬件上完整回归**。Windows Server 不按客户端生命周期表判定。
- **需要管理员权限**：非提权时部分检查会返回“跳过/无法读取”，修复与回滚需要提权（清单已自动请求）。
- **离线为主**：仅“联机检查缺失更新”（Windows Update Agent 搜索，`--fast` 可跳过）、Defender 病毒库更新与缺失更新安装需要网络；签名验证使用本地缓存与系统目录，不访问网络。
- **`--fast` 语义（v0.7.0）**：跳过 7 项 slow 检查（`missing_updates`、`shares`、`masquerade_files`、`browser_extensions`、`agent_autostart_hooks`、`agent_skill_audit`、`agent_npm_supplychain`），快速 84 项 / 全量 91 项。
- **更新安装耗时**：`updates_install` 会下载并逐个安装缺失更新（不强制重启），可能持续数十分钟；GUI 的“停止”按钮在当前步骤完成后生效（不会打断正在进行的更新安装），也可改用 Windows 设置中的更新。
- **取消粒度**：GUI 停止按钮在检查/修复步骤之间生效；单个正在执行的步骤（`updates_install`、`smb1_remove` 等）会先完成。
- **防篡改 / 固件 / BitLocker 等**：Secure Boot、篡改防护、BitLocker、BitLocker 恢复密钥、路由器端口转发等只给出手动步骤，不自动完成。Defender 开启篡改防护时系统会拒绝修改其服务/驱动启动类型，对应修复会以“失败”报告并说明原因。
- **启发式判断与“需确认”分层**：无签名不等于恶意；浏览器扩展权限、计划任务/自启动“位于用户可写目录”、伪装文件名、RAT 名称、命令行组合规则等为启发式信号，v0.6.0 统一标为 `Review`（需确认），v0.7.0 将计划任务隐藏窗口/绕过执行策略、ERP 与 AI Agent 的多数启发式检查也纳入 `Review`，按半分计入评分，并在报告/界面中标注；仍需你确认是否自己安装/编写。软件版本目录（`src/catalog/software.rs`）随时间会过时。
- **受管环境（v0.6.0）**：`managed_policy` 只做域/MDM 检测提示，不感知全部 GPO 冲突、不改写策略；企业受管设备建议由管理员在策略层调整，谨慎执行修复（尤其确认组）。
- **评分模型（v0.7.0）**：逐条发现扣分（严重 25 / 高危 12 / 中危 5 / 低危 1；Review 半分），域分最低 0；总分 = 40% × 15 域均值 + 60% × 最弱域；0–100 全范围可达（D 级可达）。同时并列显示“确认项口径”（Review 按 0 分）并固化到 `meta`；旧报告按当前公式重算。详见 `docs/算法.md`。
- **v0.7.0 新增检测的边界（业务系统与 AI 编程 Agent）**：`erp_*` 只做本机清点与配置/暴露面观测，不发 HTTP 探测、不做 SQL 注入/反序列化/上传验证、不爆破口令、不安装 ERP 补丁；`bsh` 及其他 Servlet 名称命中只是组件/清单证据，不代表存在漏洞；`erp_patch_staleness`（最新文件 >180 天）与 `erp_plaintext_secret`（脱敏证据）为启发式，需对照厂商公告（用友安全中心 `security.yonyou.com`、金蝶信任中心 `trust.kingdee.com`）。`agent_*` 为静态有界扫描（深度 4、≤8000 文件，跳过 `node_modules/.git/target/dist/.venv/AppData` 等；npm 锁文件枚举为深度 5），扫描根默认为当前目录、`%USERPROFILE%`、文档/桌面/下载（`User Shell Folders`）+ `%APPDATA%\NetSafe\settings.json` 的 `scan_roots`（最多 20 条）；`node_modules` 单独限额枚举。内置 IoC/恶意包清单为 **2026-12-29** 时点快照（Wiz Shai-Hulud-2 795 行 / 1,089 个 `name@version` 对 + ChainDrop 载体包；ChainDrop 哈希/文件名/特征来自 StepSecurity 2026-08-04），会随时间过期；除直接 IoC 文件/哈希/内容特征与 lockfile/node_modules 命中为 Confirmed 外，钩子、技能、MCP、凭据文件权限、危险参数、OpenClaw 版本/网关绑定均为 Review；凭据文件只检查存在性与 ACL（`.npmrc` 仅判断是否含 `_authToken`），不读取/输出内容；不执行技能/安装脚本、不联网核验、不自动删除文件或修改 lockfile/node_modules。
- **回滚目录旧 run 兼容性（v0.7.0）**：v0.6.0 及更早版本创建的 undo 目录继承 ProgramData 的 `Users` 可写 ACL，会被 v0.7.0 的 `run_undo` 以“归属/权限异常”拒绝；需管理员先将其属主/ACL 收紧为仅 SYSTEM + Administrators 后重试。新创建的 undo/FIM 目录使用私有 DACL，不受影响。
- **v0.7.0 未实现/延后项**：CLI `--intel` 外部情报包与 `--roots` 参数未实现（`scan_roots` 仅通过 `%APPDATA%\NetSafe\settings.json` 配置，GUI 暂无设置界面）。
- **“推荐”组中的 `firewall_scope`** 会把共享/发现/投屏/开发工具等入站规则从“公用”配置文件移除（保留专用/域网络），`updates_install` 会实际安装更新——执行前可先用演练确认；远控软件规则、SMB、密码策略等影响共享或登录的项目都在“需确认”组。
- **高危端口阻止规则（需确认组）**：`block_highrisk_ports_public` 在“公用”网络阻止 445/139/137/138/135/3389/23/21/5985 等端口，`block_highrisk_ports_all` 在全部网络阻止，可能影响局域网共享、打印、远程管理；两者默认不勾选，执行前请先演练，执行后可用 `undo` 撤销。本机当前若在“公用”网络使用文件共享，请先把网络改为“专用”或只针对端口做手工例外。`discovery_services_off` 会停止并禁用 `FDResPub` / `fdPHost` / `SSDPSRV` / `upnphost` 并设置 `EnableMDNS=0`，可能影响“网络发现”/投屏/UPnP。
- **端口目录与木马端口为内置清单**：来源和更新日期标注在 `src/catalog/ports.rs` 与 `docs/开发计划.md`，不会自动在线同步；木马/后门默认端口命中属于启发式信号（可能误报 IRC 客户端、开发工具等），需要人工核查，不自动结束进程。Windows 防火墙无法替代 EDR/IPS；“阻止规则”只覆盖目录中的端口，不能防御使用任意端口的木马。
- **软件许可合规（Office / Adobe / Autodesk）**：只读检查，依赖本机卸载注册表、ClickToRun 配置、WMI `SoftwareLicensingProduct` 与许可服务状态；Microsoft 365 订阅登录激活等场景可能读不到本地记录，此时给出“无法判定请手动核对”。**不提供、也不实现任何屏蔽/绕过正版检测的功能**，未激活产品请通过合法授权激活。
- **v0.3.0 新增检测的边界**：命令行攻击特征（凭据转储 / Defender 篡改 / 日志与卷影清除 / 持久化等）为启发式组合规则，正常运维脚本也可能命中，需要人工认领；`ports_blocked_log` 只读解析本机 `pfirewall.log`（默认回看 14 天，Windows 防火墙日志为本地时间），日志未开启或无记录时给出提示；`defender_firewall_blocks` / `disable_edr_block_rules` 只覆盖 Windows 防火墙（WDF）规则，纯 WFP 过滤器（如部分 EDRSilencer 用法）不在检查范围；`lsa_ppl_on` 需要重启生效，极少数旧版 LSA 插件/驱动可能不兼容，因此在“需确认”组；`wdigest_off` 仅在本机 `UseLogonCredential` 为非 0 时才写入 0，可回滚。
- **v0.4.0 新增检查的边界**：`defender_protection` 只读展示 ASR / 云保护 / 样本提交 / 网络保护 / 受控文件夹访问，不自动修改 Defender 偏好设置（部分 ASR 规则可能影响旧软件）；`fim_changes` 需先手动执行 `NetSafe.exe baseline`，Windows 更新、软件安装/卸载也会改动计划任务或启动项，基线变化需逐条确认（未识别时先扫描再更新基线）；`sysmon_status` 仅报告 Sysmon 服务/驱动/通道是否部署，不捆绑或自动安装 Sysmon；`app_control` 统计 AppLocker/SRP 规则与 `CiPolicies\Active\*.cip` 文件数（Windows 11 自带策略也计入），不自动写入应用白名单。WFP 过滤器级 EDR 屏蔽审计、应用级出站防火墙/Lockdown、威胁情报离线包仍为 Backlog。
- **v0.5.0 新增检查的边界**：`masquerade_files` 只扫描已登录用户的启动文件夹、桌面与下载目录（按 `User Shell Folders` 解析真实位置，支持文件夹重定向；深度 2、每处最多 3000 个文件，广度优先），按文件名特征判断，不判断文件内容与签名，不自动删除（`.lnk` 不计入双扩展名可执行后缀以避免误报）；`RAT_NAMES` 进程名匹配与 `cmstp /s` 组合规则为启发式信号，恶意软件可改名，正常安全分析工具或脚本也可能命中，需人工核实。火绒论坛规则中的实时拦截、广告/DNS/IP 黑名单、反流氓拦截与“阻止正版检测”类规则未整合（见调研报告）。非 Info 发现均至少给出自动修复或处理建议；Info 级清单/提示不强制给出建议。
- **不替代 EDR / Web 漏洞扫描器**：针对“无文件”、内核级或未知供应链攻击的检测能力有限；不做实时拦截、内存扫描或结束进程；对 ERP 只做本机配置与暴露面观测，不做 HTTP 探测、漏洞利用或口令爆破。AI Agent 检查只是已知 IoC 与启发式初筛，不是杀毒清除。
- **报告体量**：体检时读取事件日志、签名验证、扫描浏览器扩展与共享目录，通常数秒到十几秒（取决于共享目录大小与主机上已安装的软件数量）；v0.7.0 的 AI Agent 检查会增加有界文件遍历（深度 4、≤8000 文件）。

---

## 代码签名

本项目支持 Authenticode 签名（SHA-256 + RFC 3161 时间戳）与本地验签，代码在 `scripts/sign.ps1`，公钥证书在 `codesign/NetSafe-codesign.cer`。

### 已做的本机自签名

- 证书：`CN=NetSafe Self-Signed Code Signing, O=NetSafe`，RSA 3072 / SHA-256 / Code Signing EKU，有效期 3 年，私钥不可导出（NonExportable，只在本机 `Cert:\CurrentUser\My` 中，不进仓库）。
- 指纹：`F55C1D863D9345141BCC3CD0332F97AC3C7A1535`。
- 本机信任：已把公钥证书导入 `Cert:\LocalMachine\Root` 与 `Cert:\LocalMachine\TrustedPublisher`。
- `dist\NetSafe.exe`（signed SHA-256 `2483bf5f381b6a413da6fc37b977f0e345e9e7a0845d8110836201e5219feaef`，6,316,496 字节）与 `dist\netsafe-cli.exe`（signed SHA-256 `cea8f6e35c5ca2a190c50a7c112422f36da0361fedb75133db0bb2a59e37aeea`，6,316,496 字节）已用本机自签证书签名（`Get-AuthenticodeSignature` → `Valid`，含 DigiCert 时间戳），版本 0.6.0；源码未改动，只是附加签名块。

**自签名的适用范围**：只在“已把 `NetSafe-codesign.cer` 导入受信任根”的电脑上验证为有效（例如本机、你管理的电脑）。其他人的电脑上仍是“未知发布者”，SmartScreen 也不会因为自签名而放行。

在其他电脑上信任这个自签名证书（管理员 PowerShell）：

```powershell
Import-Certificate -FilePath codesign\NetSafe-codesign.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath codesign\NetSafe-codesign.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
# 验证
powershell -ExecutionPolicy Bypass -File scripts\sign.ps1 -VerifyOnly
```

### 本地签名 / 验签脚本

```powershell
# 验签（默认 dist\NetSafe.exe）
powershell -ExecutionPolicy Bypass -File scripts\sign.ps1 -VerifyOnly

# 用本机已信任的自签名证书重新签名（证书不存在时会新建并导出到 codesign\、导入本机信任存储，需管理员）
powershell -ExecutionPolicy Bypass -File scripts\sign.ps1 -SelfSigned

# 用 PFX（例如以后购买的 OV/EV 证书导出的 .pfx）：签名后自动把临时导入的证书从存储中移除
$env:NETSAFE_SIGN_PFX_PASSWORD = '...'   # 或不设，改用 -PfxPassword 参数
powershell -ExecutionPolicy Bypass -File scripts\sign.ps1 -PfxPath D:\cert\codesign.pfx

# 用 Store 里已有的代码签名证书（多张时用 -Thumbprint 指定）
powershell -ExecutionPolicy Bypass -File scripts\sign.ps1 -Thumbprint <SHA1指纹>
```

脚本只对 `-Path`（默认 `dist\NetSafe.exe`）签名，使用 SHA-256 摘要、默认时间戳 `http://timestamp.digicert.com`（`-NoTimestamp` 可关），签名后自动回读校验，只有状态为 `Valid` 才以退出码 0 结束。注意：重复签名会替换旧签名（文件大小不变，SHA-256 会变化），验签、发布或分发前请记录/公布当前哈希。

### CI 可选签名（release.yml）

`.github/workflows/release.yml` 里的签名步骤默认跳过；在仓库 Secrets 里同时配置以下两项后自动启用（`signtool` 用 GitHub Windows runner 自带的 Windows SDK，PFX 用后即删）：

- `SIGN_PFX_BASE64`：PFX 文件的 Base64（`[Convert]::ToBase64String([IO.File]::ReadAllBytes('codesign.pfx'))`）
- `SIGN_PFX_PASSWORD`：PFX 密码

未配置时 Release 资产保持未签名，哈希见 Release 里的 `NetSafe.exe.sha256`。

### 要让“其他电脑”也信任，需要公网 CA 证书

签名要取得其他电脑的 SmartScreen/发布者信任，需要从受信任的 CA 购买代码签名证书，且证书与身份绑定，无法由本仓库代购：

- **OV / EV 代码签名证书**：向 Certum、Sectigo、DigiCert、GlobalSign、SSL.com 等 CA 申请（个人可申请 Certum 等，通常需要身份验证；EV 需硬件令牌/云 HSM，SmartScreen 信誉建立更快）。拿到 PFX 后直接 `scripts\sign.ps1 -PfxPath ...`，或配置上面的 Secrets 让 Release 自动签名。
- **Azure Trusted Signing**：微软托管签名服务（订阅 + 身份验证），在 `release.yml` 里加 `azure/trusted-signing-action` 步骤，无需自备硬件令牌。
- 无论哪种，私钥/令牌都在你手里；请勿把 PFX 或密码提交到仓库，只放入 Secrets / 本机安全位置。

即使签名受信任，SmartScreen 对新发布者的信誉仍需要累积下载量，初期可能仍提示“Windows 已保护你的电脑”，点“更多信息 → 仍要运行”即可；证书过期后，带 RFC 3161 时间戳的旧签名仍按签名时间有效。

---

## 构建

需要 Rust 1.85+（stable）。在 Windows 上使用 MSVC 或 GNU 工具链均可（本仓库在 `x86_64-pc-windows-gnu` 下开发与实测）。

```powershell
cargo build --release            # 产物：target\release\NetSafe.exe 与 netsafe-cli.exe（含图形界面）
cargo test --no-default-features # 单元测试（142 项，秒级）
cargo check --no-default-features # 仅核心 + CLI（不编译 eframe）
cargo fmt --all -- --check
cargo clippy --no-default-features --all-targets -- -D warnings
cargo clippy --all-targets -- -D warnings
```

- GUI 特性为默认：`eframe`/`egui`（glow）。`--no-default-features` 得到纯 CLI 构建（仍生成两个二进制目标）。
- 两个二进制共用 `src/lib.rs`：`NetSafe.exe` 为窗口子系统，`netsafe-cli.exe` 为 console 子系统（脚本推荐）。
- 提权清单由 `build.rs` 通过 `embed-manifest` 纯 Rust 内嵌（不依赖 rc.exe / windres）。
- Release 配置：`opt-level="s"`、`thin` LTO、`strip=true`，单文件约 6 MB，静态链接 CRT，无需 .NET / PowerShell / 浏览器。

### 目录结构

```text
src/
  main.rs  lib.rs             窗口子系统入口 / 共享库与 main_entry
  bin/netsafe-cli.rs          console 子系统 CLI 入口
  cli.rs                      入口、clap 子命令、进度事件驱动的控制台/后台线程
  model.rs  i18n.rs           数据模型（Finding / Tier / Severity / ScanReport、评分）、中英文案
  engine.rs                   检查清单（固定权重 + slow + 取消）→ 多线程调度 → 进度 + 事件通道
  fim.rs                       文件完整性基线：CNG SHA-256、监视路径、基线读写、diff、baseline CLI
  paths.rs  settings.rs  logging.rs  报告/回滚/基线路径、run_id 校验、GUI 设置持久化、action/debug 日志
  sys/                         Windows 访问层：reg、wmi、sysinfo（含受管状态）、scm、netapi、security(ACL/SDDL、私有目录与属主校验)、
                               fw(防火墙 COM)、ports、process(签名 + 目录签名)、audit、evtlog、
                               cmds(白名单工具)、wua(Windows Update Agent)、schtasks、cmdline、com、iis(IIS applicationHost.config 只读解析)
  checks/                      15 个检测域模块（91 项检查）
  fix/                         修复引擎：ctx（记账/计划/复验辅助、文件隔离/备份）、steps（39 个修复，37 可回滚 + 2 单向）、agent_steps、erp_steps、mod（调度/取消）
  report/                      html.rs（自包含报告、需确认筛选、双轨评分）、json、redact 脱敏
  catalog/                     内置数据：系统生命周期、审计推荐表、防火墙规则分类、远控软件、
                               高危端口目录(ports.rs)、敏感文件名、陈旧软件目录、可疑命令行特征、
                               erp.rs（用友/金蝶产品特征）、agent_iocs.rs + npm_iocs.csv（AI Agent IoC 快照）
  ui/app.rs                    egui 图形界面（体检/修复/回滚/历史 + 停止 + 实时日志 + 进度/ETA + 语言切换 + 双轨评分）
docs/                          开发计划 / 开发进展（v0.2、v0.3.0、v0.4.0、v0.5.0、v0.6.0、v0.7.0）、算法.md、SPEC.md、使用说明.md、调研报告
.github/workflows/             ci.yml（fmt/clippy/check/test/build/audit）、release.yml（打 tag 自动发布双 EXE + SBOM + 可选 PFX 签名）
codesign/NetSafe-codesign.cer  自签名代码签名证书的公钥部分（可公开；私钥在本机存储中不进仓库）
scripts/sign.ps1               本地签名/验签脚本（SHA-256 + RFC 3161 时间戳；-SelfSigned / -PfxPath / -VerifyOnly）
```

---

## 许可证

[MIT](LICENSE)
