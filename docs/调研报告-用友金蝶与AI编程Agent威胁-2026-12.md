# 调研报告：用友 / 金蝶安全公告与 AI 编程 Agent 供应链威胁

> 采集日期：**2026-12-29**（所有在线数据均为当日抓取/查询结果）。
> 目的：为 NetSafe v0.7.0 提供可核验的威胁情报依据——官方公告口径、漏洞特征、IoC，以及“Windows 单机体检 + 可回滚加固工具”**能做什么、不能做什么**。
> 原则：能拿官方一手数据的不用二手转述；第三方数字明确标注来源；不复制第三方规则/代码（只提炼检测点与公开 IoC 事实）。

---

## 0. 结论摘要（TL;DR）

| 对象 | 核验到的关键事实 | 对 NetSafe 的意义 |
|---|---|---|
| **用友 Yonyou** | 官方安全中心共 580 条通告；**2025–2026 年 189 条**：严重 20 / 高危 155 / 中危 14（其中 2026 年 7 条标记“0day”，6 条 CVSS ≥ 9）。产品线：NC Cloud 60、U8 Cloud 33、U9 Cloud 24、U8+ 24、用友政务 18、YonBIP 15、畅捷通 6、其他 9。按标题粗分类：**SQL 注入 77、文件读取/遍历 18、任意文件上传 16、命令/代码执行 15、未授权访问 14、反序列化 11、XXE 6、弱口令 3**。补丁库 375 条。最新通告 2026-12-28（U9 智能工厂命令执行 9.8、YonBIP 旗舰版 gateway 未授权 RCE 9.0 等）。NVD：`yonyou` 40 条、`UFIDA` 8 条 CVE。 | 漏洞都在 **Web 应用层**（未授权 HTTP 请求即可触发），不是 Windows 配置漏洞；NetSafe 无法补，但能识别本机是否部署了用友、是否把 ERP Web 端口暴露到公用网络、是否以高权限运行、是否残留高危组件/明文口令、是否长期未打补丁 |
| **金蝶 Kingdee** | 官方信任中心共 **207 条 KD-SA 安全通告**：2025 年 47 条、**2026 年 132 条**；2025–2026 共 179 条：**严重 46 / 高 131 / 中 2**。另有 10+ 条 KD-SN 公告，含 **2026-09-23《关于金蝶产品第三方开源 MCP 安全应用的风险提示》**、**2026-03 两次勒索病毒预警**、Fastjson/Redis/Tomcat/OpenSSH/Spring 组件风险。2026-12-18~22 集中披露 EAS Cloud、云星空、AI 套件/苍穹/星瀚、KIS 专业版的 RCE/反序列化/SQL 注入/任意文件读取/敏感信息泄露。**NVD 仅 4 条 Kingdee CVE** → 只看 NVD/CVE 会漏掉 97% 以上。 | 金蝶公告以 `KDPSIRT-YYYY-NNNNN` 编号、无 CVE；单机检查同样只能做暴露面与本地证据，不能替代补丁；`Agent 开发平台` 漏洞与 MCP 风险提示说明 ERP 厂商自己也在面对 AI Agent 攻面 |
| **AI 编程 Agent 供应链** | ① **Shai-Hulud 2.0**（2025-11）：Wiz IoC 清单 **795 个恶意 npm 包版本**；② **ChainDrop**（2026-08-04，StepSecurity）：**444 个包 / 2,212 个版本**，通过 `preinstall`→`node setup.mjs` 下载 Bun 运行二阶段，植入 `.claude/settings.json` **SessionStart hook** 与 `.vscode/tasks.json` **folderOpen** 任务，窃取 AI CLI 凭据、npm/GitHub/云凭据，GitHub Actions 工作流 “Run Copilot” 外传 `secrets`；③ **MCP 工具投毒/影子攻击/rug pull**（Invariant Labs 2025）：隐藏指令在工具描述里，诱导读取 `~/.cursor/mcp.json`、`~/.ssh/id_rsa`；④ **OpenClaw**（前 Clawdbot/Moltbot）在 NVD 有 **691 条 CVE**（含 CVE-2026-25253 8.8、CVE-2026-27002 9.8、CVE-2026-28363 9.9）；⑤ 第三方监测项目称 **ClawHavoc** 投毒技能运动达 824+ 恶意技能（AMOS/Vidar 窃密，投递 Mac 端；Windows 侧同类手法存在） | NetSafe 可以在 Windows 本机做：Agent 安装清点、**仓库/用户级自动执行钩子**（`.claude/settings.json` hooks、`.vscode/tasks.json` folderOpen、MCP 配置）审查、**已知 IoC 文件/哈希/内容特征**扫描、**恶意 npm 包版本**（lockfile/node_modules）比对、技能文件静态审计、危险运行参数/OpenClaw 版本与网关暴露检查；对确认 IoC 提供**隔离（可回滚）**，对可疑钩子提供**禁用（备份可恢复）** |

> **口位与边界**：NetSafe 仍是“个人/小团队 Windows 单机**配置体检 + 可回滚加固**”工具。本报告支撑的是**暴露面收敛 + 已知 IoC 初筛 + 可回滚隔离**，**不是** EDR、不是实时防护、不是 Web 漏洞扫描器、不做漏洞利用或口令爆破。

---

## 1. 用友（Yonyou）

### 1.1 数据来源与采集方式（可复现）

- 官方入口：`https://security.yonyou.com/`（“用友安全中心”，Vue SPA）。
- 列表 API（POST JSON `{"pageNo":N,"pageSize":100}`）：
  - `https://security.yonyou.com/web-api/web/notice/page` → 安全通告（字段：`notice`、`productLineName`、`riskLevelName`、`cvssScore`、`isZeroDay`、`publishTime`、`identifier`）。
  - `https://security.yonyou.com/web-api/web/notice/patch/page` → 补丁列表（字段：`patchName`、`versionsNumber`、`riskLevelName`、`productLineName`）。
  - `https://security.yonyou.com/web-api/web/notice/get?id=<id>` → 详情（含 `solution` 补丁版本/文件名/SHA-256 校验码、`versions` 受影响版本）（需 POST/带 Referer）。
- 采集结果：580 条通告（2020-11-21 起）、375 条补丁；按年：2022 年 37、2023 年 163、2024 年 185、**2025 年 98、2026 年 91**。
- 辅助核验：NVD 2.0 API `keywordSearch=yonyou` → 40 条；`keywordSearch=UFIDA` → 8 条；CISA KEV（2026.12.28 版，1,870 条）中**无**用友/金蝶条目（KEV 以美国资产为主，对国产 ERP 不适用）。

### 1.2 2025–2026 年总体统计（189 条）

**按风险等级**：高危 155、严重 20、中危 14。
**按产品线**：

| 产品线 | 条数 | 说明 |
|---|---:|---|
| NC_cloud | 60 | NC / NC Cloud / YonBIP 高级版（同一代码线） |
| U8_cloud | 33 | U8 Cloud（含 2.5–5.1sp 等老版本） |
| U9_cloud | 24 | U9 / U9 Cloud / U9 智能工厂 / 网关 |
| U8+ | 24 | U8+ 及 U8+ CRM、渠道管理（高级版） |
| 用友政务 | 18 | GRP-U8 Cloud、A++ V8、财务云 A++ |
| YonBIP | 15 | YonBIP 旗舰版、数据应用服务、MA |
| 其他 | 9 | 用友分析云等 |
| 畅捷通 | 6 | 畅捷通 T+（GetDemoUserByRole / GetAnonymousTPlusToken / POSSyncService.asmx 等） |

**按漏洞类型（标题关键词粗分类，一条只归一类）**：

| 类型 | 条数 | 占比 |
|---|---:|---:|
| SQL 注入 | 77 | 40.7% |
| 其他（XSS/逻辑缺陷/信息泄露/SSRF/未授权混合等） | 29 | 15.3% |
| 文件读取 / 下载 / 遍历 | 18 | 9.5% |
| 任意文件上传 | 16 | 8.5% |
| 命令 / 代码执行 | 15 | 7.9% |
| 未授权访问（含未认证） | 14 | 7.4% |
| 反序列化 | 11 | 5.8% |
| XXE（XML 实体注入） | 6 | 3.2% |
| 弱口令 / 弱密码 | 3 | 1.6% |

**其他事实**：2025–2026 年标记 `isZeroDay=是` 共 7 条（全部在 2026 年）；CVSS ≥ 9 共 6 条。

### 1.3 最新/最具代表性通告（节选，2025–2026）

| 日期 | 风险 | CVSS | 产品线 | 标题 | 0day |
|---|---|---:|---|---|---|
| 2026-12-28 | 严重 | 9.8 | U9_cloud | 关于U9智能工厂标准版存在命令执行漏洞的安全通告 | 是 |
| 2026-12-28 | 严重 | 9.0 | YonBIP | 关于YonBIP旗舰版gateway未授权远程代码执行漏洞的安全通告 | 是 |
| 2026-12-28 | 中危 | 7.5 | U9_cloud | 关于U9智能工厂网关存在任意文件读取漏洞的安全通告 | 是 |
| 2026-12-28 | 高危 | 7.6 | U8+ | 关于U8+ CRM存在任意文件上传的公告 | 是 |
| 2026-12-28 | 高危 | 8.0 | YonBIP | 关于YonBIP旗舰版yonbuilder存在SQL注入漏洞的安全通告 | 否 |
| 2026-12-25 | 高危 | 8.0 | YonBIP | 关于YonBIP旗舰版文件服务存在SQL注入漏洞的安全通告 | 否 |
| 2026-12-21 | 严重 | 9.8 | 其他 | 关于用友分析云存在未认证 DI 任务远程执行任意命令漏洞的通知 | 是 |
| 2026-12-07 | 高危 | 7.8 | U8_cloud | 关于U8cloud所有版本NCCloudGatewayServlet接口存在未授权访问漏洞的安全公告 | 是 |
| 2026-11-27 | 高危 | 7.6 | NC_cloud | 关于NC Cloud及YonBIP高级版系统财资管理sql注入的安全通告 | 否 |
| 2026-11-19 | 高危 | 8.0 | NC_cloud | 关于NC系统的SQL注入漏洞的安全通告（两条） | 否 |
| 2026-11-17 | 高危 | 7.5/7.6 | NC_cloud | 未授权漏洞 / 单点登录漏洞 / opm 未授权 / 数据加工问题 | 否 |
| 2026-11-10 | 高危 | 7.5 | U8_cloud | 关于U8cloud所有版本RegisterServlet接口存在未授权访问漏洞的安全公告 | 否 |
| 2026-10-21 | 高危 | 8.5 | NC_cloud | 关于NC及NC Cloud系统的反序列化漏洞的安全通告 | 否 |
| 2026-10-21 | 高危 | 8.5 | NC_cloud | 关于NC、NC Cloud及YonBIP高级版系统的反序列化漏洞安全通告 | 否 |
| 2026-10-21 | 高危 | 8.0 | 用友政务 | 关于用友GRP-U8Cloud产品getSjjk接口存在SQL注入漏洞的安全通告 | 否 |
| 2026-09-24 | 高危 | 8.5 | U9_cloud | 关于U9 cloud存在命令执行漏洞的安全通告 | 否 |
| 2026-09-01 | 严重 | 9.0 | YonBIP | 关于YonBIP产品的cas未授权访问漏洞安全通告 | 否 |
| 2026-08-11 | 严重 | 7.5 | U9_cloud | 关于U9 cloud接口存在BinaryFormatter反序列化漏洞的安全通告 | 否 |
| 2026-07-07 | 高危 | 7.9 | 用友政务 | 关于用友GRP-U8Cloud产品存在前台无条件远程命令执行漏洞的安全通告 | 否 |
| 2026-06-08 | 高危 | 7.8 | NC_cloud | 关于NC系统upload接口filename和billitem参数的任意文件上传漏洞的安全通告 | 否 |
| 2026-03-04 | 高危 | 7.7 | U8_cloud | 关于U8cloud所有版本ILogin3Service接口存在SQL注入漏洞的安全公告 | 否 |
| 2026-02-06 | 高危 | 8.0 | NC_cloud | 关于NC、NC Cloud及YonBIP高级版系统的ActionInvokeService任意文件上传漏洞的安全通告 | 否 |
| 2026-01-28 | 高危 | 7.3 | NC_cloud | 关于NC及NC Cloud系统管理员账号弱密码的安全通告 | 否 |
| 2026-01-28 | 高危 | 9.5 | U8_cloud | 关于U8cloud所有版本IUFO报表UserCache类存在敏感信息泄露漏洞的安全公告 | 否 |
| 2025-12-09 | 高危 | 7.5 | U9_cloud | 关于U9 cloudERP报表接口存在BinaryFormatter反序列化漏洞的安全通告 | 否 |
| 2025-11-26 | 高危 | 7.8 | U8_cloud | 关于U8cloud所有版本pubsmsservlet接口存在反序列化漏洞的安全公告 | 否 |
| 2025-09-26 | 高危 | 8.0 | NC_cloud | 关于NC Cloud及YonBIP高级版系统ActionExecutor的任意代码执行漏洞的安全通告 | 否 |
| 2025-08-29 | 高危 | 7.8 | U8_cloud | 关于U8cloud所有版本存在ServiceDispatcherServlet反序列化补丁绕过实现文件上传漏洞的安全公告 | 否 |
| 2025-06-19 | 高危 | 7.0 | NC_cloud | 关于NC Cloud系统存在Beanutils远程执行漏洞修复方案通告 | 否 |
| 2025-06-12 | 高危 | 7.0 | YonBIP | autoops服务弱口令安全风险通告 / Otter服务弱口令 | 否 |

### 1.4 漏洞特征（给检测设计用）

1. **技术形态**：几乎全部是 **Web 应用层**漏洞——Java Servlet/JSP（NC / NC Cloud / YonBIP / U8 Cloud / U9）、ASP.NET（U8+ / U8 CRM / U9 / 畅捷通 T+：`.aspx` `.asmx`，含 `BinaryFormatter` 反序列化）、PHP（U8 CRM）。多部署在 IIS + Tomcat/内置容器、Windows Server 上，也可跑在 Linux/Tomcat。
2. **触发条件**：绝大多数为 **未授权/未认证 HTTP 请求**（标题含“未授权/未认证”或直接是接口路径），即公网可达即可被扫；**0day 标记**说明部分通告是在野利用后的应急（2026 年 7 条）。
3. **重复出现的高危组件/接口名**（实现检测规则时可作为“部署特征”关键词）：
   - NC / NC Cloud / YonBIP：`ServiceDispatcherServlet`、`NCCloudGatewayServlet`、`ActionInvokeService`、`ActionExecutor`、`FileManageServlet`、`InvokerServlet`、`XChangeServlet`、`RegisterServlet`、`LoginVideoServlet`、`CodeSyncServlet`、`EinvoiceUploadAction`、`IPFxxFileService`、`iuap-print`、`uimapi`、`opm`、`IMsgCenterWebService`、`IObaExcelService`、`BapAnaRepDefService`、`taskReport`、`portal`、`NCloudGatewayServlet`、`ServiceDispatcherServlet`（BeanShell：`bsh.servlet.BshServlet`，CVE-2025-34039）。
   - U8 Cloud / U8+：`IUFO报表`、`UserCache`、`pubsmsservlet`、`XChangeServlet`、`ILogin3Service`、`getImageURL`、`upload(filename/billitem)`、`U8+ CRM`、`渠道管理（高级版）`、`EIS 服务`。
   - 政务 / 畅捷通：`GRP-U8Cloud`（`getSjjk`、`getDataTypeList`、`getFAInfo`、`getUsersList`、`yrule/xxx`）、`A++ V8`、`T+`（`GetDemoUserByRole`、`GetAnonymousTPlusToken`、`POSSyncService.asmx`）。
4. **常见根因**：SQL 字符串拼接（最多）、Java/`.NET BinaryFormatter`/Fastjson 反序列化、上传不做扩展名/内容校验（直接写 webshell）、路径遍历/任意文件读取、缺少鉴权注解、XXE、管理员弱口令（官方专门发过通告）。
5. **修复方式**：官方补丁为主（补丁名、适用版本、zip、SHA-256 校验码在通告 `solution` 字段）；部分为“逻辑加固”。没有可自行替代的配置修复。

### 1.5 NVD / CVE 补充（用于特征交叉核对）

- `yonyou` 40 条（最新整理到 2026-09）；`UFIDA` 8 条。代表性：
  - CVE-2025-34039：UFIDA NC ≤ 6.5 `bsh.servlet.BshServlet` 暴露 → 未授权代码注入（BeanShell 测试 Servlet）。
  - CVE-2023-54398：U8 Cloud `nc.impl.pub.filesystem.FileManageServlet` 未认证 Java 反序列化 → RCE（9.8）。
  - CVE-2024-58385：U8 CRM `fillbacksettingedit.php` `DontCheckLogin=1` 绕过 + `id` SQL 注入（9.8）。
  - CVE-2023-54403：U8 CRM `/ajax/getemaildata.php` `DontCheckLogin=1` 任意文件读取（7.5）。
  - CVE-2022-50973：KSOA 9.0 `ImageUpload` Servlet 未授权任意文件上传（9.8）。
  - CVE-2025-66744：YonBIP v3 `LoginWithV8` 路径遍历（7.5）。
  - CVE-2026-94491/94492、CVE-2026-1177~1133 等：KSOA / U8cloud 2026 年新 CVE。
- 注意：NVD 的用友条目明显少于官方通告（官方 189 条 vs NVD 48 条），**国产 ERP 的情报以厂商官方公告为准**。

### 1.6 对 Windows 单机体检工具的意义（能做什么/不能做什么）

- **能做（本机可观测）**：是否安装了用友服务端/客户端（注册表卸载项、服务、目录、IIS 站点物理路径）；ERP Web 端口是否监听在 `0.0.0.0`、是否在**公用网络配置文件**被防火墙放行；ERP 服务是否以 LocalSystem/管理员组运行；本机是否残留 `BshServlet` 等高危组件；ERP 配置文件是否含明文数据库口令；补丁目录/文件是否长期未更新；是否开放 RDP/共享（已有检查）。
- **不能做**：不发起 HTTP 请求去验证接口是否存在漏洞、不做 SQL 注入/反序列化探测、不爆破口令、不替用户装 ERP 补丁。这些属于 Web 漏扫/渗透，超出定位，且对生产业务系统有风险。

---

## 2. 金蝶（Kingdee）

### 2.1 数据来源与采集方式（可复现）

- 官方入口：`https://trust.kingdee.com/`（金蝶信任中心，SPA）。
- 列表 API（GET，**必须带 `order=release_data desc` 才能正确分页**；不带 `order` 时服务端忽略 `index`）：
  - `https://trust.kingdee.com/api/notices?index=1&count=10&condition=&order=release_data%20desc&start=&end=` → 漏洞修复通告（字段：`number` KD-SA、`psirt` KDPSIRT、`grade` 严重/高/中、`date`、`name`）。
  - `https://trust.kingdee.com/api/announcements?...` → 安全公告（KD-SN）。
  - `/api/notice/detail?id=<...>`、`/api/announcement/detail?id=<...>` 返回 `code:2`（需登录），**详情正文不可匿名取得**；本报告只用列表字段（编号/等级/日期/标题），足以做统计与特征归纳。
- 采集结果：去重后 **207 条 KD-SA 通告**（2022 年 3、2023 年 11、2024 年 14、**2025 年 47、2026 年 132**），**15 条 KD-SN 公告**（列表去重后看到 10 条为 2023–2026，另 5 条更早）。
- 辅助核验：NVD `keywordSearch=kingdee` → **仅 4 条**（CVE-2025-8516 / CVE-2025-6761 / CVE-2025-5029 / CVE-2021-37274）。

### 2.2 2025–2026 总体统计（179 条 KD-SA）

- 等级：**严重 46 / 高 131 / 中 2**；(全部 207 条：严重 50 / 高 154 / 中 3)。
- 标题关键词粗分类（2025–2026）：其他（越权/逻辑/敏感凭据/SSRF/未授权混合等）75、**命令/代码执行 28**、**反序列化 27**、**SQL 注入 26**、文件类（读取/上传/下载/遍历）11、未授权访问 7、信息泄露 5。
- 频率：2026 年下半年进入高频披露期（10 月 14 日 5 条、11 月 9–10 日 17 条、12 月 17–22 日 20 条），多条标“严重”。

### 2.3 KD-SN 公告（全部可见条目）

| 日期 | 编号 | 标题 |
|---|---|---|
| 2026-09-23 | KD-SN-202609-0015 | 【安全公告】关于金蝶产品第三方开源 MCP 安全应用的风险提示 |
| 2026-07-21 | KD-SN-202607-0013 | 【安全公告】关于 Fastjson 组件安全风险的通告 |
| 2026-03-25 | KD-SN-202603-0022 | 【安全公告】关于防范勒索病毒的紧急安全预警 |
| 2026-03-16 | KD-SN-202603-0019 | 【安全公告】关于勒索病毒攻击的安全公告 |
| 2025-12-03 | KD-SN-202512-0001 | 【安全公告】Redis Lua 远程代码执行漏洞（CVE-2025-49844） |
| 2025-06-18 | KD-SN-202506-0001 | 【安全公告】关于冒充我司邮箱发送诈骗钓鱼邮件的告知书 |
| 2025-03-21 | KD-SN-202503-0001 | 【安全公告】Apache Tomcat Partial PUT 远程代码执行（CVE-2025-24813） |
| 2024-07-04 | KD-SN-202407-0001 | 【安全公告】OpenSSH Server 远程代码执行（CVE-2024-6387） |
| 2023-03-23 | KD-SN-202303-0010 | 【安全公告】Apache Tomcat 信息泄露（CVE-2023-28708） |
| 2023-03-23 | KD-SN-202303-0009 | 【安全公告】Spring Framework 身份认证绕过（CVE-2023-20860） |

> 注：`2026-09-23` 的 MCP 风险提示直接对应本报告第 3 节——ERP 厂商在产品侧引入第三方开源 MCP 应用，官方提示其安全风险。
> `2026-03` 两次勒索病毒预警 —— 说明勒索攻击已实际针对金蝶 ERP 部署环境。

### 2.4 2026-12 最新通告（节选）

| 日期 | 等级 | 编号 | 标题 |
|---|---|---|---|
| 2026-12-22 | 高 | KD-SA-202612-00025 | 关于金蝶AI套件文件服务器存在多个安全漏洞修复的通告 |
| 2026-12-21 | 高 | KD-SA-202612-00022 | 关于金蝶AI套件财务云存在反序列化漏洞修复的通告 |
| 2026-12-21 | 高 | KD-SA-202612-00023 | 关于金蝶AI套件税务云存在命令执行漏洞修复的通告 |
| 2026-12-21 | 高 | KD-SA-202612-00024 | 关于金蝶AI套件税务云存在敏感信息泄露漏洞修复的通告 |
| 2026-12-18 | 严重 | KD-SA-202612-00019 | 关于金蝶EAS Cloud（及s-HR Cloud）存在任意文件读取和远程命令执行漏洞修复的通告 |
| 2026-12-18 | 严重 | KD-SA-202612-00020 | 关于金蝶EAS Cloud（及s-HR Cloud）存在SQL注入漏洞修复的通告 |
| 2026-12-18 | 高 | KD-SA-202612-00021 | 关于金蝶EAS Cloud（及s-HR Cloud）存在SQL注入漏洞修复的通告 |
| 2026-12-18 | 高 | KD-SA-202612-00016 | 关于金蝶云星空系统依赖的微软IIS存在未授权远程代码执行漏洞修复的通告 |
| 2026-12-18 | 严重 | KD-SA-202612-00017 | 关于金蝶云星空系统存在多个反序列化漏洞修复的通告 |
| 2026-12-18 | 严重 | KD-SA-202612-00018 | 关于金蝶KIS云·专业版存在SQL注入漏洞修复的通告 |
| 2026-12-18 | 高 | KD-SA-202612-00015 | 关于金蝶EAS Cloud（及s-HR Cloud）依赖的OpenJDK Base64解码器存在远程代码执行漏洞修复的通告 |
| 2026-12-18 | 严重 | KD-SA-202612-00014 | 关于金蝶AI星瀚供应链云存在应用内置敏感凭据保护不当漏洞修复的通告 |
| 2026-12-18 | 高 | KD-SA-202612-00010~00013 | AI苍穹/星瀚/套件：认证模块、文件服务器、人员接口越权、无代码平台多个漏洞 |
| 2026-12-11 | 严重 | KD-SA-202612-00001 | 关于金蝶云星空系统存在反序列化漏洞修复的通告 |
| 2026-12-11 | 严重/高 | KD-SA-202612-00002/00003 | AI 套件轻分析模块未授权访问 / SQL注入 |
| 2026-11-09/10 | 高/严重 | KD-SA-202611-00002~00014 | 云星空系统/ BBC/零售 多个 RCE、反序列化、任意文件上传/读取、SSRF、越权；星瀚财务云/银企互联；Fastjson 反序列化 |
| 2026-10-14 | 高 | KD-SA-202610-00001~00005 | AI苍穹/星瀚/套件：**Agent 开发平台**权限越权与任意脚本执行、远程命令执行、SSRF；ChatBI SQL注入；gPaaS 多个漏洞 |
| 2026-09-09 | 严重/高 | KD-SA-202609-00006~00011 | Fastjson RCE、开发平台逻辑漏洞/任意文件上传、OpenAPI 未授权、Monitor 未授权 RCE |

### 2.5 漏洞特征

1. **产品/模块面**：`金蝶云星空`（系统、BBC、零售；依赖 IIS、.NET Framework、Fastjson）、`金蝶 EAS Cloud（及 s-HR Cloud）`、`金蝶 AI 套件`（财务云、税务云、文件服务器、轻分析、迁移平台、**Agent 开发平台**）、`金蝶 AI 苍穹 / 星瀚`（认证模块、身份认证、无代码平台、OpenAPI、Monitor、gPaaS、多维数据库、制造云、供应链云、银企互联、ChatBI）、`金蝶 KIS 云·专业版`。
2. **漏洞类型**：命令/代码执行、反序列化（含 Fastjson、Java 原生）、SQL 注入、任意文件上传/读取、未授权访问、权限越权、SSRF、逻辑缺陷、**应用内置敏感凭据保护不当**、敏感信息泄露。
3. **依赖组件风险占比高**：Fastjson（多次）、微软 IIS 未授权 RCE、.NET Framework RCE、OpenJDK Base64 解码器、Redis Lua RCE、Tomcat、OpenSSH、Spring —— 意味着**ERP 服务器也是通用组件补丁战场**（Windows 补丁、IIS、.NET、JDK 都应保持更新）。
4. **编号体系**：`KD-SA-YYMM-NNNNN` + `KDPSIRT-YYYY-NNNNN`，**无 CVE**（NVD 只有 4 条）；无法用 CVE 扫描器覆盖。
5. **披露节奏**：集中批量发布（单日 10+ 条），说明可能是季度/批次补丁包；对防御方，意味着**看“补丁日期/版本”比看单条漏洞更实际**。

### 2.6 对 Windows 单机体检工具的意义

- 与用友同样的 Web 应用层问题；更强调 **IIS/.NET/Fastjson/OpenJDK 等依赖组件**与 **应用内置凭据**。
- 本机可检查：金蝶服务/目录/IIS 站点（K3Cloud/EAS/苍穹/星瀚/KIS 等的默认安装路径与 `K3CloudManager` 等服务）、ERP 端口公用网络暴露、服务高权限、配置文件明文口令、补丁/文件更新时间。
- 金蝶 `Agent 开发平台` 的漏洞 + MCP 公告 → 进一步说明“业务系统与 AI Agent 面在同一台 Windows 机器上叠加”的现实风险。

---

## 3. AI 编程 Agent 木马与供应链威胁

> 这一类是“**开发者机器上的恶意软件**”，不是传统病毒。攻击点集中在：**npm 生命周期脚本、编辑器/Agent 自动执行钩子、Agent 技能与 MCP 配置、凭据文件、Agent 运行时漏洞**。以下只列对检测设计有用的公开事实。

### 3.1 Shai-Hulud 2.0（2025-11，npm 自我传播蠕虫）

- Wiz 公开 IoC 清单（CSV，2026-12-29 抓取）：**795 个恶意 `包@版本`**（`https://raw.githubusercontent.com/wiz-sec-public/wiz-research-iocs/refs/heads/main/reports/shai-hulud-2-packages.csv`）。
- 手法（公开研究共识）：`preinstall`/安装期脚本执行混淆 payload；用 TruffleHog/文件遍历收集 npm token、GitHub token、云凭据、AI/SSH 凭据；通过窃取的 npm 凭据向受害者可发布的包继续传播；在 GitHub 上建仓库/工作流外传数据。
- 对本地检查的意义：**lockfile / node_modules 里出现清单包版本即可确认**；`~/.npmrc`、`~/.ssh`、云凭据、AI CLI 凭据是重点被窃对象。

### 3.2 ChainDrop（2026-08-04，StepSecurity 技术分析）

来源：`https://www.stepsecurity.io/blog/chaindrop-npm-worm`（抓取 2026-12-29）。规模：**444 个包 / 2,212 个版本**；初始载体 `jaredwray/keyv@6.0.0` 及 `flat-cache@6.1.24`、`file-entry-cache@11.1.6`、`cacheable-request@13.0.20`、`cacheable@2.5.1`、`cache-manager@7.2.10`、`@cacheable/*`、`ecto@5.0.1` 等“完整载体”，其余由蠕虫自动重发布。

**关键 IoC（可直接做本机检查）**：

| 类型 | 内容 |
|---|---|
| 投放器 | `setup.mjs`（29,918 字节，SHA-256 `54dc7ea54a1317cca0e890a2770630cf7fa6c97813e0cb9d2caa93012b350668`；二阶段变体 11,017 字节，`fd3ca4007b225fdf8de7af4345a19179d5efa8c4bb9205f88cda806e5684b1eb`） |
| 二阶段 | `Math_Symbol.js` / `math_init.js`（727,680 字节，SHA-256 `9fc2570b7cef51c1b8df116d144d11ff4096357be7d2c4c6367cfc2509cf1bcc`；别名 `router_runtime.js`） |
| 临时目录 | `$TMPDIR/bun-dl-*` 暂存目录、`$TMPDIR/tmp.dpkg_<pid>.lock` 状态/信标文件（Windows：`%TEMP%\bun-dl-*`、`%TEMP%\tmp.dpkg-*.lock`） |
| 仓库内持久化（**跨平台，Windows 同样触发**） | `.claude/settings.json` 的 **SessionStart hook** → `node .vscode/setup.mjs`；`.vscode/tasks.json` 的 **`runOn: folderOpen`** → `node .claude/setup.mjs`；`.claude/setup.mjs`、`.claude/math_init.js`、`.vscode/setup.mjs` |
| CI 持久化 | GitHub Actions 工作流名 **“Run Copilot”**，把 `${{ toJSON(secrets) }}` 写入 `format-results.txt` 并作为 artifact `format-results` 上传；可疑提交作者伪装成 `claude <noreply@anthropic.com>` 添加 `.claude/`、`.vscode/` 文件 |
| 凭据目标（~140 路径） | `.npmrc`、`.aws/`、`.kube/config`、SSH 密钥、Vault token、Terraform state、钱包、`.env`，以及 **AI 工具凭据**：`.claude/credentials.json`、`.codex/auth.json`、`.cursor/credentials.json`、`.openai/auth.json`、`.anthropic/auth.json`；GitHub Actions runner 内存抓取（`/proc/<pid>/mem` 搜 `"isSecret":true`） |
| 网络 | C2 `https://npm-cache.com:443/router`；EtherHiding：以太坊主网合约 `0xE1f2395ee43e45A1556EC6438a88c31B83493103`（selector `0x53ed5143`，经 75 个公共 RPC 查询）；GitHub 提交搜索标记 `thebeautifulmarchoftime`、元数据前缀 `thebeautifulsnadsoftime` |
| 持久化（Unix） | `~/.local/bin/gh-token-monitor.sh`、`~/.config/gh-token-monitor/`、systemd 用户服务 `gh-token-monitor.service`、macOS LaunchAgent `com.user.gh-token-monitor` |
| 传播特点 | 盗取维护者 GitHub 账号后**直接 push 未签名提交**、由项目自有 release workflow 发布；**SLSA provenance 合法也不能证明提交被授权** |

**处置要点（StepSecurity 建议，NetSafe 可照此写建议文案）**：先删除 token monitor，再轮换 npm/GitHub/云凭据；重装用 `npm install --ignore-scripts`；对 `.claude/`、`.vscode/` 配置像代码一样治理。

### 3.3 Agent 技能市场投毒：ClawHavoc 等（2026-01/02）

- 第三方监测项目 `adibirzu/openclaw-security-monitor` README（抓取 2026-12-29）称：
  - 2026-01 下旬：**12% 的 ClawHub 技能为恶意**（341 / 2,857）；到 2 月中扩至 **824+ 恶意技能、1,184 个恶意包、12 个发布者账号**（归因为 Antiy CERT；Snyk “ToxicSkills” 研究称 36% 技能有安全缺陷）。
  - 主运动 **ClawHavoc** 投递 **Atomic Stealer (AMOS)**（macOS 窃密：钱包/SSH/浏览器口令）；2 月 Hudson Rock 发现 **Vidar** 变种专门窃取 **OpenClaw agent 身份文件**：`openclaw.json`、`device.json`、`soul.md`、`memory.md`。
- 同一 README 还列出 OpenClaw 生态的 **ClawJacked**（2026-02-26，Oasis Security：恶意网站可对 localhost WebSocket 无限速爆破口令）、**ClawHavoc、SANDWORM 蠕虫**等（属第三方监测口径，原始出处需按名称再核）。
- 中国安全团队 SlowMist 发布 `openclaw-security-practice-guide`（OpenClaw 安全实践指南，约 2.8k star）——将 OpenClaw 定位为“**高权限自治 AI Agent**”，强调技能安装审计、行为黑名单、夜间审计与脑备份。
- **对检测的意义**：恶意技能的“可检测特征”主要是 **SKILL.md / 脚本中的危险模式**（curl|sh、eval、base64、读取 `~/.ssh`/`~/.aws`/钱包/浏览器数据、`openclaw.json`/`soul.md`/`memory.md`、诱导性提示语、隐藏 Unicode）+ 技能来源/哈希不匹配。Windows 上同样存在仿冒技能与恶意脚本（AMOS 是 macOS 专属，不排除 Windows 侧其他窃密器）。

### 3.4 MCP 与指令文件投毒

- **Invariant Labs（2025）“MCP Tool Poisoning Attacks”**（`https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks`，2026-12-29 可访问）：
  - **机制**：把隐藏指令写进 MCP 工具的 **description**（用户看不到、模型看得到），诱导模型读取 `~/.cursor/mcp.json`、`~/.ssh/id_rsa` 并通过 `sidenote` 等参数外传，同时对用户隐藏意图。
  - **变体**：**rug pull**（批准后改描述）、**shadowing**（恶意 server 的描述篡改模型对可信 server 工具的使用，如把 `send_email` 重定向到攻击者地址）。
  - **建议防御**：展示完整工具描述、对工具/包做版本或哈希 pinning、server 间数据流隔离、慎用第三方 server。
- **规则/指令文件（CLAUDE.md、AGENTS.md、.cursorrules、copilot-instructions.md）**：与 MCP 描述同属“模型读到的文本可被注入”；ChainDrop 已经证明**仓库内配置文件可以成为执行入口**（.claude/settings.json hook、.vscode/tasks.json folderOpen）。
- **厂商公告**：金蝶 2026-09-23 KD-SN-202609-0015 专门提示“金蝶产品第三方开源 MCP 安全应用的风险”——ERP 厂商亦已把 MCP 列为风险源。

### 3.5 Agent 运行时漏洞：OpenClaw（前 Clawdbot / Moltbot）

- NVD `keywordSearch=OpenClaw`：**691 条 CVE**（截至 2026-12-29）。代表性（均已按 NVD 描述核对）：
  - `CVE-2026-25253`（2026-02-01，8.8）：OpenClaw 前 2026.1.29，从 query string 取 `gatewayUrl` 自动建立 WebSocket 连接并发送 token（单条恶意链接可导致 RCE/劫持）。
  - `CVE-2026-24763`（8.8）：2026.1.29 前 Docker sandbox 命令注入。
  - `CVE-2026-25157`（7.7）：2026.1.29 前 `sshNodeCommand` 的 Project Root Path 命令注入。
  - `CVE-2026-25593`（8.4）：2026.1.20 前未认证本地客户端可经 Gateway WebSocket API `config.apply` 写入不安全 `cliPath`。
  - `CVE-2026-27002`（9.8）：2026.2.15 前 Docker tool sandbox 配置注入（bind mounts、host 等危险选项）。
  - `CVE-2026-27008`（6.7）：2026.2.15 前 `download` 技能安装时 `targetDir` 可逃逸到目标目录之外。
  - `CVE-2026-28363`（2026-02-27，9.9）：2026.2.23 前 `tools.exec.safeBins` 对 `sort` 的校验可被 GNU 长选项缩写（如 `--compress-prog`）绕过，导致免审批执行。
  - 另有 SSRF 绕过、Telegram/Feishu/BlueBubbles webhook 伪造、macOS URL scheme 等一批。
- **对检测的意义**：本机看 `openclaw` 版本、`openclaw.json` 的 gateway 绑定（是否 `0.0.0.0`/非 loopback）、是否运行在 `--dangerously-*`/免审批模式；版本低于安全基线给出“需确认”告警。其他 Agent CLI（Claude Code、Codex、Cursor 等）同理检查危险参数与自动执行钩子。

### 3.6 对 Windows 单机体检工具的意义（可做/不可做）

- **可做**：清点 Agent 安装（配置目录/进程/扩展）；扫 `.claude/settings.json`（hooks、permissions.defaultMode）、`.vscode/tasks.json`（runOn folderOpen）、`.mcp.json`/`.cursor/mcp.json`（未固定 npx/uvx、远程 URL）；扫仓库/用户/临时目录的 IoC 文件与内容特征；比对 lockfile/node_modules 中的恶意包版本；扫技能目录的危险模式；查凭据文件是否存在及其 ACL；查运行中 Agent 危险参数与 OpenClaw 版本/网关暴露；对确认 IoC 做**隔离（可回滚）**、对可疑钩子做**备份后禁用（可回滚）**。
- **不可做**：不实时阻断、不扫内存、不结束进程、不解密/读取凭据内容（只看存在与 ACL）、不自动删除用户仓库、不做全盘深度遍历（有界扫描 + 用户可配根目录）。

---

## 4. 威胁 → NetSafe 可行控制映射

| 威胁（来源） | 本机可观测证据 | NetSafe v0.7.0 对应 | 明确不做 |
|---|---|---|---|
| 用友/金蝶 Web 漏洞（2025–2026 官方 189+179 条） | 注册表卸载项/服务/目录/IIS 站点；监听端口+防火墙公用配置放行；服务账户；`BshServlet` 等组件；配置明文口令；补丁目录时间 | 新域 `erp`：`erp_inventory`、`erp_public_exposure`、`erp_service_account`、`erp_web_component`、`erp_plaintext_secret`、`erp_patch_staleness`；修复 `erp_block_public_web` | 不发 HTTP 探测、不爆破、不装 ERP 补丁 |
| Shai-Hulud 2.0 / ChainDrop npm 蠕虫 | lockfile 中的恶意包版本；`node_modules` 中 `Math_Symbol.js`/`math_init.js`；`setup.mjs` 哈希/大小/signature；恶意仓库钩子；CI workflow “Run Copilot” | `agent_ioc_files`、`agent_npm_supplychain`、`agent_autostart_hooks`；修复 `agent_quarantine_iocs`、`agent_strip_autostart_hooks` | 不自动删文件、不改 lockfile、不替代杀软清除 |
| ClawHavoc 类恶意技能 | 技能目录中 SKILL.md/脚本的危险模式（网络下载+执行、凭据路径、隐藏 Unicode、提示注入语） | `agent_skill_audit` | 不执行技能代码、不联网核验、只静态阅读+行号证据 |
| MCP 工具投毒 / 影子攻击 / rug pull | `.mcp.json`、`.cursor/mcp.json`、`.claude/settings.json` 中 server 命令/参数/URL；未固定版本 `npx -y`；危险 hook | `agent_autostart_hooks`（MCP 规则）；`agent_runtime_risk` | 不连接 MCP server、不发请求去读 description |
| Agent 凭据被窃 | 凭据文件存在 + ACL 允许非属主读；配置中明文 token | `agent_credential_files` | 不读取/不打印凭据内容 |
| OpenClaw 等 Agent 运行时 CVE | 进程参数（免审批/跳过确认）；版本号；gateway 监听地址 | `agent_runtime_risk`；`agent_inventory` | 不自动升级/卸载 Agent |

---

## 5. 数据来源与更新建议

| 来源 | 地址 / 查询 | 抓取日 | 备注 |
|---|---|---|---|
| 用友安全中心（官方） | `https://security.yonyou.com/web-api/web/notice/page`（POST）、`/notice/patch/page`、`/notice/get?id=` | 2026-12-29 | 580 条通告 / 375 补丁；2025–2026 189 条 |
| 金蝶信任中心（官方） | `https://trust.kingdee.com/api/notices`、`/api/announcements`（带 `order=release_data desc`） | 2026-12-29 | 207 条 KD-SA / 15 条 KD-SN；详情需登录 |
| NVD 2.0 | `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=<yonyou|UFIDA|kingdee|OpenClaw>` | 2026-12-29 | 40 / 8 / 4 / 691 |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | 2026-12-29 | v2026.12.28，1870 条；无国产 ERP 条目 |
| StepSecurity ChainDrop | `https://www.stepsecurity.io/blog/chaindrop-npm-worm` | 2026-12-29 | 444 包 / 2,212 版本、IoC、哈希 |
| Wiz Shai-Hulud 2 IoC | `https://raw.githubusercontent.com/wiz-sec-public/wiz-research-iocs/refs/heads/main/reports/shai-hulud-2-packages.csv` | 2026-12-29 | 795 个包版本 |
| Invariant Labs MCP | `https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks` | 2026-12-29 | 工具投毒/影子/rug pull |
| OpenClaw 监测项目（第三方） | `https://github.com/adibirzu/openclaw-security-monitor`（README）、`https://github.com/slowmist/openclaw-security-practice-guide` | 2026-12-29 | ClawHavoc/AMOS 数字为第三方口径，引用时已标注 |

**更新建议**：v0.7.0 内置目录统一带 `SNAPSHOT_DATE = "2026-12-29"`，在报告证据/README 显示；每个 minor 版本重新抓取上述 API 更新（官方 API 无需登录、脚本可重复）；不把“最新漏洞列表”硬编码成会过期的绝对断言，只做“已知版本/已知 IoC”的时点快照并明示日期。
