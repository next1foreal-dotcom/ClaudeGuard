# ClaudeGuard

Windows 上的 Claude / Codex 网络保护启动器与常驻监测面板，包含首次配置向导。仓库提供源码、启动脚本及 1.0.20 单文件 Windows x64 EXE 构建流程。

## 功能

- 启动前核验程序组件、防火墙、IPv6、FlClash 路由与批准出口。
- 对已登记客户端的可执行文件阻断非回环直连，并通过本机 HTTP 代理启动受管会话。
- 使用 Windows Job Object 管理受管进程；代理、路由或保护核验异常时停止该会话。
- 展示代理出口、直连对照、DNS 解析路径、隔离浏览器 WebRTC 抽检、第三方网段信誉与系统环境。
- 可调整尺寸、置顶、切换完整面板 / Widget；深色与浅色磨砂主题及窗口尺寸可保存。
- 启动保护核验直接展示，红绿状态区分通过与异常；隐藏滚动条，保留鼠标滚轮。
- 可选的浏览器 / Codex UDP 直连阻断及移除入口。
- 本地 Lucide 矢量图标，统一描边与点击区域；浅色主题使用不透字的柔和浅灰底、深色文字与细微磨砂纹理；深色保持原有炭黑色，两种主题的内容底均不透明，圆角外仍透明，保持连续面板与清晰红绿状态；现有透明窗口使用纹理表现磨砂质感，未启用原生桌面背景模糊；设置集中于顶部，底部仅保留重新检查与启动 / 停止会话。顶部独立减号按钮可最小化到任务栏；双箭头在完整面板与紧凑窗口之间切换，设置菜单也保留最小化入口。

## 当前要求与限制

仅支持 Windows 10 / 11 x64，需要系统 .NET Framework 4.8。面板使用 Windows PowerShell 5.1、WPF 与系统 curl；路由审计需要 Python 3 和 PyYAML；隔离浏览器抽检需要 Edge 与安装于标准位置的 Node.js。

配置向导支持 Windows x64、FlClash 和 v2rayN（sing-box）的配置审计。自动发现已安装的 Claude Code、Claude Desktop、Codex CLI、Codex Desktop、常见代理客户端与回环 HTTP 端口；仅登记用户选中的原生程序，不要求同时安装两种 Claude 客户端。共享 `node.exe` 不作为客户端登记；无法解析原生入口的脚本安装会明确提示未支持。端口不限于 7890，SOCKS 端口和带账号密码的代理 URL 不接受。发现其他代理客户端不代表其路由已核验；FlClash 需要有效配置和所选服务共用的固定节点；v2rayN 当前支持 sing-box 单一生成配置、回环 mixed/http 入站、同进程的回环控制 API 与固定代理链。端口所有者、运行模式、配置变化和完整 detour 链均需核验。Xray、动态 selector/urltest、本地二级代理或无法解析的先行规则明确拒绝，不会套用 FlClash 结论。

此工具只保护已登记程序以及通过工具启动的受管会话。检测周期存在延迟，因此直连阻断依赖事先生效的防火墙规则。规则更新、代理自身的上游行为以及未登记程序不应被当作已经覆盖。

WebRTC 的 UDP 规则状态只取本次抽检浏览器的完整程序路径，不再被其他客户端缺少可选规则的状态覆盖。WebRTC 抽检不代表日常浏览器或 Claude 的全部网络行为；空候选本身不证明没有泄漏。第三方信誉评分不来自 Claude，不能预测账号状态。IP 地理数据库、语言和时区也不能证明物理位置或账号安全。

启动保护标题只表示已完成的程序、防火墙、路由与出口核验；第三方检测服务不可用单独展示，不能据此判断保护失败或无泄漏。DNS 完成观测与第三方评分成功取得时显示绿色及明确的“已观测 / 参考分”标签；绿色只表示该项采集完成，不表示无泄漏或账号安全。WebRTC 无公网候选时，仅在本次浏览器 UDP 阻断规则实际核验通过后，才将“UDP 阻断已核验”标为绿色；空候选且规则未核验保持中性。环境区对照系统、隔离 Edge 实测、代理出口 IP 归属地的 IANA 时区：三方标识一致为绿色，不一致为红色，缺失或过期为未核验；这不作为启动保护通过条件。Windows 名称通过本机 Node.js / ICU 读取为 IANA 标识，缺少 Node.js 时保留 Windows 名称但不判定一致。DNS 详情补充 Chrome / Edge 本地 DoH 策略（不代表有效策略或真实浏览器解析路径）及受管 curl 探针的 IPv4 / IPv6 直连与失效代理抽检。直连测试仅在前后对照均可达时记录拒绝观测；IPv6 不可用、超时或解析失败不会被说成全局无泄漏。失效代理使用独占的未监听回环端口，不关闭真实代理客户端。测试不覆盖代理上游回退，也不替代每个客户端的防火墙核验。

字体、设备、Emoji、语言和区域格式是弱环境线索，不应为了降低启发式分数修改或删除。工具不提供 Claude 官方判定、封禁概率或十项环境评分；不会自动屏蔽 DNS SVCB / HTTPS（64 / 65）记录。

## 首次配置

1. 下载 [发布页](https://github.com/next1foreal-dotcom/ClaudeGuard/releases) 的 `ClaudeGuard-1.0.20-win-x64.exe` 并双击；源码用户可运行 `Open-ClaudeGuard.cmd`。没有完成配置时自动进入向导，扫描已安装程序、代理客户端和 HTTP 端口。选择需要保护的程序；核对代理地址。
2. 点击“检测出口”。工具按实际 HTTP 端口识别 v2rayN / FlClash，并检查对应分流与节点，要求所选服务的检测端点返回相同 IPv4 / 地区，展示出口、地区和节点。检测值不会自动变成批准值。
3. 勾选出口确认，点击“启用保护”。再次比对检测结果后，请求一次 Windows 管理员授权，登记所选程序的 IPv4 / IPv6 非回环直连阻断规则，完成路由、出口、程序与防火墙核验，最后保存配置并进入面板。管理员操作必须由同一 Windows 用户完成。

缺少 Python + PyYAML 时，可勾选准备工具专用组件；只通过所选 HTTP 代理从 Python / PyPI 官方文件源下载，验证 `runtime-lock.json` 的 SHA256 后安装到本地 `.state/runtime`。不修改系统 Python 或 PATH。此下载仅提供路由核验组件。

启用保护时会显示复查出口、等待管理员授权、规则登记进度和完整核验阶段，以及已用秒数。防火墙核验可能需要几分钟；只有完整核验成功后才保存新配置。

确认页等待超过 5 分钟仍可勾选并点击“核验并启用保护”。启用前必须重新检测；出口、节点、程序及路由均与所见结果完全一致时继续，否则显示新结果并要求重新确认。配置失败会恢复确认页面的提示；向导背景保持可读，不透出其他窗口文字。程序和代理选择会保留，尚未确认的出口不会成为批准值。

配置会记住；下次直接打开面板。程序的路径、版本或文件元数据变化时，启动与会话核验会拒绝继续，提示更新保护。面板设置提供“更新保护”和“重新配置”。更新已选程序会重新请求管理员授权；出口或节点变更需重新检测和确认，工具不会自动接受新出口。

先前配置保持兼容。安装或安装后核验失败不会替换旧配置；后者失败时新直连阻断规则仍保留。常驻监控使用 Windows Job Object 停止由工具启动的会话；网络断开时的直连阻断依赖已经生效的防火墙规则，不依赖轮询关闭进程。

可选的浏览器 UDP 阻断会影响已发现浏览器的 UDP 功能，向导默认不启用。`Remove-Protection.cmd` 与 `Remove-Browser-UDP.cmd` 分别移除对应工具规则；不撤销此前手动修改的代理、IPv6 或定位设置。新版对所选程序同时阻断 IPv4 / IPv6 直连，不自动修改整机 IPv6 开关。

`guard-config.example.json` 仅供开发或手动配置参考，文档 IP 和零值节点指纹不能用于真实保护；新用户不需要复制这个文件。

## 隐私与数据

仓库仅包含源码与脱敏配置示例。真实 `guard-config.json`、`.state`、浏览器抽检配置、日志、备份和本机预览均不纳入版本控制。

出口时区查询依次尝试 IPinfo、ipwho.is、ipapi.co，始终使用同一配置 HTTP 代理；必须与本轮保护出口 IP 一致，失败不会回退直连或自动批准新出口。若诊断 API 按域名建连失败，仅对 IPinfo、ipwho.is、ipapi.co、NetCoffee 这四个固定主机尝试同一受管 HTTP 代理下的 Cloudflare DoH IPv4 解析，最多尝试两个公网地址；保留原 HTTPS 主机名、SNI 与证书校验。不会替换唯一 DNS 探测域名的解析器、启动保护 trace 路径或修改系统/代理配置。系统时区或代理地址改变时重新采集；超过 11 分钟的环境读数不能判定一致。浏览器读数仅代表隔离抽检，不代表日常浏览器或 Claude 客户端。DNS 和信誉检测仍使用原服务，不把地理信息查询当成它们的备用结果。

诊断会请求 IPinfo、ipwho.is、ipapi.co、Cloudflare trace、NetCoffee、Google / Cloudflare STUN 等第三方服务。完整出口与结果记录在本机 `.state`；界面的“隐藏 IP”仅遮盖展示，不会删除本地记录，也不会隐藏诊断请求中的出口。

## 开发验证

安装 Python 依赖：

```powershell
python -m pip install -r requirements.txt
python -m unittest -v test_route_audit.py
```

UI 展示与控件回归需要本地 `guard-config.json` 和 `.state` 目录：

```powershell
New-Item -ItemType Directory -Path .state -Force
powershell.exe -NoProfile -STA -File .\ClaudeGuardUI.ps1 -UiSmokeTest
powershell.exe -NoProfile -STA -File .\GuardSetupUI.ps1 -UiSmokeTest
powershell.exe -NoProfile -File .\Test-GuardSetup.ps1
powershell.exe -NoProfile -File .\Test-GuardEgress.ps1
powershell.exe -NoProfile -File .\Test-PanelDiagnostics.ps1
```

`Test-ClaudeGuard.ps1` 是依赖真实本机配置、防火墙与网络的集成检查；不要把它当作无网络单元测试或在未配置机器上运行。静态检查和模拟事件测试不代替真实桌面操作验收。

## Windows x64 EXE 发布构建

`packaging\Build-Release.ps1` 构建 1.0.20 的单文件 Windows x64 GUI 启动器。脚本只把受控的运行时 allowlist、图标和许可文件嵌入 EXE；真实 `guard-config.json`、`.state`、日志、测试脚本和发布者机器数据不会进入 payload。默认要求 Git 工作区干净，候选构建可明确使用 `-AllowDirty`：

```powershell
powershell.exe -NoProfile -File .\packaging\Build-Release.ps1
# 候选构建（会在 receipt 中记录 sourceDirty=true）
powershell.exe -NoProfile -File .\packaging\Build-Release.ps1 -AllowDirty
powershell.exe -NoProfile -File .\packaging\Test-Release.ps1
```

产物位于 `dist\v1.0.20-<source-sha-prefix>\`：`ClaudeGuard-1.0.20-win-x64.exe`、`SHA256SUMS`、`release-receipt.json`、`sourceSHA.txt` 和 `sourceSHA.sha256`。EXE 未数字签名，Windows 可能显示发布者未知；SHA256 用于校验下载文件。EXE 首次运行把已验证 payload 原子展开到 `%LocalAppData%\ClaudeGuard\versions\1.0.20-<payload-hash-prefix>\`，再用 Windows PowerShell 5.1 启动面板；`--reconfigure` 由 appdir 中复制的 `ClaudeGuard.exe` 转发。`--verify-only` 与 `--extract-only` 仅用于本地验收。

这是源码的启动器封装，不会把可选依赖变成离线内置服务：真实路由审计仍需要 Python 3 + PyYAML，浏览器抽检仍需要 Edge 与标准位置的 Node.js；向导会按现有流程发现并提示这些依赖。构建和测试不会发起 Claude/账号网络请求，也不会修改防火墙或主机设置。

## 后续计划

- 在不继承发布者机器数据的前提下制作安装包。

## 图标许可

界面图标来自 [Lucide](https://lucide.dev/)，对应官方源版本记录在 `icons/lucide.json`。转换为 WPF 矢量几何后随程序离线加载；保留原始 ISC / MIT 许可于 `icons/LICENSE.txt`。

DNS 诊断在 NetCoffee 无观测时，使用 dnsleak.dev 返回的一次性测试域名经同一 HTTP 代理观测 A / AAAA 解析器；查询结果绑定本次会话与已确认出口。测试域名不预解析、不绕过证书校验，空结果保持未确定。第三方 IP 评分和无公网 WebRTC 候选均不等于全面安全通过。

## 1.0.14 回归检查

- 检查被阻断后标题仍停在“核验中”：汇总现在随 ready / blocked / stopped 阶段更新；修改状态映射时运行两个配置的 UI smoke，覆盖被阻断、结束与后台组件更新。
- 四客户端窄窗口缺少明显的最小化入口：顶部独立减号保留原有功能；四客户端在深浅两主题、480×720 与 420×560 下检查无重叠，并通过真实点击事件测试最小化及紧凑恢复。
- 数据存在却一律灰色：采集完成与保护通过使用不同语义，DNS / 参考分不使用保护通过勾号；空 WebRTC 候选不得替代 UDP 规则核验。修改诊断展示时运行 Test-PanelDiagnostics.ps1 与 UI smoke。
- 定位显示滞后：直接读取整机和当前用户权限，每 5 秒本地更新，任一 Deny 即显示关闭，不等待网络任务；未知权限不推断。
- 快照读写竞争会使 File.Replace 报占用并结束监测：读端允许共享替换，对替换瞬间的 IO 错误做有限等待；既有诊断测试调用真实写入函数连续发布 750 次，验证读到完整 JSON 且写入任务正常完成。

## v2rayN（sing-box）适配与验收边界

- 自动识别实际监听 HTTP 端口的 v2rayN sing-box；绑定核心启动参数中的唯一配置文件，并核对该配置在核心启动后未被改写。不会读取旧 FlClash 配置代替 v2rayN 路由证明。
- 回环 Clash API 必须和 HTTP 入站属于同一核心进程。仅执行本机 GET /configs，凭据仅在内存使用、不写入报告。模式变为 Direct、配置或进程变化时停止受管会话。
- 按 sing-box 官方规则分组及顺序分析所选 HTTPS 443 域名，包括原生客户端与受管探针；依赖未知地址/规则集的分支保留为可能路径，不忽略后继续判通过。只有唯一固定远程代理及其完整 detour 链才能建立节点指纹。依据：[Route Rule](https://sing-box.sagernet.org/configuration/route/rule/)、[Dial Fields](https://sing-box.sagernet.org/configuration/shared/dial/)。
- 配置向导识别 v2rayN 时默认仅选择 Claude；用户仍需检查出口、明确确认并完成管理员防火墙登记。选择不等于批准新节点或出口，不自动修改代理路由。
- 复归检查：python -m unittest -v test_route_audit.py test_singbox_audit.py；powershell.exe -NoProfile -File Test-V2rayN.ps1；原有设置及 UI smoke。覆盖 OR 分组、未知 IP 规则、固定链变更、不同进程路由、Direct 模式、端口变化、无确认不落盘、旧 FlClash 批准不再用于 v2rayN。
- 使用工具自带嵌入式 Python 时，通过脚本绝对路径加载同目录审计模块，不依赖系统 Python 的默认 sys.path。修改模块拆分时须同时检查工具自带 Python。
- 2026-10-27 实机只读核验确认：当前配置的两个 MCP 域名缺少明确优先代理规则，原配置应拒绝完整通过；在内存副本中仅扩展现有 Claude 域名规则后，7 个域名均可确认同一固定代理链。副本验证不代表真实配置已修改或受管会话验收完成。

## 1.0.14 配置向导完成交接回归

- 实机 Probe 结果已成功写入，但旧向导仍锁定：旧 UI 以 Process.HasExited 为读取结果的唯一入口。改为优先消费本次操作对应的完整终态结果；结果写入中继续等待，完整失败也释放重试，任务退出且无结果则显示失败。保留进程句柄，避免遗漏短命进程的结束状态。
- 根因边界：完成结果存在且界面未消费有实机证据；退出标志滞后的门控问题由回归用例复现，不把未直接读取的旧进程对象内部状态当作已观测事实。
- 所有模式调用真实 Poll-SetupWorker；移除 UI smoke 中复制的进度函数，以免测试覆盖生产实现。覆盖成功 Probe、失败 Probe、部分 JSON、Discover、任务已退出但缺结果，且获取结果不自动确认出口。
- Probe / Discover 等待期间显示已用时间。正常 EXE 验收不仅等 setup-result 文件，还必须看到 setup-ui-state 确认界面已消费结果并解除忙碌。
- 下次修改后台任务/退出判断时，运行 GuardSetupUI.ps1 -UiSmokeTest 及 packaging/Test-Release.ps1；仅有后台结果文件或独立候选检查成功不能证明向导可继续。
## 1.0.16 确认页等待与启用前复核

- 已复现等待超过五分钟后复选框被禁用的问题。确认页现在保留交互，旧结果不直接作为安装批准；明确勾选后启用操作先生成新候选，逐项比较 ReviewHash 和 RoutingSHA256，完全相同且新候选仍在时效内才请求管理员安装。
- 新候选不同则在任何安装之前返回 ReviewCandidate；UI 展示新出口并清空勾选，不能沿用旧确认。未确认、不同用户、内容被改动或新的复核本身过期仍然拒绝。
- 保存并恢复已看到的确认页以支持更新/重开；恢复只展示，绝不自动勾选或批准，启用仍经过同样的新鲜复核。
- 既有测试覆盖旧页面仍可点击、未勾选的路由点击不能安装、同值新鲜复核后继续、节点变化零安装并返回新结果、新候选必须新鲜、变更结果必须重新勾选。下一次修改审批时效或 UI 状态时执行 Test-GuardSetup.ps1 与 GuardSetupUI.ps1 -UiSmokeTest，再以真实安装包检查可操作状态。
## 1.0.16 Windows 路径绑定修复

路由审核按实际文件身份比较保存路径和运行路径，避免 v2rayN 路径大小写导致误报。不同文件（即使内容相同）、缺失文件和未核验进程仍拒绝。回归见 test_singbox_audit.py 的 file_binding 测试；必须同时验证真实嵌入式 Python 和已安装配置。网络超时与路由审核分别报告，不把路径修复当作出口已连通。

## 1.0.17 慢代理握手超时修复

- 错误：固定 2 秒连接/TLS 门槛及旧 8 秒总预算会拒绝仍能正常完成的代理 trace。实机对比中，同一路由的握手约 5.11–8.01 秒，总请求约 8.00–12.15 秒；这是慢连接误判证据，不代表所有历史失败都是同一原因，也不改变节点变更需要重新确认的规则。
- 修正：首次配置与示例总预算 15 秒；连接/TLS 最多 12 秒且不得超过总预算。Get-GuardConfig 接受 1–15 秒整数；启动、持续保护核验及面板同一受保护 trace 采用同一预算。超时仍失败，错误出口、国家、缺失结果仍拒绝，没有新增重试或直连回退。可选 DNS/IP/WebRTC 服务保持各自有界预算，不由 AI trace 成功推断可用。
- 旧配置不会自动改写。更新后若 ProbeTimeoutSeconds 仍为 8（或更小），备份 guard-config.json 并核对哈希后仅将该字段改为 15；确认 Approval、Clients、Proxy、RoutingPin 及其他字段逐项相同，再走正常完整检查。这个预算字段不属于出口确认指纹；它不批准任何新出口或节点。
- 下次修改超时或 trace 调用链：运行 Test-GuardSetup.ps1、Test-PanelDiagnostics.ps1、Test-V2rayN.ps1 及 packaging/Test-Release.ps1。新增回归调用真实 egress/面板入口，以有界延迟传输模型验证旧短预算拒绝、新预算通过及失败仍拒绝；该离线模型不模拟完整 TLS 栈。另须在已安装版本通过正常完整检查与实际启动按钮状态核验，软件包测试不能替代该验收。
## 1.0.18 更新保护后自动完整重检

- 已复现成功更新保护后四项仍待检查、启动被禁用的问题：旧主界面仅结束安装 worker，没有启动完整 Check。修复后成功安装会释放并 Dispose 旧 worker，重新读取当前配置中的程序清单，再自动启动一次普通 Check。四项检查成功之前不授予 Ready，原有节点、出口及防火墙校验继续执行。
- 客户端按 ID 保留原显示顺序和当前选择，程序路径/版本等清单数据取自新配置。配置无法读取或选中客户端集合发生变化时保持阻止，要求重新配置；安装失败或取消不会自动重检，仍可重试。
- 复归落点：ClaudeGuardUI.ps1 -UiSmokeTest 在 legacy 和四客户端配置下都直接调用生产 Poll-Backend 与 Begin-Backend，只替代进程启动边界。覆盖成功安装只启动一次 Check、旧 worker 已释放、旧错误清除、配置和客户端身份更新、反复 timer 不重复启动、完整 Check 才启用四项和启动按钮、安装失败/取消无续跑、失败或不完整 Check 仍阻止、不可读新配置不沿用旧快照。测试不复制生产完成函数。
- 下次改安装完成/后台轮询/配置刷新时执行上述两种 UI smoke 及 packaging/Test-Release.ps1；实际安装后还须走一次真实“更新保护”，确认无需手动点检查即可自动完成正常 Check，并读回四项通过及启动按钮启用。打包测试不代表已安装实际流程验收。
## 1.0.19 安装前诊断缓存与新完整检查的时间顺序

- 1.0.18 实机 Update Protection 已自动完成 Check，但未通过最终界面验收：21:44:20 的直连路径警告早于安装成功 21:45:20 和完整检查成功 21:46:55；新快照反复携带这个旧诊断，旧代码无条件用它禁用启动。自动重检本身成功不代表界面恢复成功。
- 成功安装读回配置后，先写入现有面板诊断刷新信号，再启动普通完整 Check。路径警告只在自带的有效测量时间严格早于最新完整 Guard 成功时间时，不再否决新的 Ready；历史警告内容仍保留。按路径测量时间判断，不能使用被重新发布的快照时间冒充新测量。新警告、同一时间警告、缺失或不可解析的时间、没有成功完整检查的情况仍阻止启动。
- 新增共用 UI 回归直接调用生产 Apply-PanelSnapshot，覆盖新快照夹带历史警告不误拦截、历史内容仍保留、新/未知警告继续拦截，以及成功安装在 Check 启动前写入真实诊断刷新信号。保留原有失败/取消安装、完整 Check 失败和客户端身份等八项回归。
- 下次改诊断缓存、时间顺序或安装完成链时，运行主 UI 与四客户端 smoke 及 release 验收，并在安装后实际 Update Protection，观察自动 Check、真实四项状态、启动按钮和刷新后的路径结果。软件回归不能宣称当前机器的新直连测量已正常；1.0.19 实机验收仍需独立执行。

## 1.0.20 会话内瞬时探测失败与有界重试

- 错误：已受管会话的一次瞬时 curl 传输失败会结束会话；之前仅调整连接与总超时，未覆盖会话内短暂断流。首次配置、面板完整 Check 和启动前检查仍须逐项严格通过，不能借会话重试取得启动批准。
- 修正：仅运行中的完整检查传入 SessionRetry 与必需的 FastCheck；每个域名最多三次尝试，curl 请求、重试等待和尝试间安全审计共用原有 ProbeTimeoutSeconds（1–15 秒）预算。只重试 28 / 52 / 55 / 56 及不含证书信任失败的 35；证书、出口 IP、国家、缺失字段以及停止、代理或路由安全检查失败仍立即拒绝。预算或次数耗尽后保持 UNVERIFIED，不把未验证出口标为通过，不批准新节点，也不直连回退。
- 预算边界：耗尽时仍必须执行最后一次安全审计，然后才可处理下一个域名；该审计可能额外等待回环 API（10 秒超时），因此 15 秒是每个域名的探测及重试预算，不是包括最终安全审计在内的整个检查墙钟上限。
- 验证落点：Test-GuardEgress.ps1 离线调用真实出口检查与探针传输边界，记录次数和实际时钟，覆盖恢复、耗尽、信任失败、安全回调及多域名聚合；packaging/Test-Release.ps1 核对三份改动源码的展开哈希、逐份篡改拒绝、恢复后的完整性检查和普通 EXE 干净重开。云端 Linux / Windows 执行结果及真实桌面验收在任务记录中单独报告；新增用例不等于已执行通过。
- 下次修改会话检查或状态轮询时，执行 Test-GuardEgress.ps1、Test-GuardSetup.ps1、Test-V2rayN.ps1、Test-PanelDiagnostics.ps1、主界面两种配置的 UiSmokeTest 及 packaging/Test-Release.ps1；实际安装后再核验严格 Check 与运行中 UNVERIFIED 展示、停止和恢复状态。
## 许可证

项目源码按 [MIT License](LICENSE) 开源。Lucide 图标保留原有 ISC / MIT 许可证，见 [icons/LICENSE.txt](icons/LICENSE.txt)。
