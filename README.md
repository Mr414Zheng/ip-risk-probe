# IP Risk Probe

IP Risk Probe 是一个本地 IP 风险诊断工具，用于查询当前电脑公网出口 IP，并基于公开信号生成一份“OpenAI 风格”的地区与风险估算报告。

它不会复刻 OpenAI 内部规则，也不会绕过任何平台风控。它只是把大型在线服务常见的 IP、地理、ASN、代理头、设备上下文和风险加权思路做成可解释的本地工具。

## 功能概览

- 查询当前公网出口 IP
- 聚合公开 IP 情报源
- 接入 getgpt.pro IP 风险信号
- 分析指定 IP
- 解析可信代理链中的 HTTP 请求头
- 采集本机时区、语言、代理环境和 Windows 网络提示
- 输出风险分、判定等级和发现项
- 支持 CLI 表格输出和 JSON 输出
- 提供可选 Streamlit Web UI
- 提供 Windows 一键启动脚本
- 提供 Mac 双击启动脚本，首次自动准备独立环境并打开浏览器
- 区分风险信号与资料完整性，展示每个接口的耗时、失败原因和代理配置

## 项目结构

```text
.
├── ip_risk_probe.py          # 兼容旧用法的 CLI 入口
├── streamlit_app.py          # 可选 Streamlit Web UI
├── start_streamlit_ui.bat    # Windows 一键启动脚本
├── start_streamlit_ui.command # Mac 双击启动脚本
├── requirements-ui.txt      # 浏览器界面依赖
├── PRODUCT.md                # 产品说明文档
└── ipriskprobe/
    ├── cli.py                # CLI 参数解析
    ├── config.py             # 端点、关键词、默认配置
    ├── device.py             # 本机设备和 Windows 网络信号
    ├── headers.py            # 可信代理头解析
    ├── intel.py              # IP 情报解析和汇总
    ├── launcher.py           # Mac 环境准备、浏览器启动和进程清理
    ├── models.py             # 数据模型
    ├── network.py            # 公网 IP、IP 情报和 DNS 查询
    ├── proxy.py              # 代理解析与脱敏
    ├── quality.py            # 情报覆盖程度与可评估性
    ├── renderers.py          # CLI 输出渲染
    ├── report.py             # 共享报告构建入口
    └── risk.py               # 风险评分规则
```

## 环境要求

- Python 3.9+
- CLI 工具仅使用 Python 标准库
- Streamlit Web UI 需要额外安装 `streamlit`
- Mac 启动器需要可用的 Python 3.9+（不支持 3.9.7），自动安装 `requirements-ui.txt` 中的界面依赖

## Mac：双击启动浏览器界面

在 Finder 中打开项目文件夹，双击 **`start_streamlit_ui.command`**。

首次启动会打开终端，在项目 `.venv` 中创建独立环境并联网安装 Streamlit 1.50.0；安装可能需要几分钟。服务就绪后会自动打开默认浏览器，地址为 **http://127.0.0.1:8511/**。之后再次双击会复用环境，依赖完整且清单未变化时不会联网安装。

在页面左侧选择当前网络或指定 IP，点击“开始分析”。勾选“无网络模式”可验证本机信息与离线报告；详情、原始 JSON 和报告下载均在浏览器中完成。

**停止服务：** 在启动的终端窗口按 `Control+C`，或关闭该窗口（Terminal 若询问是否终止进程，请确认终止）。关闭浏览器标签页不会停止服务。运行中再次双击启动文件会重新打开页面，不会另起服务；安装或启动中会提示查看原终端。

也可以在终端中运行：

```bash
./start_streamlit_ui.command
```

常见问题：

- **找不到 Python：** 从 [Python 官网](https://www.python.org/downloads/macos/) 安装 Python 后重试。启动器支持 Apple Silicon 与 Intel Mac 常见的 Python 安装位置，不会自动安装 Python 或 Homebrew。
- **没有执行权限：** 在项目目录执行 `chmod +x start_streamlit_ui.command`，然后再次双击。通过 Git 获取项目时会保留执行权限。
- **macOS 提示无法确认来源：** 确认文件来自你信任的项目后，可通过 Finder 右键“打开”，或按照“系统设置 → 隐私与安全性”中的提示允许打开；不需要关闭系统安全检查。
- **依赖安装失败：** 查看终端中的网络、代理或磁盘错误，修复后再次双击即可重试。依赖仅安装到项目 `.venv`，不修改系统 Python。
- **`.venv` 损坏或移动项目后无法启动：** 先停止服务，将项目内 `.venv` 重命名备份或移走，再次双击重新创建。启动器不会自动删除已有环境。
- **8511 端口被占用：** 关闭占用该端口的服务后重试；启动器不会终止其他程序。
- **页面没有自动打开：** 手动访问 http://127.0.0.1:8511/。服务启动超过 60 秒或异常退出时，终端会显示错误和日志；完整服务日志位于 `.runtime/streamlit.log`。

Mac 服务仅在本机监听。启动阶段只安装必要依赖，不自动执行公网 IP 分析；点击“开始分析”后的联网行为见下方隐私说明。Windows 专属网络提示在 Mac 上自动跳过。

## 快速开始

查询当前电脑公网 IP 和风险：

```powershell
python ip_risk_probe.py
```

输出 JSON：

```powershell
python ip_risk_probe.py --json
```

无网络模式：

```powershell
python ip_risk_probe.py --no-network
```

分析指定 IP：

```powershell
python ip_risk_probe.py --ip 8.8.8.8
```

## 常用命令

调整网络请求（Mac 默认使用系统 curl，默认超时 12 秒、暂时性失败重试 1 次）：

```bash
python3 ip_risk_probe.py --timeout 20 --retries 1
python3 ip_risk_probe.py --transport curl --proxy http://127.0.0.1:7897
```

`--proxy` 仅影响本次分析；留空时按代理环境变量、系统代理的优先顺序解析配置。显式指定代理时统一使用该代理；自动模式尊重环境或系统中的代理例外，不会因请求失败自动切换为直连。HTTPS/SOCKS 代理需要 curl。仅配置 PAC/WPAD 且无法获得具体代理地址时会提示填写代理，不会自动执行 PAC 脚本。重试次数可设为 0、1 或 2；限流、访问拒绝、证书错误和明确要求稍后重试的响应不会立即重试。

curl 对每次请求设置总超时；urllib 使用连接/读取超时。不同情报源并行查询，反向 DNS 最多等待 5 秒。运行详情与 JSON 会保留本次超时、重试次数、请求方式、脱敏代理配置和各次请求的时间信息。

配置支持地区：

```powershell
python ip_risk_probe.py --supported-countries US,JP,SG
```

测试可信代理头：

```powershell
python ip_risk_probe.py `
  --peer-ip 203.0.113.10 `
  --trusted-proxy-cidr 203.0.113.0/24 `
  --header "X-Forwarded-For: 198.51.100.8, 203.0.113.10"
```

无网络模式下测试可信代理头：

```powershell
python ip_risk_probe.py `
  --no-network `
  --peer-ip 203.0.113.10 `
  --trusted-proxy-cidr 203.0.113.0/24 `
  --header "X-Forwarded-For: 198.51.100.8, 203.0.113.10" `
  --json
```

查看帮助：

```powershell
python ip_risk_probe.py --help
```

## Streamlit Web UI

手动安装界面依赖（Mac 双击启动器会自动完成）：

```powershell
python -m pip install -r requirements-ui.txt
```

启动 Web UI：

```powershell
python -m streamlit run streamlit_app.py --server.port=8511
```

Windows 下也可以双击或执行：

```powershell
.\start_streamlit_ui.bat
```

Windows 启动脚本会检查 Python 和 Streamlit，并固定使用 `http://localhost:8511/`。如果缺少 Streamlit，它会提示安装命令，但不会自动安装依赖。

Web UI 支持：

- 中文 / English 界面切换
- 当前网络分析
- 指定 IP 分析
- 超时、重试次数、请求方式和可选代理配置（支持地区配置通过 CLI 提供）
- no-network 模式
- 风险发现项查看
- IP 情报、本机上下文和原始 JSON 查看
- JSON 报告下载

## 风险判定

工具先检查资料是否足够：需要确认被分析 IP、至少一个可用情报源、地区线索，以及网络身份（组织/ASN）或明确的风险情报。单独获取出口 IP 或 Cloudflare 地区不满足评估条件。

资料不足或离线时，`risk.score` 为 `null`、`risk.verdict` 为 `insufficient_data`，页面显示“资料不足，无法判断”。已经发现的信号仍保留在 `risk.findings` 和 `risk.signal_score` 中；请求失败不直接增加风险分，也不作为低风险证据。

满足最低评估条件后，输出以下估算等级，同时注明资料完整性：

| 分数 | verdict | 含义 |
|---:|---|---|
| 0-24 | `allow_like` | 可用资料中暂未发现明显风险 |
| 25-49 | `allow_with_monitoring` | 存在风险信号，需要关注 |
| 50-74 | `challenge_or_manual_review` | 建议挑战、二次验证或人工审核 |
| 75-100 | `block_like` | 类似阻断或强审核 |

风险发现项会说明触发原因和加分，例如地区不一致、疑似机房网络、代理配置、可信代理头不可信等。代理变量为空不代表没有系统代理；隧道接口存在也不代表已确认使用 VPN。

地区优先汇总可用 IP 情报（含 GetGPT），没有地区情报时才采用同一出口 IP 的探针信息作为备用。`country_sources` 记录各来源的地区，`country_confidence` 标明单一来源、多来源或冲突，不把一个来源称为共识。请求失败、无有效字段或返回其他 IP 的结果不参与汇总。

## JSON 输出字段

报告版本为 `schema_version: "1.1"`。相比 1.0，消费方需要支持 `risk.score: null` 和新增的 `insufficient_data` 判定；旧有分数不应脱离 `data_quality` 解读。主要字段：

- `generated_at`、`analysis_elapsed_ms`：报告时间与总耗时
- `request_context`：本次参数、请求方式和脱敏代理配置
- `data_quality`：`complete` / `partial` / `insufficient` / `offline`，可用/失败/跳过来源、字段覆盖情况和限制原因
- `public_ip`
- `reverse_dns`
- `reverse_dns_result`：反向 DNS 的耗时和结果类型
- `public_ip_probes`
- `ip_intel_summary`
- `ip_intel_raw`
- `getgpt_intel`
- `device_context`
- `windows_network_hint`
- `trusted_header_resolution`
- `risk`
- `disclaimer`

每个接口记录包含 `usable`、`error_type`、`duration_ms`、`transport`、`attempts`；curl 还记录 DNS、TCP 连接、TLS 完成及总耗时（毫秒，均从该次请求开始计算）。HTTP 200 但载荷报错或没有有效资料，仍标为不可用；空的代理标记列表也不能解读为确认不存在代理。

## 人工核验本次修复

修复后的功能核验由人工进行，以下是操作与预期，未代表自动验收通过：

1. 关闭旧启动终端，再双击 Mac 启动文件；页面默认超时应为 12 秒，网络设置中可选择请求方式和重试次数。
2. 使用原先失败的 IP 分析，检查“接口请求情况”：HTTP 状态、实际耗时、尝试次数、失败类型应可见，详情中应显示系统代理来源。
3. 遇到“出口探针成功、情报接口全部失败”时，应显示资料不足、分数为破折号；JSON 中 `risk.score` 应为 `null`。Cloudflare 提供的地区应保留并注明来源。
4. 可在页面指定一个 IP，并临时填写没有服务监听的本地代理端口，检查请求失败时不会出现低风险结论，也不会自动改走直连；恢复为空后再正常使用。
5. 勾选无网络模式，仍应能查看本机上下文和下载 JSON，但不输出完整风险结论。检查中英文切换及 CLI 离线 JSON 路径。
6. 导出的 JSON 应为 1.1，包含 `data_quality` 与本次参数；代理认证信息应已脱敏。正常情况下多个有效情报源应恢复地区、ASN、组织和风险信号。

故障定位的请求结果及其限制见 [网络故障排查记录](docs/network-diagnosis.md)。

## 验证

语法检查：

```powershell
python -m compileall ipriskprobe ip_risk_probe.py streamlit_app.py
```

CLI 表格路径：

```powershell
python ip_risk_probe.py --no-network
```

CLI JSON 路径：

```powershell
python ip_risk_probe.py --no-network --json
```

指定 IP 的无网络路径：

```powershell
python ip_risk_probe.py --no-network --ip 8.8.8.8 --json
```

## 隐私说明

默认联网模式会访问公开 IP 查询和 IP 情报服务，包括 `https://getgpt.pro/api/analyze-ip?ip={ip}`。第三方服务会看到被查询的 IP、你的请求来源 IP 和请求时间。指定 IP 分析会把你输入的 IP 发送给第三方情报服务；`--no-network` 不会访问这些外部端点。

工具不会：

- 读取浏览器 Cookie
- 读取账号凭据
- 读取 SSH 密钥、API Key 或浏览器密码
- 上传本地文件
- 尝试绕过任何平台风控

完全离线检查请使用：

```powershell
python ip_risk_probe.py --no-network
```

## 进一步说明

完整产品说明、评分模型和设计边界见 [PRODUCT.md](PRODUCT.md)。
