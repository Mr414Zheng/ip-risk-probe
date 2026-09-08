# IP Risk Probe 产品说明文档

## 1. 产品定位

IP Risk Probe 是一个本地 IP 风险诊断工具，用于查询当前电脑的公网出口 IP 信息，并基于公开信号生成一份“OpenAI 风格”的 IP 地区与风险估算报告。

产品包含两个入口：

- 标准库命令行工具：适合脚本化、终端排查和 JSON 接入。
- 可选 Streamlit Web UI：适合日常可视化测试、查看细节和导出 JSON 结果。

这里的“OpenAI 风格”指大型在线服务常见的多层判定思路：

- 连接层公网 IP 探测
- 第三方 IP 情报源聚合
- 可信代理头解析
- 本机设备、时区、语言和代理环境信号
- ASN、运营商、反向 DNS、云厂商/代理关键词识别
- getgpt.pro 第三方风险等级、分数和标签
- 合规地区、地区不一致、代理/托管网络等风险加权

本产品不代表 OpenAI 内部实现，也不包含任何 OpenAI 未公开规则。

## 2. 目标用户

- 需要检查当前网络出口 IP、地区、ASN、运营商信息的开发者
- 需要评估某个 IP 是否像代理、VPN、云服务器或机房网络的运维人员
- 需要构建自有访问风控原型的产品/安全团队
- 需要解释“为什么某些服务可能认为当前网络有风险”的普通用户

## 3. 核心能力

### 3.1 当前公网 IP 查询

工具会访问多个公网 IP 探针：

- `api.ipify.org`
- `ifconfig.co`
- `cloudflare.com/cdn-cgi/trace`

如果多个探针返回不同 IP，会提高风险分，因为这可能代表出口链路、代理或网络路径存在不一致。

### 3.2 第三方 IP 情报聚合

工具会查询公开 IP 情报端点：

- `ipapi.co`
- `ipinfo.io`
- `ip-api.com`
- `getgpt.pro/api/analyze-ip`

聚合字段包括：

- 国家/地区
- 城市与区域
- 时区
- ISP/组织
- ASN
- 是否被情报源标记为 proxy 或 hosting
- getgpt.pro 返回的 `riskLevel`、`riskScore`、`riskTags`、地理、ASN、币种和旗帜字段

### 3.3 可信代理头解析

工具支持传入 HTTP 请求头，并按可信代理链规则解析真实客户端 IP。

示例：

```powershell
python ip_risk_probe.py `
  --peer-ip 203.0.113.10 `
  --trusted-proxy-cidr 203.0.113.0/24 `
  --header "X-Forwarded-For: 198.51.100.8, 203.0.113.10"
```

设计原则：

- 只有 `peer-ip` 命中 `trusted-proxy-cidr` 时，才采纳 `X-Forwarded-For` 等代理头。
- 如果连接对端不可信，代理头会被视为可伪造信号，不参与真实 IP 还原。
- 支持 `CF-Connecting-IP`、`True-Client-IP`、`X-Real-IP`、`X-Forwarded-For`。

### 3.4 设备与使用环境信号

工具会采集本机非敏感上下文：

- 主机名
- 操作系统
- Python 版本
- 本机时区
- 本机语言区域
- 本地网卡 IP
- `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、`NO_PROXY` 是否存在
- Windows 下的有限网络提示，如 DNS 首行和 DHCP 提示

这些信号用于判断“本机环境”和“公网 IP 情报”是否明显不一致。

### 3.5 Web UI 可视化测试

如果安装了 Streamlit，可以通过 Web UI 完成日常测试：

- 一键分析当前网络
- 分析指定 IP
- 配置请求超时和支持地区
- 查看风险分、判定、发现项、IP 情报、本机上下文和原始 JSON
- 下载 JSON 报告

## 4. 风险评分模型

风险分满分 100，按发现项累加后封顶。

| 风险项 | 加分 |
|---|---:|
| 多个公网探针返回不同 IP | 30 |
| IP 情报源返回多个国家/地区 | 18 |
| 不在用户配置的支持地区内 | 55 |
| 命中默认贸易/制裁高风险地区提示 | 60 |
| 本机地区/语言信号与 IP 地区不一致 | 16 |
| 组织、ASN 或反向 DNS 疑似云厂商/机房 | 25 |
| 组织、ASN 或反向 DNS 疑似 VPN/代理/Tor | 35 |
| 情报源标记为 proxy | 35 |
| 情报源标记为 hosting | 25 |
| GetGPT 返回非安全风险等级 | 18-30 |
| GetGPT 返回正风险分 | 5-30 |
| GetGPT 返回风险标签 | 15 |
| 本机存在代理配置（环境变量、系统或显式指定） | 8 |
| 提供了代理头但连接对端不可信 | 12 |
| 无法确认公网 IP | 20 |

### 4.1 判定等级

在计算最终判定前检查数据覆盖：必须有被分析 IP、至少一个有效情报源、地区线索，以及组织/ASN 或明确风险情报。资料不足和离线模式输出 `risk.score=null`、`risk.verdict=insufficient_data`，不把接口失败解释为低风险或直接加分。已知信号的累计分保存在 `risk.signal_score`。

`data_quality` 分为 complete、partial、insufficient、offline，并记录可用、失败和未请求来源，以及地区、网络身份、风险信号的覆盖情况。满足最低条件但仍有资料缺失时，可以展示估算分数，界面必须同时提示限制。

| 分数 | verdict | 含义 |
|---:|---|---|
| 0-24 | `allow_like` | 可用资料中暂未发现明显风险 |
| 25-49 | `allow_with_monitoring` | 存在风险信号，需要关注 |
| 50-74 | `challenge_or_manual_review` | 建议挑战、二次验证或人工审核 |
| 75-100 | `block_like` | 类似阻断或强审核 |

这些等级是产品化估算，不是任何真实平台的处置承诺。

### 4.2 地区来源与网络诊断

地区优先来自 IP 情报源（含 GetGPT）。缺少地区情报时，可使用与被分析 IP 一致的出口探针地区作为备用，并记录单一来源或冲突状态。失败载荷、空响应和返回其他 IP 的资料不参与汇总；ifconfig 的国家代码读取 `country_iso`。

Mac 的 auto 请求方式优先使用系统 curl，其他平台使用 Python urllib，也允许显式选择。默认超时为 12 秒，暂时性失败重试 1 次，各情报源并行查询；限流、拒绝访问、证书错误或要求等待的响应不立即重试。每个来源保留响应状态、失败类型、耗时和尝试记录，HTTP 成功与情报可用分别判断。

代理配置按显式参数、环境变量、系统配置解析，不因请求失败自动切换为直连；凭证在报告中脱敏。Mac 显示系统代理与隧道接口，隧道存在不构成 VPN 使用结论。反向 DNS 有独立的 5 秒等待上限。CLI 增加 `--transport`、`--retries`、`--proxy`；浏览器提供对应网络设置。

报告 schema 升为 1.1，新增 `data_quality`、`request_context`、`generated_at`、`analysis_elapsed_ms` 和 `reverse_dns_result`。消费方需兼容可空风险分与 `insufficient_data`，不应只读取数字分数。

## 5. 命令示例

### 5.1 查询当前电脑公网 IP

```powershell
python ip_risk_probe.py
```

### 5.2 输出完整 JSON 报告

```powershell
python ip_risk_probe.py --json
```

### 5.3 分析指定 IP

```powershell
python ip_risk_probe.py --ip 8.8.8.8
```

### 5.4 配置自己的支持地区

```powershell
python ip_risk_probe.py --supported-countries US,JP,SG
```

如果当前 IP 国家/地区不在列表中，风险分会显著提高。

### 5.5 离线模式

```powershell
python ip_risk_probe.py --no-network
```

离线模式不会访问外部网络，只输出本机信号和可传入参数，适合验证脚本能否在当前环境运行。

### 5.6 启动 Streamlit Web UI

Streamlit 是可选依赖，不影响命令行工具的标准库运行方式。Mac 用户可双击 `start_streamlit_ui.command`，首次自动在项目 `.venv` 中安装固定版本的界面依赖，服务就绪后打开默认浏览器。需要 Python 3.9+（不支持 3.9.7）；不自动安装 Python 或 Homebrew，也不修改系统 Python。

Mac 服务仅监听 `http://127.0.0.1:8511/`，关闭使用统计。再次双击会复用已启动的本项目服务，安装或启动中则提示查看原终端。按 `Control+C` 或关闭启动终端可停止服务，关闭浏览器不会停止服务。端口被其他程序占用时提示错误，不终止其他程序。环境准备失败可以修复后重试，已有虚拟环境不会被自动删除。服务启动超时为 60 秒，日志写入项目 `.runtime/streamlit.log`。

也可以显式安装后启动 Web UI：

```powershell
python -m pip install -r requirements-ui.txt
python -m streamlit run streamlit_app.py --server.port=8511
```

Windows 也可以双击或在终端执行：

```powershell
.\start_streamlit_ui.bat
```

Windows 启动脚本会尝试使用系统 Python、`py -3` 或 Codex 运行时内置 Python。如果当前 Python 未安装 Streamlit，脚本会给出明确提示和安装命令，但不会自动安装任何依赖。

Web UI 默认固定在：

```text
http://localhost:8511/
```

## 6. 输出字段说明

### 6.1 表格输出

默认输出适合人工阅读，包含：

- `Public IP`：公网出口 IP
- `Reverse DNS`：反向 DNS
- `Country`：IP 情报共识国家/地区
- `Region/City`：区域和城市
- `Timezone`：IP 情报时区
- `Org / ASN`：运营商、组织和 ASN
- `Risk score`：风险分
- `Verdict`：估算判定
- `Findings`：具体风险发现项
- `Device Context`：本机上下文

### 6.2 JSON 输出

JSON 输出适合后续接入其他系统，顶层字段包括：

- `public_ip`
- `reverse_dns`
- `public_ip_probes`
- `ip_intel_summary`
- `ip_intel_raw`
- `getgpt_intel`
- `device_context`
- `windows_network_hint`
- `trusted_header_resolution`
- `risk`
- `disclaimer`

## 7. 隐私与安全边界

工具会向公开 IP 查询服务发送网络请求，包括 `https://getgpt.pro/api/analyze-ip?ip={ip}`。第三方服务会看到被查询的 IP、你的请求来源 IP 和请求时间。指定 IP 分析会把输入的 IP 发送给第三方情报服务；离线模式不会访问这些外部端点。

工具不会：

- 读取浏览器 Cookie
- 读取账号凭据
- 读取 SSH 密钥、API Key 或浏览器密码
- 上传本地文件
- 尝试绕过任何平台风控

如果你不希望访问外部服务，请使用：

```powershell
python ip_risk_probe.py --no-network
```

## 8. 与 OpenAI 真实策略的关系

OpenAI 公开隐私政策说明其服务会收集 IP 地址、请求时间、浏览器/设备信息、使用数据、时区、国家、连接信息，并可能基于 IP 判断大致访问区域，用于安全、防欺诈和体验改进。

本工具只依据这些公开口径和行业常见风控架构进行产品化模拟：

- 可以帮助理解“一个大型在线服务可能看到哪些信号”
- 可以帮助发现当前网络是否像 VPN、代理、机房或地区不一致环境
- 不能判断 OpenAI 是否一定允许、拦截、封禁或挑战某次访问

## 9. 验收标准

- 在 Python 3.9+ 下无需第三方依赖即可运行
- 默认命令能输出可读报告
- `--json` 能输出结构化报告
- `--no-network` 能在无外网环境中运行
- 代理头只在可信代理网段命中时才被采纳
- 所有风险项都能在输出中说明原因和加分
- 可选 Streamlit Web UI 能复用同一套 IP 采集、第三方情报聚合和风险评分逻辑
- Windows 一键启动脚本能启动 Web UI，并在缺少 Streamlit 时清晰提示
- Mac 双击脚本能自动准备独立环境、打开浏览器、复用运行实例并在终端退出时清理服务

## 10. 后续可扩展方向

- 接入带 API Key 的商业 IP 风险库
- 增加企业内网可信代理配置文件
- 输出 SARIF、CSV 或 HTML 报告
- 增加历史运行记录，对比 IP 漂移
- 封装为 FastAPI 服务，供内部风控系统调用
