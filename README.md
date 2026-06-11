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

## 项目结构

```text
.
├── ip_risk_probe.py          # 兼容旧用法的 CLI 入口
├── streamlit_app.py          # 可选 Streamlit Web UI
├── start_streamlit_ui.bat    # Windows 一键启动脚本
├── PRODUCT.md                # 产品说明文档
└── ipriskprobe/
    ├── cli.py                # CLI 参数解析
    ├── config.py             # 端点、关键词、默认配置
    ├── device.py             # 本机设备和 Windows 网络信号
    ├── headers.py            # 可信代理头解析
    ├── intel.py              # IP 情报解析和汇总
    ├── models.py             # 数据模型
    ├── network.py            # 公网 IP、IP 情报和 DNS 查询
    ├── renderers.py          # CLI 输出渲染
    ├── report.py             # 共享报告构建入口
    └── risk.py               # 风险评分规则
```

## 环境要求

- Python 3.9+
- CLI 工具仅使用 Python 标准库
- Streamlit Web UI 需要额外安装 `streamlit`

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

安装 Streamlit：

```powershell
python -m pip install streamlit
```

启动 Web UI：

```powershell
python -m streamlit run streamlit_app.py --server.port=8511
```

Windows 下也可以双击或执行：

```powershell
.\start_streamlit_ui.bat
```

启动脚本会检查 Python 和 Streamlit，并固定使用 `http://localhost:8511/`。如果缺少 Streamlit，它会提示安装命令，但不会自动安装依赖。

Web UI 支持：

- 中文 / English 界面切换
- 当前网络分析
- 指定 IP 分析
- 超时和支持地区配置
- no-network 模式
- 风险发现项查看
- IP 情报、本机上下文和原始 JSON 查看
- JSON 报告下载

## 风险判定

工具输出 `risk.score` 和 `risk.verdict`：

| 分数 | verdict | 含义 |
|---:|---|---|
| 0-24 | `allow_like` | 类似允许通过 |
| 25-49 | `allow_with_monitoring` | 允许但建议监控 |
| 50-74 | `challenge_or_manual_review` | 建议挑战、二次验证或人工审核 |
| 75-100 | `block_like` | 类似阻断或强审核 |

风险发现项会说明触发原因和加分，例如地区不一致、疑似机房网络、代理环境变量、可信代理头不可信等。

## JSON 输出字段

主要字段：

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
