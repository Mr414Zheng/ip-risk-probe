"""Configuration constants for IP Risk Probe."""

DEFAULT_TIMEOUT_SECONDS = 12.0
DEFAULT_RETRIES = 1
USER_AGENT = "ip-risk-probe/1.0 (+local diagnostic tool)"

PUBLIC_IP_ENDPOINTS = {
    "ipify": ("https://api.ipify.org?format=json", "json_ip"),
    "ifconfig": ("https://ifconfig.co/json", "json_ip"),
    "cloudflare_trace": ("https://www.cloudflare.com/cdn-cgi/trace", "cloudflare_trace"),
}

INTEL_ENDPOINTS = {
    "ipapi": "https://ipapi.co/{ip}/json/",
    "ipinfo": "https://ipinfo.io/{ip}/json",
    "ip-api": "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,asname,proxy,hosting,query",
}

GETGPT_ANALYZE_IP_ENDPOINT = "https://getgpt.pro/api/analyze-ip?ip={ip}"

DATACENTER_KEYWORDS = {
    "akamai",
    "alibaba",
    "amazon",
    "aws",
    "azure",
    "choopa",
    "cloud",
    "cloudflare",
    "cogent",
    "colocation",
    "datacenter",
    "data center",
    "digitalocean",
    "g-core",
    "google",
    "hetzner",
    "hosting",
    "huawei",
    "leaseweb",
    "linode",
    "m247",
    "microsoft",
    "netcup",
    "oracle",
    "ovh",
    "rackspace",
    "server",
    "tencent",
    "vultr",
}

PRIVACY_KEYWORDS = {
    "anonymous",
    "exit",
    "privacy",
    "proxy",
    "tor",
    "vpn",
}

TRADE_RESTRICTED_COUNTRIES = {
    # 粗略默认值，只用于风险提示；真实合规规则需要由业务和法务配置。
    "CU": "Cuba",
    "IR": "Iran",
    "KP": "North Korea",
    "SY": "Syria",
}

DISCLAIMER = (
    "这是基于公开信号的相似风格估算器，不代表 OpenAI 内部 IP 判定、"
    "风控规则、支持地区或账号处置策略。"
)
