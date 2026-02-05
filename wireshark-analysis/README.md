# Wireshark Analysis Skill

Wireshark 网络流量分析专家 - 自动化识别网络问题、协议分析、生成专业诊断报告。

## 📦 安装

### 1. 前提条件

**必需**:
- Wireshark (含 tshark) >= 3.6.0
  - Windows: https://www.wireshark.org/download.html
  - 或使用 `winget install WiresharkFoundation.Wireshark`
- PowerShell >= 7.0

**可选**:
- Wireshark GUI (用于深度手动分析)

### 2. 验证安装

```powershell
# 检查 tshark
tshark --version

# 检查 capinfos
capinfos

# 测试 PowerShell 辅助脚本
Import-Module .\tools\analysis-helpers.ps1
Test-TsharkAvailable
```

---

## 🚀 快速开始

### 在 Copilot CLI 中使用

```bash
# 启动 Copilot CLI
copilot

# 基本分析
> 分析 C:\traces\network-issue.pcap

# 指定问题类型
> 分析 capture.pcap 的 TCP 重传问题

# 分析特定会话
> 分析 capture.pcap 中 10.0.1.15 和 172.16.2.100 之间的通信

# AKS 网络问题
> 这是 AKS Pod 的抓包，帮我分析为什么无法访问外部 API
```

### 使用 PowerShell 辅助脚本

```powershell
# 导入模块
Import-Module .\tools\analysis-helpers.ps1

# 完整分析
Invoke-PcapFullAnalysis -PcapFile "C:\traces\capture.pcap" -OutputPath "C:\traces\summary.md"

# 单独分析
Get-TcpRetransmissionRate -PcapFile "C:\traces\capture.pcap"
Get-DnsFailures -PcapFile "C:\traces\capture.pcap"
Get-HttpErrors -PcapFile "C:\traces\capture.pcap"

# 导出问题会话
Export-ProblemSessions -PcapFile "C:\traces\capture.pcap" -OutputDir "C:\traces\problems"
```

---

## 📚 功能特性

### 自动问题识别

Skill 会自动识别以下问题类型：

#### 🔴 传输层问题
- TCP 重传
- TCP 连接超时
- TCP RST 异常
- 零窗口/窗口已满
- 握手失败

#### 🟠 应用层问题
- HTTP 4xx/5xx 错误
- DNS 解析失败
- TLS 握手失败
- 证书错误
- 慢响应

#### 🟡 网络层问题
- TTL 过期
- 目标不可达
- 分片/MTU 问题
- 路由问题

#### 🟢 数据链路层问题
- ARP 欺骗/超时
- MAC 地址冲突
- VLAN 标签问题

#### 🔵 性能问题
- 高延迟
- 带宽不足
- 网络拥塞
- 抖动

#### ⚪ Azure/AKS 特定问题
- Pod 间通信失败
- Service 不通
- NSG 阻断
- SNAT 端口耗尽
- CoreDNS 问题

### 自动生成报告

报告包含：
- 📋 执行摘要
- 🔴 关键发现（根因分析 + 建议操作）
- 📊 统计数据（协议分布、连接统计）
- 🔍 详细分析（Top N 问题包/会话）
- 🛠️ 操作清单（立即执行/后续优化/监控改进）
- 📚 相关文档链接
- 📎 提取的问题会话文件

---

## 📖 使用场景

### 场景 1: 生产环境慢响应排查

**问题描述**: API 响应时间从 200ms 增加到 5 秒

**操作步骤**:
1. 在生产环境抓包 5-10 分钟
2. 使用 Skill 分析
3. 识别是 TCP 重传、DNS 慢、还是应用层慢
4. 根据报告建议执行修复

**示例**:
```bash
> 分析 production-slow.pcap，重点关注响应时间和重传
```

### 场景 2: AKS Pod 通信问题

**问题描述**: Pod 无法访问外部 API，间歇性失败

**操作步骤**:
1. 在 Pod 内抓包：`kubectl exec -it pod -- tcpdump -w /tmp/capture.pcap`
2. 复制出来：`kubectl cp pod:/tmp/capture.pcap ./pod-capture.pcap`
3. 使用 Skill 分析
4. 识别是 DNS、NSG、路由还是 SNAT 问题

**示例**:
```bash
> 这是 AKS Pod 的抓包，分析为什么无法连接到 api.example.com
```

### 场景 3: DNS 解析问题

**问题描述**: 应用频繁报 DNS 解析失败

**操作步骤**:
1. 抓取 DNS 流量（端口 53）
2. 使用 Skill 分析
3. 识别是 NXDOMAIN、超时、还是 DNS 服务器问题
4. 检查 Private DNS Zone 配置

**示例**:
```bash
> 分析 dns-issue.pcap 的 DNS 解析问题
```

### 场景 4: 性能基线建立

**问题描述**: 需要建立网络性能基线用于告警

**操作步骤**:
1. 正常业务时段抓包
2. 使用 Skill 分析获取指标
3. 记录重传率、RTT、错误率等基线值
4. 设置告警阈值

**示例**:
```powershell
# 每小时抓包 1 分钟
$result = Invoke-PcapFullAnalysis -PcapFile "baseline-$hour.pcap"
# 记录指标到监控系统
```

---

## 📁 文件结构

```
wireshark-analysis/
├── SKILL.md                          # 主 Skill 定义
├── README.md                         # 本文件
├── references/
│   ├── common-issues-patterns.md     # 常见问题模式库
│   ├── tshark-commands.md            # tshark 命令参考
│   ├── protocol-reference.md         # 协议字段参考 (TODO)
│   └── azure-network-troubleshooting.md  # Azure 排查指南 (TODO)
├── examples/
│   ├── tcp-retransmission-report.md  # TCP 重传分析示例
│   ├── dns-failure-report.md         # DNS 故障示例 (TODO)
│   └── http-performance-report.md    # HTTP 性能示例 (TODO)
└── tools/
    └── analysis-helpers.ps1          # PowerShell 辅助脚本
```

---

## 🎓 学习资源

### Wireshark 基础

- [Wireshark User Guide](https://www.wireshark.org/docs/wsug_html_chunked/)
- [Display Filter Reference](https://www.wireshark.org/docs/dfref/)
- [tshark Man Page](https://www.wireshark.org/docs/man-pages/tshark.html)

### 协议知识

- [TCP/IP 详解](https://www.rfc-editor.org/rfc/rfc793)
- [HTTP RFC](https://www.rfc-editor.org/rfc/rfc9110.html)
- [DNS RFC](https://www.rfc-editor.org/rfc/rfc1035)
- [TLS 1.3 RFC](https://www.rfc-editor.org/rfc/rfc8446)

### Azure 网络

- [Azure 网络概述](https://learn.microsoft.com/azure/networking/fundamentals/networking-overview)
- [AKS 网络概念](https://learn.microsoft.com/azure/aks/concepts-network)
- [NSG 故障排除](https://learn.microsoft.com/azure/virtual-network/diagnose-network-traffic-filter-problem)

---

## ⚠️ 注意事项

### 隐私和安全

- ⚠️ pcap 文件可能包含敏感信息（密码、Token、个人数据）
- ⚠️ 仅分析授权的网络流量
- ⚠️ 妥善保管和处理 pcap 文件
- ⚠️ 不要在公共环境分享包含敏感信息的 pcap

### 性能考虑

- 📦 大文件 (>500MB) 分析可能需要较长时间
- 📦 建议使用过滤器限制分析范围
- 📦 可使用 `editcap` 分割大文件

### 限制

- 🔒 加密流量内容不可见（除非有解密密钥）
- 🔒 高速网络抓包可能丢包
- 🔒 某些协议需要额外插件支持

---

## 🐛 故障排除

### tshark 未找到

```powershell
# Windows 添加到 PATH
$env:Path += ";C:\Program Files\Wireshark"

# 或重新安装
winget install WiresharkFoundation.Wireshark
```

### 过滤器语法错误

- 使用 Wireshark GUI 的 Expression 按钮验证
- 参考 `references/tshark-commands.md`
- 检查引号和括号是否匹配

### 权限问题

```bash
# Linux 需要 root 权限捕获
sudo tshark -i eth0

# 或添加用户到 wireshark 组
sudo usermod -aG wireshark $USER
```

---

## 🤝 贡献

欢迎贡献新的问题模式、分析脚本和文档！

TODO 列表：
- [ ] 添加更多示例报告
- [ ] 完善协议字段参考文档
- [ ] 添加 Azure 特定问题排查指南
- [ ] 支持更多云平台（AWS、GCP）
- [ ] 集成 Kusto 查询（关联 Azure Monitor 数据）

---

## 📞 支持

遇到问题？

1. 查看 [tshark-commands.md](references/tshark-commands.md) 命令参考
2. 查看 [common-issues-patterns.md](references/common-issues-patterns.md) 问题模式
3. 查看示例报告了解输出格式
4. 在 Copilot CLI 中直接提问

---

## 📝 版本历史

- **v1.0.0** (2026-02-05)
  - 初始版本
  - 支持 TCP、DNS、HTTP、TLS 分析
  - 自动问题识别和报告生成
  - PowerShell 辅助脚本
  - Azure/AKS 特定问题支持

---

**维护者**: Copilot CLI Skills Team  
**许可证**: MIT  
**最后更新**: 2026-02-05
