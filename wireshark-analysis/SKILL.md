---
name: wireshark-analysis
description: Wireshark 网络流量分析专家 - 解析 pcap/pcapng 文件、识别网络问题（TCP 重传、DNS 故障、TLS 握手失败等）、分析协议行为、生成专业诊断报告。支持 Azure/AKS 网络排查、性能优化、安全分析。
allowed-tools:
  - powershell
  - bash
  - view
  - create
  - edit
  - glob
  - grep
  - ask_user
  - web_search
  - mcp__mslearn__microsoft_docs_search
  - mcp__mslearn__microsoft_docs_fetch
---

# Wireshark Network Traffic Analysis Skill

Wireshark 网络流量分析专用 Skill - 自动化识别网络问题、协议分析、生成诊断报告。

## 🎯 Trigger (触发条件)

当用户描述以下问题时自动触发：
- "分析这个 pcap 文件"
- "TCP 连接有问题"
- "网络重传率很高"
- "DNS 解析失败"
- "TLS 握手错误"
- "HTTP 响应慢"
- "AKS Pod 通信异常"
- "查看网络流量"
- "Wireshark 分析"

## 📊 Workflow (工作流程)

### Step 0: 文件预处理与信息收集

**使用 `ask_user` 工具收集必要信息：**

```
必需信息：
1. pcap 文件路径（支持通配符，如 *.pcap）
2. 问题描述（连接失败、慢响应、间歇性问题等）

可选信息：
3. 源/目标 IP 地址
4. 端口号
5. 时间范围
6. 已知的错误现象
```

**检查文件和工具可用性：**

```powershell
# 检查 tshark 是否安装
if (!(Get-Command tshark -ErrorAction SilentlyContinue)) {
    Write-Host "❌ Error: tshark not found"
    Write-Host "Please install Wireshark from: https://www.wireshark.org/download.html"
    exit 1
}

# 验证 pcap 文件存在
if (!(Test-Path $pcapFile)) {
    Write-Host "❌ Error: File not found: $pcapFile"
    exit 1
}

# 获取文件基本信息
capinfos $pcapFile
```

---

### Step 1: 问题分类与分析策略选择

**根据用户描述的关键词自动匹配问题类型：**

#### 🔴 传输层问题 (TCP/UDP)

| 问题类型 | 关键词 | tshark 过滤器 | 说明 |
|---------|-------|--------------|------|
| TCP 重传 | retransmission, 重传 | `tcp.analysis.retransmission` | 数据包丢失导致重传 |
| TCP 快速重传 | fast retransmission | `tcp.analysis.fast_retransmission` | 收到重复 ACK 触发 |
| TCP 重复 ACK | duplicate ack | `tcp.analysis.duplicate_ack` | 可能表示丢包 |
| TCP 乱序 | out of order | `tcp.analysis.out_of_order` | 包到达顺序混乱 |
| TCP 零窗口 | zero window | `tcp.analysis.zero_window` | 接收方缓冲区满 |
| TCP 窗口已满 | window full | `tcp.analysis.window_full` | 发送方被限流 |
| TCP RST | reset, 连接重置 | `tcp.flags.reset == 1` | 连接被强制关闭 |
| TCP 连接超时 | timeout, SYN 无响应 | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | 三次握手失败 |
| TCP Keep-Alive | keepalive | `tcp.analysis.keep_alive` | 连接保活探测 |
| TCP 半开连接 | half-open | `tcp.flags.syn == 1` | SYN 发出但未完成握手 |
| 端口不可达 | port unreachable | `icmp.type == 3 && icmp.code == 3` | 目标端口未监听 |

#### 🟠 应用层问题 (HTTP/HTTPS/DNS/TLS)

| 问题类型 | 关键词 | tshark 过滤器 | 说明 |
|---------|-------|--------------|------|
| HTTP 4xx 错误 | 400, 401, 403, 404 | `http.response.code >= 400 && http.response.code < 500` | 客户端错误 |
| HTTP 5xx 错误 | 500, 502, 503, 504 | `http.response.code >= 500` | 服务器错误 |
| HTTP 慢响应 | slow response | `http.time > 1` | 响应时间过长 |
| DNS 解析失败 | NXDOMAIN, SERVFAIL | `dns.flags.rcode != 0` | DNS 查询失败 |
| DNS 解析慢 | DNS latency | `dns.time > 0.1` | DNS 响应时间 >100ms |
| DNS 劫持/污染 | DNS hijack | 响应 IP 异常 | DNS 返回错误 IP |
| TLS 握手失败 | TLS handshake failure | `tls.alert_message` | SSL/TLS 协商失败 |
| 证书错误 | certificate error | `tls.alert_message.description == 42` | 证书无效/过期 |
| TLS 版本不匹配 | TLS version | `tls.handshake.version` | 客户端/服务器版本不兼容 |
| SNI 问题 | SNI mismatch | `tls.handshake.extensions_server_name` | 服务器名称指示问题 |

#### 🟡 网络层问题 (IP/ICMP/路由)

| 问题类型 | 关键词 | tshark 过滤器 | 说明 |
|---------|-------|--------------|------|
| TTL 过期 | TTL expired | `icmp.type == 11` | 路由环路或跳数过多 |
| 目标不可达 | destination unreachable | `icmp.type == 3` | 网络/主机/端口不可达 |
| 分片问题 | fragmentation | `ip.flags.mf == 1 or ip.frag_offset > 0` | IP 分片/重组问题 |
| MTU 问题 | MTU, fragmentation needed | `icmp.type == 3 && icmp.code == 4` | 需要分片但设置了 DF |
| ICMP 重定向 | ICMP redirect | `icmp.type == 5` | 路由重定向 |
| IP 地址冲突 | IP conflict | 相同 IP 不同 MAC | IP 地址重复 |
| 广播风暴 | broadcast storm | `eth.dst == ff:ff:ff:ff:ff:ff` | 过多广播流量 |

#### 🟢 数据链路层问题 (ARP/MAC/VLAN)

| 问题类型 | 关键词 | tshark 过滤器 | 说明 |
|---------|-------|--------------|------|
| ARP 欺骗 | ARP spoofing | `arp.duplicate-address-detected` | MAC 地址欺骗 |
| ARP 请求无响应 | ARP timeout | `arp.opcode == 1` (无对应 reply) | 目标主机离线或隔离 |
| MAC 地址冲突 | MAC conflict | 相同 MAC 不同 IP | MAC 地址重复 |
| VLAN 标签问题 | VLAN tagging | `vlan` | 802.1Q VLAN 配置问题 |

#### 🔵 性能问题 (延迟/吞吐量/抖动)

| 问题类型 | 关键词 | 分析方法 | 说明 |
|---------|-------|---------|------|
| 高延迟 | latency, RTT | `tcp.analysis.ack_rtt` | 往返时间过长 |
| 抖动 | jitter | RTT 标准差 | 延迟不稳定 |
| 带宽不足 | bandwidth, throughput | IO Graph 分析 | 吞吐量低于预期 |
| 拥塞 | congestion | 重传 + 窗口变化 | 网络拥塞导致丢包 |
| 缓冲区溢出 | buffer overflow | 零窗口事件 | 接收方处理不过来 |
| Nagle 延迟 | Nagle delay | 小包延迟发送 | TCP_NODELAY 未设置 |
| 延迟 ACK | delayed ACK | ACK 延迟 ~200ms | 等待合并 ACK |

#### 🟣 安全问题 (攻击/异常流量)

| 问题类型 | 关键词 | tshark 过滤器 | 说明 |
|---------|-------|--------------|------|
| SYN Flood | SYN flood | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | SYN 攻击 |
| 端口扫描 | port scan | 短时间内连接多端口 | 探测开放端口 |
| DDoS | DDoS, 大量请求 | 流量异常峰值 | 分布式拒绝服务 |
| ARP 攻击 | ARP attack | 大量 ARP 包 | ARP 欺骗/泛洪 |
| DNS 放大攻击 | DNS amplification | DNS 响应远大于请求 | 利用 DNS 放大流量 |

#### ⚪ 云/容器网络问题 (AKS/Azure 特定)

| 问题类型 | 关键词 | 分析要点 | 说明 |
|---------|-------|---------|------|
| Pod 间通信失败 | pod-to-pod | CNI 插件、网络策略 | Kubernetes 网络问题 |
| Service 不通 | ClusterIP, NodePort | kube-proxy、iptables | K8s Service 问题 |
| Ingress 问题 | ingress, 502, 503 | 负载均衡器配置 | 入口控制器问题 |
| NSG 阻断 | NSG, blocked | 被 NSG 规则阻止 | Azure 网络安全组 |
| UDR 问题 | UDR, routing | 用户定义路由异常 | 路由表配置错误 |
| Azure LB 问题 | load balancer, probe | 健康探测失败 | 负载均衡器问题 |
| SNAT 端口耗尽 | SNAT exhaustion | 出站连接失败 | SNAT 端口不足 |
| CoreDNS 问题 | CoreDNS, kube-dns | 集群内 DNS 解析 | K8s DNS 问题 |
| MTU 问题 (overlay) | overlay MTU | VXLAN/Geneve 封装 | 封装导致的 MTU 问题 |

---

### Step 2: 执行自动化分析

根据问题类型执行相应的 tshark 分析命令。

#### 2.1 基础信息收集

```bash
# 1. 文件基本信息
capinfos <file.pcap>

# 2. 数据包总览
tshark -r <file.pcap> -q -z io,stat,0

# 3. 协议层级统计
tshark -r <file.pcap> -q -z io,phs

# 4. 会话统计
tshark -r <file.pcap> -q -z conv,tcp
tshark -r <file.pcap> -q -z conv,udp

# 5. Endpoints 统计
tshark -r <file.pcap> -q -z endpoints,tcp
tshark -r <file.pcap> -q -z endpoints,ip
```

#### 2.2 TCP 问题分析命令

```bash
# TCP 重传检测
tshark -r <file.pcap> -Y "tcp.analysis.retransmission" \
  -T fields -e frame.number -e frame.time -e ip.src -e ip.dst \
  -e tcp.srcport -e tcp.dstport -e tcp.seq -E header=y

# TCP 连接建立失败（SYN 无响应）
tshark -r <file.pcap> -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e frame.number -e ip.src -e ip.dst -e tcp.dstport -E header=y

# TCP RST 分析
tshark -r <file.pcap> -Y "tcp.flags.reset==1" \
  -T fields -e frame.number -e frame.time -e ip.src -e ip.dst \
  -e tcp.srcport -e tcp.dstport -E header=y

# TCP 零窗口
tshark -r <file.pcap> -Y "tcp.window_size==0" \
  -T fields -e frame.number -e frame.time -e ip.src -e ip.dst -E header=y

# RTT 分析
tshark -r <file.pcap> -Y "tcp.analysis.ack_rtt" \
  -T fields -e frame.number -e tcp.analysis.ack_rtt \
  -e ip.src -e ip.dst -E header=y

# TCP 流统计
tshark -r <file.pcap> -q -z "conv,tcp" | head -20
```

#### 2.3 DNS 分析命令

```bash
# DNS 查询响应统计
tshark -r <file.pcap> -q -z dns,tree

# DNS 错误（NXDOMAIN, SERVFAIL）
tshark -r <file.pcap> -Y "dns.flags.rcode != 0" \
  -T fields -e frame.number -e frame.time -e dns.qry.name \
  -e dns.flags.rcode -E header=y

# DNS 响应时间
tshark -r <file.pcap> -Y "dns.time" \
  -T fields -e frame.number -e dns.qry.name -e dns.time -E header=y

# 慢 DNS 查询 (>100ms)
tshark -r <file.pcap> -Y "dns.time > 0.1" \
  -T fields -e frame.number -e dns.qry.name -e dns.time -E header=y
```

#### 2.4 HTTP 分析命令

```bash
# HTTP 状态码统计
tshark -r <file.pcap> -Y "http.response" -q -z http,stat

# HTTP 错误（4xx/5xx）
tshark -r <file.pcap> -Y "http.response.code >= 400" \
  -T fields -e frame.number -e http.request.uri \
  -e http.response.code -e http.response.phrase -E header=y

# HTTP 慢响应（>2 秒）
tshark -r <file.pcap> -Y "http.time > 2" \
  -T fields -e frame.number -e http.request.uri \
  -e http.time -e ip.dst -E header=y

# HTTP 请求方法统计
tshark -r <file.pcap> -Y "http.request" -q -z http_req,tree
```

#### 2.5 TLS/SSL 分析命令

```bash
# TLS 握手分析
tshark -r <file.pcap> -Y "tls.handshake" \
  -T fields -e frame.number -e tls.handshake.type \
  -e tls.handshake.version -E header=y

# TLS 告警
tshark -r <file.pcap> -Y "tls.alert_message" \
  -T fields -e frame.number -e tls.alert_message.level \
  -e tls.alert_message.desc -E header=y

# 证书信息
tshark -r <file.pcap> -Y "tls.handshake.certificate" \
  -T fields -e x509ce.dNSName -e x509af.utcTime -E header=y

# TLS 版本统计
tshark -r <file.pcap> -Y "tls.handshake.version" \
  -T fields -e tls.handshake.version | sort | uniq -c
```

#### 2.6 ICMP 分析命令

```bash
# ICMP 目标不可达
tshark -r <file.pcap> -Y "icmp.type == 3" \
  -T fields -e frame.number -e icmp.code -e ip.src -e ip.dst -E header=y

# ICMP TTL 超时
tshark -r <file.pcap> -Y "icmp.type == 11" \
  -T fields -e frame.number -e ip.src -e ip.dst -E header=y

# ICMP 统计
tshark -r <file.pcap> -q -z icmp,tree
```

#### 2.7 ARP 分析命令

```bash
# ARP 请求与响应
tshark -r <file.pcap> -Y "arp" \
  -T fields -e frame.number -e arp.opcode -e arp.src.hw_mac \
  -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4 -E header=y

# ARP 冲突检测
tshark -r <file.pcap> -Y "arp.duplicate-address-detected" \
  -T fields -e frame.number -e arp.src.proto_ipv4 -e arp.src.hw_mac
```

---

### Step 3: 数据聚合与问题识别

**计算关键指标并判断严重程度：**

```powershell
# PowerShell 分析脚本示例

# 1. 计算 TCP 重传率
$totalPackets = (tshark -r $pcapFile -q -z io,stat,0 | Select-String "packets").ToString().Split()[0]
$retransmissions = @(tshark -r $pcapFile -Y "tcp.analysis.retransmission").Count
$retransmissionRate = if ($totalPackets -gt 0) { [math]::Round(($retransmissions / $totalPackets) * 100, 2) } else { 0 }

if ($retransmissionRate -gt 5) {
    Write-Host "🔴 CRITICAL: TCP 重传率 ${retransmissionRate}% 异常高 (正常 <1%)"
} elseif ($retransmissionRate -gt 1) {
    Write-Host "⚠️ WARNING: TCP 重传率 ${retransmissionRate}% 偏高"
} else {
    Write-Host "✅ OK: TCP 重传率 ${retransmissionRate}% 正常"
}

# 2. 检测 DNS 失败率
$totalDNS = @(tshark -r $pcapFile -Y "dns" -T fields -e dns.id | Sort-Object -Unique).Count
$failedDNS = @(tshark -r $pcapFile -Y "dns.flags.rcode != 0").Count
$dnsFailureRate = if ($totalDNS -gt 0) { [math]::Round(($failedDNS / $totalDNS) * 100, 2) } else { 0 }

if ($dnsFailureRate -gt 10) {
    Write-Host "🔴 CRITICAL: DNS 失败率 ${dnsFailureRate}%"
} elseif ($dnsFailureRate -gt 2) {
    Write-Host "⚠️ WARNING: DNS 失败率 ${dnsFailureRate}%"
}

# 3. 检测 RST 包
$rstCount = @(tshark -r $pcapFile -Y "tcp.flags.reset==1").Count
if ($rstCount -gt 100) {
    Write-Host "⚠️ WARNING: 检测到 $rstCount 个 TCP RST 包（连接被异常中断）"
}

# 4. 检测三次握手失败
$synCount = @(tshark -r $pcapFile -Y "tcp.flags.syn==1 && tcp.flags.ack==0").Count
$synAckCount = @(tshark -r $pcapFile -Y "tcp.flags.syn==1 && tcp.flags.ack==1").Count
$handshakeFailures = $synCount - $synAckCount
if ($handshakeFailures -gt 0) {
    Write-Host "⚠️ WARNING: 检测到 $handshakeFailures 次 TCP 握手失败"
}
```

**问题模式识别（参考 references/common-issues-patterns.md）：**

| 观察到的现象 | 可能的根因 | 建议排查方向 |
|------------|----------|------------|
| 高重传 + 零窗口 | 接收端性能瓶颈 | 检查服务器负载、内存、网卡 |
| SYN 无响应 | 防火墙/NSG 阻断 | 检查网络安全组规则、路由表 |
| RST 频繁 | 中间设备干扰 | 检查防火墙、LB、NAT 设备 |
| DNS 超时 | DNS 服务器问题 | 检查 DNS 服务器状态、网络可达性 |
| TLS 握手失败 | 证书/版本不匹配 | 检查证书有效性、TLS 版本配置 |
| 高延迟 + 正常重传率 | 物理距离/带宽限制 | 检查网络路径、带宽分配 |
| HTTP 502/503 | 后端服务不可用 | 检查应用程序状态、健康探测 |
| ARP 请求无响应 | 主机离线/网络隔离 | 检查主机状态、VLAN 配置 |

---

### Step 4: 生成专业诊断报告

**报告结构（Markdown 格式）：**

```markdown
# 📊 Wireshark 网络流量分析报告

生成时间: 2026-02-05 08:30:45 UTC
分析工具: tshark 4.2.0 / Wireshark 4.2.0
分析人员: Copilot CLI - Wireshark Analysis Skill

---

## 📋 执行摘要

| 项目 | 值 |
|-----|---|
| 分析文件 | capture.pcap |
| 文件大小 | 234 MB |
| 数据包数量 | 125,432 packets |
| 时间跨度 | 2026-02-05 08:00:00 - 08:15:23 UTC (15分23秒) |
| 总流量 | 234 MB |
| 问题严重程度 | 🔴 严重 |
| 关键问题数 | 2 个 |
| 警告数 | 5 个 |

---

## 🔴 关键发现

### 问题 1: TCP 重传率异常高（严重）

**严重程度**: 🔴 CRITICAL

**指标**:
- 重传率: 8.5% (正常应 <1%)
- 重传包数: 10,678 packets
- 影响会话: 235 个 TCP 流

**影响范围**:
- 主要影响: 10.0.1.15:443 ↔ 172.16.2.100:52341
- 重传包示例: #1523, #1678, #2045, #3124, #4567

**根因分析**:
1. 网络路径存在丢包（可能是物理层问题或中间设备拥塞）
2. 接收端处理慢导致缓冲区溢出
3. 发现 23 次零窗口事件，表明接收端 172.16.2.100 资源紧张

**建议操作**:
1. ✅ 检查网络路径 MTU 设置（使用 `ping -f -l 1400` 测试）
2. ✅ 检查接收端 172.16.2.100 的 CPU/内存负载
3. ✅ 检查接收端 TCP 缓冲区配置
4. ✅ 在 Wireshark 中使用过滤器深入分析：`tcp.stream eq 5 && tcp.analysis.retransmission`

**证据数据包**:
```
Frame #1523: 10.0.1.15 → 172.16.2.100 TCP Retransmission [Seq=14562]
Frame #1678: 10.0.1.15 → 172.16.2.100 TCP Retransmission [Seq=15890]
Frame #2045: 172.16.2.100 → 10.0.1.15 TCP Window Full [Win=0]
```

---

### 问题 2: DNS 查询频繁失败（警告）

**严重程度**: ⚠️ WARNING

**指标**:
- 失败次数: 23 次
- 失败率: 12.5%
- 错误类型: NXDOMAIN (域名不存在)

**查询域名**:
- `api.internal.contoso.com` (15 次失败)
- `db.backend.local` (8 次失败)

**DNS 服务器**:
- 168.63.129.16 (Azure DNS)

**根因分析**:
1. 域名配置错误或 Private DNS Zone 未正确链接
2. CoreDNS/kube-dns 转发配置问题（如果是 AKS 环境）

**建议操作**:
1. ✅ 验证 DNS 区域配置：`nslookup api.internal.contoso.com 168.63.129.16`
2. ✅ 检查 Azure Private DNS Zone 是否链接到正确的 VNet
3. ✅ 如果是 AKS，检查 CoreDNS ConfigMap 配置
4. ✅ 查看 DNS 查询详情：`tshark -r capture.pcap -Y "dns.qry.name contains \"contoso\"" -V`

**证据数据包**:
```
Frame #456: Query: api.internal.contoso.com (A)
Frame #457: Response: NXDOMAIN (Name Error)
```

---

## 📊 统计数据

### 协议分布

| 协议 | 数据包数 | 百分比 | 字节数 |
|-----|---------|--------|-------|
| TCP | 98,234 | 78.3% | 183 MB |
| UDP | 15,678 | 12.5% | 35 MB |
| DNS | 2,341 | 1.9% | 2.1 MB |
| ICMP | 234 | 0.2% | 18 KB |
| ARP | 156 | 0.1% | 9.3 KB |
| 其他 | 8,789 | 7.0% | 13.7 MB |

### TCP 连接统计

| 指标 | 值 |
|-----|---|
| 成功建立连接 | 1,234 个 |
| 握手失败 (SYN 无响应) | 12 个 (0.97%) |
| RST 中断连接 | 45 个 (3.6%) |
| 平均 RTT | 12.5 ms |
| 最大 RTT | 456 ms |
| 零窗口事件 | 23 次 |
| 重传包数 | 10,678 (8.5%) |

### HTTP 统计

| 状态码 | 次数 | 百分比 |
|--------|------|--------|
| 200 OK | 3,456 | 85.2% |
| 301/302 重定向 | 234 | 5.8% |
| 404 Not Found | 123 | 3.0% |
| 500 Internal Error | 45 | 1.1% |
| 502 Bad Gateway | 12 | 0.3% |
| 其他 | 189 | 4.6% |

**慢响应 (>2秒)**: 67 个请求

### DNS 统计

| 指标 | 值 |
|-----|---|
| 总查询数 | 184 |
| 成功响应 | 161 (87.5%) |
| NXDOMAIN | 23 (12.5%) |
| 平均响应时间 | 23 ms |
| 最大响应时间 | 234 ms |
| 慢查询 (>100ms) | 8 个 |

### Top 5 通信对

| 源 IP | 目标 IP | 包数 | 流量 |
|-------|---------|------|------|
| 10.0.1.15 | 52.168.10.5 | 23,456 | 52.3 MB |
| 10.0.1.20 | 40.112.15.8 | 18,234 | 38.7 MB |
| 10.0.2.10 | 10.0.1.15 | 15,678 | 28.5 MB |
| 172.16.0.50 | 10.0.1.30 | 12,345 | 22.1 MB |
| 10.0.1.100 | 168.63.129.16 | 234 | 234 KB |

### Top 5 流量源

| IP 地址 | 发送包数 | 发送流量 | 接收包数 | 接收流量 |
|---------|---------|---------|---------|---------|
| 10.0.1.15 | 45,678 | 78 MB | 52,345 | 95 MB |
| 10.0.1.20 | 23,456 | 42 MB | 28,123 | 51 MB |
| 172.16.0.50 | 18,234 | 32 MB | 15,678 | 28 MB |
| 10.0.2.10 | 15,678 | 28 MB | 12,345 | 22 MB |
| 10.0.1.100 | 234 | 1.2 MB | 189 | 980 KB |

---

## 🔍 详细分析

### TCP 重传详情 (Top 10)

| Frame | 时间戳 | 源 → 目标 | 端口 | Seq | 重传次数 |
|-------|--------|----------|------|-----|---------|
| 1523 | 08:05:12.345 | 10.0.1.15 → 172.16.2.100 | 443 → 52341 | 14562 | 1 |
| 1678 | 08:05:13.123 | 10.0.1.15 → 172.16.2.100 | 443 → 52341 | 15890 | 1 |
| 2045 | 08:05:15.678 | 10.0.1.15 → 172.16.2.100 | 443 → 52341 | 18234 | 2 |
| ... | ... | ... | ... | ... | ... |

### DNS 失败详情

| Frame | 时间戳 | 查询域名 | DNS 服务器 | 错误码 | 说明 |
|-------|--------|---------|-----------|--------|------|
| 456 | 08:05:10.123 | api.internal.contoso.com | 168.63.129.16 | NXDOMAIN | 域名不存在 |
| 789 | 08:05:12.456 | db.backend.local | 168.63.129.16 | NXDOMAIN | 域名不存在 |
| ... | ... | ... | ... | ... | ... |

### HTTP 错误详情

| Frame | 时间戳 | 请求 URI | 状态码 | 响应时间 | 说明 |
|-------|--------|---------|--------|---------|------|
| 2345 | 08:05:20.123 | /api/users | 404 | 125ms | Not Found |
| 3456 | 08:05:25.678 | /api/data | 500 | 3456ms | Internal Error |
| 4567 | 08:05:30.234 | /api/upload | 502 | 30s | Bad Gateway (Timeout) |

---

## 🛠️ 深入分析指南

### Wireshark GUI 过滤器

在 Wireshark 中打开文件并使用以下过滤器进一步分析：

```wireshark
# 查看所有重传
tcp.analysis.retransmission

# 查看特定会话的重传
tcp.stream eq 5 && tcp.analysis.retransmission

# 查看零窗口事件
tcp.analysis.zero_window

# 查看 DNS 失败
dns.flags.rcode != 0

# 查看 HTTP 错误
http.response.code >= 400

# 查看特定 IP 对的流量
ip.addr == 10.0.1.15 && ip.addr == 172.16.2.100
```

### 提取特定会话

```bash
# 提取问题会话到单独文件
tshark -r capture.pcap -Y "tcp.stream eq 5" -w problem-session-5.pcap

# 提取 DNS 失败的包
tshark -r capture.pcap -Y "dns.flags.rcode != 0" -w dns-failures.pcap

# 提取 HTTP 错误
tshark -r capture.pcap -Y "http.response.code >= 400" -w http-errors.pcap
```

### Follow TCP Stream

在 Wireshark GUI 中：
1. 找到任意重传包（例如 Frame #1523）
2. 右键 → Follow → TCP Stream
3. 查看完整的 TCP 会话内容
4. 分析请求/响应模式

### I/O Graph 分析

1. Statistics → I/O Graph
2. 添加过滤器查看不同类型流量的时序：
   - `tcp.analysis.retransmission` (重传)
   - `dns` (DNS 流量)
   - `http` (HTTP 流量)
3. 识别流量峰值和异常模式

---

## 🎯 建议操作清单

### 立即执行（高优先级）

- [ ] **修复 TCP 重传问题**
  - [ ] 检查 172.16.2.100 服务器性能（CPU/内存/磁盘）
  - [ ] 检查网络路径（使用 `traceroute` 或 `pathping`）
  - [ ] 检查 MTU 配置（使用 `ping -f -l 1400`）
  - [ ] 调整 TCP 窗口大小和缓冲区

- [ ] **修复 DNS 解析问题**
  - [ ] 验证域名配置：`nslookup api.internal.contoso.com`
  - [ ] 检查 Azure Private DNS Zone 链接状态
  - [ ] 如果是 AKS，检查 CoreDNS 配置

### 后续优化（中优先级）

- [ ] **优化网络性能**
  - [ ] 分析 RTT 分布，优化网络路径
  - [ ] 检查带宽利用率
  - [ ] 考虑启用 TCP BBR 拥塞控制

- [ ] **监控改进**
  - [ ] 设置告警：TCP 重传率 >1%
  - [ ] 设置告警：DNS 失败率 >5%
  - [ ] 持续监控关键会话

### 预防措施（低优先级）

- [ ] 定期抓包分析网络基线
- [ ] 建立网络性能基线指标
- [ ] 文档化网络架构和流量模式

---

## 📚 相关参考

### Microsoft 文档

- [Azure 网络故障排除](https://learn.microsoft.com/azure/virtual-network/troubleshoot-outbound-connectivity)
- [AKS 网络概念](https://learn.microsoft.com/azure/aks/concepts-network)
- [Azure DNS 故障排除](https://learn.microsoft.com/azure/dns/dns-troubleshoot)

### Wireshark 资源

- [Wireshark User Guide](https://www.wireshark.org/docs/wsug_html_chunked/)
- [Display Filter Reference](https://www.wireshark.org/docs/dfref/)
- [TCP Analysis Flags](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html)

---

## 📎 附件

- 原始 pcap 文件: `capture.pcap`
- 问题会话提取: `problem-session-5.pcap`
- DNS 失败提取: `dns-failures.pcap`
- 完整分析日志: `analysis-full.txt`

---

**分析完成时间**: 2026-02-05 08:30:45 UTC
**下次复查建议**: 修复后 24 小时重新抓包验证
**联系支持**: 如需进一步协助，请提供本报告和 pcap 文件
```

---

## 📚 Reference Files

Skill 提供以下参考文档：

- `references/protocol-reference.md` - 协议字段参考
- `references/common-issues-patterns.md` - 常见问题模式库
- `references/tshark-commands.md` - tshark 命令速查表
- `references/azure-network-troubleshooting.md` - Azure 网络排查指南
- `examples/tcp-retransmission-report.md` - TCP 重传分析示例
- `examples/dns-failure-report.md` - DNS 故障分析示例
- `examples/http-performance-report.md` - HTTP 性能分析示例

---

## 🔧 Tools Integration

### PowerShell Helper Script

位于 `tools/analysis-helpers.ps1`，提供常用分析函数：

```powershell
# 快速分析函数
function Get-PcapSummary($pcapFile)
function Get-TcpRetransmissionRate($pcapFile)
function Get-DnsFailures($pcapFile)
function Get-HttpErrors($pcapFile)
function Export-ProblemSessions($pcapFile, $outputDir)
```

### Azure Integration

如果有 Azure Monitor 数据，可以关联分析：

```kusto
NetworkWatcher_CL
| where TimeGenerated between (datetime(2026-02-05 08:00) .. datetime(2026-02-05 08:15))
| where SourceIP == "10.0.1.15"
| summarize count() by DestinationIP, DestinationPort
| order by count_ desc
```

---

## 🚀 依赖项

### 必需
- **Wireshark** (含 tshark) >= 3.6.0
  - 下载: https://www.wireshark.org/download.html
- **PowerShell** >= 7.0 或 Bash

### 可选
- **Wireshark GUI** (用于手动深度分析)
- **editcap** (用于文件分割和合并，Wireshark 自带)
- **capinfos** (用于文件信息，Wireshark 自带)

---

## 💡 使用示例

### 示例 1: 基本分析

```bash
# 在 Copilot CLI 中
copilot

> 分析 C:\traces\network-issue.pcap 的连接问题
```

### 示例 2: 指定问题类型

```bash
> 分析 capture.pcap，重点关注 TCP 重传和 DNS 问题
```

### 示例 3: 分析特定会话

```bash
> 分析 capture.pcap 中 10.0.1.15 和 172.16.2.100 之间的通信
```

### 示例 4: AKS 网络问题

```bash
> 这是 AKS Pod 的抓包文件，帮我分析为什么 Pod 无法访问外部 API
```

---

## ⚠️ 限制与注意事项

### 操作边界
- 仅分析授权的网络流量
- 妥善保管包含敏感数据的 pcap 文件
- 遵守隐私和安全政策

### 技术限制
- 大文件 (>500MB) 可能需要较长分析时间
- 加密流量内容不可见（除非有解密密钥）
- 高速网络可能存在丢包
- 某些协议需要插件支持

### 最佳实践
- 使用捕获过滤器限制数据收集范围
- 定期保存分析结果
- 使用显示过滤器而非删除包
- 记录分析方法和发现

---

## 🆘 故障排除

### tshark 未找到
```bash
# Windows (需要添加到 PATH)
$env:Path += ";C:\Program Files\Wireshark"

# 或安装 Wireshark
winget install WiresharkFoundation.Wireshark
```

### 过滤器语法错误
- 使用 Wireshark GUI 的 Expression 按钮验证语法
- 参考 `references/tshark-commands.md`

### 性能问题
- 对大文件使用 `-Y` 过滤器限制输出
- 考虑使用 `editcap` 分割文件
- 禁用不必要的协议解析

---

**版本**: 1.0.0  
**最后更新**: 2026-02-05  
**维护者**: Copilot CLI Skills Team
