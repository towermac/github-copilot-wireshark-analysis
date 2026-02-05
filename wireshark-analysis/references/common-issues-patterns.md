# Common Network Issues Patterns

网络问题常见模式识别库 - 用于自动匹配和诊断。

## 🔴 TCP 问题模式

### 模式 1: 高重传 + 零窗口

**观察现象**:
- TCP 重传率 >5%
- 频繁出现零窗口通告
- RTT 变化不大

**可能根因**:
1. 接收端 CPU/内存负载过高
2. 应用程序处理慢
3. TCP 接收缓冲区太小

**诊断步骤**:
```bash
# 1. 检查零窗口事件
tshark -r capture.pcap -Y "tcp.analysis.zero_window" -T fields -e frame.number -e ip.dst

# 2. 检查该 IP 的资源使用
# 登录到接收端服务器
top / htop / perfmon

# 3. 检查 TCP 缓冲区
sysctl net.ipv4.tcp_rmem  # Linux
Get-NetTCPSetting        # Windows
```

**解决方案**:
- 优化应用程序性能
- 增加 TCP 接收缓冲区
- 升级服务器硬件

---

### 模式 2: SYN 无响应

**观察现象**:
- 大量 SYN 包但无 SYN-ACK 响应
- 源 IP 多次尝试连接同一目标端口
- 可能伴随 ICMP Port Unreachable

**可能根因**:
1. 防火墙/NSG 阻断
2. 目标服务未启动
3. 路由问题

**诊断步骤**:
```bash
# 1. 检查 SYN 无响应的包
tshark -r capture.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e ip.src -e ip.dst -e tcp.dstport | sort | uniq -c

# 2. 检查是否有 ICMP 响应
tshark -r capture.pcap -Y "icmp.type==3 && icmp.code==3"

# 3. 从源端测试连接
telnet <target_ip> <port>
Test-NetConnection -ComputerName <target_ip> -Port <port>
```

**解决方案**:
- 检查 Azure NSG 规则
- 验证服务监听状态：`netstat -an | grep <port>`
- 检查路由表

---

### 模式 3: RST 频繁

**观察现象**:
- TCP 连接突然被 RST 中断
- RST 可能来自客户端或服务器
- 正常数据传输中突然出现

**可能根因**:
1. 中间设备（防火墙/LB）超时
2. 应用程序主动关闭连接
3. NAT 设备状态表溢出
4. 会话劫持攻击

**诊断步骤**:
```bash
# 1. 统计 RST 来源
tshark -r capture.pcap -Y "tcp.flags.reset==1" \
  -T fields -e ip.src -e ip.dst | sort | uniq -c

# 2. 查看 RST 前的上下文
# 在 Wireshark GUI 中选择 RST 包，Follow TCP Stream

# 3. 检查是否有规律（时间间隔、特定操作后）
tshark -r capture.pcap -Y "tcp.flags.reset==1" -T fields -e frame.time
```

**解决方案**:
- 增加防火墙/LB 超时时间
- 检查应用程序日志
- 配置 TCP Keep-Alive

---

### 模式 4: 大量 Out-of-Order

**观察现象**:
- 大量乱序包
- 但重传率正常
- 可能伴随高延迟

**可能根因**:
1. 网络路径不稳定（多路径路由）
2. ECMP 负载均衡导致
3. 数据包在中间设备重排序

**诊断步骤**:
```bash
# 检查乱序率
tshark -r capture.pcap -Y "tcp.analysis.out_of_order" | wc -l

# 检查是否有多路径
traceroute <target> -q 10  # 多次运行对比路径
```

**解决方案**:
- 通常无需处理（TCP 会自动重排序）
- 如果严重影响性能，优化网络路径
- 考虑使用单一路径

---

## 🟠 DNS 问题模式

### 模式 5: DNS NXDOMAIN

**观察现象**:
- DNS 查询返回 NXDOMAIN（域名不存在）
- 查询的是内部域名

**可能根因**:
1. Private DNS Zone 未链接
2. 域名拼写错误
3. DNS 转发配置问题

**诊断步骤**:
```bash
# 1. 验证域名
nslookup <domain> <dns_server>

# 2. 检查 Azure Private DNS
az network private-dns zone list
az network private-dns link vnet list -g <rg> -z <zone>

# 3. AKS 环境检查 CoreDNS
kubectl get configmap coredns -n kube-system -o yaml
```

**解决方案**:
- 创建或链接 Private DNS Zone
- 修正域名拼写
- 配置 CoreDNS 转发规则

---

### 模式 6: DNS 超时

**观察现象**:
- DNS 查询发出但长时间无响应
- 超过 5 秒仍未收到响应
- 最终可能重试

**可能根因**:
1. DNS 服务器不可达
2. 网络防火墙阻断 UDP 53
3. DNS 服务器负载高

**诊断步骤**:
```bash
# 1. 测试 DNS 连通性
dig @<dns_server> <domain>
nslookup <domain> <dns_server>

# 2. 检查防火墙规则
# Azure NSG
az network nsg rule list -g <rg> --nsg-name <nsg>

# 3. 检查 DNS 服务器状态
# 登录 DNS 服务器查看负载
```

**解决方案**:
- 修复网络连通性
- 允许 UDP 53 流量
- 增加 DNS 服务器容量或使用缓存

---

## 🟡 HTTP/HTTPS 问题模式

### 模式 7: HTTP 502/503

**观察现象**:
- HTTP 响应码 502 Bad Gateway 或 503 Service Unavailable
- 请求从 LB/Ingress 发出

**可能根因**:
1. 后端服务不可用
2. 健康探测失败
3. 超时设置太短

**诊断步骤**:
```bash
# 1. 检查后端服务状态
kubectl get pods  # AKS
systemctl status <service>  # VM

# 2. 检查 LB 健康探测
az network lb probe list -g <rg> --lb-name <lb>

# 3. 查看 HTTP 响应时间
tshark -r capture.pcap -Y "http.time > 30" -T fields -e http.request.uri -e http.time
```

**解决方案**:
- 修复后端服务
- 调整健康探测参数
- 增加超时时间
- 扩展后端容量

---

### 模式 8: TLS 握手失败

**观察现象**:
- TLS Alert 消息
- 握手未完成即中断
- 证书相关错误

**可能根因**:
1. 证书过期或无效
2. TLS 版本不兼容
3. SNI 配置错误

**诊断步骤**:
```bash
# 1. 检查证书
openssl s_client -connect <host>:443 -servername <hostname>

# 2. 查看 TLS Alert
tshark -r capture.pcap -Y "tls.alert_message" -V

# 3. 检查 TLS 版本
tshark -r capture.pcap -Y "tls.handshake.version"
```

**解决方案**:
- 更新证书
- 统一 TLS 版本要求
- 配置正确的 SNI

---

## 🔵 性能问题模式

### 模式 9: 高延迟 + 低重传

**观察现象**:
- RTT >100ms
- 但重传率正常 (<1%)
- 带宽未饱和

**可能根因**:
1. 物理距离远
2. 中间设备处理慢
3. 应用程序处理延迟

**诊断步骤**:
```bash
# 1. 分析 RTT 分布
tshark -r capture.pcap -Y "tcp.analysis.ack_rtt" \
  -T fields -e tcp.analysis.ack_rtt | sort -n

# 2. 检查网络路径
traceroute <target>
mtr <target>

# 3. 检查应用程序响应时间
tshark -r capture.pcap -Y "http.time" -T fields -e http.time
```

**解决方案**:
- 使用 CDN 或就近部署
- 优化应用程序
- 考虑使用 TCP BBR 拥塞控制

---

## ⚪ Azure/AKS 特定模式

### 模式 10: SNAT 端口耗尽

**观察现象**:
- 大量出站连接失败
- SYN 包发出但无响应
- 源端口范围集中在某个区间

**可能根因**:
1. Azure LB SNAT 端口不足
2. 连接未正常关闭
3. 并发连接过多

**诊断步骤**:
```bash
# 1. 检查源端口分布
tshark -r capture.pcap -Y "tcp.flags.syn==1" \
  -T fields -e tcp.srcport | sort -n | uniq -c

# 2. 统计并发连接数
tshark -r capture.pcap -q -z conv,tcp

# 3. 检查 Azure LB 指标
az monitor metrics list --resource <lb_id> --metric AllocatedSnatPorts
```

**解决方案**:
- 使用 NAT Gateway
- 配置出站规则分配更多端口
- 优化应用程序使用连接池
- 启用 TCP Keep-Alive 及时关闭连接

---

### 模式 11: Pod-to-Pod CNI 问题

**观察现象**:
- Pod 间通信失败
- ICMP 或 TCP 包未到达
- 可能只影响特定 Pod

**可能根因**:
1. Network Policy 阻断
2. CNI 插件配置错误
3. IP 地址冲突

**诊断步骤**:
```bash
# 1. 检查 Network Policy
kubectl get networkpolicies -A

# 2. 检查 CNI 日志
kubectl logs -n kube-system -l component=calico-node  # Calico
kubectl logs -n kube-system -l k8s-app=azure-cni-networkmonitor  # Azure CNI

# 3. 验证 Pod IP
kubectl get pods -o wide
```

**解决方案**:
- 修改 Network Policy
- 重启 CNI Pod
- 检查 IP 地址管理

---

## 📊 问题严重程度判定标准

| 指标 | 正常 | 警告 | 严重 |
|-----|------|------|------|
| TCP 重传率 | <1% | 1-5% | >5% |
| DNS 失败率 | <2% | 2-10% | >10% |
| HTTP 5xx 错误率 | <1% | 1-5% | >5% |
| 平均 RTT | <50ms | 50-200ms | >200ms |
| 连接握手失败率 | <1% | 1-5% | >5% |
| 零窗口事件频率 | 偶尔 | 频繁（每分钟数次） | 持续 |

---

## 🔄 问题关联矩阵

当同时出现多个现象时，可能的根因：

| 现象组合 | 可能根因 | 优先检查 |
|---------|---------|---------|
| 高重传 + 零窗口 + 高 CPU | 接收端性能瓶颈 | 服务器资源 |
| SYN 无响应 + ICMP Unreachable | 防火墙阻断 | NSG/防火墙规则 |
| 高延迟 + 正常重传 + 低带宽 | 链路限速 | 带宽配置 |
| DNS 超时 + HTTP 失败 | DNS 服务问题 | DNS 服务器 |
| TLS Alert + 证书错误 | 证书配置 | 证书有效性 |
| RST 频繁 + 周期性 | 中间设备超时 | 负载均衡器/防火墙 |
| SNAT 端口耗尽 + 大量短连接 | 连接管理问题 | 应用程序优化 |

---

**版本**: 1.0.0  
**最后更新**: 2026-02-05
