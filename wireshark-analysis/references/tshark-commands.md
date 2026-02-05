# tshark Command Reference

tshark 命令速查表 - 常用过滤器和分析命令。

## 🎯 基础命令

### 文件信息

```bash
# 获取 pcap 文件详细信息
capinfos <file.pcap>
capinfos -T <file.pcap>  # 表格格式
capinfos -M <file.pcap>  # 机器可读格式

# 快速统计
tshark -r <file.pcap> -q -z io,stat,0
```

### 读取文件

```bash
# 读取 pcap 文件
tshark -r <file.pcap>

# 读取并显示前 N 个包
tshark -r <file.pcap> -c 100

# 读取特定时间范围
tshark -r <file.pcap> -Y "frame.time >= \"2026-02-05 08:00:00\" && frame.time <= \"2026-02-05 09:00:00\""
```

### 输出格式

```bash
# 详细输出（类似 Wireshark）
tshark -r <file.pcap> -V

# 单行摘要
tshark -r <file.pcap> -T tabs

# 自定义字段输出
tshark -r <file.pcap> -T fields -e ip.src -e ip.dst -e tcp.port -E header=y

# 导出为 JSON
tshark -r <file.pcap> -T json

# 导出为 CSV
tshark -r <file.pcap> -T fields -e ip.src -e ip.dst -E separator=,
```

---

## 🔍 显示过滤器 (Display Filters)

### IP 过滤

```bash
# 特定 IP（源或目标）
tshark -r <file.pcap> -Y "ip.addr == 10.0.1.15"

# 源 IP
tshark -r <file.pcap> -Y "ip.src == 10.0.1.15"

# 目标 IP
tshark -r <file.pcap> -Y "ip.dst == 10.0.1.15"

# IP 范围
tshark -r <file.pcap> -Y "ip.addr == 10.0.1.0/24"

# 多个 IP（OR）
tshark -r <file.pcap> -Y "ip.addr == 10.0.1.15 || ip.addr == 10.0.1.20"

# IP 对话
tshark -r <file.pcap> -Y "ip.addr == 10.0.1.15 && ip.addr == 172.16.2.100"
```

### TCP 过滤

```bash
# TCP 端口
tshark -r <file.pcap> -Y "tcp.port == 443"
tshark -r <file.pcap> -Y "tcp.srcport == 443"
tshark -r <file.pcap> -Y "tcp.dstport == 443"

# TCP 标志位
tshark -r <file.pcap> -Y "tcp.flags.syn == 1"
tshark -r <file.pcap> -Y "tcp.flags.ack == 1"
tshark -r <file.pcap> -Y "tcp.flags.reset == 1"
tshark -r <file.pcap> -Y "tcp.flags.fin == 1"

# SYN 包（连接建立）
tshark -r <file.pcap> -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0"

# SYN-ACK 包
tshark -r <file.pcap> -Y "tcp.flags.syn == 1 && tcp.flags.ack == 1"

# TCP 流编号
tshark -r <file.pcap> -Y "tcp.stream == 5"

# TCP 窗口
tshark -r <file.pcap> -Y "tcp.window_size == 0"  # 零窗口
tshark -r <file.pcap> -Y "tcp.window_size < 1024"  # 小窗口
```

### TCP 分析过滤器

```bash
# TCP 重传
tshark -r <file.pcap> -Y "tcp.analysis.retransmission"

# 快速重传
tshark -r <file.pcap> -Y "tcp.analysis.fast_retransmission"

# 重复 ACK
tshark -r <file.pcap> -Y "tcp.analysis.duplicate_ack"

# 乱序
tshark -r <file.pcap> -Y "tcp.analysis.out_of_order"

# 零窗口
tshark -r <file.pcap> -Y "tcp.analysis.zero_window"

# 窗口已满
tshark -r <file.pcap> -Y "tcp.analysis.window_full"

# Keep-Alive
tshark -r <file.pcap> -Y "tcp.analysis.keep_alive"

# 所有 TCP 问题
tshark -r <file.pcap> -Y "tcp.analysis.flags"

# RTT 分析
tshark -r <file.pcap> -Y "tcp.analysis.ack_rtt"
```

### UDP 过滤

```bash
# UDP 端口
tshark -r <file.pcap> -Y "udp.port == 53"
tshark -r <file.pcap> -Y "udp.srcport == 53"
tshark -r <file.pcap> -Y "udp.dstport == 53"
```

### DNS 过滤

```bash
# 所有 DNS 流量
tshark -r <file.pcap> -Y "dns"

# DNS 查询
tshark -r <file.pcap> -Y "dns.flags.response == 0"

# DNS 响应
tshark -r <file.pcap> -Y "dns.flags.response == 1"

# DNS 错误
tshark -r <file.pcap> -Y "dns.flags.rcode != 0"

# NXDOMAIN
tshark -r <file.pcap> -Y "dns.flags.rcode == 3"

# 特定域名查询
tshark -r <file.pcap> -Y "dns.qry.name == \"example.com\""
tshark -r <file.pcap> -Y "dns.qry.name contains \"example\""

# DNS 响应时间
tshark -r <file.pcap> -Y "dns.time"
tshark -r <file.pcap> -Y "dns.time > 0.1"  # >100ms
```

### HTTP 过滤

```bash
# 所有 HTTP 流量
tshark -r <file.pcap> -Y "http"

# HTTP 请求
tshark -r <file.pcap> -Y "http.request"

# HTTP 响应
tshark -r <file.pcap> -Y "http.response"

# HTTP 方法
tshark -r <file.pcap> -Y "http.request.method == GET"
tshark -r <file.pcap> -Y "http.request.method == POST"

# HTTP 状态码
tshark -r <file.pcap> -Y "http.response.code == 200"
tshark -r <file.pcap> -Y "http.response.code == 404"
tshark -r <file.pcap> -Y "http.response.code >= 400"  # 所有错误
tshark -r <file.pcap> -Y "http.response.code >= 500"  # 服务器错误

# HTTP URI
tshark -r <file.pcap> -Y "http.request.uri contains \"/api/\""

# HTTP Host
tshark -r <file.pcap> -Y "http.host == \"example.com\""

# HTTP 响应时间
tshark -r <file.pcap> -Y "http.time"
tshark -r <file.pcap> -Y "http.time > 1"  # >1 秒
```

### TLS/SSL 过滤

```bash
# 所有 TLS 流量
tshark -r <file.pcap> -Y "tls"

# TLS 握手
tshark -r <file.pcap> -Y "tls.handshake"

# Client Hello
tshark -r <file.pcap> -Y "tls.handshake.type == 1"

# Server Hello
tshark -r <file.pcap> -Y "tls.handshake.type == 2"

# 证书
tshark -r <file.pcap> -Y "tls.handshake.certificate"

# TLS Alert
tshark -r <file.pcap> -Y "tls.alert_message"

# TLS 版本
tshark -r <file.pcap> -Y "tls.handshake.version == 0x0303"  # TLS 1.2

# SNI
tshark -r <file.pcap> -Y "tls.handshake.extensions_server_name"
```

### ICMP 过滤

```bash
# 所有 ICMP
tshark -r <file.pcap> -Y "icmp"

# Echo Request (Ping)
tshark -r <file.pcap> -Y "icmp.type == 8"

# Echo Reply
tshark -r <file.pcap> -Y "icmp.type == 0"

# 目标不可达
tshark -r <file.pcap> -Y "icmp.type == 3"

# 端口不可达
tshark -r <file.pcap> -Y "icmp.type == 3 && icmp.code == 3"

# TTL 超时
tshark -r <file.pcap> -Y "icmp.type == 11"

# 需要分片
tshark -r <file.pcap> -Y "icmp.type == 3 && icmp.code == 4"
```

### ARP 过滤

```bash
# 所有 ARP
tshark -r <file.pcap> -Y "arp"

# ARP 请求
tshark -r <file.pcap> -Y "arp.opcode == 1"

# ARP 响应
tshark -r <file.pcap> -Y "arp.opcode == 2"

# 特定 IP 的 ARP
tshark -r <file.pcap> -Y "arp.src.proto_ipv4 == 10.0.1.15"
tshark -r <file.pcap> -Y "arp.dst.proto_ipv4 == 10.0.1.15"

# ARP 冲突
tshark -r <file.pcap> -Y "arp.duplicate-address-detected"
```

### 内容搜索

```bash
# 包含特定字符串
tshark -r <file.pcap> -Y "frame contains \"password\""

# HTTP 包含
tshark -r <file.pcap> -Y "http contains \"login\""

# TCP 包含
tshark -r <file.pcap> -Y "tcp contains \"GET\""
```

---

## 📊 统计命令

### 通用统计

```bash
# I/O 统计（每秒包数）
tshark -r <file.pcap> -q -z io,stat,0

# 按时间间隔统计（每1秒）
tshark -r <file.pcap> -q -z io,stat,1

# 协议层级统计
tshark -r <file.pcap> -q -z io,phs
```

### 会话统计

```bash
# TCP 会话
tshark -r <file.pcap> -q -z conv,tcp

# UDP 会话
tshark -r <file.pcap> -q -z conv,udp

# IP 会话
tshark -r <file.pcap> -q -z conv,ip

# Ethernet 会话
tshark -r <file.pcap> -q -z conv,eth
```

### Endpoints 统计

```bash
# TCP endpoints
tshark -r <file.pcap> -q -z endpoints,tcp

# UDP endpoints
tshark -r <file.pcap> -q -z endpoints,udp

# IP endpoints
tshark -r <file.pcap> -q -z endpoints,ip
```

### 协议特定统计

```bash
# DNS 统计
tshark -r <file.pcap> -q -z dns,tree

# HTTP 统计
tshark -r <file.pcap> -q -z http,stat
tshark -r <file.pcap> -q -z http,tree
tshark -r <file.pcap> -q -z http_req,tree
tshark -r <file.pcap> -q -z http_srv,tree

# ICMP 统计
tshark -r <file.pcap> -q -z icmp,tree

# 服务响应时间（HTTP）
tshark -r <file.pcap> -q -z "srt,http"
```

---

## 🛠️ 导出和提取

### 导出包

```bash
# 导出过滤后的包到新文件
tshark -r <input.pcap> -Y "tcp.port == 443" -w <output.pcap>

# 导出特定流
tshark -r <input.pcap> -Y "tcp.stream == 5" -w stream-5.pcap

# 分割大文件（每 100MB）
editcap -C 100000000 <input.pcap> <output-split.pcap>

# 按时间分割（每 60 秒）
editcap -i 60 <input.pcap> <output-split.pcap>
```

### 提取字段

```bash
# 提取 IP 对
tshark -r <file.pcap> -T fields -e ip.src -e ip.dst -E header=y

# 提取 TCP 端口
tshark -r <file.pcap> -T fields -e tcp.srcport -e tcp.dstport -E header=y

# 提取 HTTP 信息
tshark -r <file.pcap> -Y "http.request" \
  -T fields -e http.request.method -e http.host -e http.request.uri -E header=y

# 提取 DNS 查询
tshark -r <file.pcap> -Y "dns.flags.response == 0" \
  -T fields -e dns.qry.name -e dns.qry.type -E header=y

# 去重
tshark -r <file.pcap> -T fields -e ip.src | sort | uniq

# 统计出现次数
tshark -r <file.pcap> -T fields -e ip.src | sort | uniq -c | sort -rn
```

---

## 🎨 高级用法

### 组合过滤器

```bash
# AND
tshark -r <file.pcap> -Y "ip.src == 10.0.1.15 && tcp.port == 443"

# OR
tshark -r <file.pcap> -Y "dns || http"

# NOT
tshark -r <file.pcap> -Y "!(arp || icmp)"

# 复杂组合
tshark -r <file.pcap> -Y "(ip.src == 10.0.1.15 || ip.src == 10.0.1.20) && tcp.port == 443 && tcp.analysis.retransmission"
```

### 时间过滤

```bash
# 绝对时间
tshark -r <file.pcap> -Y "frame.time >= \"2026-02-05 08:00:00\" && frame.time <= \"2026-02-05 09:00:00\""

# 相对时间（从第一个包开始）
tshark -r <file.pcap> -Y "frame.time_relative > 10 && frame.time_relative < 20"

# 时间间隔（包之间）
tshark -r <file.pcap> -Y "frame.time_delta > 1"
```

### 包大小过滤

```bash
# 大包 (>1400 字节)
tshark -r <file.pcap> -Y "frame.len > 1400"

# 小包 (<100 字节)
tshark -r <file.pcap> -Y "frame.len < 100"

# MTU 分析
tshark -r <file.pcap> -Y "ip.flags.df == 1 && frame.len > 1500"
```

### Follow Stream (命令行)

```bash
# Follow TCP Stream
tshark -r <file.pcap> -q -z follow,tcp,ascii,5  # Stream ID 5

# Follow HTTP Stream
tshark -r <file.pcap> -q -z follow,http,ascii,5
```

---

## 💡 实用技巧

### 性能优化

```bash
# 禁用名称解析（加快速度）
tshark -r <file.pcap> -n

# 禁用协议解析（只看原始数据）
tshark -r <file.pcap> -d tcp.port==8080,http  # 强制解析为 HTTP

# 限制读取包数
tshark -r <file.pcap> -c 1000
```

### 调试过滤器

```bash
# 测试过滤器语法（不显示包）
tshark -r <file.pcap> -Y "tcp.port == 443" -c 0

# 显示解析树（调试协议）
tshark -r <file.pcap> -V -c 1
```

### 实时捕获

```bash
# 捕获网络接口流量
tshark -i eth0

# 捕获并保存
tshark -i eth0 -w capture.pcap

# 捕获特定端口
tshark -i eth0 -f "port 443"

# 捕获并实时显示
tshark -i eth0 -Y "tcp.port == 443"
```

---

## 📚 字段参考

### 常用字段名称

```
# Frame
frame.number          包编号
frame.time            时间戳
frame.time_relative   相对时间
frame.time_delta      时间间隔
frame.len             包长度

# Ethernet
eth.src               源 MAC
eth.dst               目标 MAC

# IP
ip.src                源 IP
ip.dst                目标 IP
ip.addr               IP 地址（源或目标）
ip.proto              协议号
ip.ttl                TTL
ip.flags.df           Don't Fragment 标志
ip.frag_offset        分片偏移

# TCP
tcp.srcport           源端口
tcp.dstport           目标端口
tcp.port              端口（源或目标）
tcp.stream            流编号
tcp.seq               序列号
tcp.ack               确认号
tcp.window_size       窗口大小
tcp.flags             标志位
tcp.flags.syn         SYN 标志
tcp.flags.ack         ACK 标志
tcp.flags.reset       RST 标志
tcp.flags.fin         FIN 标志
tcp.analysis.*        分析字段

# UDP
udp.srcport           源端口
udp.dstport           目标端口
udp.port              端口（源或目标）
udp.length            长度

# DNS
dns.qry.name          查询域名
dns.qry.type          查询类型
dns.flags.rcode       响应码
dns.flags.response    是否为响应
dns.time              响应时间

# HTTP
http.request.method   请求方法
http.request.uri      请求 URI
http.host             主机名
http.response.code    响应码
http.time             响应时间

# TLS
tls.handshake.type    握手类型
tls.handshake.version TLS 版本
tls.alert_message     告警消息

# ICMP
icmp.type             类型
icmp.code             代码
```

---

**版本**: 1.0.0  
**最后更新**: 2026-02-05
