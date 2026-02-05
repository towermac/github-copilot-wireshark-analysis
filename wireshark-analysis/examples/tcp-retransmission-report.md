# TCP 重传问题分析报告示例

## 📋 执行摘要

| 项目 | 值 |
|-----|---|
| 分析文件 | production-api-capture.pcap |
| 文件大小 | 156 MB |
| 数据包数量 | 87,453 packets |
| 时间跨度 | 2026-02-05 14:30:00 - 14:45:15 UTC (15分15秒) |
| 总流量 | 156 MB |
| 问题严重程度 | 🔴 严重 |
| 关键问题数 | 1 个 |
| 警告数 | 2 个 |

---

## 🔴 关键发现

### 问题 1: TCP 重传率异常高（严重）

**严重程度**: 🔴 CRITICAL

**指标**:
- 重传率: 12.3% (正常应 <1%)
- 重传包数: 10,756 packets
- 影响会话: 145 个 TCP 流
- 零窗口事件: 78 次

**影响范围**:
主要影响以下通信对：
1. 10.224.1.15:443 ↔ 172.16.50.100:45678 (重传率 18.5%)
2. 10.224.1.15:443 ↔ 172.16.50.101:45679 (重传率 16.2%)
3. 10.224.1.15:443 ↔ 172.16.50.102:45680 (重传率 14.8%)

**时间分布**:
```
14:30-14:35: 重传率 5.2% (正常)
14:35-14:40: 重传率 18.7% (严重) ← 问题高峰期
14:40-14:45: 重传率 10.1% (严重)
```

**根因分析**:

通过分析发现以下关键证据：

1. **零窗口问题**:
   - 172.16.50.100-102 频繁发送零窗口通告
   - 78 次零窗口事件，全部来自这三台服务器
   - 表明接收端缓冲区已满，无法接收更多数据

2. **重传模式**:
   - 重传集中在 14:35-14:40 时间段
   - 与业务高峰期（订单处理）吻合
   - 发送端 10.224.1.15 (API Gateway) 正常，问题在接收端

3. **RTT 分析**:
   - 正常 RTT: 8-12ms
   - 零窗口期间 RTT 激增至 200-500ms
   - 说明不是网络延迟问题，而是应用层处理慢

**结论**:
接收端服务器 (172.16.50.100-102) 在业务高峰期处理能力不足，导致：
- TCP 接收缓冲区满
- 发送零窗口通告
- 发送端重传超时导致大量重传

---

## 📊 详细分析

### TCP 重传详情 (Top 20)

| Frame | 时间戳 | 源 → 目标 | 端口 | Seq | RTT | 说明 |
|-------|--------|----------|------|-----|-----|------|
| 15234 | 14:35:12.456 | 10.224.1.15 → 172.16.50.100 | 443 → 45678 | 145623 | 234ms | Retransmission |
| 15456 | 14:35:12.678 | 10.224.1.15 → 172.16.50.100 | 443 → 45678 | 147890 | 312ms | Retransmission |
| 15678 | 14:35:13.123 | 172.16.50.100 → 10.224.1.15 | 45678 → 443 | 0 | - | Window Zero |
| 15890 | 14:35:13.345 | 10.224.1.15 → 172.16.50.100 | 443 → 45678 | 145623 | 456ms | Retransmission (2nd) |
| ... | ... | ... | ... | ... | ... | ... |

### 零窗口事件详情

| Frame | 时间戳 | 服务器 | 持续时间 | 影响流 |
|-------|--------|-------|---------|-------|
| 15678 | 14:35:13.123 | 172.16.50.100 | 2.3s | Stream 45 |
| 16234 | 14:35:15.456 | 172.16.50.101 | 1.8s | Stream 47 |
| 16789 | 14:35:17.789 | 172.16.50.102 | 3.1s | Stream 49 |
| ... | ... | ... | ... | ... |

### 受影响的 API 请求

通过关联 HTTP 请求，发现以下 API 受影响：

| API Endpoint | 请求数 | 平均响应时间 | 超时数 |
|-------------|-------|------------|-------|
| POST /api/orders | 234 | 8.5s (正常 1.2s) | 45 |
| POST /api/payments | 189 | 12.3s (正常 2.1s) | 38 |
| GET /api/inventory | 156 | 6.8s (正常 0.8s) | 23 |

---

## 📈 统计数据

### 协议分布

| 协议 | 数据包数 | 百分比 | 字节数 |
|-----|---------|--------|-------|
| TCP | 75,234 | 86.0% | 142 MB |
| TLS | 10,456 | 11.9% | 12 MB |
| DNS | 1,234 | 1.4% | 1.2 MB |
| 其他 | 529 | 0.7% | 0.8 MB |

### TCP 连接统计

| 指标 | 值 |
|-----|---|
| 成功建立连接 | 1,456 个 |
| 握手失败 | 8 个 (0.5%) |
| RST 中断连接 | 34 个 (2.3%) |
| 平均 RTT (正常) | 10 ms |
| 平均 RTT (异常期间) | 285 ms |
| 零窗口事件 | 78 次 |
| 重传包数 | 10,756 (12.3%) |

### 服务器性能对比

| 服务器 | 重传率 | 零窗口次数 | 平均响应时间 |
|-------|--------|----------|------------|
| 172.16.50.100 | 18.5% | 32 | 9.2s |
| 172.16.50.101 | 16.2% | 28 | 8.7s |
| 172.16.50.102 | 14.8% | 18 | 7.5s |

---

## 🛠️ 建议操作

### 立即执行（高优先级）

#### 1. 检查服务器资源使用

登录到问题服务器检查资源：

```bash
# 登录到 172.16.50.100-102
ssh admin@172.16.50.100

# 检查 CPU/内存
top
htop

# 检查 I/O
iostat -x 1 10
iotop

# 检查网络
netstat -anp | grep ESTABLISHED | wc -l

# 检查应用日志
tail -f /var/log/application.log
```

**预期发现**:
- CPU 可能接近 100%
- 内存使用率高
- I/O 等待时间长
- 数据库查询慢

#### 2. 调整 TCP 缓冲区大小

```bash
# 查看当前设置
sysctl net.ipv4.tcp_rmem
sysctl net.ipv4.tcp_wmem

# 临时增加缓冲区（需要 root）
sysctl -w net.ipv4.tcp_rmem="4096 131072 16777216"
sysctl -w net.ipv4.tcp_wmem="4096 65536 16777216"

# 永久生效（添加到 /etc/sysctl.conf）
echo "net.ipv4.tcp_rmem = 4096 131072 16777216" >> /etc/sysctl.conf
echo "net.ipv4.tcp_wmem = 4096 65536 16777216" >> /etc/sysctl.conf
sysctl -p
```

#### 3. 优化应用程序

**数据库查询优化**:
```sql
-- 检查慢查询
SHOW FULL PROCESSLIST;

-- 分析问题 SQL
EXPLAIN SELECT ...;

-- 添加索引
CREATE INDEX idx_orders_timestamp ON orders(created_at);
```

**应用程序配置**:
```yaml
# 增加数据库连接池
database:
  pool_size: 50  # 从 20 增加到 50
  max_overflow: 20
  
# 增加 worker 进程
workers: 8  # 从 4 增加到 8
```

#### 4. 扩展服务器容量

**短期方案**:
- 垂直扩展：升级 VM 规格（增加 CPU/内存）
- Azure VM: Standard_D4s_v5 → Standard_D8s_v5

**长期方案**:
- 水平扩展：增加更多后端服务器
- 从 3 台增加到 5 台或更多

### 后续优化（中优先级）

#### 5. 启用 TCP 性能优化

```bash
# 启用 TCP BBR 拥塞控制
sysctl -w net.ipv4.tcp_congestion_control=bbr
sysctl -w net.core.default_qdisc=fq

# 启用 TCP Fast Open
sysctl -w net.ipv4.tcp_fastopen=3

# 调整 TCP 超时
sysctl -w net.ipv4.tcp_retries2=8
```

#### 6. 实施缓存策略

```
# Redis 缓存热点数据
- 商品信息缓存 (TTL: 10 分钟)
- 库存信息缓存 (TTL: 1 分钟)
- 用户会话缓存

# CDN 缓存静态资源
- 图片、CSS、JS
```

#### 7. 负载均衡优化

```bash
# 调整健康探测
- 间隔: 5s → 10s
- 超时: 5s → 10s
- 失败阈值: 2 → 3

# 启用会话保持（如果需要）
- Cookie-based persistence
- Source IP affinity
```

### 监控改进（低优先级）

#### 8. 设置告警

**Azure Monitor 告警规则**:
```
1. TCP 重传率 >1% 持续 5 分钟 → 发送警告
2. TCP 重传率 >5% 持续 2 分钟 → 发送严重告警
3. 零窗口事件 >10/分钟 → 发送警告
4. API 响应时间 >3s → 发送警告
5. CPU >80% 持续 5 分钟 → 发送警告
```

#### 9. 持续监控

```
- 每小时抓包 1 分钟用于基线分析
- 每日生成网络健康报告
- 每周审查性能趋势
```

---

## 🔬 深入分析指南

### Wireshark GUI 分析

1. 打开 `production-api-capture.pcap`

2. 使用过滤器查看重传：
```
tcp.analysis.retransmission && ip.addr == 172.16.50.100
```

3. Follow TCP Stream (Stream 45)：
   - 右键点击 Frame 15234
   - Follow → TCP Stream
   - 查看完整对话

4. I/O Graph 分析：
   - Statistics → I/O Graph
   - 添加过滤器：
     - `tcp.analysis.retransmission` (红色)
     - `tcp.analysis.zero_window` (蓝色)
   - 间隔：1 秒
   - 识别问题时间段

### 提取问题会话

```bash
# 提取最严重的会话 (Stream 45)
tshark -r production-api-capture.pcap -Y "tcp.stream == 45" -w stream-45.pcap

# 提取零窗口事件
tshark -r production-api-capture.pcap -Y "tcp.analysis.zero_window" -w zero-window.pcap

# 提取特定服务器的流量
tshark -r production-api-capture.pcap -Y "ip.addr == 172.16.50.100" -w server-100.pcap
```

---

## 📚 相关文档

### 问题模式参考
- [Common Issues Patterns](../references/common-issues-patterns.md) - 模式 1: 高重传 + 零窗口

### Microsoft 文档
- [Azure VM 性能优化](https://learn.microsoft.com/azure/virtual-machines/linux/optimization)
- [TCP/IP 性能调优](https://learn.microsoft.com/windows-server/networking/technologies/network-subsystem/net-sub-performance-tuning-nics)

### Linux 性能调优
- [TCP 参数优化](https://www.kernel.org/doc/Documentation/networking/ip-sysctl.txt)
- [TCP BBR 拥塞控制](https://github.com/google/bbr)

---

## 📎 附件

- 原始 pcap 文件: `production-api-capture.pcap` (156 MB)
- 问题会话 Stream 45: `stream-45.pcap`
- 零窗口事件: `zero-window.pcap`
- 服务器 100 流量: `server-100.pcap`
- 完整分析日志: `analysis-full-log.txt`

---

## 🎯 验证计划

修复后 24 小时重新抓包验证：

**验证指标**:
- [ ] TCP 重传率 <1%
- [ ] 零窗口事件 <5/小时
- [ ] 平均 API 响应时间 <2 秒
- [ ] 95th 百分位响应时间 <3 秒
- [ ] 无超时错误

**抓包时间**:
- 2026-02-06 14:30-14:45 (同样的高峰期)

**对比基线**:
- 本次分析作为基线
- 修复后对比改善程度

---

**分析完成时间**: 2026-02-05 15:30:00 UTC  
**分析工具**: tshark 4.2.0, Wireshark 4.2.0  
**分析人员**: Network Engineering Team  
**下次复查**: 2026-02-06 15:30:00 UTC  
**联系支持**: networkops@company.com
