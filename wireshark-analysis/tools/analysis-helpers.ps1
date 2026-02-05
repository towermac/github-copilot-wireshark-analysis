# Wireshark Analysis Helper Functions
# PowerShell 辅助脚本

# 检查 tshark 是否可用
function Test-TsharkAvailable {
    if (!(Get-Command tshark -ErrorAction SilentlyContinue)) {
        Write-Host "❌ Error: tshark not found" -ForegroundColor Red
        Write-Host "Please install Wireshark from: https://www.wireshark.org/download.html" -ForegroundColor Yellow
        return $false
    }
    return $true
}

# 获取 pcap 文件摘要
function Get-PcapSummary {
    param(
        [Parameter(Mandatory=$true)]
        [string]$PcapFile
    )
    
    if (!(Test-Path $PcapFile)) {
        Write-Error "File not found: $PcapFile"
        return
    }
    
    Write-Host "`n📊 PCAP File Summary" -ForegroundColor Cyan
    Write-Host "===================="
    
    # 使用 capinfos 获取基本信息
    $capinfo = capinfos -T $PcapFile 2>&1
    Write-Host $capinfo
    
    # 协议分布
    Write-Host "`n📈 Protocol Distribution:" -ForegroundColor Cyan
    tshark -r $PcapFile -q -z io,phs
}

# 计算 TCP 重传率
function Get-TcpRetransmissionRate {
    param(
        [Parameter(Mandatory=$true)]
        [string]$PcapFile
    )
    
    Write-Host "`n🔴 TCP Retransmission Analysis" -ForegroundColor Cyan
    Write-Host "================================"
    
    # 总包数
    $totalPackets = (tshark -r $PcapFile -q -z io,stat,0 2>&1 | Select-String "frames").ToString().Split()[1].Trim()
    $totalPackets = [int]$totalPackets
    
    # 重传包数
    $retransOutput = tshark -r $PcapFile -Y "tcp.analysis.retransmission" 2>&1
    $retransmissions = ($retransOutput | Measure-Object).Count
    
    # 计算比率
    if ($totalPackets -gt 0) {
        $rate = [math]::Round(($retransmissions / $totalPackets) * 100, 2)
    } else {
        $rate = 0
    }
    
    Write-Host "Total Packets: $totalPackets"
    Write-Host "Retransmissions: $retransmissions"
    Write-Host "Retransmission Rate: $rate%"
    
    # 判断严重程度
    if ($rate -gt 5) {
        Write-Host "🔴 CRITICAL: Retransmission rate is abnormally high!" -ForegroundColor Red
    } elseif ($rate -gt 1) {
        Write-Host "⚠️ WARNING: Retransmission rate is elevated" -ForegroundColor Yellow
    } else {
        Write-Host "✅ OK: Retransmission rate is normal" -ForegroundColor Green
    }
    
    return @{
        TotalPackets = $totalPackets
        Retransmissions = $retransmissions
        Rate = $rate
    }
}

# 分析 DNS 失败
function Get-DnsFailures {
    param(
        [Parameter(Mandatory=$true)]
        [string]$PcapFile
    )
    
    Write-Host "`n🟠 DNS Failure Analysis" -ForegroundColor Cyan
    Write-Host "========================"
    
    # 总查询数（去重）
    $totalQueries = @(tshark -r $PcapFile -Y "dns.flags.response == 0" -T fields -e dns.id 2>&1 | Sort-Object -Unique).Count
    
    # 失败的查询
    $failures = @(tshark -r $PcapFile -Y "dns.flags.rcode != 0" 2>&1).Count
    
    # 计算失败率
    if ($totalQueries -gt 0) {
        $failureRate = [math]::Round(($failures / $totalQueries) * 100, 2)
    } else {
        $failureRate = 0
    }
    
    Write-Host "Total DNS Queries: $totalQueries"
    Write-Host "Failed Queries: $failures"
    Write-Host "Failure Rate: $failureRate%"
    
    if ($failureRate -gt 10) {
        Write-Host "🔴 CRITICAL: DNS failure rate is very high!" -ForegroundColor Red
    } elseif ($failureRate -gt 2) {
        Write-Host "⚠️ WARNING: DNS failure rate is elevated" -ForegroundColor Yellow
    } else {
        Write-Host "✅ OK: DNS failure rate is normal" -ForegroundColor Green
    }
    
    # 列出失败的域名
    if ($failures -gt 0) {
        Write-Host "`nFailed Domains:" -ForegroundColor Yellow
        tshark -r $PcapFile -Y "dns.flags.rcode != 0" -T fields -e dns.qry.name 2>&1 | Sort-Object -Unique | Select-Object -First 10
    }
    
    return @{
        TotalQueries = $totalQueries
        Failures = $failures
        FailureRate = $failureRate
    }
}

# 分析 HTTP 错误
function Get-HttpErrors {
    param(
        [Parameter(Mandatory=$true)]
        [string]$PcapFile
    )
    
    Write-Host "`n🟡 HTTP Error Analysis" -ForegroundColor Cyan
    Write-Host "======================="
    
    # HTTP 响应总数
    $totalResponses = @(tshark -r $PcapFile -Y "http.response" 2>&1).Count
    
    # 4xx 错误
    $errors4xx = @(tshark -r $PcapFile -Y "http.response.code >= 400 && http.response.code < 500" 2>&1).Count
    
    # 5xx 错误
    $errors5xx = @(tshark -r $PcapFile -Y "http.response.code >= 500" 2>&1).Count
    
    Write-Host "Total HTTP Responses: $totalResponses"
    Write-Host "4xx Errors: $errors4xx"
    Write-Host "5xx Errors: $errors5xx"
    
    if ($totalResponses -gt 0) {
        $errorRate = [math]::Round((($errors4xx + $errors5xx) / $totalResponses) * 100, 2)
        Write-Host "Error Rate: $errorRate%"
        
        if ($errorRate -gt 10) {
            Write-Host "🔴 CRITICAL: HTTP error rate is very high!" -ForegroundColor Red
        } elseif ($errorRate -gt 5) {
            Write-Host "⚠️ WARNING: HTTP error rate is elevated" -ForegroundColor Yellow
        }
    }
    
    # 列出错误详情（前 10 个）
    if ($errors4xx + $errors5xx -gt 0) {
        Write-Host "`nTop HTTP Errors:" -ForegroundColor Yellow
        tshark -r $PcapFile -Y "http.response.code >= 400" `
            -T fields -e http.response.code -e http.request.uri 2>&1 | Select-Object -First 10
    }
}

# 检测 TCP RST
function Get-TcpResets {
    param(
        [Parameter(Mandatory=$true)]
        [string]$PcapFile
    )
    
    Write-Host "`n🔵 TCP Reset Analysis" -ForegroundColor Cyan
    Write-Host "======================"
    
    $rstCount = @(tshark -r $PcapFile -Y "tcp.flags.reset == 1" 2>&1).Count
    
    Write-Host "TCP RST Packets: $rstCount"
    
    if ($rstCount -gt 100) {
        Write-Host "⚠️ WARNING: High number of RST packets detected!" -ForegroundColor Yellow
    } elseif ($rstCount -gt 10) {
        Write-Host "⚠️ Note: Multiple RST packets detected" -ForegroundColor Yellow
    }
    
    # RST 来源统计
    if ($rstCount -gt 0) {
        Write-Host "`nTop RST Sources:" -ForegroundColor Yellow
        tshark -r $PcapFile -Y "tcp.flags.reset == 1" -T fields -e ip.src 2>&1 | 
            Group-Object | Sort-Object Count -Descending | Select-Object -First 5 | 
            Format-Table -Property Count, Name -AutoSize
    }
}

# 检测三次握手失败
function Get-TcpHandshakeFailures {
    param(
        [Parameter(Mandatory=$true)]
        [string]$PcapFile
    )
    
    Write-Host "`n🟢 TCP Handshake Analysis" -ForegroundColor Cyan
    Write-Host "=========================="
    
    # SYN 包数
    $synCount = @(tshark -r $PcapFile -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" 2>&1).Count
    
    # SYN-ACK 包数
    $synAckCount = @(tshark -r $PcapFile -Y "tcp.flags.syn == 1 && tcp.flags.ack == 1" 2>&1).Count
    
    # 估算失败次数（简化计算）
    $failures = [math]::Max(0, $synCount - $synAckCount)
    
    Write-Host "SYN Packets: $synCount"
    Write-Host "SYN-ACK Packets: $synAckCount"
    Write-Host "Potential Failures: $failures"
    
    if ($failures -gt 10) {
        Write-Host "⚠️ WARNING: Multiple TCP handshake failures detected!" -ForegroundColor Yellow
        
        Write-Host "`nFailed Connections (Top 5):" -ForegroundColor Yellow
        tshark -r $PcapFile -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" `
            -T fields -e ip.src -e ip.dst -e tcp.dstport 2>&1 | 
            Select-Object -First 5
    }
}

# 完整分析（运行所有检查）
function Invoke-PcapFullAnalysis {
    param(
        [Parameter(Mandatory=$true)]
        [string]$PcapFile,
        
        [string]$OutputPath
    )
    
    if (!(Test-TsharkAvailable)) {
        return
    }
    
    if (!(Test-Path $PcapFile)) {
        Write-Error "File not found: $PcapFile"
        return
    }
    
    Write-Host "`n" + "="*60 -ForegroundColor Cyan
    Write-Host "  WIRESHARK PCAP ANALYSIS" -ForegroundColor Cyan
    Write-Host "="*60 -ForegroundColor Cyan
    Write-Host "File: $PcapFile" -ForegroundColor White
    Write-Host "Time: $(Get-Date)" -ForegroundColor White
    Write-Host "="*60 + "`n" -ForegroundColor Cyan
    
    # 运行所有分析
    Get-PcapSummary -PcapFile $PcapFile
    $retrans = Get-TcpRetransmissionRate -PcapFile $PcapFile
    $dns = Get-DnsFailures -PcapFile $PcapFile
    Get-HttpErrors -PcapFile $PcapFile
    Get-TcpResets -PcapFile $PcapFile
    Get-TcpHandshakeFailures -PcapFile $PcapFile
    
    Write-Host "`n" + "="*60 -ForegroundColor Cyan
    Write-Host "  ANALYSIS COMPLETE" -ForegroundColor Green
    Write-Host "="*60 + "`n" -ForegroundColor Cyan
    
    # 如果指定了输出路径，保存摘要
    if ($OutputPath) {
        $summary = @"
# PCAP Analysis Summary
File: $PcapFile
Time: $(Get-Date)

## TCP Retransmission
- Total Packets: $($retrans.TotalPackets)
- Retransmissions: $($retrans.Retransmissions)
- Rate: $($retrans.Rate)%

## DNS
- Total Queries: $($dns.TotalQueries)
- Failures: $($dns.Failures)
- Failure Rate: $($dns.FailureRate)%
"@
        
        $summary | Out-File -FilePath $OutputPath -Encoding UTF8
        Write-Host "Summary saved to: $OutputPath" -ForegroundColor Green
    }
}

# 提取问题会话
function Export-ProblemSessions {
    param(
        [Parameter(Mandatory=$true)]
        [string]$PcapFile,
        
        [Parameter(Mandatory=$true)]
        [string]$OutputDir
    )
    
    if (!(Test-Path $OutputDir)) {
        New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    }
    
    Write-Host "`n📦 Exporting Problem Sessions" -ForegroundColor Cyan
    Write-Host "==============================="
    
    # 导出重传会话
    $retransFile = Join-Path $OutputDir "tcp-retransmissions.pcap"
    tshark -r $PcapFile -Y "tcp.analysis.retransmission" -w $retransFile 2>&1 | Out-Null
    if (Test-Path $retransFile) {
        Write-Host "✅ Exported: $retransFile" -ForegroundColor Green
    }
    
    # 导出 DNS 失败
    $dnsFile = Join-Path $OutputDir "dns-failures.pcap"
    tshark -r $PcapFile -Y "dns.flags.rcode != 0" -w $dnsFile 2>&1 | Out-Null
    if (Test-Path $dnsFile) {
        Write-Host "✅ Exported: $dnsFile" -ForegroundColor Green
    }
    
    # 导出 HTTP 错误
    $httpFile = Join-Path $OutputDir "http-errors.pcap"
    tshark -r $PcapFile -Y "http.response.code >= 400" -w $httpFile 2>&1 | Out-Null
    if (Test-Path $httpFile) {
        Write-Host "✅ Exported: $httpFile" -ForegroundColor Green
    }
    
    # 导出 TCP RST
    $rstFile = Join-Path $OutputDir "tcp-resets.pcap"
    tshark -r $PcapFile -Y "tcp.flags.reset == 1" -w $rstFile 2>&1 | Out-Null
    if (Test-Path $rstFile) {
        Write-Host "✅ Exported: $rstFile" -ForegroundColor Green
    }
    
    Write-Host "`nAll problem sessions exported to: $OutputDir" -ForegroundColor Green
}

# 使用示例
<#
# 完整分析
Invoke-PcapFullAnalysis -PcapFile "C:\traces\capture.pcap" -OutputPath "C:\traces\summary.md"

# 单独分析
Get-TcpRetransmissionRate -PcapFile "C:\traces\capture.pcap"
Get-DnsFailures -PcapFile "C:\traces\capture.pcap"

# 导出问题会话
Export-ProblemSessions -PcapFile "C:\traces\capture.pcap" -OutputDir "C:\traces\problems"
#>

# 导出函数
Export-ModuleMember -Function `
    Test-TsharkAvailable, `
    Get-PcapSummary, `
    Get-TcpRetransmissionRate, `
    Get-DnsFailures, `
    Get-HttpErrors, `
    Get-TcpResets, `
    Get-TcpHandshakeFailures, `
    Invoke-PcapFullAnalysis, `
    Export-ProblemSessions
