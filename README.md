# GitHub Copilot Wireshark Analysis Skill

> 🔍 Network traffic analysis expert for GitHub Copilot CLI - Automatically identify network issues, analyze protocols, and generate professional diagnostic reports.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Wireshark](https://img.shields.io/badge/Wireshark-%3E%3D3.6.0-blue)](https://www.wireshark.org/)
[![PowerShell](https://img.shields.io/badge/PowerShell-%3E%3D7.0-blue)](https://github.com/PowerShell/PowerShell)

Wireshark Analysis Skill for GitHub Copilot CLI - Automate network troubleshooting with AI-powered packet analysis.

## ✨ Features

### 🎯 Automatic Problem Detection

Intelligently identifies and diagnoses:

- **🔴 Transport Layer Issues**: TCP retransmissions, connection timeouts, RST abnormalities, zero window
- **🟠 Application Layer Issues**: HTTP errors, DNS failures, TLS handshake failures, certificate errors
- **🟡 Network Layer Issues**: TTL expired, destination unreachable, fragmentation/MTU issues
- **🟢 Data Link Layer Issues**: ARP spoofing, MAC conflicts, VLAN tagging issues
- **🔵 Performance Issues**: High latency, bandwidth limitations, network congestion, jitter
- **🟣 Security Issues**: SYN flood, port scanning, DDoS, ARP attacks
- **⚪ Azure/AKS Specific**: Pod-to-pod failures, NSG blocks, SNAT exhaustion, CoreDNS issues

### 📊 Comprehensive Analysis

- **Automated tshark Analysis**: Executes 50+ predefined analysis commands
- **Statistical Reports**: Protocol distribution, connection stats, top talkers
- **Root Cause Analysis**: Correlates symptoms to identify underlying problems
- **Actionable Recommendations**: Step-by-step remediation guidance
- **Problem Session Export**: Extracts specific sessions for deep dive analysis

### 🛠️ PowerShell Automation

Includes helper scripts for:
- Quick retransmission rate calculation
- DNS failure detection
- HTTP error analysis
- TCP reset investigation
- Automated problem session extraction

## 📦 Installation

### Prerequisites

**Required**:
- Wireshark (including tshark) >= 3.6.0
- PowerShell >= 7.0 (Windows) or Bash (Linux/macOS)

**Optional**:
- Wireshark GUI for manual deep-dive analysis

### Install Wireshark

**Windows**:
```powershell
winget install WiresharkFoundation.Wireshark
```

**macOS**:
```bash
brew install wireshark
```

**Linux (Ubuntu/Debian)**:
```bash
sudo apt-get install wireshark tshark
```

### Install Skill

1. **Clone the repository**:
   ```bash
   git clone https://github.com/yourusername/github-copilot-wireshark-analysis.git
   ```

2. **Copy to Copilot skills directory**:
   
   **Windows**:
   ```powershell
   Copy-Item -Recurse .\github-copilot-wireshark-analysis\wireshark-analysis `
     "$env:USERPROFILE\.copilot\skills\wireshark-analysis"
   ```
   
   **macOS/Linux**:
   ```bash
   cp -r ./github-copilot-wireshark-analysis/wireshark-analysis \
     ~/.copilot/skills/wireshark-analysis
   ```

3. **Verify installation**:
   ```bash
   copilot
   > /skills list
   ```

## 🚀 Quick Start

### Basic Usage

```bash
# Start Copilot CLI
copilot

# Analyze a pcap file
> analyze C:\traces\network-issue.pcap

# Specify problem type
> analyze capture.pcap focusing on TCP retransmissions

# Analyze specific connection
> analyze capture.pcap for traffic between 10.0.1.15 and 172.16.2.100

# AKS network troubleshooting
> This is an AKS Pod capture, analyze why it cannot access external API
```

### PowerShell Automation

```powershell
# Import helper module
Import-Module .\wireshark-analysis\tools\analysis-helpers.ps1

# Full analysis
Invoke-PcapFullAnalysis -PcapFile "capture.pcap" -OutputPath "report.md"

# Quick checks
Get-TcpRetransmissionRate -PcapFile "capture.pcap"
Get-DnsFailures -PcapFile "capture.pcap"
Get-HttpErrors -PcapFile "capture.pcap"

# Export problem sessions
Export-ProblemSessions -PcapFile "capture.pcap" -OutputDir ".\problems"
```

## 📖 Documentation

- **[SKILL.md](wireshark-analysis/SKILL.md)** - Complete skill definition and workflow
- **[Skill README](wireshark-analysis/README.md)** - Detailed usage guide
- **[Common Issues Patterns](wireshark-analysis/references/common-issues-patterns.md)** - 11 common network problem patterns
- **[tshark Commands Reference](wireshark-analysis/references/tshark-commands.md)** - Comprehensive command cheat sheet
- **[Example Report](wireshark-analysis/examples/tcp-retransmission-report.md)** - Sample TCP retransmission analysis

## 🎯 Use Cases

### Scenario 1: Production API Slowness

**Problem**: API response time increased from 200ms to 5 seconds

**Steps**:
1. Capture traffic for 5-10 minutes during issue
2. Analyze with skill to identify TCP retransmissions, DNS delays, or application slowness
3. Follow recommendations in generated report

```bash
> analyze production-slow.pcap focusing on response time and retransmissions
```

### Scenario 2: AKS Pod Communication Issues

**Problem**: Pod intermittently fails to reach external API

**Steps**:
1. Capture traffic from pod: `kubectl exec -it pod -- tcpdump -w /tmp/capture.pcap`
2. Copy out: `kubectl cp pod:/tmp/capture.pcap ./pod-capture.pcap`
3. Analyze to identify DNS, NSG, routing, or SNAT issues

```bash
> This is an AKS Pod capture, analyze why connection to api.example.com fails
```

### Scenario 3: DNS Resolution Failures

**Problem**: Application frequently reports DNS resolution failures

**Steps**:
1. Capture DNS traffic (port 53)
2. Analyze to identify NXDOMAIN, timeouts, or DNS server issues
3. Verify Private DNS Zone configuration

```bash
> analyze dns-issue.pcap for DNS resolution problems
```

## 📊 Sample Output

The skill generates comprehensive reports including:

- **Executive Summary**: Key metrics and severity assessment
- **Critical Findings**: Root cause analysis with evidence packets
- **Statistical Data**: Protocol distribution, connection stats, error rates
- **Detailed Analysis**: Top problem packets and sessions
- **Remediation Guide**: Prioritized action items
- **Deep Dive Instructions**: Wireshark filters and extraction commands

See [example report](wireshark-analysis/examples/tcp-retransmission-report.md) for full sample output.

## 🛠️ Development

### Project Structure

```
github-copilot-wireshark-analysis/
├── README.md                          # This file
├── LICENSE                            # MIT License
├── .gitignore                         # Git ignore rules
└── wireshark-analysis/                # Skill directory
    ├── SKILL.md                       # Skill definition
    ├── README.md                      # Skill usage guide
    ├── references/
    │   ├── common-issues-patterns.md  # Problem pattern library
    │   └── tshark-commands.md         # Command reference
    ├── examples/
    │   └── tcp-retransmission-report.md # Sample report
    └── tools/
        └── analysis-helpers.ps1       # PowerShell utilities
```

### Contributing

Contributions are welcome! Please feel free to submit:
- New problem patterns
- Analysis scripts
- Documentation improvements
- Bug reports and feature requests

## 📜 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- Inspired by [zebbern/claude-code-guide](https://github.com/zebbern/claude-code-guide)
- Built for [GitHub Copilot CLI](https://github.com/github/copilot-cli)
- Powered by [Wireshark](https://www.wireshark.org/)

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/yourusername/github-copilot-wireshark-analysis/issues)
- **Documentation**: See [wireshark-analysis/README.md](wireshark-analysis/README.md)
- **Examples**: See [wireshark-analysis/examples/](wireshark-analysis/examples/)

## 🚧 Roadmap

- [ ] Support for more protocols (gRPC, HTTP/2, QUIC)
- [ ] Machine learning anomaly detection
- [ ] Azure Monitor / Kusto integration
- [ ] Real-time capture analysis
- [ ] Multi-file comparison analysis
- [ ] AWS/GCP network issue patterns

---

**Version**: 1.0.0  
**Last Updated**: 2026-02-05  
**Maintainer**: GitHub Copilot Skills Team
