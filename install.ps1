# Installation Script for Windows
# Installs the Wireshark Analysis Skill to Copilot CLI

Write-Host "`n📦 Installing Wireshark Analysis Skill..." -ForegroundColor Cyan
Write-Host "="*60 -ForegroundColor Cyan

# 确定目标目录
$skillsDir = "$env:USERPROFILE\.copilot\skills"
$targetDir = "$skillsDir\wireshark-analysis"

Write-Host "`nTarget directory: $targetDir" -ForegroundColor Gray

# 创建 skills 目录（如果不存在）
if (!(Test-Path $skillsDir)) {
    Write-Host "Creating skills directory..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Path $skillsDir -Force | Out-Null
}

# 检查是否已存在
if (Test-Path $targetDir) {
    Write-Host "`n⚠️  Skill already exists!" -ForegroundColor Yellow
    $overwrite = Read-Host "Overwrite? (Y/N)"
    if ($overwrite -ne "Y" -and $overwrite -ne "y") {
        Write-Host "❌ Installation cancelled" -ForegroundColor Red
        exit 0
    }
    Remove-Item -Path $targetDir -Recurse -Force
}

# 复制文件
Write-Host "`nCopying files..." -ForegroundColor Cyan
Copy-Item -Path ".\wireshark-analysis" -Destination $targetDir -Recurse -Force

if ($LASTEXITCODE -eq 0 -or $?) {
    Write-Host "✅ Installation successful!" -ForegroundColor Green
    
    Write-Host "`n📋 Installed files:" -ForegroundColor Cyan
    Get-ChildItem -Path $targetDir -Recurse -File | ForEach-Object {
        $relativePath = $_.FullName.Replace($targetDir, "")
        Write-Host "  $relativePath" -ForegroundColor Gray
    }
    
    Write-Host "`n🎯 Next Steps:" -ForegroundColor Yellow
    Write-Host "  1. Install Wireshark: winget install WiresharkFoundation.Wireshark"
    Write-Host "  2. Add to PATH: `$env:Path += ';C:\Program Files\Wireshark'"
    Write-Host "  3. Test: tshark --version"
    Write-Host "  4. Start Copilot: copilot"
    Write-Host "  5. Use skill: analyze <your-pcap-file.pcap>"
    
    Write-Host "`n📚 Documentation:" -ForegroundColor Cyan
    Write-Host "  Skill Location: $targetDir"
    Write-Host "  README: $targetDir\README.md"
    Write-Host "  Examples: $targetDir\examples\"
    
} else {
    Write-Host "`n❌ Installation failed!" -ForegroundColor Red
}

Write-Host "`n" + "="*60 -ForegroundColor Cyan
