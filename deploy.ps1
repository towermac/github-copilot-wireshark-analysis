# GitHub Repository Deployment Script
# Run this after creating the repository on GitHub

Write-Host "`n🚀 GitHub Copilot Wireshark Analysis Skill - Deployment" -ForegroundColor Cyan
Write-Host "="*60 -ForegroundColor Cyan

# 检查是否在正确的目录
if (!(Test-Path ".git")) {
    Write-Host "❌ Error: Not in repository root" -ForegroundColor Red
    Write-Host "Please run this script from: C:\Users\tozho\github-copilot-wireshark-analysis" -ForegroundColor Yellow
    exit 1
}

# 显示仓库信息
Write-Host "`n📦 Repository Information:" -ForegroundColor Cyan
git remote -v

# 显示待推送的提交
Write-Host "`n📝 Commits to push:" -ForegroundColor Cyan
git log --oneline --graph

# 显示文件统计
Write-Host "`n📊 Repository Statistics:" -ForegroundColor Cyan
$files = git ls-files
Write-Host "  Files: $($files.Count)"
$totalSize = (Get-ChildItem -Recurse -File | Measure-Object -Property Length -Sum).Sum
Write-Host "  Size: $([math]::Round($totalSize / 1KB, 2)) KB"

# 确认推送
Write-Host "`n⚠️  Ready to push to GitHub!" -ForegroundColor Yellow
$confirm = Read-Host "Continue? (Y/N)"

if ($confirm -ne "Y" -and $confirm -ne "y") {
    Write-Host "❌ Cancelled" -ForegroundColor Yellow
    exit 0
}

# 推送到 GitHub
Write-Host "`n🚀 Pushing to GitHub..." -ForegroundColor Cyan
git push -u origin main

if ($LASTEXITCODE -eq 0) {
    Write-Host "`n✅ Successfully pushed to GitHub!" -ForegroundColor Green
    Write-Host "`n🔗 Repository URL:" -ForegroundColor Cyan
    Write-Host "  https://github.com/towermac/github-copilot-wireshark-analysis" -ForegroundColor White
    
    Write-Host "`n📖 Next Steps:" -ForegroundColor Yellow
    Write-Host "  1. Visit your repository on GitHub"
    Write-Host "  2. Add topics/tags for discoverability"
    Write-Host "  3. Star the repo to show support ⭐"
    Write-Host "  4. Share with the community!"
    
} else {
    Write-Host "`n❌ Push failed!" -ForegroundColor Red
    Write-Host "Common issues:" -ForegroundColor Yellow
    Write-Host "  1. Repository not created yet - visit https://github.com/new"
    Write-Host "  2. Authentication required - run: gh auth login"
    Write-Host "  3. Remote already exists - check: git remote -v"
}

Write-Host "`n" + "="*60 -ForegroundColor Cyan
