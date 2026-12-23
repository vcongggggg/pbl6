# Cài các công cụ kiểm thử chuẩn ngành cho Red Team Studio (Windows, PowerShell).
# Chạy:  powershell -ExecutionPolicy Bypass -File attack-lab\tools\install-tools.ps1
# Chỉ cài công cụ kiểm thử; người vận hành chịu trách nhiệm chỉ kiểm thử
# hệ thống mình có quyền (lab PBL6 của nhóm).
$ErrorActionPreference = "Continue"

function Have($name) { return [bool](Get-Command $name -ErrorAction SilentlyContinue) }

Write-Host "== 1. Go (nền cho Nuclei/Katana/Interactsh) ==" -ForegroundColor Cyan
if (-not (Have go)) {
    winget install --id GoLang.Go -e --accept-source-agreements --accept-package-agreements
    Write-Host "Đã cài Go. Đóng và mở lại PowerShell rồi chạy lại script này." -ForegroundColor Yellow
    exit 0
}
go version

# Đảm bảo %USERPROFILE%\go\bin nằm trong PATH người dùng
$goBin = Join-Path $env:USERPROFILE "go\bin"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$goBin*") {
    [Environment]::SetEnvironmentVariable("Path", ($userPath.TrimEnd(";") + ";" + $goBin), "User")
    Write-Host "Đã thêm $goBin vào PATH (mở lại PowerShell để có hiệu lực)."
}
if ($env:Path -notlike "*$goBin*") { $env:Path = $env:Path + ";" + $goBin }

Write-Host "== 2. Nuclei / Katana / Interactsh (ProjectDiscovery) ==" -ForegroundColor Cyan
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest

Write-Host "== 3. ffuf ==" -ForegroundColor Cyan
if (-not (Have ffuf)) { winget install ffuf.ffuf --accept-source-agreements --accept-package-agreements }

Write-Host "== 4. Dalfox (XSS, bản v3) ==" -ForegroundColor Cyan
if (-not (Have dalfox)) {
    if (Have choco) { choco install dalfox -y }
    else {
        Write-Host "Chưa có Chocolatey. Tải ZIP windows-x86_64 từ GitHub Releases chính thức hahwul/dalfox," -ForegroundColor Yellow
        Write-Host "giải nén dalfox.exe vào thư mục có trong PATH (vd $goBin). Chỉ tải từ Releases chính thức." -ForegroundColor Yellow
    }
}

Write-Host "== 5. Schemathesis (fuzz OpenAPI, qua pipx) ==" -ForegroundColor Cyan
if (-not (Have st)) {
    py -m pip install --user pipx
    py -m pipx ensurepath
    pipx install schemathesis
}

Write-Host "== 6. Tùy chọn: OWASP ZAP ==" -ForegroundColor Cyan
if (-not (Have zap.bat)) { winget install --id ZAP.ZAP -e --accept-source-agreements --accept-package-agreements }

Write-Host "== 7. Cập nhật template Nuclei + kiểm tra phiên bản ==" -ForegroundColor Cyan
if (Have nuclei) { nuclei -update-templates; nuclei -version }
if (Have katana) { katana -version }
if (Have ffuf) { ffuf -V }
if (Have dalfox) { dalfox --version }
if (Have st) { st --version }
if (Have interactsh-client) { interactsh-client -version }

Write-Host ""
Write-Host "Xong. Mở lại PowerShell, chạy Studio:  python attack-lab\web_ui.py" -ForegroundColor Green
Write-Host "Rồi mở http://127.0.0.1:8080 — panel 'Công cụ chuẩn ngành' sẽ hiện trạng thái từng công cụ."
Write-Host "Lưu ý demo: bắn qua WAF dùng target http://127.0.0.1:8000, bắn thẳng API gốc dùng http://127.0.0.1:5000 để đối chiếu."
