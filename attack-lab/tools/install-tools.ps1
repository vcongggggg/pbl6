# Cai cac cong cu kiem thu chuan nganh cho Red Team Studio (Windows, PowerShell).
# Chay:  powershell -ExecutionPolicy Bypass -File attack-lab\tools\install-tools.ps1
# Chi cai cong cu kiem thu; nguoi van hanh chiu trach nhiem chi kiem thu
# he thong minh co quyen (lab PBL6 cua nhom).
$ErrorActionPreference = "Continue"

function Have($name) { return [bool](Get-Command $name -ErrorAction SilentlyContinue) }

Write-Host "== 1. Go (nen cho Nuclei/Katana/Interactsh/ffuf) ==" -ForegroundColor Cyan
if (-not (Have go)) {
    if (Have winget) {
        winget install --id GoLang.Go -e --accept-source-agreements --accept-package-agreements
    }
    # Nap lai PATH tu registry roi kiem tra lai that su
    $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" +
                [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not (Have go)) {
        Write-Host "Chua cai duoc Go (winget co the dang hong tren may nay)." -ForegroundColor Red
        Write-Host "Cai tay: tai ban windows-amd64.msi tu https://go.dev/dl/ , cai xong mo lai" -ForegroundColor Yellow
        Write-Host "PowerShell, kiem tra 'go version' roi chay lai script nay." -ForegroundColor Yellow
        exit 1
    }
}
go version

# Dam bao %USERPROFILE%\go\bin nam trong PATH nguoi dung
$goBin = Join-Path $env:USERPROFILE "go\bin"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$goBin*") {
    [Environment]::SetEnvironmentVariable("Path", ($userPath.TrimEnd(";") + ";" + $goBin), "User")
    Write-Host "Da them $goBin vao PATH (mo lai PowerShell de co hieu luc)."
}
if ($env:Path -notlike "*$goBin*") { $env:Path = $env:Path + ";" + $goBin }

Write-Host "== 2. Nuclei / Katana / Interactsh (ProjectDiscovery) ==" -ForegroundColor Cyan
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest

Write-Host "== 3. ffuf ==" -ForegroundColor Cyan
if (-not (Have ffuf)) { go install github.com/ffuf/ffuf/v2@latest }

Write-Host "== 4. Dalfox (XSS, ban v3) ==" -ForegroundColor Cyan
if (-not (Have dalfox)) {
    if (Have choco) { choco install dalfox -y }
    else {
        Write-Host "Chua co Chocolatey. Tai ZIP windows-x86_64 tu GitHub Releases chinh thuc hahwul/dalfox," -ForegroundColor Yellow
        Write-Host "giai nen dalfox.exe vao thu muc co trong PATH (vd $goBin). Chi tai tu Releases chinh thuc." -ForegroundColor Yellow
    }
}

Write-Host "== 5. Schemathesis (fuzz OpenAPI, qua pipx) ==" -ForegroundColor Cyan
if (-not (Have st)) {
    $pyCmd = $null
    foreach ($cand in @("py", "python", "python3")) {
        if (Have $cand) { $pyCmd = $cand; break }
    }
    if ($pyCmd) {
        & $pyCmd -m pip install --user pipx
        & $pyCmd -m pipx ensurepath
        & $pyCmd -m pipx install schemathesis
        $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" +
                    [Environment]::GetEnvironmentVariable("Path", "User") + ";" + $goBin
    } else {
        Write-Host "Khong tim thay Python trong PATH (py/python/python3). Cai Python tu python.org" -ForegroundColor Yellow
        Write-Host "(tick 'Add python.exe to PATH') roi chay lai script nay." -ForegroundColor Yellow
    }
}

Write-Host "== 6. sqlmap (qua pip) ==" -ForegroundColor Cyan
if (-not (Have sqlmap)) {
    $pyCmd = $null
    foreach ($cand in @("py", "python", "python3")) {
        if (Have $cand) { $pyCmd = $cand; break }
    }
    if ($pyCmd) { & $pyCmd -m pip install --user sqlmap }
    else { Write-Host "Khong tim thay Python trong PATH de cai sqlmap." -ForegroundColor Yellow }
}

Write-Host "== 7. Tuy chon: OWASP ZAP ==" -ForegroundColor Cyan
if (-not (Have zap.bat)) {
    $wgOk = $false
    if (Have winget) { winget --version > $null 2>&1; $wgOk = ($LASTEXITCODE -eq 0) }
    if ($wgOk) { winget install --id ZAP.ZAP -e --accept-source-agreements --accept-package-agreements }
    else { Write-Host "Bo qua ZAP (winget khong dung duoc tren may nay). ZAP chi la tuy chon, Studio van chay." -ForegroundColor Yellow }
}

Write-Host "== 8. Cap nhat template Nuclei + kiem tra phien ban ==" -ForegroundColor Cyan
if (Have nuclei) { nuclei -update-templates; nuclei -version }
if (Have katana) { katana -version }
if (Have ffuf) { ffuf -V }
if (Have dalfox) { dalfox --version }
if (Have st) { st --version }
if (Have interactsh-client) { interactsh-client -version }
if (Have sqlmap) { sqlmap --version }

Write-Host ""
$missing = @()
foreach ($t in @("nuclei", "katana", "ffuf", "dalfox", "st", "interactsh-client", "sqlmap")) {
    if (-not (Have $t)) { $missing += $t }
}
if ($missing.Count -gt 0) {
    Write-Host ("Con thieu: " + ($missing -join ", ") + " - xem huong dan o cac muc tren, cai xong chay lai script.") -ForegroundColor Yellow
} else {
    Write-Host "Du 7 cong cu." -ForegroundColor Green
}
Write-Host "Xong. Mo lai PowerShell, chay Studio:  python attack-lab\web_ui.py" -ForegroundColor Green
Write-Host "Roi mo http://127.0.0.1:8080 - panel 'Cong cu chuan nganh' se hien trang thai tung cong cu."
Write-Host "Luu y demo: ban qua WAF dung target http://127.0.0.1:8000, ban thang API goc dung http://127.0.0.1:5000 de doi chieu."
