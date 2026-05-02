$TARGET_DIR = "$PWD\src"
$REPORT_DIR = "$PWD\security_reports"
$DOJO_URL = "http://localhost:8080/api/v2/import-scan/"
# Cập nhật mã trong file run_scans.ps1
$API_TOKEN = "a96917e4eb206ebd13d9fee976f138c04005a37f"
$SONAR_TOKEN = "squ_ead565c0127620e2c5bcf4cff011f98b6d371937"

New-Item -ItemType Directory -Force -Path $REPORT_DIR | Out-Null

# ==========================================
# BƯỚC 1: QUÉT SEMGREP
# ==========================================
Write-Host "`n[*] BUOC 1: Quet toan bo ma nguon bang Semgrep..." -ForegroundColor Cyan
docker run --rm -v "${TARGET_DIR}:/src" returntocorp/semgrep semgrep scan --config "p/default" --json -o /src/semgrep_report.json /src
Move-Item -Path "$TARGET_DIR\semgrep_report.json" -Destination "$REPORT_DIR\semgrep_report.json" -Force

# ==========================================
# BƯỚC 2: QUÉT SONARQUBE
# ==========================================
Write-Host "`n[*] BUOC 2: Quet chat luong ma va day thang len may chu SonarQube..." -ForegroundColor Yellow
docker run --rm -v "${TARGET_DIR}:/usr/src" sonarsource/sonar-scanner-cli sonar-scanner `
  "-Dsonar.projectKey=SecureAnalytics_Pro" `
  "-Dsonar.sources=." `
  "-Dsonar.host.url=http://host.docker.internal:9000" `
  "-Dsonar.login=$SONAR_TOKEN"

# ==========================================
# BƯỚC 3: ĐẨY DỮ LIỆU SEMGREP LÊN DEFECTDOJO
# ==========================================
Write-Host "`n[*] BUOC 3: Day bao cao Semgrep len DefectDojo..." -ForegroundColor Cyan
curl.exe -X POST $DOJO_URL `
  -H "Authorization: Token $API_TOKEN" `
  -F "engagement=1" `
  -F "scan_type=Semgrep JSON Report" `
  -F "active=true" `
  -F "verified=false" `
  -F "file=@$REPORT_DIR\semgrep_report.json"

Write-Host "`n[+] HOAN TAT DUONG ONG CI/CD! Mo DefectDojo va SonarQube de xem ket qua." -ForegroundColor Green