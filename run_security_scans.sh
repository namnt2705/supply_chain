#!/bin/bash

TARGET_DIR=$(pwd)/src
REPORT_DIR=$(pwd)/security_reports
DOJO_URL="http://localhost:8080/api/v2/import-scan/"
# Dùng chính Token của em
API_TOKEN="81a09aca0fc20864384e5b5501ea68bc5a2da506" 

mkdir -p $REPORT_DIR

echo "[*] BƯỚC 1: Quét toàn bộ mã nguồn bằng Semgrep..."
docker run --rm \
  -v $TARGET_DIR:/src \
  returntocorp/semgrep \
  semgrep scan --config "p/default" --json -o /src/semgrep_report.json /src

mv $TARGET_DIR/semgrep_report.json $REPORT_DIR/

echo "[*] BƯỚC 2: Tự động đẩy báo cáo Semgrep lên DefectDojo..."
curl -X POST $DOJO_URL \
  -H "Authorization: Token $API_TOKEN" \
  -F "engagement=1" \
  -F "scan_type=Semgrep JSON Report" \
  -F "active=true" \
  -F "verified=false" \
  -F "file=@${REPORT_DIR}/semgrep_report.json"

echo -e "\n[+] HOÀN TẤT ĐƯỜNG ỐNG CI/CD! Lên DefectDojo kiểm tra ngay."