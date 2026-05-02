import requests
import sys
import json
import os
import csv
from datetime import datetime

DOJO_API_URL = "http://localhost:8080/api/v2/reimport-scan/"
API_TOKEN = "81a09aca0fc20864384e5b5501ea68bc5a2da506"
ENGAGEMENT_ID = 1

def upload_scan_report(json_file_path):
    if not os.path.exists(json_file_path):
        print(f"[-] Không tìm thấy: {json_file_path}")
        return

    # 1. Đọc báo cáo JSON
    with open(json_file_path, 'r', encoding='utf-8') as f:
        try:
            data = f.read()
            json_start = data.find('{')
            report_data = json.loads(data[json_start:])
        except Exception as e:
            print("Lỗi đọc JSON:", e)
            return

    threats = report_data.get("metadata", {}).get("threats_found", [])
    deob_code = report_data.get("metadata", {}).get("deobfuscated_code", "Không có")

    # 2. Dịch sang CSV CỦA DEFECTDOJO (BẮT BUỘC ĐỦ 11 CỘT)
    csv_file_path = "dojo_report.csv"
    with open(csv_file_path, 'w', newline='', encoding='utf-8') as csvfile:
        # 11 cột ma thuật không được phép thiếu
        fieldnames = ['Date', 'Title', 'CweId', 'Url', 'Severity', 'Description', 'Mitigation', 'Impact', 'References', 'Active', 'Verified']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()

        if threats:
            writer.writerow({
                'Date': datetime.now().strftime("%Y-%m-%d"),
                'Title': 'Phát hiện mã độc PowerShell (Fileless)',
                'CweId': '114',  # Mã lỗi chung (Process Control / Code Injection)
                'Url': 'http://localhost',
                'Severity': 'Critical',
                'Description': f"Hành vi nguy hiểm: {', '.join(threats)}.\n\nMã nguồn sau giải mã:\n{deob_code}",
                'Mitigation': 'Cần kiểm tra và vá mã nguồn ngay lập tức.',
                'Impact': 'Kẻ tấn công có thể chiếm quyền điều khiển hệ thống.',
                'References': 'N/A',
                'Active': 'True',
                'Verified': 'False'
            })
        else:
            writer.writerow({
                'Date': datetime.now().strftime("%Y-%m-%d"),
                'Title': 'Mã PowerShell an toàn',
                'CweId': '0',
                'Url': 'http://localhost',
                'Severity': 'Info',
                'Description': 'Không phát hiện mã độc.',
                'Mitigation': 'N/A',
                'Impact': 'N/A',
                'References': 'N/A',
                'Active': 'False',
                'Verified': 'False'
            })

    # 3. Gửi CSV lên DefectDojo
    headers = {'Authorization': f'Token {API_TOKEN}'}
    data_payload = {
        'engagement': ENGAGEMENT_ID,
        'scan_type': 'Generic Findings Import',
        'active': True,
        'verified': False,
    }

    with open(csv_file_path, 'rb') as f:
        files = {'file': (csv_file_path, f, 'text/csv')}
        print("[*] Đang gửi CSV lên DefectDojo...")
        response = requests.post(DOJO_API_URL, headers=headers, data=data_payload, files=files)
        
        if response.status_code in [200, 201]:
            print("[+] Đẩy lên DefectDojo THÀNH CÔNG!")
        else:
            print(f"[-] Lỗi {response.status_code}: {response.text}")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        upload_scan_report(sys.argv[1])