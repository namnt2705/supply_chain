import base64
import re
import sys
import json
from typing import Optional, List, Dict

def decode_powershell_encoded_command(encoded: str) -> Optional[str]:
    try:
        cleaned = re.sub(r'\s+', '', encoded.strip())
        decoded_bytes = base64.b64decode(cleaned, validate=True)
        decoded_script = decoded_bytes.decode('utf-16le')
        return decoded_script.strip()
    except Exception as e:
        return None

def detect_multi_layer_obfuscation(script: str) -> List[str]:
    layers = []
    base64_pattern = r'(?:FromBase64String|ConvertFrom-Base64|base64)\s*\(\s*["\']([A-Za-z0-9+/=]{20,})["\']'
    matches = re.findall(base64_pattern, script, re.IGNORECASE)
    if matches:
        layers.append(f"Phát hiện Base64 lồng bên trong ({len(matches)} đoạn)")
    
    if re.search(r'\[\w+\s*\+\s*\w+\s*\+\s*\w+\]', script, re.IGNORECASE) or \
       re.search(r'-\s*replace| -join', script, re.IGNORECASE):
        layers.append("Phát hiện string concatenation / -replace obfuscation")
    
    if re.search(r'iex|Invoke-Expression', script, re.IGNORECASE):
        layers.append("Phát hiện IEX (Invoke-Expression)")
    
    return layers

def analyze_fileless_risk(script: str) -> Dict[str, List[str]]:
    risk_indicators = {
        "high_risk": [],
        "medium_risk": [],
        "suspicious": []
    }
    
    high_patterns = [
        (r'IEX\s*\(\s*', "Invoke-Expression (IEX)"),
        (r'Invoke-Expression', "Invoke-Expression"),
        (r'DownloadString|DownloadFile', "WebClient Download (tải payload từ internet)"),
        (r'Net\.WebClient', "Net.WebClient"),
        (r'\[System\.Reflection\.Assembly\]::Load', "Load assembly trực tiếp vào memory"),
        (r'Add-Type\s+.*-TypeDefinition', "Add-Type với code C# trong memory"),
        (r'Start-Process.*-WindowStyle\s+Hidden', "Chạy process ẩn"),
        (r'New-Object\s+System\.Diagnostics\.Process', "Tạo process mới"),
        (r'FromBase64String', "Decode Base64 payload"),
    ]
    
    for pattern, description in high_patterns:
        if re.search(pattern, script, re.IGNORECASE):
            risk_indicators["high_risk"].append(description)
            
    medium_patterns = [
        r'Set-ExecutionPolicy\s+Bypass',
        r'-NoProfile\s+-NonInteractive',
        r'-WindowStyle\s+Hidden',
        r'-Exec\s+Bypass',
        r'Invoke-WebRequest|iwr',
        r'certutil|bitsadmin', 
    ]
    
    for pattern in medium_patterns:
        if re.search(pattern, script, re.IGNORECASE):
            risk_indicators["medium_risk"].append(pattern)
            
    if re.search(r'\$env:COMSPEC|\$PSHOME|powershell\.exe', script, re.IGNORECASE):
        risk_indicators["suspicious"].append("Gọi lại PowerShell từ trong PowerShell")
        
    return risk_indicators

def main():
    if len(sys.argv) > 1:
        file_path = sys.argv[-1]
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                input_data = f.read()

            # Tìm đoạn Base64 dài nhất
            base64_match = re.search(r'([A-Za-z0-9+/=]{50,})', input_data)
            encoded_part = base64_match.group(1) if base64_match else input_data
            
            decoded = decode_powershell_encoded_command(encoded_part)
            
            if not decoded:
                print(json.dumps({"success": False, "message": "Không giải mã được. Đảm bảo mã chứa Base64 UTF-16LE chuẩn."}))
                return
                
            risks = analyze_fileless_risk(decoded)
            layers = detect_multi_layer_obfuscation(decoded)
            
            # Gộp tất cả cảnh báo lại để Web hiển thị
            all_threats = risks["high_risk"] + risks["medium_risk"] + risks["suspicious"] + layers

            # Xuất chuẩn JSON cho Next.js
            result = {
                "success": True,
                "metadata": {
                    "status": "Phân tích hoàn tất",
                    "deobfuscated_code": decoded,
                    "threats_found": all_threats
                }
            }
            print(json.dumps(result, ensure_ascii=False))

        except Exception as e:
            print(json.dumps({"success": False, "message": str(e)}))
    else:
        print(json.dumps({"success": False, "message": "Không nhận được đường dẫn file."}))

if __name__ == "__main__":
    main()