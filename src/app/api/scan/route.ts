import { NextResponse } from 'next/server';

const OLLAMA_MODEL = 'qwen2.5-coder:7b';
const OLLAMA_URL   = 'http://localhost:11434/api/generate';
const DOJO_API_TOKEN = 'a96917e4eb206ebd13d9fee976f138c04005a37f';

// ─── PROMPT CHÍNH: AI tự suy luận toàn bộ ───────────────────
// Trả về đúng 3 trường để frontend dùng được ngay
const buildPrompt = (code: string) => `Bạn là chuyên gia phân tích mã độc (SOC/Malware Analyst). Phân tích đoạn PowerShell dưới đây.

Trả về DUY NHẤT một khối JSON hợp lệ, KHÔNG markdown, KHÔNG giải thích trước/sau.

Cấu trúc bắt buộc:
{
  "threats_found": [
    "Mô tả tổng quát rủi ro (tiếng Việt)"
  ],
  "technique_details": [
    {
      "command_pattern": "đoạn lệnh hoặc từ khoá nhận dạng trong script (tối đa 80 ký tự)",
      "mitre_technique": "Tên kỹ thuật MITRE đầy đủ (tiếng Anh)",
      "mitre_id": "T1059.001",
      "tactic": "Execution",
      "tactic_id": "TA0002",
      "severity": "critical",
      "line_number": 3,
      "analysis": "Giải thích ngắn tại sao đây là mối đe dọa (tiếng Việt)"
    }
  ],
  "mitre_data": [
    {
      "tactic": "Execution",
      "id": "TA0002",
      "techniques": [
        {
          "name": "PowerShell",
          "id": "T1059.001",
          "count": 1,
          "severity": "bg-red-500"
        }
      ]
    }
  ]
}

Quy tắc bắt buộc:
- "severity" trong technique_details: "critical" | "high" | "medium" | "low"
- "severity" trong mitre_data.techniques: "bg-red-500"(critical) | "bg-orange-500"(high) | "bg-yellow-500"(medium) | "bg-blue-500"(low)
- "line_number": số nguyên chỉ dòng trong script, hoặc null nếu không xác định
- Mỗi tactic chỉ xuất hiện MỘT LẦN trong mitre_data, gom các technique cùng tactic lại
- Chỉ liệt kê kỹ thuật THỰC SỰ có trong script, KHÔNG bịa đặt

Script cần phân tích:
${code}`;

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const code: string = body.scriptContent || '';

    // ─── 1. DEOBFUSCATE ────────────────────────────────────
    let deobfuscatedCode = code;
    const cleanCode = code.replace(/`/g, '').replace(/['"]\s*\+\s*['"]/g, '');

    const b64Match =
      cleanCode.match(/(?:-enc|-EncodedCommand)\s+([A-Za-z0-9+/=]{30,})/i) ||
      cleanCode.match(/\b([A-Za-z0-9+/=]{50,})\b/);

    if (b64Match) {
      try {
        const decodedText = Buffer.from(b64Match[1], 'base64')
          .toString('utf16le').replace(/\0/g, '').trim();
        if (/[a-zA-Z]/.test(decodedText)) deobfuscatedCode = decodedText;
      } catch { console.log('[-] Base64 error'); }
    } else if (cleanCode !== code) {
      deobfuscatedCode = cleanCode;
    }

    // ─── 2. GỌI AI – để AI tự suy luận toàn bộ ────────────
    let aiResult = {
      threats_found:     [] as string[],
      technique_details: [] as any[],
      mitre_data:        [] as any[],
    };

    try {
      const ollamaRes = await fetch(OLLAMA_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: OLLAMA_MODEL,
          prompt: buildPrompt(deobfuscatedCode),
          stream: false,
          options: { temperature: 0.1, num_predict: 3000 },
        }),
      });

      if (!ollamaRes.ok) {
        const errText = await ollamaRes.text();
        throw new Error(`Ollama HTTP ${ollamaRes.status}: ${errText}`);
      }

      const resJson = await ollamaRes.json();
      const raw: string = resJson.response ?? '';

      console.log('--- AI RAW (600 chars) ---\n', raw.substring(0, 600));

      // Trích JSON – bỏ markdown fence nếu có
      const stripped = raw.replace(/```json\s*/gi, '').replace(/```\s*/g, '');
      const start    = stripped.indexOf('{');
      const end      = stripped.lastIndexOf('}');

      if (start !== -1 && end !== -1) {
        const cleanJson = stripped
          .substring(start, end + 1)
          .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g, '');
        const parsed = JSON.parse(cleanJson);

        aiResult.threats_found     = Array.isArray(parsed.threats_found)     ? parsed.threats_found     : [];
        aiResult.technique_details = Array.isArray(parsed.technique_details) ? parsed.technique_details : [];
        aiResult.mitre_data        = Array.isArray(parsed.mitre_data)        ? parsed.mitre_data        : [];

        console.log(`[+] AI OK: ${aiResult.technique_details.length} kỹ thuật, ${aiResult.mitre_data.length} tactic`);
      } else {
        throw new Error('AI không trả về khối JSON hợp lệ');
      }

    } catch (e: any) {
      console.error('[-] AI lỗi:', e.message);
      aiResult.threats_found = [`Lỗi AI: ${e.message}`];
    }

    // ─── GUARD: đảm bảo mảng hợp lệ ───────────────────────
    if (!Array.isArray(aiResult.threats_found) || aiResult.threats_found.length === 0) {
      aiResult.threats_found = ['Không phát hiện hành vi độc hại rõ ràng.'];
    }
    if (!Array.isArray(aiResult.technique_details)) aiResult.technique_details = [];
    if (!Array.isArray(aiResult.mitre_data))        aiResult.mitre_data = [];

    // ─── 3. ĐẨY LÊN DEFECTDOJO ─────────────────────────────
    try {
      const dateStr   = new Date().toISOString().split('T')[0];
      const isThreat  = !aiResult.threats_found[0].startsWith('Lỗi');
      const severity  = isThreat ? 'Critical' : 'Info';

      const techLines = aiResult.technique_details
        .map((t: any) => `  [${t.mitre_id}] ${t.mitre_technique} (${t.severity}): ${t.analysis}`)
        .join('\n');

      const desc = [
        'Phân tích AI:',
        aiResult.threats_found.map((t: string) => `- ${t}`).join('\n'),
        '',
        'Kỹ thuật MITRE:',
        techLines || '(không có)',
        '',
        'Mã giải mã:',
        deobfuscatedCode,
      ].join('\n');

      const esc = (s: string) => `"${String(s).replace(/"/g, '""')}"`;
      const csv = [
        'Date,Title,CweId,Url,Severity,Description,Mitigation,Impact,References,Active,Verified',
        `${dateStr},${esc('Phân tích mã độc PowerShell')},114,http://localhost,${severity},${esc(desc)},N/A,N/A,N/A,True,False`,
      ].join('\n');

      const formData = new FormData();
      formData.append('engagement', '1');
      formData.append('scan_type', 'Generic Findings Import');
      formData.append('file', new Blob([csv], { type: 'text/csv' }), 'report.csv');

      await fetch('http://localhost:8080/api/v2/import-scan/', {
        method: 'POST',
        headers: { Authorization: `Token ${DOJO_API_TOKEN}` },
        body: formData as any,
      });

      console.log('[+] DefectDojo OK ✅');
    } catch { console.error('[-] DefectDojo error'); }

    // ─── 4. RESPONSE ────────────────────────────────────────
    return NextResponse.json({
      success: true,
      data: {
        deobfuscated_code: deobfuscatedCode,
        threats:           aiResult.threats_found,
        technique_details: aiResult.technique_details,  // → bảng Chi tiết kỹ thuật
        mitre:             aiResult.mitre_data,          // → dashboard MITRE ATT&CK
      },
    });

  } catch (error: any) {
    return NextResponse.json({ success: false, message: error.message });
  }
}