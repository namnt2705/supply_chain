import { NextResponse } from 'next/server';

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const code = body.code;

    if (!code) {
      return NextResponse.json({ 
        success: false, 
        message: "Không có mã nguồn để phân tích." 
      }, { status: 400 });
    }

    console.log("[*] Đang gửi yêu cầu phân tích tới Ollama (qwen2.5-coder:7b)...");

    // 1. Soạn thảo Chỉ thị (Prompt) cho Agentic AI
    const promptText = `Bạn là một kỹ sư DevSecOps chuyên nghiệp. Hãy phân tích đoạn mã PowerShell sau, giải thích ngắn gọn rủi ro bảo mật và viết lại một phiên bản an toàn hơn (nếu có thể).
Mã nguồn:
\`\`\`powershell
${code}
\`\`\`
Yêu cầu trả về bằng tiếng Việt, trình bày rõ ràng 2 phần: [Phân tích rủi ro] và [Mã nguồn đề xuất]. Không giải thích dài dòng.`;

    // 2. Giao tiếp với Hộp cát NVIDIA OpenShell qua cổng 11434
    const ollamaResponse = await fetch('http://localhost:11434/api/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: "qwen2.5-coder:7b",
        prompt: promptText,
        stream: false // Nhận toàn bộ kết quả một lần, không stream từng chữ
      })
    });

    if (!ollamaResponse.ok) {
       const errText = await ollamaResponse.text();
       throw new Error(`Ollama API Error: ${errText}`);
    }

    const data = await ollamaResponse.json();

    // 3. Trả bản vá về cho Giao diện hiển thị
    return NextResponse.json({
      success: true,
      report: {
        status: "Đã tạo bản vá tự động (Remediation Generated)",
        analysis: "Kết quả suy luận từ mô hình qwen2.5-coder cục bộ.",
        patch: data.response
      }
    });

  } catch (error: any) {
    console.error("[-] Lỗi Agentic AI:", error);
    return NextResponse.json({
      success: true, // Trả về true để UI vẫn hiện ô màu xanh, nhưng hiện thông báo lỗi bên trong
      report: {
        status: "Lỗi kết nối AI",
        analysis: "Không thể giao tiếp với NVIDIA OpenShell hoặc mô hình chưa sẵn sàng.",
        patch: `Chi tiết lỗi: ${error.message}\n\nHãy đảm bảo bạn đã chạy lệnh: docker-compose exec openshell_sandbox ollama pull qwen2.5-coder:7b`
      }
    });
  }
}