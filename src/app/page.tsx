"use client"

import React, { useState, useRef, useEffect } from 'react';
import { Button } from "@/components/ui/button";
import { CodeEditor } from "@/components/dashboard/code-editor";
import { AnalysisResults } from "@/components/dashboard/analysis-results";
import { 
  Terminal, Trash2, FileUp, Download, Play, ShieldCheck,
  Zap, Loader2, History, LayoutDashboard, Settings,
  BookOpen, PieChart, BadgeAlert, Save
} from "lucide-react";
import { useToast } from "@/hooks/use-toast";
import { Toaster } from "@/components/ui/toaster";
import { 
  SidebarProvider, Sidebar, SidebarContent, SidebarHeader, 
  SidebarMenu, SidebarMenuItem, SidebarMenuButton,
  SidebarInset, SidebarFooter, SidebarGroup, SidebarGroupLabel
} from "@/components/ui/sidebar";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

type IdentifySuspiciousPatternsOutput = Array<{ pattern: string, description: string, severity: string }>;
type AssessThreatLikelihoodOutput = { threatLikelihood: string, confidenceScore: number, overallRisk: string };

interface ScanHistoryItem {
  id: string;
  timestamp: string;
  fileName: string;
  threatLevel: string;
  patternsFound: number;
}

export default function NguyenNgocBaoYenPro() {
  // Trạng thái (State) chung của hệ thống
  const [originalScript, setOriginalScript] = useState('');
  const [deobfuscatedScript, setDeobfuscatedScript] = useState('');
  const [isProcessing, setIsProcessing] = useState(false);
  const [patterns, setPatterns] = useState<IdentifySuspiciousPatternsOutput>([]);
  const [threat, setThreat] = useState<AssessThreatLikelihoodOutput | null>(null);
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [currentView, setCurrentView] = useState<'dashboard' | 'history' | 'settings' | 'docs' | 'mitre'>('dashboard');
  const [fileName, setFileName] = useState('New Script');
  
  // Trạng thái của Agentic AI (Vá lỗi)
  const [isRemediating, setIsRemediating] = useState(false);
  const [patchReport, setPatchReport] = useState<any>(null);

  // Trạng thái Dữ liệu MITRE Động (Từ Ollama)
  const [mitreDynamicData, setMitreDynamicData] = useState<any[]>([]);

  const { toast } = useToast();
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Khôi phục Lịch sử quét từ Local Storage khi mở web
  useEffect(() => {
    const savedHistory = localStorage.getItem('scan_history');
    if (savedHistory) {
      setHistory(JSON.parse(savedHistory));
    }
  }, []);

  const saveToHistory = (threatLevel: string, patternCount: number) => {
    const newItem: ScanHistoryItem = {
      id: Date.now().toString(),
      timestamp: new Date().toLocaleString('vi-VN'),
      fileName: fileName,
      threatLevel: threatLevel,
      patternsFound: patternCount
    };
    const updatedHistory = [newItem, ...history].slice(0, 20); // Lưu tối đa 20 bản ghi mới nhất
    setHistory(updatedHistory);
    localStorage.setItem('scan_history', JSON.stringify(updatedHistory));
  };

  // HÀM CHÍNH: KHAI HỎA PHÂN TÍCH (GỌI ĐẾN ROUTE.TS MỚI)
  const handleDeobfuscate = async () => {
    if (!originalScript.trim()) {
      toast({ title: "Thiếu dữ liệu", description: "Vui lòng nhập mã PowerShell cần phân tích." });
      return;
    }

    setIsProcessing(true);
    setPatchReport(null);

    // Dọn dẹp sơ bộ trên Frontend
    let cleanedScriptForPython = originalScript;
    if (originalScript.toLowerCase().includes('-enc')) {
        const parts = originalScript.split(/(?=-enc)/i);
        const prefix = parts[0];
        const base64Part = parts[1].replace(/\s+/g, '').replace(/-enc/i, '-enc ');
        cleanedScriptForPython = prefix + base64Part;
    } else {
        cleanedScriptForPython = originalScript.replace(/\r?\n/g, ' ');
    }

    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scriptContent: cleanedScriptForPython })
      });

      const result = await response.json();

      if (result.success) {
        const aiData = result.data; // Đây là dữ liệu trả về từ route.ts đã được Python và Ollama xử lý
        
        setDeobfuscatedScript(aiData.deobfuscated_code);

        // Map rủi ro cho bảng Report
        const aiThreats = aiData.threats || [];
        const mappedPatterns = aiThreats.map((t: string) => ({
            pattern: t,
            description: "Phát hiện bởi Agentic AI (Ollama)",
            severity: "High"
        }));
        setPatterns(mappedPatterns);

        // Đánh giá Likelihood chung
        const likelihood = aiThreats.length > 0 ? "Critical" : "Low";
        setThreat({
            threatLikelihood: likelihood,
            confidenceScore: 0.99,
            overallRisk: aiThreats.length > 0 ? "Phát hiện mã độc (AI Confirmed)" : "An toàn"
        });

        // Nạp dữ liệu MITRE từ AI vẽ ra
        setMitreDynamicData(aiData.mitre || []);

        saveToHistory(likelihood, aiThreats.length);
        toast({ title: "Hoàn tất!", description: "Đã phân tích qua AI và xuất báo cáo lên DefectDojo." });

      } else {
        toast({ variant: "destructive", title: "Phân tích thất bại", description: result.message || "Lỗi hệ thống AI/Python." });
      }
    } catch (error: any) {
      toast({ variant: "destructive", title: "Lỗi kết nối", description: "Hệ thống Back-end đang gặp sự cố." });
    } finally {
      setIsProcessing(false);
    }
  };

  // HÀM: AI TỰ ĐỘNG VÁ LỖI (REMEDIATION)
  const handleAgenticFix = async () => {
    setIsRemediating(true);
    toast({ title: "Đang gọi Ollama...", description: "Agentic AI đang đọc mã nguồn để sinh bản vá an toàn." });
    try {
      const response = await fetch('/api/agentic', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: deobfuscatedScript })
      });
      const result = await response.json();
      if (result.success) {
        setPatchReport(result.report);
        toast({ title: "Đã tạo bản vá!", description: "Ollama đã phân tích và sinh mã an toàn." });
      } else {
        toast({ variant: "destructive", title: "Lỗi Ollama", description: "Không thể nhận phản hồi từ mô hình." });
      }
    } catch (e) {
      toast({ variant: "destructive", title: "Lỗi kết nối", description: "Hãy chắc chắn Ollama đang chạy." });
    } finally {
      setIsRemediating(false);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setFileName(file.name);
    const reader = new FileReader();
    reader.onload = (event) => {
      setOriginalScript(event.target?.result as string || '');
      toast({ title: "Đã tải tệp", description: `Tệp ${file.name} đã sẵn sàng phân tích.` });
    };
    reader.readAsText(file);
  };

  const handleClear = () => {
    setOriginalScript('');
    setDeobfuscatedScript('');
    setPatterns([]);
    setThreat(null);
    setPatchReport(null);
    setFileName('New Script');
    setMitreDynamicData([]);
  };

  return (
    <SidebarProvider>
      <div className="flex min-h-screen bg-background text-foreground w-full">
        {/* ================================== SIDEBAR ================================== */}
        <Sidebar variant="inset" collapsible="icon">
          <SidebarHeader className="border-b border-border/50 py-6">
            <div className="flex items-center gap-3 px-4">
              <div className="w-8 h-8 rounded-lg bg-primary flex items-center justify-center shadow-lg shadow-primary/20">
                <ShieldCheck className="w-5 h-5 text-primary-foreground" />
              </div>
              <div className="flex flex-col group-data-[collapsible=icon]:hidden">
                <span className="font-bold text-sm tracking-tight leading-none uppercase">Nguyễn Thành <span className="text-primary">Nam</span></span>
                <span className="text-[10px] text-muted-foreground font-bold mt-1">PRO ANALYTICS v3.0 AI</span>
              </div>
            </div>
          </SidebarHeader>
          <SidebarContent>
            <SidebarGroup>
              <SidebarGroupLabel className="px-4 text-[10px] font-bold uppercase tracking-widest opacity-50">Menu chính</SidebarGroupLabel>
              <SidebarMenu>
                <SidebarMenuItem>
                  <SidebarMenuButton isActive={currentView === 'dashboard'} onClick={() => setCurrentView('dashboard')} tooltip="Bảng điều khiển">
                    <LayoutDashboard className="w-4 h-4" />
                    <span>Bảng điều khiển</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
                <SidebarMenuItem>
                  <SidebarMenuButton isActive={currentView === 'history'} onClick={() => setCurrentView('history')} tooltip="Lịch sử quét">
                    <History className="w-4 h-4" />
                    <span>Lịch sử quét</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
                <SidebarMenuItem>
                  <SidebarMenuButton isActive={currentView === 'docs'} onClick={() => setCurrentView('docs')} tooltip="Tài liệu API">
                    <BookOpen className="w-4 h-4" />
                    <span>Tài liệu & API</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              </SidebarMenu>
            </SidebarGroup>

            <SidebarGroup className="mt-4">
              <SidebarGroupLabel className="px-4 text-[10px] font-bold uppercase tracking-widest opacity-50">Công cụ PRO</SidebarGroupLabel>
              <SidebarMenu>
                <SidebarMenuItem>
                  <SidebarMenuButton isActive={currentView === 'mitre'} onClick={() => setCurrentView('mitre')} tooltip="Phân tích MITRE">
                    <PieChart className="w-4 h-4 text-accent" />
                    <span>Thống kê MITRE AI</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
                <SidebarMenuItem>
                  <SidebarMenuButton tooltip="Threat Intelligence">
                    <BadgeAlert className="w-4 h-4 text-primary" />
                    <span>Threat Intel</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              </SidebarMenu>
            </SidebarGroup>
          </SidebarContent>
          <SidebarFooter className="border-t border-border/50 p-4">
            <SidebarMenuButton onClick={() => setCurrentView('settings')}>
              <Settings className="w-4 h-4" />
              <span>Cài đặt hệ thống</span>
            </SidebarMenuButton>
          </SidebarFooter>
        </Sidebar>

        {/* ================================== MAIN CONTENT ================================== */}
        <SidebarInset>
          <header className="sticky top-0 z-30 flex h-16 items-center border-b border-border/50 bg-background/80 backdrop-blur-md px-6 justify-between">
            <div className="flex items-center gap-4">
              <h2 className="text-lg font-bold font-headline uppercase tracking-tight">
                {currentView === 'dashboard' ? 'Phân tích mã nguồn' : 
                 currentView === 'history' ? 'Lịch sử quét hệ thống' : 
                 currentView === 'mitre' ? 'Thống kê MITRE ATT&CK (Sinh bởi AI)' :
                 currentView === 'docs' ? 'Tài liệu hướng dẫn' : 'Cài đặt'}
              </h2>
              {currentView === 'dashboard' && <Badge variant="secondary" className="bg-primary/10 text-primary border-primary/20 uppercase text-[9px] font-black px-2 py-0.5">AGENTIC AI POWERED</Badge>}
            </div>
            
            <div className="flex items-center gap-3">
              <Button variant="outline" size="sm" className="hidden md:flex gap-2 text-xs border-primary/20 hover:bg-primary/5">
                <Save className="w-3 h-3" />
                Lưu phiên làm việc
              </Button>
              <div className="h-4 w-px bg-border mx-2" />
              <div className="flex items-center gap-2">
                <div className="w-8 h-8 rounded-full bg-muted flex items-center justify-center border border-border">
                  <span className="text-[10px] font-bold">NTN</span>
                </div>
              </div>
            </div>
          </header>

          <main className="flex-1 p-6 lg:p-10 space-y-10">
            {currentView === 'dashboard' ? (
              // --------------------------------- GIAO DIỆN PHÂN TÍCH ---------------------------------
              <>
                <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
                  <Card className="border-primary/10 bg-card/50">
                    <CardHeader className="py-4 px-6 flex flex-row items-center justify-between">
                      <CardTitle className="text-[10px] font-bold uppercase tracking-widest text-muted-foreground">Tổng số lệnh quét</CardTitle>
                      <LayoutDashboard className="w-4 h-4 text-primary" />
                    </CardHeader>
                    <CardContent className="px-6 pb-4">
                      <div className="text-2xl font-bold font-headline">{history.length}</div>
                      <p className="text-[10px] text-muted-foreground mt-1 text-green-500">+Tự động lưu lịch sử</p>
                    </CardContent>
                  </Card>
                  <Card className="border-primary/10 bg-card/50">
                    <CardHeader className="py-4 px-6 flex flex-row items-center justify-between">
                      <CardTitle className="text-[10px] font-bold uppercase tracking-widest text-muted-foreground">Động cơ lõi (Hybrid Engine)</CardTitle>
                      <Zap className="w-4 h-4 text-accent" />
                    </CardHeader>
                    <CardContent className="px-6 pb-4">
                      <div className="text-2xl font-bold font-headline">Python + Ollama</div>
                      <p className="text-[10px] text-muted-foreground mt-1">Giải mã tĩnh & Phân tích động</p>
                    </CardContent>
                  </Card>
                  <Card className="border-primary/10 bg-card/50">
                    <CardHeader className="py-4 px-6 flex flex-row items-center justify-between">
                      <CardTitle className="text-[10px] font-bold uppercase tracking-widest text-muted-foreground">Mẫu độc hại (Theo AI)</CardTitle>
                      <BadgeAlert className="w-4 h-4 text-destructive" />
                    </CardHeader>
                    <CardContent className="px-6 pb-4">
                      <div className="text-2xl font-bold font-headline">{history.filter(h => h.threatLevel === 'Critical' || h.threatLevel === 'High').length}</div>
                      <p className="text-[10px] text-muted-foreground mt-1 text-destructive">Cần xem xét ngay lập tức</p>
                    </CardContent>
                  </Card>
                  <Card className="border-primary/10 bg-card/50">
                    <CardHeader className="py-4 px-6 flex flex-row items-center justify-between">
                      <CardTitle className="text-[10px] font-bold uppercase tracking-widest text-muted-foreground">Tốc độ xử lý AI</CardTitle>
                      <Loader2 className="w-4 h-4 text-muted-foreground" />
                    </CardHeader>
                    <CardContent className="px-6 pb-4">
                      <div className="text-2xl font-bold font-headline">~5-15s</div>
                      <p className="text-[10px] text-muted-foreground mt-1">Phụ thuộc phần cứng Local LLM</p>
                    </CardContent>
                  </Card>
                </div>

                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-muted/20 p-6 rounded-2xl border border-primary/10 shadow-sm">
                  <div className="flex items-center space-x-3">
                    <input 
                      type="file" 
                      ref={fileInputRef} 
                      className="hidden" 
                      accept=".ps1,.txt" 
                      onChange={handleFileUpload} 
                    />
                    <Button 
                      variant="outline" 
                      className="gap-2 border-primary/20 hover:border-primary font-bold text-xs uppercase"
                      onClick={() => fileInputRef.current?.click()}
                    >
                      <FileUp className="w-4 h-4" />
                      Tải tệp tin (.ps1)
                    </Button>
                    <Button variant="ghost" onClick={handleClear} className="gap-2 text-muted-foreground hover:text-destructive text-xs uppercase font-bold">
                      <Trash2 className="w-4 h-4" />
                      Làm mới
                    </Button>
                  </div>
                  
                  <div className="flex items-center space-x-4">
                    <div className="text-right hidden lg:block mr-2">
                      <p className="text-[10px] text-muted-foreground font-bold uppercase">Tệp hiện tại</p>
                      <p className="text-xs font-mono font-bold truncate max-w-[150px]">{fileName}</p>
                    </div>
                    <Button 
                      size="lg" 
                      onClick={handleDeobfuscate} 
                      disabled={isProcessing}
                      className="bg-accent text-accent-foreground hover:brightness-110 font-black px-10 shadow-[0_0_25px_rgba(117,227,255,0.3)] transition-all active:scale-95 uppercase text-xs"
                    >
                      {isProcessing ? (
                        <>
                          <Loader2 className="w-5 h-5 mr-3 animate-spin" />
                          AI đang phân tích...
                        </>
                      ) : (
                        <>
                          <Play className="w-5 h-5 mr-3 fill-current" />
                          Bắt đầu phân tích AI
                        </>
                      )}
                    </Button>
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 min-h-[400px]">
                  <CodeEditor
                    label="Mã nguồn làm rối (INPUT)"
                    placeholder="Dán mã PowerShell APT bị làm rối vào đây..."
                    value={originalScript}
                    onChange={setOriginalScript}
                  />
                  <div className="relative group h-full">
                    <CodeEditor
                      label="Mã nguồn sau giải mã (PYTHON DEOBFUSCATED)"
                      value={deobfuscatedScript}
                      readOnly
                      highlightPatterns={patterns}
                    />
                    {!deobfuscatedScript && !isProcessing && (
                      <div className="absolute inset-0 flex items-center justify-center bg-background/40 backdrop-blur-[2px] rounded-lg">
                        <div className="text-center p-8 border border-dashed border-border/50 rounded-2xl bg-card/30 max-w-sm">
                          <Terminal className="w-16 h-16 mx-auto mb-6 text-muted-foreground opacity-20" />
                          <h3 className="font-headline font-bold text-lg mb-2">Chờ phân tích</h3>
                          <p className="text-muted-foreground text-xs leading-relaxed">
                            Mã nguồn sạch do Python xử lý và thông số rủi ro do Ollama phân tích sẽ hiển thị tại đây.
                          </p>
                        </div>
                      </div>
                    )}
                    {isProcessing && (
                      <div className="absolute inset-0 flex items-center justify-center bg-background/80 backdrop-blur-xl rounded-lg z-20">
                        <div className="text-center space-y-6">
                          <div className="relative inline-block">
                            <Loader2 className="w-16 h-16 text-primary animate-spin" />
                            <ShieldCheck className="w-8 h-8 text-accent absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2" />
                          </div>
                          <div>
                            <p className="font-headline text-2xl font-black uppercase tracking-tighter">OLLAMA ĐANG SUY LUẬN...</p>
                            <p className="text-xs text-muted-foreground mt-2">Việc đọc hiểu mã lệnh có thể mất 5-15 giây</p>
                            <div className="flex justify-center gap-1 mt-3">
                              <span className="w-2 h-2 rounded-full bg-primary animate-bounce delay-0" />
                              <span className="w-2 h-2 rounded-full bg-accent animate-bounce delay-150" />
                              <span className="w-2 h-2 rounded-full bg-primary animate-bounce delay-300" />
                            </div>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                <section className="space-y-6 pb-10">
                  <div className="flex items-center justify-between border-b border-border/50 pb-4">
                    <div className="flex items-center gap-3">
                      <div className="w-10 h-10 rounded-xl bg-accent/10 flex items-center justify-center border border-accent/20">
                        <Zap className="w-5 h-5 text-accent" />
                      </div>
                      <div>
                        <h2 className="text-xl font-headline font-black uppercase tracking-tight">Báo Cáo Phân Tích (AI Report)</h2>
                        <p className="text-[10px] text-muted-foreground font-bold uppercase tracking-widest">Đánh giá rủi ro trực tiếp từ Agentic AI</p>
                      </div>
                    </div>
                  </div>
                  
                  <AnalysisResults patterns={patterns} threat={threat} isLoading={isProcessing} />

                  {threat && (
                    <div className="mt-6 p-6 border border-green-500/30 bg-green-500/5 rounded-2xl">
                      <div className="flex justify-between items-center mb-4">
                        <h3 className="font-bold text-green-500 uppercase tracking-widest text-xs flex items-center">
                           🤖 Agentic Auto-Remediation (Ollama)
                        </h3>
                        <Button onClick={handleAgenticFix} disabled={isRemediating} size="sm" className="bg-green-500 text-black font-bold text-xs uppercase hover:brightness-110">
                          {isRemediating ? <Loader2 className="w-4 h-4 animate-spin mr-2" /> : <ShieldCheck className="w-4 h-4 mr-2" />}
                          Tự động vá lỗi bằng AI
                        </Button>
                      </div>
                      
                      {patchReport && (
                        <div className="space-y-4 animate-in fade-in slide-in-from-top-4 mt-4">
                          <Badge className="bg-green-500/20 text-green-500 border-green-500/30 mb-2">{patchReport.status}</Badge>
                          <p className="text-sm text-muted-foreground">{patchReport.analysis}</p>
                          <div className="p-4 bg-black/50 rounded-lg text-xs font-mono text-green-400 overflow-x-auto border border-green-500/20">
                            <pre className="whitespace-pre-wrap">{patchReport.patch}</pre>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </section>
              </>
            ) : currentView === 'history' ? (
              // --------------------------------- GIAO DIỆN LỊCH SỬ ---------------------------------
              <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-500">
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                  {history.length > 0 ? history.map((item) => (
                    <Card key={item.id} className="border-border/50 hover:border-primary/30 transition-all cursor-pointer bg-card/30 backdrop-blur-sm group">
                      <CardHeader className="p-4 border-b border-border/50">
                        <div className="flex justify-between items-start">
                          <div className="flex items-center gap-3">
                            <div className={`p-2 rounded-lg ${
                              item.threatLevel === 'Critical' || item.threatLevel === 'High' ? 'bg-destructive/10' : 'bg-green-500/10'
                            }`}>
                              <History className={`w-4 h-4 ${
                                item.threatLevel === 'Critical' || item.threatLevel === 'High' ? 'text-destructive' : 'text-green-500'
                              }`} />
                            </div>
                            <div>
                              <p className="text-xs font-bold truncate max-w-[120px]">{item.fileName}</p>
                              <p className="text-[10px] text-muted-foreground">{item.timestamp}</p>
                            </div>
                          </div>
                          <Badge variant="outline" className={`text-[8px] font-black uppercase ${
                            item.threatLevel === 'Critical' ? 'border-destructive text-destructive' :
                            item.threatLevel === 'High' ? 'border-orange-500 text-orange-500' : 'border-accent text-accent'
                          }`}>{item.threatLevel}</Badge>
                        </div>
                      </CardHeader>
                      <CardContent className="p-4 flex items-center justify-between">
                        <div className="text-[10px] font-bold uppercase text-muted-foreground">Phát hiện: <span className="text-foreground">{item.patternsFound} dấu hiệu</span></div>
                        <Button variant="ghost" size="sm" className="h-7 text-[10px] font-black uppercase tracking-widest group-hover:text-primary">Xem lại</Button>
                      </CardContent>
                    </Card>
                  )) : (
                    <div className="col-span-full py-20 text-center">
                      <History className="w-16 h-16 mx-auto mb-6 text-muted-foreground opacity-20" />
                      <p className="text-muted-foreground text-sm font-bold uppercase tracking-widest">Chưa có lịch sử phân tích nào</p>
                    </div>
                  )}
                </div>
              </div>
            ) : currentView === 'mitre' ? (
              // --------------------------------- GIAO DIỆN MITRE AI ---------------------------------
              <div className="space-y-6 animate-in fade-in slide-in-from-right-4 duration-500">
                <div className="flex justify-between items-end border-b border-border/50 pb-4">
                  <div>
                    <h1 className="text-3xl font-black uppercase tracking-tight text-foreground">Thống Kê MITRE ATT&CK AI</h1>
                    <p className="text-sm text-muted-foreground uppercase tracking-widest mt-1">Bản đồ Chiến thuật được tự động vẽ bởi LLM</p>
                  </div>
                  <div className="bg-muted/30 px-4 py-2 rounded-lg border border-border text-sm">
                    <span className="text-muted-foreground">Chiến thuật phát hiện: </span>
                    <span className="text-accent font-bold text-lg">{mitreDynamicData.length}</span>
                  </div>
                </div>

                {mitreDynamicData.length === 0 && !isProcessing ? (
                    <div className="text-center py-20 bg-card/10 rounded-xl border border-dashed border-border/50">
                        <p className="text-muted-foreground">Hãy chạy Phân tích một mã nguồn (Dashboard) để AI tự động vẽ bản đồ MITRE vào đây.</p>
                    </div>
                ) : (
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mt-8">
                    {mitreDynamicData.map((tactic: any, index: number) => (
                        <div key={index} className="bg-card/30 border border-border/50 rounded-xl p-5 hover:border-primary/30 transition-all">
                        <div className="flex items-center justify-between mb-4 border-b border-border/50 pb-3">
                            <h2 className="text-lg font-bold text-foreground truncate mr-2" title={tactic.tactic}>{tactic.tactic}</h2>
                            <span className="text-xs font-mono bg-muted/50 px-2 py-1 rounded text-muted-foreground shrink-0">{tactic.id}</span>
                        </div>
                        
                        <div className="space-y-4">
                            {tactic.techniques?.map((tech: any, idx: number) => (
                            <div key={idx} className="group">
                                <div className="flex justify-between text-sm mb-1">
                                <span className="text-foreground/80 font-medium truncate" title={tech.name}>{tech.name}</span>
                                <span className="text-muted-foreground font-mono text-xs ml-2 shrink-0">{tech.id}</span>
                                </div>
                                <div className="flex items-center gap-3">
                                <div className="flex-1 bg-muted/30 h-2 rounded-full overflow-hidden">
                                    <div 
                                    className={`h-full rounded-full ${tech.severity || 'bg-red-500'}`} 
                                    style={{ width: `${Math.min((tech.count || 1) * 20, 100)}%` }}
                                    ></div>
                                </div>
                                </div>
                            </div>
                            ))}
                        </div>
                        </div>
                    ))}
                    </div>
                )}

                <div className="mt-8 bg-primary/10 border border-primary/30 p-4 rounded-xl">
                  <p className="text-sm text-primary/80 leading-relaxed">
                    <strong className="text-primary">💡 Cơ chế Hybrid Engine:</strong> Dữ liệu trên KHÔNG PHẢI là dữ liệu tĩnh. Nó được tạo ra theo thời gian thực sau khi <span className="text-foreground mx-1">Python</span> giải mã Base64 và chuyển tiếp mã sạch cho mô hình <span className="text-foreground mx-1">Agentic AI (Ollama)</span> suy luận và ánh xạ vào framework MITRE.
                  </p>
                </div>
              </div>
            ) : (
              <div className="flex items-center justify-center py-40">
                <div className="text-center">
                  <Settings className="w-16 h-16 mx-auto mb-6 text-primary animate-pulse" />
                  <p className="text-muted-foreground font-bold uppercase tracking-widest">Tính năng đang được cấu hình cho phiên bản Enterprise</p>
                </div>
              </div>
            )}
          </main>

          {/* ================================== FOOTER ================================== */}
          <footer className="border-t border-border/40 py-8 bg-muted/10">
            <div className="px-10 flex flex-col md:flex-row justify-between items-center gap-6">
              <div className="flex flex-col">
                <div className="text-foreground text-[10px] font-black uppercase tracking-tight">
                  © 2026 NGUYỄN THÀNH NAM - SECURE ANALYTICS. PRO SUITE v3.0 AI
                </div>
                <div className="text-muted-foreground text-[9px] font-bold mt-1 uppercase">Hệ thống phân tích mã độc PowerShell với Hybrid AI Engine</div>
              </div>
              <div className="flex items-center space-x-8 text-[9px] font-black font-headline uppercase tracking-widest text-muted-foreground">
                <a href="#" className="hover:text-primary transition-colors flex items-center gap-1"><ShieldCheck className="w-3 h-3" /> SECURITY</a>
                <a href="#" className="hover:text-primary transition-colors">GDPR COMPLIANT</a>
              </div>
            </div>
          </footer>
        </SidebarInset>
      </div>
      <Toaster />
    </SidebarProvider>
  );
}