// 下载相关的通用工具：文件名清洗 + Markdown 落盘。
// 任务报告与漏洞详细报告共用，保证两处文件名规则一致。

// 文件名里不能出现路径分隔符和 Windows 保留字符，统一换成短横线。
export function safeFileStem(input: string): string {
  const stem = input
    .replace(/[\\/:*?"<>|\r\n\t]+/g, "-")
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 80);
  return stem || "report";
}

// 把 Markdown 原文直接落成 .md 文件，不做渲染转换，保证内容与页面一致。
// 返回实际使用的文件名，调用方可据此提示。
export function downloadMarkdown(stem: string, text: string): string {
  const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${safeFileStem(stem)}-${new Date().toISOString().slice(0, 10)}.md`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
  return link.download;
}
