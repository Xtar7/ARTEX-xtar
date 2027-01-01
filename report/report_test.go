package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Xtar7/ARTEX-xtar/db"
)

func TestMarkdownURLBaseCompletion(t *testing.T) {
	f := &db.DBFinding{
		ID: 9, Name: "越权", VulnClass: "IDOR", Severity: "high", Summary: "s", Evidence: "poc",
		Endpoint: "/v5/attachment/{id}/download", NormPath: "/v5/attachment/{id}/download",
	}
	md := Markdown(Input{
		Title: "t", Findings: []*db.DBFinding{f},
		URLBases: map[int64]string{9: "https://api.example.com/v5/seed"},
	})
	want := "- **漏洞 URL**：`https://api.example.com/v5/attachment/{id}/download`"
	if !strings.Contains(md, want) {
		t.Fatalf("relative endpoint should be completed with base:/n%s", md)
	}
	if strings.Contains(md, "`/v5/attachment/{id}/download`") {
		t.Fatalf("norm_path fallback should not duplicate completed URL:/n%s", md)
	}
}

func TestMarkdownFindingFormat(t *testing.T) {
	created := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	findings := []*db.DBFinding{
		{
			ID: 7, Name: "附件越权", VulnClass: "IDOR", Severity: "high",
			Summary: "任意用户可下载他人附件", Evidence: "curl -H 'Cookie: sid=1' https://api.example.com/v5/attachment/1/download",
			Endpoint: "GET https://api.example.com/v5/attachment/1/download", CreatedAt: created,
		},
		{
			ID: 8, Name: "SQL 注入", VulnClass: "SQLi", Severity: "critical",
			Summary: "搜索参数可注入", Evidence: "sqlmap -u ...", NormPath: "/v5/search", CreatedAt: created.Add(time.Minute),
		},
	}
	md := Markdown(Input{
		Title:       "示例任务",
		Goal:        "拿 flag",
		GeneratedAt: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC),
		Findings:    findings,
		FindingURLs: map[int64][]string{
			7: {
				"GET https://api.example.com/v5/attachment/1/download",
				"GET https://api-passport-eu.example.com/v5/attachment/1/download",
				"GET https://api.example.com/v5/attachment/1/download", // 重复应去掉
			},
		},
	})
	for _, want := range []string{
		"- **漏洞 URL**：",
		"  - `https://api.example.com/v5/attachment/1/download`",
		"  - `https://api-passport-eu.example.com/v5/attachment/1/download`",
		"**概述：**",
		"任意用户可下载他人附件",
		"**发现/复现步骤【POC】：**",
		"curl -H 'Cookie: sid=1' https://api.example.com/v5/attachment/1/download",
		"- 收录漏洞：**2** 个",
		// 严重等级高的排前面
		"### 1. [CRITICAL] SQL 注入",
		"### 2. [HIGH] 附件越权",
		// 无实例 URL 时回退 norm_path
		"- **漏洞 URL**：`/v5/search`",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("report markdown missing %q:/n%s", want, md)
		}
	}
	if strings.Contains(md, "`GET ") || strings.Contains(md, "`POST ") {
		t.Fatalf("report URL should not keep HTTP method prefix:/n%s", md)
	}
	if strings.Count(md, "`https://api.example.com/v5/attachment/1/download`") != 1 {
		t.Fatalf("duplicate URL should be listed once:/n%s", md)
	}
	// 无 URL / 无 PoC 时给出占位，不出现空块
	empty := Markdown(Input{Title: "空", Findings: []*db.DBFinding{{ID: 12, VulnClass: "XSS", Severity: "low", Summary: "s"}}})
	if !strings.Contains(empty, "- **漏洞 URL**：—") || !strings.Contains(empty, "（暂无）") {
		t.Fatalf("empty URL/PoC placeholders missing:/n%s", empty)
	}
}
