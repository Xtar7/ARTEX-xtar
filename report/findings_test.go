package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Xtar7/ARTEX-xtar/db"
)

func TestFindingsExportIncludesURL(t *testing.T) {
	f := &db.DBFinding{
		ID: 7, Name: "附件越权", VulnClass: "IDOR", Severity: "high", Status: "confirmed",
		Summary: "任意用户可下载他人附件", Evidence: "curl poc", Endpoint: "GET https://api.example.com/v5/attachment/1/download",
		CreatedAt: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC),
	}
	summary := FindingsMarkdown([]*db.DBFinding{f}, time.Now())
	if !strings.Contains(summary, "- **漏洞 URL**：https://api.example.com/v5/attachment/1/download") {
		t.Fatalf("summary markdown missing URL:/n%s", summary)
	}
	if strings.Contains(summary, "GET https://") {
		t.Fatalf("summary markdown should strip HTTP method:/n%s", summary)
	}
	single := SingleFindingMarkdown(f, time.Now())
	if !strings.Contains(single, "- **漏洞 URL**：https://api.example.com/v5/attachment/1/download") {
		t.Fatalf("single markdown missing URL:/n%s", single)
	}
	csv := string(FindingsCSV([]*db.DBFinding{f}))
	if !strings.Contains(csv, "漏洞URL") || !strings.Contains(csv, "https://api.example.com/v5/attachment/1/download") {
		t.Fatalf("csv missing URL column:/n%s", csv)
	}
	if strings.Contains(csv, "GET https://") {
		t.Fatalf("csv should strip HTTP method:/n%s", csv)
	}
	// 无 endpoint 时回退 norm_path
	f2 := &db.DBFinding{ID: 8, Name: "n", VulnClass: "XSS", Severity: "low", Status: "pending", NormPath: "/v5/x", CreatedAt: time.Now()}
	if got := SingleFindingMarkdown(f2, time.Now()); !strings.Contains(got, "- **漏洞 URL**：/v5/x") {
		t.Fatalf("single markdown should fall back to norm_path:/n%s", got)
	}
}
