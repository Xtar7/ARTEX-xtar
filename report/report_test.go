package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Xtar7/ARTEX-xtar/db"
)

func TestMarkdownFindingFormat(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"vulnclass": "IDOR", "name": "附件越权", "severity": "high",
		"summary":  "任意用户可下载他人附件",
		"evidence": map[string]any{"poc": "curl -H 'Cookie: sid=1' https://api.example.com/v5/attachment/1/download"},
	})
	md := Markdown(Input{
		Title:       "示例任务",
		Goal:        "拿 flag",
		GeneratedAt: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC),
		Findings: []*db.Node{
			{ID: 11, Payload: payload},
		},
		FindingURLs: map[int64]string{11: "GET https://api.example.com/v5/attachment/{id}/download"},
	})
	for _, want := range []string{
		"- **漏洞 URL**：`GET https://api.example.com/v5/attachment/{id}/download`",
		"**概述：**",
		"任意用户可下载他人附件",
		"**发现/复现步骤【POC】：**",
		"curl -H 'Cookie: sid=1' https://api.example.com/v5/attachment/1/download",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("report markdown missing %q:/n%s", want, md)
		}
	}
	// 无 URL / 无 PoC 时给出占位，不出现空块
	empty := Markdown(Input{Title: "空", Findings: []*db.Node{{ID: 12, Payload: []byte(`{"vulnclass":"XSS","severity":"low","summary":"s"}`)}}})
	if !strings.Contains(empty, "- **漏洞 URL**：—") || !strings.Contains(empty, "（暂无）") {
		t.Fatalf("empty URL/PoC placeholders missing:/n%s", empty)
	}
}
