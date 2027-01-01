// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Xtar7/ARTEX-xtar/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	// FindingURLs 按 finding 节点 id 提供漏洞 URL（来自 findings/finding_instances，
	// 节点 payload 里没有时用它兜底；键是 exploration_nodes.id）。
	FindingURLs map[int64]string
}

type findingView struct {
	URL       string
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Endpoint  string `json:"endpoint"`
		URL       string `json:"url"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	url := strings.TrimSpace(p.URL)
	if url == "" {
		url = strings.TrimSpace(p.Endpoint)
	}
	return findingView{URL: url, VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 渗透测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
	fmt.Fprintf(&b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	fmt.Fprintf(&b, "- 确认发现：**%d** 个\n", len(in.Findings))
	fmt.Fprintf(&b, "- 资产：")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString("、")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## 发现\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_本次未确认漏洞。_\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fv := parseFinding(n)
			if fv.URL == "" && in.FindingURLs != nil {
				fv.URL = strings.TrimSpace(in.FindingURLs[n.ID])
			}
			fs = append(fs, fv)
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")))
			urlText := strings.TrimSpace(f.URL)
			if urlText != "" {
				urlText = "`" + strings.ReplaceAll(urlText, "`", "%60") + "`"
			} else {
				urlText = "—"
			}
			fmt.Fprintf(&b, "- **漏洞 URL**：%s\n\n", urlText)
			b.WriteString("**概述：**\n\n")
			fmt.Fprintf(&b, "%s\n\n", nz(strings.TrimSpace(f.Summary), "—"))
			b.WriteString("**发现/复现步骤【POC】：**\n\n")
			if poc := strings.TrimSpace(f.PoC); poc != "" {
				fmt.Fprintf(&b, "```\n%s\n```\n\n", poc)
			} else {
				b.WriteString("（暂无）\n\n")
			}
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
