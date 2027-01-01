// Package report renders a deliverable Markdown report from the task's findings
// table: findings (with severity/evidence) (docs §15 P5).
package report

import (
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
	Findings    []*db.DBFinding
	// FindingURLs 按 finding id 提供该漏洞的全部 URL（主实例 + 同族实例，按实例顺序，
	// report 内会去重）；缺省时回退 findings.endpoint / norm_path。
	FindingURLs map[int64][]string
	// URLBases 按 finding id 提供 URL 补全基准（关联资产 / 流量快照 URL，见 db.FindingURLBases）；
	// 相对路径（无 scheme/host）用它补全，缺省时保持原样。
	URLBases map[int64]string
}

type findingView struct {
	ID        int64
	URLs      []string
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
	CreatedAt time.Time
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

func findingViewFromDB(f *db.DBFinding, extra []string, base string) findingView {
	urls := make([]string, 0, len(extra)+1)
	seen := map[string]bool{}
	add := func(u string) {
		u = db.NormalizeFindingURL(u, base)
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		urls = append(urls, u)
	}
	for _, u := range extra {
		add(u)
	}
	add(f.Endpoint)
	if len(urls) == 0 {
		// 归一化路径只在完全没有真实 endpoint 时作为回退，避免与已补全的 URL 重复。
		add(f.NormPath)
	}
	return findingView{
		ID: f.ID, URLs: urls, VulnClass: f.VulnClass, Name: f.Name, Severity: f.Severity,
		Summary: f.Summary, PoC: f.Evidence, CreatedAt: f.CreatedAt,
	}
}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 渗透测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
	fmt.Fprintf(&b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	fmt.Fprintf(&b, "- 收录漏洞：**%d** 个（不含误报 / 忽略 / 已合并）\n", len(in.Findings))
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
		for _, f := range in.Findings {
			if f == nil {
				continue
			}
			var extra []string
			if in.FindingURLs != nil {
				extra = in.FindingURLs[f.ID]
			}
			base := ""
			if in.URLBases != nil {
				base = in.URLBases[f.ID]
			}
			fs = append(fs, findingViewFromDB(f, extra, base))
		}
		sort.SliceStable(fs, func(i, j int) bool {
			ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
			if ri != rj {
				return ri < rj
			}
			return fs[i].CreatedAt.After(fs[j].CreatedAt)
		})
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")))
			switch len(f.URLs) {
			case 0:
				b.WriteString("- **漏洞 URL**：—\n\n")
			case 1:
				fmt.Fprintf(&b, "- **漏洞 URL**：`%s`\n\n", escapeInline(f.URLs[0]))
			default:
				b.WriteString("- **漏洞 URL**：\n")
				for _, u := range f.URLs {
					fmt.Fprintf(&b, "  - `%s`\n", escapeInline(u))
				}
				b.WriteString("\n")
			}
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

func escapeInline(s string) string {
	return strings.ReplaceAll(s, "`", "%60")
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
