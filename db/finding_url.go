package db

import (
	"database/sql"
	"net/url"
	"strconv"
	"strings"
)

// 本文件负责漏洞 URL 的规范化与补全（docs/spec-dedupe-family-secrets.md §1.2 的 endpoint 约定）：
//   - report_finding / append_finding_instance 的 endpoint 允许 "GET https://..." / "POST /path"；
//   - 模型经常只填相对路径，历史数据里实例 host 也可能为空；
//   - 落库与展示时统一：去方法前缀（CleanFindingURL）→ 无 host 时用基准补全
//     （实例 host → 关联资产 assets.url → 已绑定流量快照 url），都没有就保留路径、不编造。

// NormalizeFindingURL 规范化漏洞 URL：
//   - 去掉 HTTP 方法前缀与首尾反引号/引号（CleanFindingURL）；
//   - 完整 URL 原样保留（去 fragment）；
//   - //host/path 补 scheme；host/path（首段像 host）补 scheme；
//   - 纯路径用 base（host 或完整 URL，取其 scheme+host）补全 origin；base 为空时原样返回路径。
func NormalizeFindingURL(raw, base string) string {
	s := CleanFindingURL(raw)
	s = strings.TrimSpace(strings.TrimRight(s, "。，,;；"))
	if s == "" {
		return ""
	}
	origin, scheme := urlOrigin(base)
	if strings.HasPrefix(s, "//") {
		return scheme + ":" + s
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
			if i := strings.Index(s, "#"); i >= 0 {
				s = s[:i]
			}
			return s
		}
		return s
	}
	if strings.HasPrefix(s, "/") {
		if origin != "" {
			return origin + s
		}
		return s
	}
	// 没有前导斜杠：首段像 host（域名 / IP / 带端口 / localhost）→ 补 scheme，否则当相对路径。
	first := s
	if i := strings.IndexAny(first, "/?#"); i >= 0 {
		first = first[:i]
	}
	if looksLikeHost(first) {
		return scheme + "://" + s
	}
	if origin != "" {
		return origin + "/" + s
	}
	return s
}

// urlOrigin 从 base（host 或完整 URL）取补全用的 origin 与 scheme；无 base 时 origin 为空、scheme 默认 https。
func urlOrigin(base string) (origin, scheme string) {
	scheme = "https"
	base = strings.TrimSpace(base)
	if base == "" {
		return "", scheme
	}
	if strings.Contains(base, "://") {
		u, err := url.Parse(base)
		if err != nil || u.Host == "" {
			return "", scheme
		}
		if u.Scheme != "" {
			scheme = strings.ToLower(u.Scheme)
		}
		return scheme + "://" + u.Host, scheme
	}
	base = strings.TrimPrefix(base, "//")
	if i := strings.IndexAny(base, "/?#"); i >= 0 {
		base = base[:i]
	}
	if base == "" {
		return "", scheme
	}
	return scheme + "://" + base, scheme
}

func looksLikeHost(seg string) bool {
	if seg == "" {
		return false
	}
	if strings.EqualFold(seg, "localhost") {
		return true
	}
	if strings.Contains(seg, ":") { // 带端口或 IPv6
		return true
	}
	return strings.Contains(seg, ".")
}

// rowQuerier 同时被 *sql.Tx 与 *DB 满足（*DB 内嵌 *sql.DB）。
type rowQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

// assetURLBase 取 assetIDs 中首个有 url 的资产作为补全基准。
func assetURLBase(q rowQuerier, assetIDs []int64) string {
	for _, id := range assetIDs {
		if id <= 0 {
			continue
		}
		var u string
		if err := q.QueryRow(`SELECT COALESCE(url,'') FROM assets WHERE id=$1`, id).Scan(&u); err == nil {
			if u = strings.TrimSpace(u); u != "" {
				return u
			}
		}
	}
	return ""
}

// preparedURLBase 取本次流量证据快照的完整 URL 作为补全基准（最贴近真实请求）。
func preparedURLBase(prepared []PreparedTrafficEvidence) string {
	for _, p := range prepared {
		if u := strings.TrimSpace(p.Snapshot.URL); u != "" {
			return u
		}
	}
	return ""
}

// findingURLBase 取已有 finding 的补全基准：关联资产 url → 已绑定流量快照 url；都没有返回空串。
func findingURLBase(q rowQuerier, findingID int64) string {
	var assetURL, trafficURL string
	err := q.QueryRow(`SELECT
 COALESCE((SELECT a.url FROM assets a
           WHERE COALESCE(a.url,'') <> ''
             AND a.id IN (SELECT x::bigint FROM jsonb_array_elements_text(f.asset_ids) AS t(x) WHERE x ~ '^[0-9]+$')
           ORDER BY a.id LIMIT 1), ''),
 COALESCE((SELECT s.url FROM finding_traffic_bindings b
           JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
           WHERE b.finding_id = f.id AND COALESCE(s.url,'') <> ''
           ORDER BY b.position, b.id LIMIT 1), '')
FROM findings f WHERE f.id=$1`, findingID).Scan(&assetURL, &trafficURL)
	if err != nil {
		return ""
	}
	if u := strings.TrimSpace(assetURL); u != "" {
		return u
	}
	return strings.TrimSpace(trafficURL)
}

// resolveFindingEndpoint 生成落库的实例 endpoint 与 host：先按约定去方法前缀；
// 若仍无 host（相对路径 / 归一化路径回退），依次用 关联资产 url → 本次流量快照 url →
// 已有 finding（fallbackFindingID，重复上报时）的资产/流量基准 补全。
func resolveFindingEndpoint(q rowQuerier, rawEndpoint, normPath string, assetIDs []int64, prepared []PreparedTrafficEvidence, fallbackFindingID int64) (host, endpoint string) {
	raw := CleanFindingURL(rawEndpoint)
	ep := raw
	if ep == "" {
		ep = normPath
	}
	if ep == "" {
		return "", ""
	}
	host = extractHostFromEndpoint(raw)
	base := host
	if base == "" {
		base = assetURLBase(q, assetIDs)
	}
	if base == "" {
		base = preparedURLBase(prepared)
	}
	if base == "" && fallbackFindingID > 0 {
		base = findingURLBase(q, fallbackFindingID)
	}
	ep = NormalizeFindingURL(ep, base)
	if host == "" {
		host = extractHostFromEndpoint(ep)
	}
	return host, ep
}

// FindingURLBases 批量返回 findings 的 URL 补全基准（关联资产 url → 已绑定流量快照 url）。
// 供任务报告等渲染层补全历史数据的相对路径；查不到的不出现在结果 map 中。
func (d *DB) FindingURLBases(findingIDs []int64) map[int64]string {
	out := map[int64]string{}
	if len(findingIDs) == 0 {
		return out
	}
	args := make([]any, 0, len(findingIDs))
	ph := make([]string, 0, len(findingIDs))
	for _, id := range findingIDs {
		if id <= 0 {
			continue
		}
		args = append(args, id)
		ph = append(ph, "$"+strconv.Itoa(len(args)))
	}
	if len(args) == 0 {
		return out
	}
	rows, err := d.Query(`SELECT f.id,
 COALESCE((SELECT a.url FROM assets a
           WHERE COALESCE(a.url,'') <> ''
             AND a.id IN (SELECT x::bigint FROM jsonb_array_elements_text(f.asset_ids) AS t(x) WHERE x ~ '^[0-9]+$')
           ORDER BY a.id LIMIT 1), ''),
 COALESCE((SELECT s.url FROM finding_traffic_bindings b
           JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
           WHERE b.finding_id = f.id AND COALESCE(s.url,'') <> ''
           ORDER BY b.position, b.id LIMIT 1), '')
FROM findings f WHERE f.id IN (`+strings.Join(ph, ",")+`)`, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var assetURL, trafficURL string
		if rows.Scan(&id, &assetURL, &trafficURL) != nil {
			continue
		}
		if u := strings.TrimSpace(assetURL); u != "" {
			out[id] = u
			continue
		}
		if u := strings.TrimSpace(trafficURL); u != "" {
			out[id] = u
		}
	}
	return out
}
