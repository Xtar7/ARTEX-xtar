package db

import (
	"context"
	"net"
	"net/url"
	"strings"
)

// HostAllowlist 是本任务测试资产推导出的目标 host 白名单，用于 use_secret 代发前校验：
// 凭据只允许发往本任务已登记的资产 host（域名含子域、IP 精确、CIDR 网段），
// 防止 worker 诱导服务端把明文凭据外带到任意地址。
type HostAllowlist struct {
	Domains []string
	IPs     []net.IP
	CIDRs   []*net.IPNet
}

// TaskHostAllowlist 汇总任务关联资产（assets.task_ids 与 task_asset_links 并集）的
// 域名 / 根域 / 绑定域名 / url host / ip / c_segment。
func (d *DB) TaskHostAllowlist(ctx context.Context, taskID int64) (*HostAllowlist, error) {
	rows, err := d.QueryContext(ctx, `SELECT COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(array_to_string(a.bound_domains, E'\n'), ''), COALESCE(a.c_segment::text,'')
FROM assets a
WHERE a.task_ids @> ARRAY[$1::bigint]
   OR EXISTS (SELECT 1 FROM task_asset_links l WHERE l.task_id=$1 AND l.asset_id=a.id)`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	allow := &HostAllowlist{}
	addDomain := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		// 域名资产里偶尔混入完整 URL 或通配写法，统一归约成小写 host。
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil {
				raw = u.Hostname()
			}
		}
		raw = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(raw, "*."), "."))
		if raw == "" || strings.ContainsAny(raw, " /") {
			return
		}
		if ip := net.ParseIP(raw); ip != nil {
			allow.IPs = append(allow.IPs, ip)
			return
		}
		allow.Domains = append(allow.Domains, raw)
	}
	for rows.Next() {
		var domain, rootDomain, ip, rawURL, boundDomains, cidr string
		if err := rows.Scan(&domain, &rootDomain, &ip, &rawURL, &boundDomains, &cidr); err != nil {
			return nil, err
		}
		addDomain(domain)
		addDomain(rootDomain)
		for _, item := range strings.Split(boundDomains, "\n") {
			addDomain(item)
		}
		if strings.TrimSpace(ip) != "" {
			if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil {
				allow.IPs = append(allow.IPs, parsed)
			}
		}
		if strings.TrimSpace(rawURL) != "" {
			if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
				addDomain(u.Hostname())
			}
		}
		if strings.TrimSpace(cidr) != "" {
			if _, network, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil {
				allow.CIDRs = append(allow.CIDRs, network)
			}
		}
	}
	return allow, rows.Err()
}

// Allows 判断 host 是否在白名单内：域名匹配本身或其子域；IP 精确匹配或命中 CIDR。
func (a *HostAllowlist) Allows(host string) bool {
	if a == nil {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, allowed := range a.IPs {
			if ip.Equal(allowed) {
				return true
			}
		}
		for _, network := range a.CIDRs {
			if network.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, domain := range a.Domains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

// Empty 报告白名单是否为空（任务没有可用的资产 host）。
func (a *HostAllowlist) Empty() bool {
	return a == nil || (len(a.Domains) == 0 && len(a.IPs) == 0 && len(a.CIDRs) == 0)
}
