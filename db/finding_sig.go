package db

import (
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// 本文件实现 Finding 服务端查重指纹（docs/spec-dedupe-family-secrets.md §1）：
//   - NormalizeFindingSig：由 vulnclass + 归一化路由 + 参数 + 根因标签 生成稳定指纹；
//   - finding_instances：同根因的多个出现位置（实例 ≠ 证据）；
//   - 人工合并 / 拆分（不做自动合并）。

// NormalizeFindingSig 计算 finding 的查重指纹与归一化路由。
// 路由优先取入参 endpoint，其次从 evidence / summary 中提取；提取不到路由时
// 返回空指纹（旧调用/纯命令输出漏洞不参与查重，保持既有行为）。
func NormalizeFindingSig(in RecordFindingInput) (sig, normPath string) {
	raw := strings.TrimSpace(in.Endpoint)
	explicit := raw != ""
	if raw == "" {
		raw = extractRoute(in.Evidence, false)
	}
	if raw == "" {
		raw = extractRoute(in.Summary, false)
	}
	normPath = normalizeRoute(raw, !explicit)
	if normPath == "" {
		return "", ""
	}
	vuln := strings.ToLower(strings.TrimSpace(in.VulnClass))
	param := strings.ToLower(strings.TrimSpace(in.Param))
	kindTag := strings.ToLower(strings.TrimSpace(in.RootCause))
	if kindTag == "" {
		kindTag = vuln
	}
	sum := sha1.Sum([]byte(vuln + "|" + normPath + "|" + param + "|" + kindTag))
	return hex.EncodeToString(sum[:]), normPath
}

var (
	routeTokenRe = regexp.MustCompile(`(?i)(?:https?://[^\s"'<>()\[\]{}]+|/[A-Za-z0-9_.\-%{}/]{2,})`)
	uuidRe       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	versionSegRe = regexp.MustCompile(`^v[0-9]+$`)
	httpMethods  = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}
	// 区域/网关前缀：api-passport-us / api-passport-eu 这类同族路由归一化后应同指纹。
	regionPrefixes = map[string]bool{
		"us": true, "eu": true, "sg": true, "mos": true, "bj": true, "ore": true, "fra": true,
		"jp": true, "hk": true, "tw": true, "ca": true, "uk": true, "de": true, "au": true,
		"ap": true, "na": true, "in": true, "kr": true,
	}
)

// extractRoute 从自由文本中提取第一个像路由的片段。requireMulti 为 true 时要求
// 至少两段路径（避免把正文里的普通斜杠词当路由）。
func extractRoute(text string, requireMulti bool) string {
	for _, token := range routeTokenRe.FindAllString(text, -1) {
		if p := normalizeRoute(token, requireMulti); p != "" {
			return token
		}
	}
	return ""
}

// normalizeRoute 把 endpoint / URL / 路径归一化成不含 host 与区域前缀的路径。
func normalizeRoute(raw string, requireMulti bool) string {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "`'\"()[]{}<>，。,；;")
	if raw == "" {
		return ""
	}
	path := raw
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		path = u.Path
	} else {
		// 允许 "GET /v5/xxx" 或 "POST https://host/v5/xxx" 形式：取最后一个以 / 开头的 token。
		fields := strings.Fields(raw)
		if len(fields) > 1 {
			path = ""
			for _, f := range fields {
				if strings.HasPrefix(f, "/") || strings.Contains(f, "://") {
					path = f
					break
				}
			}
			if path == "" {
				return ""
			}
			if strings.Contains(path, "://") {
				u, err := url.Parse(path)
				if err != nil {
					return ""
				}
				path = u.Path
			}
		}
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if !strings.HasPrefix(path, "/") {
		if requireMulti || !strings.Contains(path, "/") {
			return ""
		}
		path = "/" + path
	}
	segs := make([]string, 0, 8)
	for _, s := range strings.Split(path, "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 {
		return ""
	}
	if requireMulti && len(segs) < 2 {
		return ""
	}
	// 去区域前缀（仅当后面还有内容）。
	if len(segs) > 1 && regionPrefixes[strings.ToLower(segs[0])] {
		segs = segs[1:]
	}
	// /p/v5/... 与 /v5/... 归一。
	if len(segs) > 1 && strings.EqualFold(segs[0], "p") && versionSegRe.MatchString(strings.ToLower(segs[1])) {
		segs = segs[1:]
	}
	for i, s := range segs {
		if isDynamicSegment(s) {
			segs[i] = "{id}"
		} else {
			segs[i] = strings.ToLower(s)
		}
	}
	return "/" + strings.Join(segs, "/")
}

func isDynamicSegment(s string) bool {
	if s == "" {
		return false
	}
	if uuidRe.MatchString(s) {
		return true
	}
	allDigits, allHex, hasDigit := true, true, false
	for _, r := range s {
		if r < '0' || r > '9' {
			allDigits = false
		}
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			allHex = false
		}
		if r >= '0' && r <= '9' {
			hasDigit = true
		}
	}
	if allDigits {
		return true
	}
	if allHex && hasDigit && len(s) >= 12 {
		return true
	}
	// 长随机串（含数字、仅字母数字/_/-）
	if hasDigit && len(s) >= 16 {
		ok := true
		for _, r := range s {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || r == '-') {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// extractHostFromEndpoint 从完整 URL 里取 host；纯路径返回空串。
func extractHostFromEndpoint(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func firstAssetID(ids []int64) int64 {
	for _, id := range ids {
		if id > 0 {
			return id
		}
	}
	return 0
}

func instanceEndpoint(endpoint, normPath string) string {
	if e := strings.TrimSpace(endpoint); e != "" {
		return e
	}
	return normPath
}

// FindingInstance 是「同根因的另一个出现位置」。证据仍走 finding_traffic_bindings。
type FindingInstance struct {
	ID        int64     `json:"id,string"`
	FindingID int64     `json:"finding_id,string"`
	TaskID    int64     `json:"task_id,string"`
	AssetID   int64     `json:"asset_id,string,omitempty"`
	Host      string    `json:"host"`
	Endpoint  string    `json:"endpoint"`
	Param     string    `json:"param"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

func insertFindingInstanceTx(tx *sql.Tx, findingID, taskID, assetID int64, host, endpoint, param, note string) (int64, error) {
	// 无任务的独立 finding 没有 task 行，无法满足 finding_instances.task_id 外键：
	// 保持旧路径行为，不记录实例。
	if taskID <= 0 {
		return 0, nil
	}
	var asset any
	if assetID > 0 {
		asset = assetID
	}
	var id int64
	err := tx.QueryRow(`INSERT INTO finding_instances(finding_id,task_id,asset_id,host,endpoint,param,note)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`, findingID, taskID, asset, host, endpoint, param, note).Scan(&id)
	return id, err
}

// ListFindingInstances 列出某 finding 的全部实例（按时间/id 升序）。
func (d *DB) ListFindingInstances(ctx context.Context, findingID int64) ([]FindingInstance, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,finding_id,task_id,asset_id,host,endpoint,param,note,created_at
FROM finding_instances WHERE finding_id=$1 ORDER BY id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingInstance{}
	for rows.Next() {
		var it FindingInstance
		var asset sql.NullInt64
		if err := rows.Scan(&it.ID, &it.FindingID, &it.TaskID, &asset, &it.Host, &it.Endpoint, &it.Param, &it.Note, &it.CreatedAt); err != nil {
			return nil, err
		}
		if asset.Valid {
			it.AssetID = asset.Int64
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// AppendFindingInstance 给本任务内的 finding 追加一条实例，并把 asset_id 并入
// findings.asset_ids（去重）。跨任务/不存在返回 ErrFindingNotFound。
func (d *DB) AppendFindingInstance(ctx context.Context, taskID, findingID int64, host, endpoint, param string, assetID int64, note string) (*FindingInstance, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var fTask sql.NullInt64
	var assetsRaw []byte
	err = tx.QueryRow(`SELECT task_id, asset_ids FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&fTask, &assetsRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	}
	if err != nil {
		return nil, err
	}
	if taskID > 0 && (!fTask.Valid || fTask.Int64 != taskID) {
		return nil, ErrFindingNotFound
	}
	if !fTask.Valid {
		return nil, errors.New("finding 不属于任何任务，无法记录实例")
	}
	var it FindingInstance
	var asset sql.NullInt64
	it.FindingID, it.TaskID = findingID, fTask.Int64
	it.Host, it.Endpoint, it.Param, it.Note = strings.TrimSpace(host), strings.TrimSpace(endpoint), strings.TrimSpace(param), strings.TrimSpace(note)
	if assetID > 0 {
		asset = sql.NullInt64{Int64: assetID, Valid: true}
	}
	if err := tx.QueryRow(`INSERT INTO finding_instances(finding_id,task_id,asset_id,host,endpoint,param,note)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,created_at`,
		it.FindingID, it.TaskID, asset, it.Host, it.Endpoint, it.Param, it.Note).Scan(&it.ID, &it.CreatedAt); err != nil {
		return nil, err
	}
	if assetID > 0 {
		var assets []int64
		_ = json.Unmarshal(assetsRaw, &assets)
		found := false
		for _, a := range assets {
			if a == assetID {
				found = true
				break
			}
		}
		if !found {
			assets = append(assets, assetID)
			raw, _ := json.Marshal(assets)
			if _, err := tx.Exec(`UPDATE findings SET asset_ids=$2 WHERE id=$1`, findingID, string(raw)); err != nil {
				return nil, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if asset.Valid {
		it.AssetID = asset.Int64
	}
	return &it, nil
}

// MergeFinding 把 childID 合并进 intoID（人工操作）：child 标记 dup_of/dup_state='merged'，
// 其实例迁到 into，资产 id 并入 into。子行保留（不删除），作为合并记录。
func (d *DB) MergeFinding(ctx context.Context, childID, intoID int64) (*DBFinding, error) {
	if childID == intoID {
		return nil, errors.New("不能把漏洞合并到自身")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	type row struct {
		taskID    sql.NullInt64
		dupOf     sql.NullInt64
		dupState  string
		assetRaw  []byte
		normPath  string
	}
	load := func(id int64) (*row, error) {
		r := &row{}
		err := tx.QueryRow(`SELECT task_id, dup_of, COALESCE(dup_state,''), asset_ids, COALESCE(norm_path,'') FROM findings WHERE id=$1 FOR UPDATE`, id).
			Scan(&r.taskID, &r.dupOf, &r.dupState, &r.assetRaw, &r.normPath)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return r, err
	}
	child, err := load(childID)
	if err != nil {
		return nil, err
	}
	into, err := load(intoID)
	if err != nil {
		return nil, err
	}
	if child.taskID.Valid != into.taskID.Valid || (child.taskID.Valid && child.taskID.Int64 != into.taskID.Int64) {
		return nil, errors.New("只能合并同一任务内的漏洞")
	}
	if into.dupState == "merged" {
		return nil, errors.New("目标漏洞本身已合并到其他漏洞，不能再作为合并目标")
	}
	if into.dupOf.Valid && into.dupOf.Int64 == childID {
		return nil, errors.New("合并会形成环")
	}
	if _, err := tx.Exec(`UPDATE findings SET dup_of=$2, dup_state='merged' WHERE id=$1`, childID, intoID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE finding_instances SET finding_id=$2 WHERE finding_id=$1`, childID, intoID); err != nil {
		return nil, err
	}
	// 子行自身作为一条实例并入目标（保留其归一化路由作为 endpoint）。
	if child.taskID.Valid {
		var childAssets []int64
		_ = json.Unmarshal(child.assetRaw, &childAssets)
		note := fmt.Sprintf("合并自 finding #%d", childID)
		if _, err := insertFindingInstanceTx(tx, intoID, child.taskID.Int64, firstAssetID(childAssets), "", child.normPath, "", note); err != nil {
			return nil, err
		}
	}
	// 资产 id 并集
	var intoAssets, childAssets []int64
	_ = json.Unmarshal(into.assetRaw, &intoAssets)
	_ = json.Unmarshal(child.assetRaw, &childAssets)
	seen := map[int64]bool{}
	merged := make([]int64, 0, len(intoAssets)+len(childAssets))
	for _, a := range append(intoAssets, childAssets...) {
		if a > 0 && !seen[a] {
			seen[a] = true
			merged = append(merged, a)
		}
	}
	raw, _ := json.Marshal(merged)
	if _, err := tx.Exec(`UPDATE findings SET asset_ids=$2 WHERE id=$1`, intoID, string(raw)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetFinding(intoID)
}

// SplitFinding 把已合并/候选重复的 finding 拆回独立漏洞（清空 dup_of/dup_state）。
func (d *DB) SplitFinding(ctx context.Context, findingID int64) (*DBFinding, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var state string
	err = tx.QueryRow(`SELECT COALESCE(dup_state,'') FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	}
	if err != nil {
		return nil, err
	}
	if state == "" {
		return nil, errors.New("该漏洞不是重复候选/已合并子项，无需拆分")
	}
	if _, err := tx.Exec(`UPDATE findings SET dup_of=NULL, dup_state='' WHERE id=$1`, findingID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetFinding(findingID)
}

// AppendFindingInstance 是工具层入口：自动解析任务 id 后写 finding_instances。
func (s *ExplorationStore) AppendFindingInstance(ctx context.Context, taskID, findingID int64, host, endpoint, param string, assetID int64, note string) (*FindingInstance, error) {
	if taskID <= 0 {
		if id, err := s.TaskID(); err == nil {
			taskID = id
		}
	}
	return s.db.AppendFindingInstance(ctx, taskID, findingID, host, endpoint, param, assetID, note)
}
