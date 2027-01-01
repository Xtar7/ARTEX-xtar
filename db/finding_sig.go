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
	httpMethods  = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true, "TRACE": true, "CONNECT": true}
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
	// 允许 "GET /v5/xxx" 或 "POST https://host/v5/xxx" 形式：先取出真正的路径/URL token。
	if fields := strings.Fields(raw); len(fields) > 1 {
		picked := ""
		for _, f := range fields {
			if strings.HasPrefix(f, "/") || strings.Contains(f, "://") {
				picked = f
				break
			}
		}
		if picked == "" {
			return ""
		}
		raw = picked
	}
	path := raw
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		path = u.Path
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

// CleanFindingURL 去掉 endpoint 字段里约定的 HTTP 方法前缀（report_finding /
// append_finding_instance 的 endpoint 允许 "GET https://..." / "POST /path" 写法），
// 只保留 URL 或路径；同时去掉首尾反引号/引号。方法不参与查重指纹，URL 展示也不需要。
func CleanFindingURL(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "`'\"")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// "GET /path" / "POST https://..."（方法后跟空白）。
	if i := strings.IndexAny(s, " \t"); i > 0 {
		if httpMethods[strings.ToUpper(strings.TrimRight(s[:i], ":"))] {
			return strings.TrimSpace(s[i+1:])
		}
	}
	// "GET:/path" / "POST:https://..."（方法后直接跟冒号，且冒号前不是 scheme）。
	if i := strings.Index(s, ":"); i > 0 && !strings.Contains(s[:i], "/") {
		if httpMethods[strings.ToUpper(s[:i])] {
			return strings.TrimSpace(s[i+1:])
		}
	}
	return s
}

// extractHostFromEndpoint 从完整 URL 里取 host；纯路径返回空串。
func extractHostFromEndpoint(raw string) string {
	raw = CleanFindingURL(raw)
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
		it.Endpoint = CleanFindingURL(it.Endpoint)
		if asset.Valid {
			it.AssetID = asset.Int64
		}
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 历史数据兼容：读取时按实例 host → 关联资产 / 流量快照基准补全相对路径。
	base, baseLoaded := "", false
	for i := range out {
		if out[i].Endpoint == "" {
			continue
		}
		if out[i].Host == "" && !baseLoaded {
			base, baseLoaded = findingURLBase(d, findingID), true
		}
		b := out[i].Host
		if b == "" {
			b = base
		}
		out[i].Endpoint = NormalizeFindingURL(out[i].Endpoint, b)
		if out[i].Host == "" {
			out[i].Host = extractHostFromEndpoint(out[i].Endpoint)
		}
	}
	return out, nil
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
	it.Host, it.Endpoint, it.Param, it.Note = strings.TrimSpace(host), CleanFindingURL(endpoint), strings.TrimSpace(param), strings.TrimSpace(note)
	// 相对路径按 传入 host → 关联资产 url → finding 已有资产/流量基准 补全，并回填 host。
	if it.Endpoint != "" {
		base := it.Host
		if base == "" && assetID > 0 {
			base = assetURLBase(tx, []int64{assetID})
		}
		if base == "" {
			var ids []int64
			_ = json.Unmarshal(assetsRaw, &ids)
			base = assetURLBase(tx, ids)
		}
		if base == "" {
			base = findingURLBase(tx, findingID)
		}
		it.Endpoint = NormalizeFindingURL(it.Endpoint, base)
		if it.Host == "" {
			it.Host = extractHostFromEndpoint(it.Endpoint)
		}
	}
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

// findingMergeMeta 记录一次合并的可回溯信息，供 SplitFinding 还原目标资产列表。
type findingMergeMeta struct {
	Into           int64   `json:"into"`
	TargetAssetIDs []int64 `json:"target_asset_ids"`
}

// MergeFinding 把 childID 合并进 intoID（人工操作）：child 标记 dup_of/dup_state='merged'，
// 其实例迁到 into（保留来源标记以便拆分还原），资产 id 并入 into，并记录合并前的目标资产快照。
// 子行保留（不删除），作为合并记录。不支持链式合并（child 已是其他漏洞的目标时拒绝）。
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
		taskID   sql.NullInt64
		dupOf    sql.NullInt64
		dupState string
		assetRaw []byte
		normPath string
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
	// 已合并的 child 不能再次合并：否则会覆盖第一次合并的来源标记，拆分无法还原。
	if child.dupState == "merged" || child.dupOf.Valid {
		return nil, errors.New("该漏洞已合并到其他漏洞，不能重复合并；如需改并请先拆分")
	}
	if into.dupState == "merged" || into.dupOf.Valid {
		return nil, errors.New("目标漏洞本身已合并到其他漏洞，不能再作为合并目标")
	}
	// 不支持链式合并：child 若已是其他已合并漏洞的目标，先拆分其子项再合并。
	var childHasChildren bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE dup_of=$1 AND dup_state='merged')`, childID).Scan(&childHasChildren); err != nil {
		return nil, err
	}
	if childHasChildren {
		return nil, errors.New("该漏洞下还有已合并的子漏洞，不支持链式合并；请先拆分其子漏洞")
	}
	// 环检测：沿 dup_of 向上遍历，若从 into 能走回 child 则成环。
	seen := map[int64]bool{childID: true}
	for cur := intoID; cur > 0; {
		if seen[cur] {
			return nil, errors.New("合并会形成环")
		}
		seen[cur] = true
		var next sql.NullInt64
		if err := tx.QueryRow(`SELECT dup_of FROM findings WHERE id=$1`, cur).Scan(&next); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				break
			}
			return nil, err
		}
		if !next.Valid {
			break
		}
		cur = next.Int64
	}

	var childAssets []int64
	_ = json.Unmarshal(child.assetRaw, &childAssets)
	var intoAssets []int64
	_ = json.Unmarshal(into.assetRaw, &intoAssets)
	metaRaw, _ := json.Marshal(findingMergeMeta{Into: intoID, TargetAssetIDs: intoAssets})
	if _, err := tx.Exec(`UPDATE findings SET dup_of=$2, dup_state='merged', merge_meta=$3::jsonb WHERE id=$1`,
		childID, intoID, string(metaRaw)); err != nil {
		return nil, err
	}
	// 仅迁移 child 的原生实例（merged_from=0），打上来源标记；拆分时按标记迁回。
	if _, err := tx.Exec(`UPDATE finding_instances SET finding_id=$2, merged_from=$1, merge_marker=false
WHERE finding_id=$1 AND merged_from=0`, childID, intoID); err != nil {
		return nil, err
	}
	// 子行自身作为一条「合并记录」实例并入目标（保留其归一化路由作为 endpoint），拆分时移除。
	if child.taskID.Valid {
		note := fmt.Sprintf("合并自 finding #%d", childID)
		markerID, err := insertFindingInstanceTx(tx, intoID, child.taskID.Int64, firstAssetID(childAssets), "", child.normPath, "", note)
		if err != nil {
			return nil, err
		}
		if markerID > 0 {
			if _, err := tx.Exec(`UPDATE finding_instances SET merged_from=$2, merge_marker=true WHERE id=$1`, markerID, childID); err != nil {
				return nil, err
			}
		}
	}
	// 资产 id 并集（去重）
	if err := mergeFindingAssetsTx(tx, intoID, childAssets); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetFinding(intoID)
}

// SplitFinding 把已合并/候选重复的 finding 拆回独立漏洞（清空 dup_of/dup_state）。
// 对已合并项（dup_state='merged'）同时还原：迁回的实例、移除目标上的「合并自」记录实例、
// 恢复目标资产列表（只移除本次合并新增且目标现有实例不再引用的资产）。
func (d *DB) SplitFinding(ctx context.Context, findingID int64) (*DBFinding, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var state string
	var dupOf sql.NullInt64
	var metaRaw, assetRaw []byte
	err = tx.QueryRow(`SELECT COALESCE(dup_state,''), dup_of, merge_meta, asset_ids FROM findings WHERE id=$1 FOR UPDATE`, findingID).
		Scan(&state, &dupOf, &metaRaw, &assetRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	}
	if err != nil {
		return nil, err
	}
	if state == "" {
		return nil, errors.New("该漏洞不是重复候选/已合并子项，无需拆分")
	}
	if state == "merged" {
		if err := restoreMergedChildTx(tx, findingID, dupOf, metaRaw, assetRaw); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(`UPDATE findings SET dup_of=NULL, dup_state='', merge_meta='{}'::jsonb WHERE id=$1`, findingID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetFinding(findingID)
}

// restoreMergedChildTx 在拆分已合并子项时还原目标上的实例与资产（需在事务内调用）。
func restoreMergedChildTx(tx *sql.Tx, childID int64, dupOf sql.NullInt64, metaRaw, assetRaw []byte) error {
	if !dupOf.Valid || dupOf.Int64 <= 0 {
		return nil
	}
	intoID := dupOf.Int64
	var intoExists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)`, intoID).Scan(&intoExists); err != nil {
		return err
	}
	if !intoExists {
		return nil
	}
	// 1) 合并时迁入目标的原生实例迁回 child。
	if _, err := tx.Exec(`UPDATE finding_instances SET finding_id=$1, merged_from=0, merge_marker=false
WHERE finding_id=$2 AND merged_from=$1 AND merge_marker=false`, childID, intoID); err != nil {
		return err
	}
	// 2) 移除合并时为目标插入的「合并自 finding #N」记录实例。
	if _, err := tx.Exec(`DELETE FROM finding_instances WHERE finding_id=$2 AND merged_from=$1 AND merge_marker=true`, childID, intoID); err != nil {
		return err
	}
	// 3) 恢复目标资产列表。旧数据没有快照（meta 为空/into 不匹配）时保持目标资产不动，避免误删。
	var meta findingMergeMeta
	if len(metaRaw) == 0 {
		return nil
	}
	if err := json.Unmarshal(metaRaw, &meta); err != nil || meta.Into != intoID {
		return nil
	}
	var childAssets []int64
	_ = json.Unmarshal(assetRaw, &childAssets)
	before := map[int64]bool{}
	for _, a := range meta.TargetAssetIDs {
		if a > 0 {
			before[a] = true
		}
	}
	childSet := map[int64]bool{}
	for _, a := range childAssets {
		if a > 0 {
			childSet[a] = true
		}
	}
	// 目标现有实例引用的资产（可能来自合并后的重复上报/人工追加），这些必须保留。
	referenced := map[int64]bool{}
	rows, err := tx.Query(`SELECT DISTINCT asset_id FROM finding_instances WHERE finding_id=$1 AND asset_id IS NOT NULL`, intoID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var a int64
		if err := rows.Scan(&a); err != nil {
			_ = rows.Close()
			return err
		}
		if a > 0 {
			referenced[a] = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	var currentRaw []byte
	if err := tx.QueryRow(`SELECT asset_ids FROM findings WHERE id=$1 FOR UPDATE`, intoID).Scan(&currentRaw); err != nil {
		return err
	}
	var current []int64
	_ = json.Unmarshal(currentRaw, &current)
	out := make([]int64, 0, len(current))
	seen := map[int64]bool{}
	for _, a := range current {
		if a <= 0 || seen[a] {
			continue
		}
		// 本次合并带入、目标原本没有、且目标现有实例也不再引用 → 归还 child。
		if childSet[a] && !before[a] && !referenced[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	for a := range referenced {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	raw, _ := json.Marshal(out)
	if _, err := tx.Exec(`UPDATE findings SET asset_ids=$2 WHERE id=$1`, intoID, string(raw)); err != nil {
		return err
	}
	return nil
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
