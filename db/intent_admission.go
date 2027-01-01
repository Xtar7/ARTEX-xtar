package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// 漏洞族软配额（docs/spec-dedupe-family-secrets.md §2）：
//   - 配置放 settings 键 family_quota（JSON），可热改，默认 {1,0}；
//   - 意图侧：只在 admission 层挡（add_intent），带 override_reason 可放行；
//   - finding 侧：查重未命中、即将新建 finding 时按族限制同任务 finding 总量；
//   - family_key 为空不做配额（旧行为，零破坏）。

const FamilyQuotaSettingKey = "family_quota"

// FamilyQuotaConfig 是 family_quota 设置的结构。
type FamilyQuotaConfig struct {
	MaxOpenPerFamily     int `json:"max_open_per_family"`
	MaxFindingsPerFamily int `json:"max_findings_per_family"`
}

// DefaultFamilyQuota 是未配置时的默认值。
// max_findings_per_family 默认 0（不限制）：finding 侧族键会退化到模型自由填写的
// root_cause 标签，粒度不稳定，默认开启容易误伤合法多漏洞；需要按族限制 finding
// 总量时在系统设置显式配置。
func DefaultFamilyQuota() FamilyQuotaConfig {
	return FamilyQuotaConfig{MaxOpenPerFamily: 1, MaxFindingsPerFamily: 0}
}

// FamilyQuotaConfig 读取配额配置（缺省/解析失败回退默认值）。max <= 0 表示不限制。
func (d *DB) FamilyQuotaConfig() FamilyQuotaConfig {
	cfg := DefaultFamilyQuota()
	v, ok, err := d.GetSetting(FamilyQuotaSettingKey)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return cfg
	}
	if err := json.Unmarshal([]byte(v), &cfg); err != nil {
		return DefaultFamilyQuota()
	}
	return cfg
}

// FamilyQuotaConfig 供 agent 工具层读取当前配额（每次热读 settings）。
func (s *ExplorationStore) FamilyQuotaConfig() FamilyQuotaConfig { return s.db.FamilyQuotaConfig() }

// FamilyOpenIntents 统计同 exploration 同 family_key 的 active（open/running）意图数量，
// 并返回其中最新一条的 id（用于拒绝提示里的 #N）。
func (s *ExplorationStore) FamilyOpenIntents(familyKey string) (latestID int64, count int, err error) {
	familyKey = strings.TrimSpace(familyKey)
	if familyKey == "" {
		return 0, 0, nil
	}
	rows, err := s.db.Query(`SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND family_key=$2 AND state IN ('open','running')
ORDER BY id DESC`, s.expID, familyKey)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return 0, 0, err
		}
		if latestID == 0 {
			latestID = id
		}
		count++
	}
	return latestID, count, rows.Err()
}

// CheckFamilyQuota 判断在 maxOpenPerFamily 限制下是否还能新增一条该族意图。
// 返回 (允许, 已有 active 最新 id, 已有 active 数量)。
func (s *ExplorationStore) CheckFamilyQuota(familyKey string, maxOpenPerFamily int) (allowed bool, existingID int64, openCount int, err error) {
	existingID, openCount, err = s.FamilyOpenIntents(familyKey)
	if err != nil {
		return false, 0, 0, err
	}
	if maxOpenPerFamily <= 0 {
		return true, existingID, openCount, nil
	}
	return openCount < maxOpenPerFamily, existingID, openCount, nil
}

// SetNodeFamilyKey 写入意图节点的 family_key 列。
func (s *ExplorationStore) SetNodeFamilyKey(id int64, familyKey string) error {
	_, err := s.db.Exec(`UPDATE exploration_nodes SET family_key=$2 WHERE id=$1 AND exploration_id=$3`, id, strings.TrimSpace(familyKey), s.expID)
	return err
}

// familyQuotaConfigTx 在调用方事务内读取配额配置（缺省/解析失败回退默认值）。
func familyQuotaConfigTx(tx *sql.Tx) FamilyQuotaConfig {
	cfg := DefaultFamilyQuota()
	var v string
	err := tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, FamilyQuotaSettingKey).Scan(&v)
	if err != nil || strings.TrimSpace(v) == "" {
		return cfg
	}
	if err := json.Unmarshal([]byte(v), &cfg); err != nil {
		return DefaultFamilyQuota()
	}
	return cfg
}

// FindingFamilyKeyTx 取新建 finding 的族键：优先继承关联意图的 family_key；
// 取不到时退化为 root_cause 标签（不含路径，避免用几乎不重复的 root_cause_sig）。
func FindingFamilyKeyTx(tx *sql.Tx, intentID, explorationID int64, rootCause string) (string, error) {
	if intentID > 0 {
		var key string
		err := tx.QueryRow(`SELECT COALESCE(family_key,'') FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, intentID, explorationID).Scan(&key)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
		if key = strings.TrimSpace(key); key != "" {
			return key, nil
		}
	}
	return strings.TrimSpace(rootCause), nil
}

// FamilyFindingsTx 统计同任务同族未合并、非误报/忽略的 finding 数量与最新一条 id。
func FamilyFindingsTx(tx *sql.Tx, taskID int64, familyKey string) (latestID int64, count int, err error) {
	familyKey = strings.TrimSpace(familyKey)
	if taskID <= 0 || familyKey == "" {
		return 0, 0, nil
	}
	rows, err := tx.Query(`SELECT id FROM findings
WHERE task_id=$1 AND family_key=$2
  AND COALESCE(dup_state,'') <> 'merged'
  AND status NOT IN ('false_positive','ignored')
ORDER BY id DESC`, taskID, familyKey)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return 0, 0, err
		}
		if latestID == 0 {
			latestID = id
		}
		count++
	}
	return latestID, count, rows.Err()
}

// CheckFindingFamilyQuotaTx 判断在 maxFindingsPerFamily 限制下是否还能新建一条该族 finding。
// maxFindingsPerFamily <= 0 或 familyKey 为空时不限制。返回 (允许, 已有最新 id, 已有数量)。
func CheckFindingFamilyQuotaTx(tx *sql.Tx, taskID int64, familyKey string, maxFindingsPerFamily int) (allowed bool, existingID int64, count int, err error) {
	if maxFindingsPerFamily <= 0 || strings.TrimSpace(familyKey) == "" || taskID <= 0 {
		return true, 0, 0, nil
	}
	existingID, count, err = FamilyFindingsTx(tx, taskID, familyKey)
	if err != nil {
		return false, 0, 0, err
	}
	return count < maxFindingsPerFamily, existingID, count, nil
}

// FormatFindingFamilyQuotaRejection 构造新建 finding 被族配额拒绝时的文案（含替代做法）。
func FormatFindingFamilyQuotaRejection(existingID int64, familyKey string, maxFindings, count int) string {
	if existingID > 0 {
		return fmt.Sprintf("family_quota: 同任务同族 %q 已有 %d 个漏洞（最新 finding #%d），已达 max_findings_per_family=%d 上限；请改用 append_finding_instance 追加实例或合并到已有漏洞，确需放开请在系统设置调大该上限（0=不限）", familyKey, count, existingID, maxFindings)
	}
	return fmt.Sprintf("family_quota: 同任务同族 %q 已有 %d 个漏洞，已达 max_findings_per_family=%d 上限；请改用 append_finding_instance 追加实例或合并到已有漏洞，确需放开请在系统设置调大该上限（0=不限）", familyKey, count, maxFindings)
}

// WithFamilyQuotaLock 串行化同一 exploration 同一 family_key 的「检查配额 → 创建意图」临界区，
// 避免并发 add_intent 同时通过检查而超出配额。familyKey 为空直接执行。
//
// 使用进程内按 (exploration_id, family_key) 分片的互斥锁，不再占用数据库事务连接：
// 旧实现持有一个事务连接再在 fn 内走连接池执行查询/写入，并发高时可能耗尽
// maxOpenConns（32）导致自锁/超时。本服务是单进程内存态（任务/worker 都在进程内），
// 不存在多实例共享同一数据库的部署形态，因此进程内锁足以覆盖并发。
func (s *ExplorationStore) WithFamilyQuotaLock(familyKey string, fn func() error) error {
	familyKey = strings.TrimSpace(familyKey)
	if familyKey == "" {
		return fn()
	}
	unlock := lockFamilyQuota(s.expID, familyKey)
	defer unlock()
	return fn()
}

type familyLockEntry struct {
	mu   sync.Mutex
	refs int
}

var (
	familyLockMu sync.Mutex
	familyLocks  = map[string]*familyLockEntry{}
)

// lockFamilyQuota 取 (expID, familyKey) 对应的互斥锁；返回的 unlock 释放并在无等待者时回收条目。
func lockFamilyQuota(expID int64, familyKey string) func() {
	key := strconv.FormatInt(expID, 10) + "|" + familyKey
	familyLockMu.Lock()
	e := familyLocks[key]
	if e == nil {
		e = &familyLockEntry{}
		familyLocks[key] = e
	}
	e.refs++
	familyLockMu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		familyLockMu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(familyLocks, key)
		}
		familyLockMu.Unlock()
	}
}

// FamilyStat 是 graph_overview.family_stats 的单族统计。
type FamilyStat struct {
	Open     int  `json:"open"`
	Findings int  `json:"findings"`
	Frozen   bool `json:"frozen"`
}

// FamilyStats 统计本 exploration 下各族的 active 意图数、同族 finding 数与冻结标记。
// 说明：frozen 为只读启发式（族内无 active 意图、已有结束意图且 0 finding），不强制拒绝。
func (s *ExplorationStore) FamilyStats() (map[string]FamilyStat, error) {
	rows, err := s.db.Query(`SELECT family_key,
 COALESCE(SUM(CASE WHEN state IN ('open','running') THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN state IN ('done','blocked','exhausted','stopped') THEN 1 ELSE 0 END),0)
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND family_key <> ''
GROUP BY family_key`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]FamilyStat{}
	finished := map[string]int{}
	for rows.Next() {
		var key string
		var open, done int
		if err := rows.Scan(&key, &open, &done); err != nil {
			return nil, err
		}
		out[key] = FamilyStat{Open: open}
		finished[key] = done
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for key, st := range out {
		var n int
		// finding 侧族键优先用 findings.family_key（方案 A 写入）；旧数据 family_key 为空时
		// 回退到 root_cause_sig 前缀近似（family_key 可以是 root_cause_sig 全量或短哈希前缀）。
		err := s.db.QueryRow(`SELECT count(*) FROM findings f
JOIN exploration_nodes n ON n.id=f.node_id
WHERE n.exploration_id=$1
  AND COALESCE(f.dup_state,'') <> 'merged'
  AND f.status NOT IN ('false_positive','ignored')
  AND (f.family_key=$2 OR (f.family_key='' AND f.root_cause_sig <> ''
       AND (f.root_cause_sig=$2 OR f.root_cause_sig LIKE $3 ESCAPE '\')))`, s.expID, key, escapeLike(key)+"%").Scan(&n)
		if err != nil && err != sql.ErrNoRows {
			return nil, err
		}
		st.Findings = n
		st.Frozen = st.Open == 0 && finished[key] > 0 && n == 0
		out[key] = st
	}
	return out, nil
}

// escapeLike 转义 LIKE 通配符（配合 ESCAPE '\'）。
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// ParseFamilyKeyFromSummary 从 planner 的 summary 约定行「同族: <finding id 或 根因签名>」
// 解析首项作为 family_key 兜底；解析不到返回空串（跳过配额）。
func ParseFamilyKeyFromSummary(summary string) string {
	for _, line := range strings.Split(summary, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rest string
		switch {
		case strings.HasPrefix(line, "同族:"):
			rest = strings.TrimSpace(strings.TrimPrefix(line, "同族:"))
		case strings.HasPrefix(line, "同族："):
			rest = strings.TrimSpace(strings.TrimPrefix(line, "同族："))
		case strings.HasPrefix(line, "**同族:**"), strings.HasPrefix(line, "**同族：**"):
			rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "**同族:**"), "**同族：**"))
		default:
			continue
		}
		if rest == "" {
			continue
		}
		// 首项：遇到空白或常见分隔符即截断（如 "fam-123 深化第2级"、"根因A，阶梯：..."）。
		if idx := strings.IndexAny(rest, " \t\r\n，,；;｜|"); idx >= 0 {
			rest = rest[:idx]
		}
		key := strings.Trim(rest, " \t，,。；;｜|（）()[]【】\"'`")
		if key != "" {
			return key
		}
	}
	return ""
}

// FormatFamilyQuotaRejection 构造拒绝文案（含 can_override 指引）。
func FormatFamilyQuotaRejection(existingID int64, familyKey string) string {
	if existingID > 0 {
		return fmt.Sprintf("family_quota: 同族 %q 已有 active 意图 #%d，如需扩测请带 override_reason 重试（can_override=true）", familyKey, existingID)
	}
	return fmt.Sprintf("family_quota: 同族 %q 已有 active 意图，如需扩测请带 override_reason 重试（can_override=true）", familyKey)
}

// DiscardOpenIntent compensates a follow-up creation when task admission fails.
// The task execution gate must still be held by the caller, so the intent cannot
// be claimed between this check and deletion. Edges and anchors cascade with the
// node; activity is deleted explicitly because its node FK otherwise becomes NULL.
func (s *ExplorationStore) DiscardOpenIntent(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2`, s.expID, id); err != nil {
		return err
	}
	res, err := tx.Exec(`DELETE FROM exploration_nodes
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='open'`, id, s.expID)
	if err != nil {
		return err
	}
	removed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if removed != 1 {
		return fmt.Errorf("open intent %d was not available for admission rollback", id)
	}
	return tx.Commit()
}
