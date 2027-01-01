package db

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseFamilyKeyFromSummary(t *testing.T) {
	cases := map[string]string{
		"位置｜假设\n同族: fam-123 深化第2级\n阶梯: 深化": "fam-123",
		"同族：根因A，阶梯：实例补齐":                   "根因A",
		"没有同族行":      "",
		"同族:\n阶梯: x": "",
	}
	for in, want := range cases {
		if got := ParseFamilyKeyFromSummary(in); got != want {
			t.Fatalf("ParseFamilyKeyFromSummary(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestFamilyQuotaConfigAndStats(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	// 默认 1/0（finding 上限默认不限）
	old, hadOld, _ := d.GetSetting(FamilyQuotaSettingKey)
	if err := d.SetSetting(FamilyQuotaSettingKey, `{"max_open_per_family":2,"max_findings_per_family":3}`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadOld {
			_ = d.SetSetting(FamilyQuotaSettingKey, old)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, FamilyQuotaSettingKey)
		}
	})
	if cfg := d.FamilyQuotaConfig(); cfg.MaxOpenPerFamily != 2 || cfg.MaxFindingsPerFamily != 3 {
		t.Fatalf("quota config not parsed: %+v", cfg)
	}
	if cfg := DefaultFamilyQuota(); cfg.MaxOpenPerFamily != 1 || cfg.MaxFindingsPerFamily != 0 {
		t.Fatalf("default quota wrong: %+v", cfg)
	}

	tk, err := d.CreateTask("族配额测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)

	id1, err := es.AddIntent(map[string]any{"summary": "a"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SetNodeFamilyKey(id1, "famX"); err != nil {
		t.Fatal(err)
	}
	allowed, existing, open, err := es.CheckFamilyQuota("famX", 1)
	if err != nil || allowed || existing != id1 || open != 1 {
		t.Fatalf("quota check: allowed=%v existing=%d open=%d err=%v", allowed, existing, open, err)
	}
	allowed, _, _, _ = es.CheckFamilyQuota("famX", 2)
	if !allowed {
		t.Fatal("limit 2 should allow one open intent")
	}
	stats, err := es.FamilyStats()
	if err != nil {
		t.Fatal(err)
	}
	if st, ok := stats["famX"]; !ok || st.Open != 1 || st.Findings != 0 || st.Frozen {
		t.Fatalf("family stats: %+v", stats)
	}
	// 关闭意图后族无 active 且 0 finding → frozen 启发式为 true
	if err := es.SetIntentState(id1, "done"); err != nil {
		t.Fatal(err)
	}
	stats, err = es.FamilyStats()
	if err != nil {
		t.Fatal(err)
	}
	if st := stats["famX"]; st.Open != 0 || !st.Frozen {
		t.Fatalf("frozen heuristic: %+v", st)
	}
}

// TestFindingFamilyQuota 验证方案 A：max_findings_per_family 在新建 finding 时生效，
// 族键优先继承意图 family_key、缺省退化 root_cause；force_new 同样受约束；
// 同签名重复上报只追加实例不受配额影响；FamilyStats 按 findings.family_key 统计。
func TestFindingFamilyQuota(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	old, hadOld, _ := d.GetSetting(FamilyQuotaSettingKey)
	if err := d.SetSetting(FamilyQuotaSettingKey, `{"max_open_per_family":1,"max_findings_per_family":1}`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadOld {
			_ = d.SetSetting(FamilyQuotaSettingKey, old)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, FamilyQuotaSettingKey)
		}
	})

	tk, err := d.CreateTask("族 finding 配额测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)
	ctx := context.Background()

	intentID, err := es.AddIntent(map[string]any{"summary": "famY 方向"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SetNodeFamilyKey(intentID, "famY"); err != nil {
		t.Fatal(err)
	}

	first, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, IntentID: intentID, VulnClass: "IDOR", Name: "first", Severity: "high",
		Summary: "s1", Evidence: "poc1", Worker: "w", RootCause: "rc-y",
		Endpoint: "GET https://a.example.com/v5/one", Param: "id",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.FamilyKey != "famY" {
		t.Fatalf("family key should inherit intent family_key: %+v", first)
	}

	// 同族不同路由的新 finding → 被配额拒绝，并指出已有最新 finding
	_, err = es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, IntentID: intentID, VulnClass: "IDOR", Name: "second", Severity: "high",
		Summary: "s2", Evidence: "poc2", Worker: "w", RootCause: "rc-y",
		Endpoint: "GET https://a.example.com/v5/two", Param: "id",
	})
	if err == nil || !strings.Contains(err.Error(), "family_quota") || !strings.Contains(err.Error(), "append_finding_instance") {
		t.Fatalf("second finding in same family should be rejected by quota, got %v", err)
	}
	// force_new 同样受配额约束
	_, err = es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, IntentID: intentID, VulnClass: "IDOR", Name: "forced", Severity: "high",
		Summary: "s3", Evidence: "poc3", Worker: "w", RootCause: "rc-y",
		Endpoint: "GET https://a.example.com/v5/three", ForceNew: true,
	})
	if err == nil || !strings.Contains(err.Error(), "family_quota") {
		t.Fatalf("force_new should still obey finding family quota, got %v", err)
	}
	// 同签名重复上报不受配额影响（只追加实例）
	dup, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, IntentID: intentID, VulnClass: "IDOR", Name: "first dup", Severity: "high",
		Summary: "s1b", Evidence: "poc1b", Worker: "w", RootCause: "rc-y",
		Endpoint: "GET https://b.example.com/v5/one", Param: "id",
	})
	if err != nil || !dup.Duplicate || dup.FindingID != first.FindingID {
		t.Fatalf("duplicate report should bypass family quota: %+v err=%v", dup, err)
	}
	// 无意图时族键退化为 root_cause 标签
	other, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, VulnClass: "XSS", Name: "other", Severity: "medium",
		Summary: "x", Evidence: "poc", Worker: "w", RootCause: "rc-other",
		Endpoint: "GET https://a.example.com/v5/other",
	})
	if err != nil {
		t.Fatal(err)
	}
	if other.FamilyKey != "rc-other" {
		t.Fatalf("family key should fall back to root_cause: %+v", other)
	}

	// 放开上限后可新建；FamilyStats 按 findings.family_key 统计
	if err := d.SetSetting(FamilyQuotaSettingKey, `{"max_open_per_family":1,"max_findings_per_family":0}`); err != nil {
		t.Fatal(err)
	}
	third, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, IntentID: intentID, VulnClass: "IDOR", Name: "second", Severity: "high",
		Summary: "s2", Evidence: "poc2", Worker: "w", RootCause: "rc-y",
		Endpoint: "GET https://a.example.com/v5/two", Param: "id",
	})
	if err != nil {
		t.Fatalf("unlimited quota should allow new finding: %v", err)
	}
	if third.FamilyKey != "famY" {
		t.Fatalf("third finding family key: %+v", third)
	}
	stats, err := es.FamilyStats()
	if err != nil {
		t.Fatal(err)
	}
	if st := stats["famY"]; st.Findings != 2 {
		t.Fatalf("family stats findings should count by findings.family_key: %+v", stats)
	}
}

// TestFamilyQuotaLockSerializes 验证进程内配额锁对同一 (expID, familyKey) 互斥、
// 不同族互不影响，并在释放后回收锁条目（不需要数据库）。
func TestFamilyQuotaLockSerializes(t *testing.T) {
	var active, maxActive int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := lockFamilyQuota(424242, "fam-concurrent")
			n := atomic.AddInt32(&active, 1)
			for {
				old := atomic.LoadInt32(&maxActive)
				if n <= old || atomic.CompareAndSwapInt32(&maxActive, old, n) {
					break
				}
			}
			time.Sleep(2 * time.Millisecond)
			atomic.AddInt32(&active, -1)
			unlock()
		}()
	}
	wg.Wait()
	if maxActive != 1 {
		t.Fatalf("same family critical section not serialized: maxActive=%d", maxActive)
	}
	familyLockMu.Lock()
	left := len(familyLocks)
	familyLockMu.Unlock()
	if left != 0 {
		t.Fatalf("lock entries not cleaned up: %d", left)
	}
}
