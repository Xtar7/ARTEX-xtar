package db

import (
	"context"
	"testing"
)

func TestParseFamilyKeyFromSummary(t *testing.T) {
	cases := map[string]string{
		"位置｜假设\n同族: fam-123 深化第2级\n阶梯: 深化": "fam-123",
		"同族：根因A，阶梯：实例补齐":                 "根因A",
		"没有同族行":                          "",
		"同族:\n阶梯: x":                     "",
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

	// 默认 1/1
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
	if cfg := DefaultFamilyQuota(); cfg.MaxOpenPerFamily != 1 || cfg.MaxFindingsPerFamily != 1 {
		t.Fatalf("default quota wrong: %+v", cfg)
	}

	tk, err := d.CreateTask("族配额测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)
	ctx := context.Background()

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
