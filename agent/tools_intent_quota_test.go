package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Xtar7/ARTEX-xtar/db"
)

func TestAddIntentFamilyQuota(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("族配额工具测试", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID

	call := func(body string) string {
		t.Helper()
		res, err := ts.addIntent().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}

	// 首次 open → 成功
	if got := call(`{"summary":"famA 方向1","family_key":"famA"}`); !strings.Contains(got, "intent created:") {
		t.Fatalf("first intent should be created: %s", got)
	}
	// 同族第二次 → 拒绝
	if got := call(`{"summary":"famA 方向2","family_key":"famA"}`); !strings.Contains(got, "family_quota") || !strings.Contains(got, "override_reason") {
		t.Fatalf("second same-family intent should be rejected: %s", got)
	}
	// 带 override_reason → 放行并落 meta
	got := call(`{"summary":"famA 扩测","family_key":"famA","override_reason":"需要覆盖欧区"}`)
	if !strings.Contains(got, "intent created:") {
		t.Fatalf("override should pass: %s", got)
	}
	var id int64
	{
		rest := strings.TrimSpace(strings.TrimPrefix(got, "intent created:"))
		v, err := strconv.ParseInt(rest, 10, 64)
		if err != nil {
			t.Fatalf("parse intent id from %q: %v", got, err)
		}
		id = v
	}
	n, err := ts.ts.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("intent node: %v", err)
	}
	var payload map[string]any
	_ = json.Unmarshal(n.Payload, &payload)
	if payload["override_reason"] != "需要覆盖欧区" || payload["approver"] != "planner" {
		t.Fatalf("override meta not written: %+v", payload)
	}
	// 不同族 → 不受影响
	if got := call(`{"summary":"famB 方向","family_key":"famB"}`); !strings.Contains(got, "intent created:") {
		t.Fatalf("different family should pass: %s", got)
	}
	// 无 family_key 且 summary 无「同族:」→ 不拦
	for i := 0; i < 2; i++ {
		if got := call(`{"summary":"无族方向"}`); !strings.Contains(got, "intent created:") {
			t.Fatalf("no family key should not be limited: %s", got)
		}
	}
	// summary 的「同族:」行兜底提取
	if got := call(`{"summary":"同族: famC 深化\n阶梯: 深化第2级"}`); !strings.Contains(got, "intent created:") {
		t.Fatalf("summary fallback first should pass: %s", got)
	}
	if got := call(`{"summary":"同族: famC 另一实例"}`); !strings.Contains(got, "family_quota") {
		t.Fatalf("summary fallback should enforce quota: %s", got)
	}
	// 批量：部分被拒时 ids 与 errors 下标对齐
	got = call(`{"intents":[{"summary":"famD 1","family_key":"famD"},{"summary":"famD 2","family_key":"famD"},{"summary":"famE 1","family_key":"famE"}]}`)
	var out struct {
		IDs    []int64           `json:"ids"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatalf("batch result not json: %s (%v)", got, err)
	}
	if len(out.IDs) != 3 || out.IDs[0] <= 0 || out.IDs[1] != 0 || out.IDs[2] <= 0 {
		t.Fatalf("batch ids misaligned: %+v", out)
	}
	if len(out.Errors) != 1 || !strings.Contains(out.Errors["1"], "family_quota") {
		t.Fatalf("batch errors misaligned: %+v", out.Errors)
	}
	// 热改配额：max_open_per_family=2 后同族第二条放行
	if err := d.SetSetting(db.FamilyQuotaSettingKey, `{"max_open_per_family":2,"max_findings_per_family":1}`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, db.FamilyQuotaSettingKey) })
	if got := call(`{"summary":"famA 扩测2","family_key":"famA"}`); !strings.Contains(got, "intent created:") {
		t.Fatalf("hot quota config not applied: %s", got)
	}
}
