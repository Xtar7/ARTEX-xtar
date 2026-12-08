package server

import (
	"testing"
	"time"
)

// 重启只恢复"确实在跑"的任务：暂停/完成/失败/超时/排队的一律不拉起，
// 运行时段外的也不启 loop（否则 worker 会先领意图，等下个 tick 才被时段暂停）。
func TestShouldRestoreRunLoop(t *testing.T) {
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.Local) // 周二 18:00
	openWindow := mustRunWindow(t, `{"mode":"daily","days":[1,2,3,4,5,6,0],"start":"09:00","end":"20:00"}`)
	closedWindow := mustRunWindow(t, `{"mode":"daily","days":[1,2,3,4,5,6,0],"start":"20:00","end":"22:00"}`)

	cases := []struct {
		name      string
		lifecycle taskLifecycleState
		want      bool
	}{
		{"running", taskLifecycleState{Status: "running"}, true},
		{"created", taskLifecycleState{Status: "created"}, true},
		{"paused", taskLifecycleState{Status: "paused", Paused: true}, false},
		{"running but flagged paused", taskLifecycleState{Status: "running", Paused: true}, false},
		{"done", taskLifecycleState{Status: "done"}, false},
		{"failed", taskLifecycleState{Status: "failed"}, false},
		{"timeout", taskLifecycleState{Status: "timeout"}, false},
		{"queued", taskLifecycleState{Status: "running", Queued: true}, false},
		{"window open", taskLifecycleState{Status: "running", RunWindow: openWindow}, true},
		{"window closed", taskLifecycleState{Status: "running", RunWindow: closedWindow}, false},
	}

	for _, tc := range cases {
		got := shouldRestoreRunLoop(tc.lifecycle, now)
		if got != tc.want {
			t.Errorf("%s: shouldRestoreRunLoop=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// 时段外暂停的任务要原样留着：等窗口开始时 enforceRunWindows 再 resume，
// 不能因为 window_paused 标记就把暂停状态丢掉。
func TestShouldRestoreRunLoopWindowPausedStaysPaused(t *testing.T) {
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.Local)
	lifecycle := taskLifecycleState{
		Status:       "paused",
		Paused:       true,
		WindowPaused: true,
		RunWindow:    mustRunWindow(t, `{"mode":"daily","days":[1,2,3,4,5,6,0],"start":"09:00","end":"20:00"}`),
	}
	if shouldRestoreRunLoop(lifecycle, now) {
		t.Error("时段外自动暂停的任务不应在重启时被拉起")
	}
}
