package server

import (
	"net/http"
)

// 漏洞族只读统计与配额展示（docs/spec-dedupe-family-secrets.md §2）。
// stats 的 key 是 family_key；frozen 为启发式提示（无 active、有结束意图、0 finding），不强制拒绝。
func (s *Server) registerFamilies(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/families", s.taskFamilies)
}

func (s *Server) taskFamilies(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	stats, err := s.m.pg.Exploration(t.ExpID).FamilyStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"stats": stats,
		"quota": s.m.pg.FamilyQuotaConfig(),
	})
}
