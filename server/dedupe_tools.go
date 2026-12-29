package server

import (
	"encoding/json"
	"log"

	"github.com/Xtar7/ARTEX-xtar/agent"
)

// seedDedupeTools 一次性把查重相关工具的新 schema 刷进已 seed 的旧库：
// SeedTool 是首插入生效的，report_finding 新增的 root_cause/endpoint/param/force_new
// 以及 list_findings 的新描述不会自动到达旧库（保留用户绑定与开关，只刷 schema/描述）。
func (s *Server) seedDedupeTools() {
	const flag = "dedupe_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := map[string]bool{"report_finding": true, "list_findings": true, "append_finding_instance": true, "add_intent": true}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !keys[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		agents, _ := json.Marshal(sd.Agents)
		// append_finding_instance 可能是新工具：先首插入，再统一刷默认。
		if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, agents); err != nil {
			log.Printf("[dedupe] seed tool %s: %v", sd.Key, err)
			return
		}
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[dedupe] refresh tool %s: %v", sd.Key, err)
			return
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
