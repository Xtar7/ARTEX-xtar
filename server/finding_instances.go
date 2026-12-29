package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Xtar7/ARTEX-xtar/db"
)

// registerFindingInstances 注册 finding 实例 / 人工合并 / 拆分路由
// （docs/spec-dedupe-family-secrets.md §1.5）。不做自动合并：所有合并必须人工触发。
func (s *Server) registerFindingInstances(mux *http.ServeMux) {
	base := "/api/exploration/findings/{id}"
	mux.HandleFunc("GET "+base+"/instances", s.listFindingInstances)
	mux.HandleFunc("POST "+base+"/instances", s.appendFindingInstance)
	mux.HandleFunc("POST "+base+"/merge", s.mergeFinding)
	mux.HandleFunc("POST "+base+"/split", s.splitFinding)
}

func findingPathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// listFindingInstances: GET /api/exploration/findings/{id}/instances
func (s *Server) listFindingInstances(w http.ResponseWriter, r *http.Request) {
	id, ok := findingPathID(r)
	if !ok {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	instances, err := s.m.pg.ListFindingInstances(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"instances": instances})
}

// appendFindingInstance: POST /api/exploration/findings/{id}/instances
func (s *Server) appendFindingInstance(w http.ResponseWriter, r *http.Request) {
	id, ok := findingPathID(r)
	if !ok {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Host     string `json:"host"`
		Endpoint string `json:"endpoint"`
		Param    string `json:"param"`
		AssetID  int64  `json:"asset_id"`
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	var taskID int64
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	inst, err := s.m.pg.AppendFindingInstance(r.Context(), taskID, id, body.Host, body.Endpoint, body.Param, body.AssetID, body.Note)
	if err != nil {
		if errors.Is(err, db.ErrFindingNotFound) {
			writeErr(w, 404, "finding not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, inst)
}

// mergeFinding: POST /api/exploration/findings/{id}/merge  body {"into_finding_id": N}
// 把 {id} 合并进 into_finding_id（{id} 标记 dup_state='merged'，作为实例并入目标）。
func (s *Server) mergeFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := findingPathID(r)
	if !ok {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		IntoFindingID json.RawMessage `json:"into_finding_id"`
		Into          json.RawMessage `json:"into"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	raw := body.IntoFindingID
	if len(raw) == 0 {
		raw = body.Into
	}
	intoID := rawID(raw)
	if intoID <= 0 {
		writeErr(w, 400, "into_finding_id 必填")
		return
	}
	target, err := s.m.pg.MergeFinding(r.Context(), id, intoID)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrFindingNotFound):
			writeErr(w, 404, "finding not found")
		default:
			writeErr(w, 400, err.Error())
		}
		return
	}
	instances, _ := s.m.pg.ListFindingInstances(r.Context(), intoID)
	dto := findingFromDB(target, s.resolveAssetIDs(target.AssetIDs))
	dto.Instances = instances
	writeJSON(w, 200, dto)
}

// splitFinding: POST /api/exploration/findings/{id}/split
// 把候选重复/已合并的 finding 拆回独立漏洞（清空 dup_of/dup_state）。
func (s *Server) splitFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := findingPathID(r)
	if !ok {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.SplitFinding(r.Context(), id)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrFindingNotFound):
			writeErr(w, 404, "finding not found")
		default:
			writeErr(w, 400, err.Error())
		}
		return
	}
	instances, _ := s.m.pg.ListFindingInstances(r.Context(), id)
	dto := findingFromDB(f, s.resolveAssetIDs(f.AssetIDs))
	dto.Instances = instances
	writeJSON(w, 200, dto)
}

// rawID 解析数字或字符串形式的 id。
func rawID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}
