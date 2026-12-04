package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/baize/db"
	"github.com/Autumn-27/baize/internal/vulnfeed"
)

// vulnIntelListResp 是情报列表响应（含总数）。
type vulnIntelListResp struct {
	Total int             `json:"total"`
	Items []*db.VulnIntel `json:"items"`
}

// vulnIntelHandler 列出漏洞情报时间流（GET /api/vuln-intel）。过滤 source/severity，limit 上限 500。
func (s *Server) vulnIntelHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 100)
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	items, err := s.m.pg.ListVulnIntel(r.Context(), q.Get("source"), q.Get("severity"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取情报失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, vulnIntelListResp{Total: len(items), Items: items})
}

// vulnIntelSyncReq 是手动触发情报拉取的请求体（source 为空默认三源全拉）。
type vulnIntelSyncReq struct {
	Source string `json:"source,omitempty"` // nvd / kev / ghsa / all
	Days   int    `json:"days,omitempty"`   // NVD  published 回溯天数（1..90，默认 7）
}

// vulnIntelSyncHandler 手动拉取漏洞情报并幂等入库（POST /api/vuln-intel/sync）。
// 这是显式外联操作：只在管理员主动调用时发请求，不做后台定时、不自动外联；
// 拉取失败按源回告，已成功的源不回滚（Upsert 幂等）。
func (s *Server) vulnIntelSyncHandler(w http.ResponseWriter, r *http.Request) {
	// 先校验参数（坏请求不该报 503），再查存储。
	var req vulnIntelSyncReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	source := strings.ToLower(strings.TrimSpace(req.Source))
	if source == "" {
		source = "all"
	}
	switch source {
	case "all", "nvd", "kev", "ghsa":
	default:
		writeErr(w, http.StatusBadRequest, "source 只能是 all/nvd/kev/ghsa")
		return
	}
	if req.Days == 0 {
		req.Days = 7
	}
	if req.Days < 1 || req.Days > 90 {
		writeErr(w, http.StatusBadRequest, "days 范围 1..90")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	fetcher := vulnfeed.New(s.m.pg, vulnfeed.Config{})
	start, end := vulnfeed.RecentWindow(req.Days)
	results := make([]*vulnfeed.Result, 0, 3)
	if source == "all" || source == "nvd" {
		res, err := fetcher.FetchNVD(r.Context(), start, end)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "NVD 拉取失败: "+err.Error())
			return
		}
		results = append(results, res)
	}
	if source == "all" || source == "kev" {
		res, err := fetcher.FetchKEV(r.Context())
		if err != nil {
			writeErr(w, http.StatusBadGateway, "KEV 拉取失败: "+err.Error())
			return
		}
		results = append(results, res)
	}
	if source == "all" || source == "ghsa" {
		res, err := fetcher.FetchGHSA(r.Context())
		if err != nil {
			writeErr(w, http.StatusBadGateway, "GHSA 拉取失败: "+err.Error())
			return
		}
		results = append(results, res)
	}
	writeJSON(w, http.StatusOK, map[string]any{"source": source, "days": req.Days, "results": results})
}

// vulnIntelByCVEHandler 按 CVE id 取一条（GET /api/vuln-intel/{cve}）。
func (s *Server) vulnIntelByCVEHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	cve := r.PathValue("cve")
	if cve == "" {
		writeErr(w, http.StatusBadRequest, "cve 必填")
		return
	}
	v, err := s.m.pg.GetVulnIntelByCVE(r.Context(), cve)
	if err != nil {
		writeErr(w, http.StatusNotFound, "情报不存在: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// vulnIntelLinkReq 是情报↔任务关联请求体。
type vulnIntelLinkReq struct {
	TaskID int64 `json:"task_id"`
}

// vulnIntelLinkHandler 关联情报到任务（POST /api/vuln-intel/{id}/link，多对多幂等）。
func (s *Server) vulnIntelLinkHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "id 无效")
		return
	}
	var req vulnIntelLinkReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	if req.TaskID <= 0 {
		writeErr(w, http.StatusBadRequest, "task_id 必填")
		return
	}
	if _, ok := s.m.Task(strconv.FormatInt(req.TaskID, 10)); !ok {
		writeErr(w, http.StatusBadRequest, "任务不存在")
		return
	}
	if err := s.m.pg.LinkVulnIntelToTask(r.Context(), id, req.TaskID); err != nil {
		writeErr(w, http.StatusInternalServerError, "关联失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"linked": true, "intel_id": id, "task_id": req.TaskID})
}

// taskVulnIntelHandler 列出某任务关联的情报（GET /api/tasks/{id}/vuln-intel）。
func (s *Server) taskVulnIntelHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "id 无效")
		return
	}
	items, err := s.m.pg.TaskVulnIntel(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取任务情报失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, vulnIntelListResp{Total: len(items), Items: items})
}
