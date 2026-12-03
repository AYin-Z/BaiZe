package server

import (
	"net/http"

	"github.com/Autumn-27/baize/db"
)

// webshellRegisterReq 是回连接收器（POST /api/ws/register）的请求体。
// 由植入的 WebShell 或探测客户端上报心跳；url 唯一键，重复上报即命中 +1。
type webshellRegisterReq struct {
	URL       string `json:"url"`
	TaskID    *int64 `json:"task_id,omitempty"`
	ShellType string `json:"shell_type,omitempty"`
	Path      string `json:"path,omitempty"`
	Payload   string `json:"payload,omitempty"`
}

// wsRegisterHandler 是 WebShell 回连接收器端点：登记/刷新一次回连心跳。
// 这是「破军 Pojun 回连接收器」在白泽的后渗透起步形态——不是完整 C2，
// 只做资产级心跳台账（谁在回连、何时、几次、载荷摘要）。
func (s *Server) wsRegisterHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	var req webshellRegisterReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	if req.URL == "" {
		writeErr(w, http.StatusBadRequest, "url 必填")
		return
	}
	if len(req.Payload) > 2048 {
		req.Payload = req.Payload[:2048] // 载荷摘要截断，防撑爆
	}
	ws, err := s.m.pg.UpsertWebShellHeartbeat(r.Context(), req.URL, req.TaskID, req.ShellType, req.Path, req.Payload)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "登记回连失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ws)
}

// webshellListResp 是台账列表响应（含总数，供前端分页/统计）。
type webshellListResp struct {
	Total int                 `json:"total"`
	Items []*db.WebShellAsset `json:"items"`
}

// webshellsHandler 列出 WebShell 台账。可选过滤 task_id / status。
func (s *Server) webshellsHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	var taskID *int64
	if v := r.URL.Query().Get("task_id"); v != "" {
		id := int64(atoiDefault(v, 0))
		if id > 0 {
			taskID = &id
		}
	}
	items, err := s.m.pg.ListWebShells(r.Context(), taskID, r.URL.Query().Get("status"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取台账失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, webshellListResp{Total: len(items), Items: items})
}

// webshellPatchReq 更新台账行的状态/备注。
type webshellPatchReq struct {
	Status string `json:"status,omitempty"` // active / dormant / killed
	Notes  string `json:"notes,omitempty"`
}

// webshellUpdateHandler 更新一条 WebShell 台账（状态/备注）。
func (s *Server) webshellUpdateHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "id 无效")
		return
	}
	var req webshellPatchReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	switch req.Status {
	case "", "active", "dormant", "killed":
	default:
		writeErr(w, http.StatusBadRequest, "status 只能是 active/dormant/killed")
		return
	}
	if err := s.m.pg.UpdateWebShell(r.Context(), id, req.Status, req.Notes); err != nil {
		writeErr(w, http.StatusInternalServerError, "更新失败: "+err.Error())
		return
	}
	ws, err := s.m.pg.GetWebShell(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ws)
}

// webshellDeleteHandler 从台账移除一条。
func (s *Server) webshellDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "id 无效")
		return
	}
	if err := s.m.pg.DeleteWebShell(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "删除失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}
