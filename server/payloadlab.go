package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/baize/db"
	"github.com/Autumn-27/baize/internal/payloadlab"
)

// payloadLabTemplatesHandler 列出内置受控模板（GET /api/payload-lab/templates）。
func (s *Server) payloadLabTemplatesHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"note":      "受控载荷模板：只生成描述性配置与文本，不含可执行载荷/外联通道；仅用于授权测试登记与审计。",
		"templates": payloadlab.List(),
	})
}

// payloadLabRenderReq 渲染请求。
type payloadLabRenderReq struct {
	TemplateID string            `json:"template_id"`
	Params     map[string]string `json:"params"`
	TaskID     *int64            `json:"task_id,omitempty"`
	WebShellID *int64            `json:"webshell_id,omitempty"`
	Operator   string            `json:"operator,omitempty"`
}

// payloadLabRenderResp 渲染回告：文本只回一次，台账只存摘要。
type payloadLabRenderResp struct {
	Session  *db.PayloadSession   `json:"session"`
	Rendered *payloadlab.Rendered `json:"rendered"`
}

// payloadLabRenderHandler 渲染受控模板并登记台账（POST /api/payload-lab/render）。
// 校验失败 400（不记账）；DB 失败 500。渲染产物本身不含可执行代码。
func (s *Server) payloadLabRenderHandler(w http.ResponseWriter, r *http.Request) {
	var req payloadLabRenderReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	req.TemplateID = strings.TrimSpace(req.TemplateID)
	if req.TemplateID == "" {
		writeErr(w, http.StatusBadRequest, "template_id 必填")
		return
	}
	rendered, err := payloadlab.Render(req.TemplateID, req.Params, time.Now())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "模板校验失败: "+err.Error())
		return
	}
	// 关联对象存在性校验（best-effort：指针非 0 但对象不存在时拒绝，防台账挂孤儿）。
	if req.TaskID != nil && *req.TaskID > 0 && s.m != nil {
		if _, ok := s.m.Task(strconv.FormatInt(*req.TaskID, 10)); !ok {
			writeErr(w, http.StatusBadRequest, "关联任务不存在")
			return
		}
	}
	digestBytes := sha256.Sum256([]byte(rendered.Text))
	session := db.PayloadSession{
		TaskID: req.TaskID, WebShellID: req.WebShellID,
		TemplateID: rendered.TemplateID, Kind: string(rendered.Kind),
		Config: rendered.Config, TextDigest: hex.EncodeToString(digestBytes[:]),
		Operator: req.Operator,
	}
	if s.m != nil && s.m.pg != nil {
		saved, err := s.m.pg.CreatePayloadSession(r.Context(), session)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "台账登记失败: "+err.Error())
			return
		}
		session = *saved
	}
	writeJSON(w, http.StatusOK, payloadLabRenderResp{Session: &session, Rendered: rendered})
}

// payloadLabSessionsHandler 列载荷台账（GET /api/payload-lab/sessions）。
func (s *Server) payloadLabSessionsHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	var taskID, webShellID *int64
	if v := r.URL.Query().Get("task_id"); v != "" {
		if id := int64(atoiDefault(v, 0)); id > 0 {
			taskID = &id
		}
	}
	if v := r.URL.Query().Get("webshell_id"); v != "" {
		if id := int64(atoiDefault(v, 0)); id > 0 {
			webShellID = &id
		}
	}
	items, err := s.m.pg.ListPayloadSessions(r.Context(), taskID, webShellID, atoiDefault(r.URL.Query().Get("limit"), 100))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取台账失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": len(items), "items": items})
}
