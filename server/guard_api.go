package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/baize/agent"
)

// 观测出口：把 agent 运行时两条守卫 ledger 的最近命中暴露给审计/排查层。
// 数据在 agent 进程内按 run（RunInfo）隔离，进程重启即清空——这是内存观测通道，
// 不是持久化存储；要历史留档需另接（如审计页定期落库）。
//
// 两个端点均走默认 JWT 鉴权（auth.go 只放行 /api/auth/* 与 /api/health），
// 审计接口不裸奔。

// guardLimitParam 解析 ?limit=N：默认 def，上限 max，非法返回 ok=false。
func guardLimitParam(r *http.Request, def, max int) (int, bool) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, false
	}
	if n > max {
		n = max
	}
	return n, true
}

// dataFlowRecent 返回最近记录的 ASI06 跨调用数据流命中（最新在前）。
// GET /api/guard/dataflow/recent?limit=N  （默认 50，上限 200）
func (s *Server) dataFlowRecent(w http.ResponseWriter, r *http.Request) {
	limit, ok := guardLimitParam(r, 50, 200)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "limit 必须为正整数"})
		return
	}
	hits := agent.DataFlowRecentHits(limit)
	if hits == nil {
		hits = []agent.TaintHit{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}

// intentDriftRecent 返回最近记录的意图漂移命中（工具名不在注册表，最新在前）。
// GET /api/guard/intent-drift/recent?limit=N  （默认 50，上限 200）
func (s *Server) intentDriftRecent(w http.ResponseWriter, r *http.Request) {
	limit, ok := guardLimitParam(r, 50, 200)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "limit 必须为正整数"})
		return
	}
	hits := agent.IntentDriftRecentHits(limit)
	if hits == nil {
		hits = []agent.IntentDriftHit{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}
