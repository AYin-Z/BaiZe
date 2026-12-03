package server

import (
	"fmt"
	"net/http"
)

// maxBatchTaskCount 是单次批量创建的任务数上限（防一次性启动过多 worker 撑爆引擎）。
const maxBatchTaskCount = 50

// tasksBatchReq 是批量建任务的请求体：items 为逐个任务的创建参数。
type tasksBatchReq struct {
	Items []createTaskReq `json:"items"`
}

// tasksBatchItemResult 是批量结果中的一项。
type tasksBatchItemResult struct {
	Index int    `json:"index"`           // 在 items 中的下标（0-based）
	ID    string `json:"id,omitempty"`    // 创建成功时的任务 id
	Error string `json:"error,omitempty"` // 失败原因（仅失败项）
}

// tasksBatchResp 是批量建任务的响应：部分成功语义——单个失败不阻断其余。
type tasksBatchResp struct {
	Created []tasksBatchItemResult `json:"created"`
	Failed  []tasksBatchItemResult `json:"failed"`
}

// createTasksBatch 批量建任务（POST /api/tasks/batch）。复用单任务创建的同一校验
// 管线 createTaskFromRequest，保证批量与单个行为完全一致。单个失败仅记入 failed，
// 继续处理其余——符合「批量建任务 + Plan Review」的部分成功语义。
func (s *Server) createTasksBatch(w http.ResponseWriter, r *http.Request) {
	var req tasksBatchReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.Items) == 0 {
		writeErr(w, 400, "items 必填（至少 1 个任务）")
		return
	}
	if len(req.Items) > maxBatchTaskCount {
		writeErr(w, 400, fmt.Sprintf("单次最多批量创建 %d 个任务", maxBatchTaskCount))
		return
	}
	resp := tasksBatchResp{}
	for i, item := range req.Items {
		t, cerr := s.createTaskFromRequest(item)
		if cerr != nil {
			resp.Failed = append(resp.Failed, tasksBatchItemResult{Index: i, Error: cerr.Msg})
			continue
		}
		resp.Created = append(resp.Created, tasksBatchItemResult{Index: i, ID: t.ID})
	}
	writeJSON(w, http.StatusOK, resp)
}
