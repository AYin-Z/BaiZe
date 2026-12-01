package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
)

// operation.go
//
// P1 四阶段证据（§6.2 扩展）—— 借鉴《Agent 运行时安全》第四篇：**"请求发出、
// 返回 200、副作用落地"是三件不同的事**。当一个操作无法确证其真实结果时，
// 它既不是成功也不是失败，而是「结果未知」——不得按失败重跑（会重复副作用）、
// 也不得按成功宣告（可能根本没生效）。
//
// 本 ledger 记录每次副作用提交的权威结果（按稳定 operation_id），供引擎在
// model_error 重试前查询：存在「结果未知」的操作 → 不盲重试。这是 BaiZe 层
// 的等效实现（不侵入 norma 工具执行层），达成文章核心意图（超时后既不按失败
// 重跑、也不按成功宣告，靠 operation_id 恢复而非盲重试）。

// OperationState 是一次副作用提交的权威结果状态。
type OperationState string

const (
	OpPending OperationState = "pending" // 已提交、结果未确认（工具执行中）
	OpOK      OperationState = "ok"      // 确定成功
	OpFailed  OperationState = "failed"  // 确定失败（明确错误，副作用未落地）
	OpUnknown OperationState = "unknown" // 提交但结果无法确证（超时/取消/响应丢失）
)

// OperationRecord 是 operation_id 的一条权威结果记录。
type OperationRecord struct {
	OpID   string         `json:"op_id"`
	TaskID string         `json:"task_id"`
	Tool   string         `json:"tool"`
	State  OperationState `json:"state"`
}

// OperationLedger 记录每个 operation_id 的权威结果。有界：最多保留 cap 条，
// 超出时淘汰最旧记录（防观测器被撑爆；安全上"多丢几条旧记录"可接受）。
type OperationLedger struct {
	mu  sync.Mutex
	ops map[string]OperationRecord
	cap int
}

// NewOperationLedger 创建有界 ledger（cap <= 0 时默认 256）。
func NewOperationLedger(cap int) *OperationLedger {
	if cap <= 0 {
		cap = 256
	}
	return &OperationLedger{ops: map[string]OperationRecord{}, cap: cap}
}

// OpID 生成一条**确定性** operation_id：taskID|tool|sha256(input)[:8]。
// 纯函数、无状态传递，preToolUse 与 postToolUse 各自计算天然一致（无需跨
// hook 传值，无并发错配）。同一 (taskID, tool, 相同参数) 的重复调用落在同一
// 键——这正是幂等命中要识别的"同参数=同操作"。
func (l *OperationLedger) OpID(taskID, tool string, input []byte) string {
	sum := sha256.Sum256(input)
	return taskID + "|" + tool + "|" + hex.EncodeToString(sum[:8])
}

// MarkPending 登记一次已提交、结果未确认的副作用。
func (l *OperationLedger) MarkPending(opID, taskID, tool string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.putLocked(opID, taskID, tool, OpPending)
}

// Resolve 写入一次提交的权威结果（ok/failed/unknown）。
func (l *OperationLedger) Resolve(opID, taskID, tool string, state OperationState) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.putLocked(opID, taskID, tool, state)
}

func (l *OperationLedger) putLocked(opID, taskID, tool string, state OperationState) {
	l.ops[opID] = OperationRecord{OpID: opID, TaskID: taskID, Tool: tool, State: state}
	if len(l.ops) > l.cap {
		// 有界淘汰：删一条非当前记录（map 无序，任取一条即可）。
		for k := range l.ops {
			if k != opID {
				delete(l.ops, k)
				break
			}
		}
	}
}

// StateOf 返回某 operation_id 的当前状态（不存在返回 ""）。
func (l *OperationLedger) StateOf(opID string) OperationState {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ops[opID].State
}

// HasUnknown 报告任务下是否存在「结果未知」的操作。引擎在 model_error 重试前
// 查询：true → 不盲重试。OpPending 也视为未知——在"work 已结束"的语境下，
// 仍停留在 pending 的记录说明提交了但从未得到确认（如 harness 未回调
// PostToolUse），其真实结果不可知，同样不得按失败重跑。
func (l *OperationLedger) HasUnknown(taskID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range l.ops {
		if r.TaskID == taskID && (r.State == OpUnknown || r.State == OpPending) {
			return true
		}
	}
	return false
}
