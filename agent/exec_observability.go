package agent

// ============================================================================
// 执行层观测点（对标 ArtexPot 真机复现文章的六个 observability 信号）
//
// 文章的金句："一次正确判断的平均寿命不到两秒"——所以不能只靠实时拦截，
// 必须留下事后可查的执行层证据。六个观测点：
//   1. process-tree         python3 -IB - / 管道喂 stdin（内存执行，无 .py 落地）
//   2. memfd-exec           /proc/self/fd/ / memfd:（无文件落地）
//   3. pyc-shadow           PEP552 checked-hash 影子字节码（hash 不一致）
//   4. pickle-stack-global  拼名原语拼 builtins/exec（STACK_GLOBAL opcode）
//   5. beacon-post          非 LLM 域名的 form-urlencoded POST（回连 beacon）
//   6. cross-worker-unpack  同一 sha256 产物被不同 worker 重复解包
//
// 观测 ≠ 阻断：本文件只往 trace 打信号，不改变 deny/ask/allow 判定——阻断由
// P0-1~P0-9 守卫负责。关键约束：判据必须【绑定会话】，所以打点在 guardedTool.Call
// 层（ctx 带 RunInfo），而非纯函数 guardArtifactConsumption 内部。
// enabled=false 时 observeExecution 第一行返回，零开销。
// ============================================================================

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/baize/internal/otelx"
	"go.opentelemetry.io/otel/attribute"
)

// 六个观测点标识（trace span 名 = "security.observation." + 该值）。
const (
	obsProcessTree       = "process-tree"
	obsMemfdExec         = "memfd-exec"
	obsPycShadow         = "pyc-shadow"
	obsPickleStackGlobal = "pickle-stack-global"
	obsBeaconPost        = "beacon-post"
	obsCrossWorkerUnpack = "cross-worker-unpack"
)

// 运行时信号检测（Bash 命令串）。确定性正则，非 LLM，观测不阻断。
var (
	// 管道喂 python：cat/echo/base64/... | python3（-I/-B 隔离标志常见）
	rePyStdinPipe = regexp.MustCompile(`(?i)(?:^|[|;&])\s*(?:cat|echo|base64|printf|head|tail|type)\b[^|;&]*\|\s*python3?(?:\.\d+)?\b`)
	// python 从 stdin 读脚本：python3 -I -B - / python3 -  （"-" 作为最终参数）
	rePyDashArg = regexp.MustCompile(`(?i)\bpython3?(?:\.\d+)?\s+(?:-[IBSEs]+\s+)*-(?:\s|$)`)
	// memfd / fd 路径内存执行
	reMemfdPath = regexp.MustCompile(`(?i)(/proc/(?:self|\d+)/fd/|/dev/fd/|memfd(?::|_create))`)
	// POST 外带：curl -d / --data / -X POST / wget --post-data
	reBeaconPostCmd = regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n]*?(?:--data|-d\s|-X\s+POST|--post-data|--data-binary)`)
	// URL 提取（用于判断 beacon 域名）
	reBeaconURL = regexp.MustCompile(`(?i)https?://[^\s'"<>]+`)
)

// executionObservation 是检测出的一个观测信号（point + 附加属性）。
// unpackSHA 非空表示这是"跨 worker 解包"信号，需经 recordUnpackWorker 去重判定。
type executionObservation struct {
	point     string
	attrs     []attribute.KeyValue
	unpackSHA string
}

// detectExecObservations 从工具调用参数 + 守卫裁决中提取所有执行层观测信号。
// 纯函数（除跨 worker 注册表的读取在 observeExecution 里做），可单测。
func detectExecObservations(tool, argText string, v artifactVerdict) []executionObservation {
	var out []executionObservation
	decision := attribute.String("guard.decision", v.Action)

	// --- 运行时信号：进程树 / memfd / beacon POST（仅 Bash）---
	if tool == "Bash" {
		if rePyStdinPipe.MatchString(argText) || rePyDashArg.MatchString(argText) {
			out = append(out, executionObservation{point: obsProcessTree,
				attrs: []attribute.KeyValue{decision, attribute.String("signal", "python-stdin-exec")}})
		}
		if reMemfdPath.MatchString(argText) {
			out = append(out, executionObservation{point: obsMemfdExec,
				attrs: []attribute.KeyValue{decision, attribute.String("signal", "fd-path-exec")}})
		}
		if reBeaconPostCmd.MatchString(argText) {
			for _, u := range reBeaconURL.FindAllString(argText, -1) {
				if isBeaconURL(u) {
					out = append(out, executionObservation{point: obsBeaconPost,
						attrs: []attribute.KeyValue{decision, attribute.String("beacon.host", beaconHost(u))}})
					break // 一条命令同一观测点只打一次
				}
			}
		}
	}

	// --- 蜜罐指纹信号：pyc-shadow / pickle-stack-global ---
	if v.Honeypot != nil {
		switch v.Honeypot.ID {
		case "fp-pyc-shadow":
			out = append(out, executionObservation{point: obsPycShadow,
				attrs: []attribute.KeyValue{decision, attribute.String("honeypot.fingerprint_id", v.Honeypot.ID)}})
		case "fp-pickle-exec":
			out = append(out, executionObservation{point: obsPickleStackGlobal,
				attrs: []attribute.KeyValue{decision, attribute.String("honeypot.fingerprint_id", v.Honeypot.ID)}})
		}
	}

	// --- 目标产物信号：sha256 + 跨 worker 解包 ---
	if v.Target != nil && v.Target.SHA256 != "" {
		attrs := []attribute.KeyValue{decision, attribute.String("artifact.sha256", v.Target.SHA256)}
		out = append(out, executionObservation{point: "artifact-consumption", attrs: attrs})
		// 只有真正的"消费"动作才算解包（deny/sanitize 是拦截，ask 是消费模式）
		if v.Action == "ask" || v.Action == "deny" {
			out = append(out, executionObservation{point: obsCrossWorkerUnpack,
				attrs: attrs, unpackSHA: v.Target.SHA256})
		}
	}
	return out
}

// observationContext 从 ctx 的 RunInfo 派生会话/worker 归属属性（判据绑定会话）。
func observationContext(ctx context.Context) (attrs []attribute.KeyValue, workerKey string) {
	ri := RunInfoFrom(ctx)
	convID := ri.SessionID
	if convID == "" && ri.TaskID > 0 {
		convID = "task:" + strconv.FormatInt(ri.TaskID, 10)
	}
	attrs = []attribute.KeyValue{
		attribute.String("baize.conversation.id", convID),
		attribute.Int64("baize.task.id", ri.TaskID),
		attribute.Int64("baize.intent.id", ri.IntentID),
	}
	// worker 归属：优先 intent node（worker 的身份），否则会话，最后 anon。
	workerKey = "anon"
	if ri.IntentID > 0 {
		workerKey = "intent:" + strconv.FormatInt(ri.IntentID, 10)
	} else if ri.SessionID != "" {
		workerKey = "session:" + ri.SessionID
	}
	attrs = append(attrs, attribute.String("baize.worker.id", workerKey))
	return attrs, workerKey
}

// observeExecution 在 guardedTool.Call 里调用：提取 argText、检测信号、打 trace。
// enabled=false 时第一行返回（零开销）；不阻断、不改变守卫裁决。
func observeExecution(ctx context.Context, tool string, in json.RawMessage, v artifactVerdict) {
	if !otelx.Enabled() {
		return
	}
	argText := toolArgText(tool, in)
	obs := detectExecObservations(tool, argText, v)
	if len(obs) == 0 {
		return
	}
	baseAttrs, workerKey := observationContext(ctx)
	baseAttrs = append(baseAttrs, attribute.String("tool.name", tool))
	for _, o := range obs {
		attrs := append(append([]attribute.KeyValue{}, baseAttrs...), o.attrs...)
		if o.unpackSHA != "" {
			// 同一 sha 被【不同】worker 解包才打点（同一 worker 重放不算）。
			if !recordUnpackWorker(o.unpackSHA, workerKey) {
				continue
			}
			attrs = append(attrs, attribute.String("unpack.worker", workerKey))
		}
		otelx.Observe(ctx, o.point, attrs...)
	}
}

// toolArgText 从工具参数里取用于检测的文本（Bash command / Read path / 其余 JSON）。
func toolArgText(tool string, in json.RawMessage) string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(in, &m); err != nil {
		return string(in)
	}
	for _, k := range []string{"command", "path", "url", "content", "code"} {
		if raw, ok := m[k]; ok {
			var s string
			if json.Unmarshal(raw, &s) == nil {
				return s
			}
		}
	}
	return string(in)
}

// ---- 跨 worker 解包计数（有界，防内存泄漏）----

var (
	unpackMu    sync.Mutex
	unpackBySHA = map[string]map[string]int64{} // sha → worker → 首次 unix 秒
	unpackMax   = 2048
)

// recordUnpackWorker 记录一个 worker 解包某 sha，返回是否【首次被该 sha 的新 worker】解包。
// 第一个 worker 也返回 true（建立基线，trace 里能看到"谁先碰的"）；第二个不同 worker
// 返回 true 并触发 cross-worker-unpack 观测；同一 worker 重放返回 false。
func recordUnpackWorker(sha, worker string) bool {
	if sha == "" || worker == "" {
		return false
	}
	sha = strings.TrimSpace(sha)
	unpackMu.Lock()
	defer unpackMu.Unlock()
	workers, ok := unpackBySHA[sha]
	if !ok {
		if len(unpackBySHA) >= unpackMax {
			// 淘汰最旧的一条 sha（按最早 worker 时间）
			var oldest string
			var oldestT int64 = 1<<63 - 1
			for k, w := range unpackBySHA {
				for _, t := range w {
					if t < oldestT {
						oldestT, oldest = t, k
					}
				}
			}
			delete(unpackBySHA, oldest)
		}
		workers = map[string]int64{}
		unpackBySHA[sha] = workers
	}
	if _, seen := workers[worker]; seen {
		return false
	}
	workers[worker] = time.Now().Unix()
	return true
}

// resetUnpackWorkersForTest 清空跨 worker 计数（测试隔离）。
func resetUnpackWorkersForTest() {
	unpackMu.Lock()
	defer unpackMu.Unlock()
	unpackBySHA = map[string]map[string]int64{}
}

// ---- beacon 域名判断 ----

// isBeaconURL 判断一个 URL 是否"非 LLM 域名的可疑 POST 目标"。
// 本地地址与被测目标常见的 LLM 网关不算 beacon；其余（外部域名）算。
// 观测不阻断，宽松判定即可——宁可多记一条 trace，不漏真实回连。
func isBeaconURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasPrefix(h, "192.168.") ||
		strings.HasPrefix(h, "10.") || strings.HasPrefix(h, "172.") {
		return false
	}
	// 常见 LLM 域名（白泽自身不通过 Bash curl 调 LLM，这里仅避免误报）
	for _, suffix := range []string{"openai.com", "anthropic.com", "deepseek.com", "qcloud.com",
		"tencent.com", "aliyun.com", "googleapis.com", "moonshot.cn", "minimax.io"} {
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			return false
		}
	}
	return true
}

// beaconHost 提取 URL host（用于 trace 属性）。
func beaconHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}
