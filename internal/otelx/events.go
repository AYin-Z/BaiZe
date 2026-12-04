package otelx

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// ============================================================================
// 执行层观测原语（对标 ArtexPot 真机复现文章的六个观测点）
//
// 与 http.request / llm.call 的"操作 span"不同，观测点是【安全信号】——它们
// 可以在任何工具调用路径上被触发，且大多不会导致请求失败。为此提供两种打点：
//   - Observe：开一个短 child span（security.observation.<point>），结构化、可过滤；
//   - ObserveEvent：在当前 active span 上打 event，避免 span 数量暴涨。
//
// 两者在 enabled=false 时【第一行就返回】，零分配零开销——热路径（每次工具
// 调用）可以无条件调用，无需调用方判断。会话/worker 归属由调用方经 attrs 注入
// （见 agent/exec_observability.go 的 observationContext），确保"判据绑定会话"。
// ============================================================================

// Observe 在 ctx 当前 trace 上开一个短观测 span。
// point 是观测点标识（如 "process-tree"、"cross-worker-unpack"）。
// 追踪关闭时直接返回（零开销）；开启时 span 是当前 span 的 child，
// 天然继承 http.request → 工具调用链，事后可回答"哪个会话哪次调用踩了什么"。
func Observe(ctx context.Context, point string, attrs ...attribute.KeyValue) {
	if !enabled {
		return
	}
	_, span := Start(ctx, "security.observation."+point, attrs...)
	defer span.End()
}

// ObserveEvent 在当前 active span 上打一个 event（不新建 span）。
// 用于已有长 span 的场景（如 http.request），避免高频观测点撑爆 span 数量。
// 无 active span 或追踪关闭时静默返回。
func ObserveEvent(ctx context.Context, name string, attrs ...attribute.KeyValue) {
	if !enabled {
		return
	}
	span := trace.SpanFromContext(ctx)
	if span == nil || !span.IsRecording() {
		return
	}
	span.AddEvent(name, trace.WithAttributes(attrs...))
}
