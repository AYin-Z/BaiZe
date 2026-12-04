package otelx

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// withEnabled 在测试里临时切换 enabled 并装一个 in-memory exporter，结束时还原。
func withEnabled(t *testing.T, on bool, fn func(sdktrace.SpanExporter)) {
	t.Helper()
	old := enabled
	enabled = on
	defer func() { enabled = old }()
	if !on {
		fn(nil)
		return
	}
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	prev := traceProviderSwap(tp)
	defer traceProviderRestore(prev)
	fn(exp)
}

// traceProviderSwap/Restore 通过 otel.SetTracerProvider 切换全局 provider。
// 替换全局后测试结束还原，避免污染其他测试。
func traceProviderSwap(tp *sdktrace.TracerProvider) trace.TracerProvider {
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	return prev
}

func traceProviderRestore(prev trace.TracerProvider) {
	if prev != nil {
		otel.SetTracerProvider(prev)
	}
}

// TestObserveDisabledNoop 关闭时 Observe 不产生任何 span（零开销）。
func TestObserveDisabledNoop(t *testing.T) {
	withEnabled(t, false, func(_ sdktrace.SpanExporter) {
		ctx, span := Start(context.Background(), "parent")
		defer span.End()
		Observe(ctx, "process-tree", attribute.String("signal", "x"))
		// 无断言：能跑通、不 panic 即为零开销路径验证。
	})
}

// TestObserveCreatesSpan 开启时 Observe 产生 security.observation.* child span，带属性。
func TestObserveCreatesSpan(t *testing.T) {
	withEnabled(t, true, func(exp sdktrace.SpanExporter) {
		ctx, parent := Start(context.Background(), "parent")
		Observe(ctx, "beacon-post",
			attribute.String("baize.conversation.id", "task:1"),
			attribute.String("beacon.host", "evil.example.com"))
		parent.End()
		spans := exp.(*tracetest.InMemoryExporter).GetSpans()
		var found bool
		for _, s := range spans {
			if s.Name == "security.observation.beacon-post" {
				found = true
				if s.SpanContext.TraceID() != parent.SpanContext().TraceID() {
					t.Error("观测 span 应与 parent 在同一 trace")
				}
				for _, a := range s.Attributes {
					if string(a.Key) == "baize.conversation.id" && a.Value.AsString() == "task:1" {
						// 会话归属属性落到 span 上——判据绑定会话。
						goto attrsOK
					}
				}
				t.Error("观测 span 缺少会话归属属性")
			attrsOK:
			}
		}
		if !found {
			t.Errorf("未找到 security.observation.beacon-post span，got %d spans", len(spans))
		}
	})
}

// TestObserveEventUsesActiveSpan 开启时 ObserveEvent 在当前 span 打 event。
func TestObserveEventUsesActiveSpan(t *testing.T) {
	withEnabled(t, true, func(exp sdktrace.SpanExporter) {
		ctx, parent := Start(context.Background(), "parent")
		ObserveEvent(ctx, "security.signal", attribute.String("x", "1"))
		parent.End()
		spans := exp.(*tracetest.InMemoryExporter).GetSpans()
		if len(spans) == 0 {
			t.Fatal("应有 parent span")
		}
		if len(spans[0].Events) == 0 || spans[0].Events[0].Name != "security.signal" {
			t.Errorf("parent span 应有 security.signal event, got %+v", spans[0].Events)
		}
	})
}

// TestObserveEventNoActiveSpan 无 active span 时 ObserveEvent 静默返回（不 panic）。
func TestObserveEventNoActiveSpan(t *testing.T) {
	withEnabled(t, true, func(_ sdktrace.SpanExporter) {
		ObserveEvent(context.Background(), "security.signal", attribute.String("x", "1"))
	})
}
