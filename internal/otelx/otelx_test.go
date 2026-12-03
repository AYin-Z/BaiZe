package otelx

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

// TestEnabledDefaultFalse 默认关闭（BAZE_OTEL_ENABLED 未设）。
func TestEnabledDefaultFalse(t *testing.T) {
	if Enabled() {
		t.Fatal("默认应关闭追踪")
	}
}

// TestStartNoopNoPanic 追踪关闭时 Start 返回 noop span，不 panic、不阻塞。
func TestStartNoopNoPanic(t *testing.T) {
	ctx, span := Start(context.Background(), "task.run", attribute.String("task_id", "1"))
	if span == nil {
		t.Fatal("noop 下 Start 不应返回 nil span")
	}
	span.SetAttributes(attribute.Int("hits", 1))
	span.End()
	if ctx == nil {
		t.Fatal("Start 不应返回 nil ctx")
	}
}

// TestSetupDisabledNoop 关闭时 Setup 返回可调用的 cleanup，且不改变全局 provider（noop）。
func TestSetupDisabledNoop(t *testing.T) {
	cleanup := Setup()
	if cleanup == nil {
		t.Fatal("关闭时 Setup 应返回 cleanup")
	}
	cleanup() // 不应 panic
	// 再调用一次（幂等）
	cleanup2 := Setup()
	cleanup2()
}
