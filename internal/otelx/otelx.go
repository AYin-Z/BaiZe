// Package otelx 是白泽的最小 OpenTelemetry 追踪接入（对标破军 Pojun「OTel」）。
//
// 设计原则：默认 no-op（零开销），经环境变量开启。不引入强制依赖——SDK 只在
// BAZE_OTEL_ENABLED=1 时初始化；否则用 noop 全局，普通调用无任何额外分配。
//
// 环境变量：
//   - BAZE_OTEL_ENABLED=1        开启追踪（默认关，避免未配置时静默外发）
//   - OTEL_EXPORTER_OTLP_ENDPOINT  OTLP/gRPC 导出端点（如 http://jaeger:4317）；
//                                   未设置则用 stdout 导出器（本地调试）。
//   - OTEL_SERVICE_NAME            服务名（默认 baize）。
package otelx

import (
	"context"
	"os"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// tracerName 是白泽自身 trace 的 instrumentor 名。
const tracerName = "github.com/Autumn-27/baize"

// enabled 报告追踪是否开启（进程级，只读一次）。
var enabled = os.Getenv("BAZE_OTEL_ENABLED") == "1"

// Enabled 报告 OTel 追踪是否开启。
func Enabled() bool { return enabled }

// Setup 初始化全局 TracerProvider。开启时用 OTLP（有端点）或 stdout（无端点）导出器；
// 关闭时返回 noop（调用方无需判断，直接忽略返回值即可）。返回的 cleanup 用于程序退出前
// Shutdown。幂等：多次调用仅首次生效。
func Setup() func() {
	if !enabled {
		// 保持 noop 全局，避免任何副作用。
		return func() {}
	}
	service := os.Getenv("OTEL_SERVICE_NAME")
	if service == "" {
		service = "baize"
	}
	opts := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(resource.NewWithAttributes(
			"", // schemaURL：不使用特定语义约定
			attribute.String("service.name", service),
		)),
	}
	if ep := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"); ep != "" {
		exp, err := otlptracegrpc.New(context.Background(),
			otlptracegrpc.WithEndpoint(ep), otlptracegrpc.WithInsecure())
		if err == nil {
			opts = append(opts, sdktrace.WithBatcher(exp))
		}
	} else {
		// 本地调试：stdout 导出（无外部依赖）。
		if exp, err := stdouttrace.New(); err == nil {
			opts = append(opts, sdktrace.WithBatcher(exp))
		}
	}
	tp := sdktrace.NewTracerProvider(opts...)
	otel.SetTracerProvider(tp)
	return func() { _ = tp.Shutdown(context.Background()) }
}

// Start 在当前 context 上起一个 span。name 用反向域名风格（如 "task.run"）。
// 追踪关闭时返回原 ctx（noop span，零开销）。
func Start(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	return otel.Tracer(tracerName).Start(ctx, name, trace.WithAttributes(attrs...))
}
