// Package otelx 是白泽的最小 OpenTelemetry 追踪接入（对标破军 Pojun「OTel」）。
//
// 设计原则：默认 no-op（零开销），经环境变量开启。不引入强制依赖——SDK 只在
// BAZE_OTEL_ENABLED=1 时初始化；否则用 noop 全局，普通调用无任何额外分配。
//
// 环境变量：
//   - BAZE_OTEL_ENABLED=1        开启追踪（默认关，避免未配置时静默外发）
//   - OTEL_EXPORTER_OTLP_ENDPOINT  OTLP/gRPC 导出端点（如 http://jaeger:4317）；
//     未设置则用 stdout 导出器（本地调试）。
//   - OTEL_SERVICE_NAME            服务名（默认 baize）。
package otelx

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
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

// ============================================================================
// 全链路 HTTP 埋点（对标破军 Pojun「OTel」全链路）
//
// HTTPMiddleware 为每个 HTTP 请求开一个顶层 span（"http.request"），从请求进入
// 贯穿到响应返回——完整覆盖中间件链（Basic Auth / JWT / CORS / recovery /
// handler）。这是"从请求到返回走一遍"的主干 span；内层业务 span（task.run /
// llm.call 等）挂在它下面，形成一条完整 trace。
//
// 关闭时（enabled=false）直接透传，零额外开销。
//
// 响应包装器保留 Flusher/Hijacker/Pusher 等（经 http.ResponseController 的
// Unwrap 穿透），SSE 流 / 文件下载 / 大响应不受影响。
//
// 记录的 span 属性（OTel HTTP semconv）：
//   - http.request.method / url.path / server.address（进入时）
//   - http.route（ServeMux 匹配后，尽力读取，可能为空）
//   - http.response.status_code（返回时）
//
// ============================================================================
func HTTPMiddleware(next http.Handler) http.Handler {
	if !enabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := Start(r.Context(), "http.request",
			attribute.String("http.request.method", r.Method),
			attribute.String("url.path", r.URL.Path),
			attribute.String("server.address", r.Host),
		)
		defer span.End()

		sw := &otelResponseWriter{ResponseWriter: w, status: http.StatusOK}
		// WithContext 返回浅拷贝；ServeMux 在匹配后设置该拷贝的 Pattern。
		req := r.WithContext(ctx)
		next.ServeHTTP(sw, req)

		if route := req.Pattern; route != "" {
			span.SetAttributes(attribute.String("http.route", route))
		}
		span.SetAttributes(attribute.Int("http.response.status_code", sw.status))
	})
}

// otelResponseWriter 包装 http.ResponseWriter 以捕获状态码。
// 实现 Flusher/Hijacker/ReaderFrom/Pusher 透传——server 里有直接类型断言
// `w.(http.Flusher)`/`w.(http.Hijacker)`（不走 ResponseController），若不做透传
// 会破坏 SSE 流 / WebSocket 升级 / 大文件零拷贝。Unwrap 供 ResponseController 穿透。
type otelResponseWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *otelResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *otelResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap 让 http.NewResponseController 找到底层（透传 Flush/Hijack/Push/ReaderFrom）。
func (w *otelResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Flush 实现 http.Flusher（SSE 流等直接断言 `w.(http.Flusher)`）。
func (w *otelResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack 实现 http.Hijacker（WebSocket 升级 / 连接接管）。
func (w *otelResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("http.Hijacker not supported")
}

// ReadFrom 实现 io.ReaderFrom（大响应零拷贝，避免经 Write 多一跳）。
func (w *otelResponseWriter) ReadFrom(r io.Reader) (int64, error) {
	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
	}
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(w.ResponseWriter, r)
}

// Push 实现 http.Pusher（HTTP/2 server push，可选）。
func (w *otelResponseWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}
