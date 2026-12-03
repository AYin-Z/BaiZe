package otelx

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// TestHTTPMiddlewareDisabledPassthrough 关闭时直接透传（不包装、零开销）。
func TestHTTPMiddlewareDisabledPassthrough(t *testing.T) {
	if Enabled() {
		t.Skip("需默认关闭态（BAZE_OTEL_ENABLED 未设）")
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("teapot"))
	})
	if _, ok := HTTPMiddleware(next).(http.HandlerFunc); !ok {
		t.Fatal("关闭时不应包装 next，应原样返回")
	}
	rr := httptest.NewRecorder()
	HTTPMiddleware(next).ServeHTTP(rr, httptest.NewRequest("GET", "http://x/", nil))
	if rr.Code != http.StatusTeapot {
		t.Fatalf("透传失败：status=%d", rr.Code)
	}
}

// TestOTelResponseWriterStatus 响应包装器：捕获首个状态码、Write 默认 200、Unwrap 穿透。
func TestOTelResponseWriterStatus(t *testing.T) {
	// WriteHeader 捕获
	inner := httptest.NewRecorder()
	w := &otelResponseWriter{ResponseWriter: inner, status: http.StatusOK}
	w.WriteHeader(http.StatusNotFound)
	if w.status != http.StatusNotFound {
		t.Fatalf("WriteHeader 未捕获 status=%d", w.status)
	}
	if inner.Code != http.StatusNotFound {
		t.Fatalf("底层未收到状态码=%d", inner.Code)
	}
	// 重复 WriteHeader 只记录首次
	w2 := &otelResponseWriter{ResponseWriter: httptest.NewRecorder(), status: http.StatusOK}
	w2.WriteHeader(http.StatusInternalServerError)
	w2.WriteHeader(http.StatusCreated)
	if w2.status != http.StatusInternalServerError {
		t.Fatalf("重复 WriteHeader 覆盖了首次 status=%d", w2.status)
	}
	// 直接 Write 默认 200
	w3 := &otelResponseWriter{ResponseWriter: httptest.NewRecorder(), status: http.StatusOK}
	if _, err := w3.Write([]byte("x")); err != nil {
		t.Fatalf("Write err=%v", err)
	}
	if w3.status != http.StatusOK {
		t.Fatalf("Write 默认状态应为 200，got=%d", w3.status)
	}
	// Unwrap 穿透到底层（Flusher/Hijacker 经 ResponseController 可达）
	if w.Unwrap() != inner {
		t.Fatal("Unwrap 应返回底层 ResponseWriter")
	}
}

// TestOTelResponseWriterImplementsOptionalInterfaces 响应包装器必须实现
// Flusher/Hijacker/ReaderFrom/Pusher——server 里有直接 `w.(http.Flusher)`/
// `w.(http.Hijacker)` 断言（不走 ResponseController），不透传会破坏 SSE/WebSocket。
func TestOTelResponseWriterImplementsOptionalInterfaces(t *testing.T) {
	inner := httptest.NewRecorder()
	w := &otelResponseWriter{ResponseWriter: inner, status: http.StatusOK}

	// 编译期断言：接口已实现（运行时 `w.(http.Flusher)` 等必然成功）
	var _ http.Flusher = w
	var _ http.Hijacker = w
	var _ io.ReaderFrom = w
	var _ http.Pusher = w

	// Flush 不应 panic（Recorder 支持 Flusher）
	w.Flush()
	// Hijack：Recorder 不支持真连接接管，应返回错误而非 panic
	if _, _, err := w.Hijack(); err == nil {
		t.Fatal("Recorder 不应支持真 Hijack，应返回错误")
	}
	// ReadFrom 兜底路径（Recorder 无 ReaderFrom → io.Copy），应拷贝成功且 status=200
	n, err := w.ReadFrom(strings.NewReader("hello"))
	if err != nil {
		t.Fatalf("ReadFrom err=%v", err)
	}
	if n != 5 {
		t.Fatalf("ReadFrom n=%d", n)
	}
	if w.status != http.StatusOK {
		t.Fatalf("ReadFrom 后 status=%d", w.status)
	}
	// Push：Recorder 无 Pusher → ErrNotSupported
	if err := w.Push("/x", nil); err != http.ErrNotSupported {
		t.Fatalf("Push 应返回 ErrNotSupported，got=%v", err)
	}
}

// TestHTTPMiddlewareSpanRecordsRequestToResponse 开启态：http.request span 从请求
// 进入到响应返回，记录 method/path/route/status_code。
func TestHTTPMiddlewareSpanRecordsRequestToResponse(t *testing.T) {
	old := enabled
	enabled = true
	defer func() { enabled = old }()

	exp := &capturingExporter{}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	oldTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(oldTP)
		_ = tp.Shutdown(context.Background())
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		_, _ = w.Write([]byte("ok"))
	})
	h := HTTPMiddleware(mux)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "http://x/api/health", nil))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("请求应返回 204，got=%d", rr.Code)
	}
	_ = tp.ForceFlush(context.Background())

	exp.mu.Lock()
	defer exp.mu.Unlock()
	if len(exp.spans) == 0 {
		t.Fatal("开启态应记录 span")
	}
	var found sdktrace.ReadOnlySpan
	for _, s := range exp.spans {
		if s.Name() == "http.request" {
			found = s
			break
		}
	}
	if found == nil {
		t.Fatalf("未找到 http.request span，实际: %v", spanNames(exp.spans))
	}
	attrs := map[string]string{}
	for _, a := range found.Attributes() {
		attrs[string(a.Key)] = a.Value.Emit()
	}
	if attrs["http.request.method"] != "GET" {
		t.Fatalf("method=%v", attrs["http.request.method"])
	}
	if attrs["url.path"] != "/api/health" {
		t.Fatalf("path=%v", attrs["url.path"])
	}
	if !strings.Contains(attrs["http.route"], "/api/health") {
		t.Fatalf("route=%v", attrs["http.route"])
	}
	if attrs["http.response.status_code"] != "204" {
		t.Fatalf("status=%v", attrs["http.response.status_code"])
	}
}

// capturingExporter 内存捕获 span（测试用）。
type capturingExporter struct {
	mu    sync.Mutex
	spans []sdktrace.ReadOnlySpan
}

func (e *capturingExporter) ExportSpans(_ context.Context, ss []sdktrace.ReadOnlySpan) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.spans = append(e.spans, ss...)
	return nil
}

func (e *capturingExporter) Shutdown(context.Context) error { return nil }

func spanNames(spans []sdktrace.ReadOnlySpan) string {
	names := make([]string, 0, len(spans))
	for _, s := range spans {
		names = append(names, s.Name())
	}
	return strings.Join(names, ",")
}
