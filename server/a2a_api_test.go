package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/baize/agent/a2a"
)

// a2aReqBody builds a task/send JSON-RPC request with the given card name and
// message text. Uses raw JSON so the test is independent of a2a's unexported
// request/sendParams types.
func a2aReqBody(name, text string) string {
	body := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "task/send",
		"params": map[string]any{
			"card": map[string]any{"name": name},
			"message": map[string]any{
				"role":  "agent",
				"parts": []map[string]any{{"kind": "text", "text": text}},
			},
		},
	}
	b, _ := json.Marshal(body)
	return string(b)
}

// a2aResp mirrors a2a's JSON-RPC response envelope (exported Task + error).
type a2aResp struct {
	JSONRPC string     `json:"jsonrpc"`
	ID      any        `json:"id"`
	Result  *a2a.Task  `json:"result"`
	Error   *a2aRPCErr `json:"error"`
}

type a2aRPCErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func a2aDo(h http.Handler, method, body, auth string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/a2a", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeA2A(t *testing.T, rec *httptest.ResponseRecorder) a2aResp {
	t.Helper()
	var out a2aResp
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode a2a response: %v (body=%s)", err, rec.Body.String())
	}
	return out
}

// TestA2AExemptFromJWT proves the endpoint is reachable WITHOUT a browser JWT:
// requireAuth whitelists /a2a, and the endpoint enforces its own Bearer token.
func TestA2AExemptFromJWT(t *testing.T) {
	t.Setenv("ARTEX_A2A_TOKEN", "") // dev: no endpoint token
	s := &Server{}
	s.a2aExecOverride = func(ctx context.Context, c a2a.AgentCard, m a2a.Message) (*a2a.Task, error) {
		return &a2a.Task{ID: "t-exempt", State: a2a.TaskStateCompleted}, nil
	}
	h := s.requireAuth(s.a2aHandler()) // production chain: requireAuth wraps the mux

	rec := a2aDo(h, http.MethodPost, a2aReqBody("peer", "hi"), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (no JWT should still pass /a2a)", rec.Code)
	}
	if got := decodeA2A(t, rec); got.Result == nil || got.Result.ID != "t-exempt" {
		t.Fatalf("unexpected result: %+v", got.Result)
	}
}

// TestA2ABearerAuth proves the endpoint's own token gate: no/wrong token → 401,
// correct token → 200. The 401 here comes from a2a.Handler, not requireAuth.
func TestA2ABearerAuth(t *testing.T) {
	t.Setenv("ARTEX_A2A_TOKEN", "s3cret")
	s := &Server{}
	s.a2aExecOverride = func(ctx context.Context, c a2a.AgentCard, m a2a.Message) (*a2a.Task, error) {
		return &a2a.Task{ID: "t-auth", State: a2a.TaskStateCompleted}, nil
	}
	h := s.requireAuth(s.a2aHandler())

	if rec := a2aDo(h, http.MethodPost, a2aReqBody("peer", "hi"), ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: status = %d, want 401", rec.Code)
	}
	if rec := a2aDo(h, http.MethodPost, a2aReqBody("peer", "hi"), "Bearer wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: status = %d, want 401", rec.Code)
	}
	if rec := a2aDo(h, http.MethodPost, a2aReqBody("peer", "hi"), "Bearer s3cret"); rec.Code != http.StatusOK {
		t.Fatalf("correct token: status = %d, want 200", rec.Code)
	}
}

// TestA2ASendTaskSuccess runs task/send end-to-end with a stub executor and
// verifies the executor received the card + message text and the Task round-trips.
func TestA2ASendTaskSuccess(t *testing.T) {
	t.Setenv("ARTEX_A2A_TOKEN", "")
	var gotCard a2a.AgentCard
	var gotMsg a2a.Message
	s := &Server{}
	s.a2aExecOverride = func(ctx context.Context, c a2a.AgentCard, m a2a.Message) (*a2a.Task, error) {
		gotCard, gotMsg = c, m
		return &a2a.Task{
			ID:        "t-ok",
			State:     a2a.TaskStateCompleted,
			Artifacts: []a2a.Artifact{{Name: "reply", Text: "confirmed", MimeType: "text/plain"}},
		}, nil
	}
	h := s.requireAuth(s.a2aHandler())

	rec := a2aDo(h, http.MethodPost, a2aReqBody("peer-bot", "check write perms"), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if gotCard.Name != "peer-bot" {
		t.Fatalf("executor card name = %q, want peer-bot", gotCard.Name)
	}
	if gotMsg.Text() != "check write perms" {
		t.Fatalf("executor message text = %q", gotMsg.Text())
	}
	out := decodeA2A(t, rec)
	if out.Result == nil || out.Result.ID != "t-ok" || out.Result.State != a2a.TaskStateCompleted {
		t.Fatalf("unexpected task result: %+v", out.Result)
	}
	if len(out.Result.Artifacts) != 1 || out.Result.Artifacts[0].Text != "confirmed" {
		t.Fatalf("artifacts = %+v, want one reply artifact", out.Result.Artifacts)
	}
	if out.Error != nil {
		t.Fatalf("unexpected rpc error: %+v", out.Error)
	}
}

// TestA2ASendTaskExecutorError surfaces an executor failure as JSON-RPC -32000.
func TestA2ASendTaskExecutorError(t *testing.T) {
	t.Setenv("ARTEX_A2A_TOKEN", "")
	s := &Server{}
	s.a2aExecOverride = func(ctx context.Context, c a2a.AgentCard, m a2a.Message) (*a2a.Task, error) {
		return nil, errors.New("bot crashed")
	}
	h := s.requireAuth(s.a2aHandler())

	rec := a2aDo(h, http.MethodPost, a2aReqBody("peer", "hi"), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (JSON-RPC error in body)", rec.Code)
	}
	out := decodeA2A(t, rec)
	if out.Error == nil || out.Error.Code != -32000 || !strings.Contains(out.Error.Message, "bot crashed") {
		t.Fatalf("error = %+v, want -32000 bot crashed", out.Error)
	}
	if out.Result != nil {
		t.Fatalf("result = %+v, want nil on error", out.Result)
	}
}

// TestA2ARealExecutorLLMNotReady verifies the REAL executor path is wired: with
// no chatAgent (no LLM configured) it returns -32000 "未就绪", proving the
// endpoint falls through to a2aExecutor when no test override is set.
func TestA2ARealExecutorLLMNotReady(t *testing.T) {
	t.Setenv("ARTEX_A2A_TOKEN", "")
	s := &Server{} // zero value: chatAgentRef() == nil → a2aExecutor errors
	h := s.requireAuth(s.a2aHandler())

	rec := a2aDo(h, http.MethodPost, a2aReqBody("peer", "hi"), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	out := decodeA2A(t, rec)
	if out.Error == nil || out.Error.Code != -32000 || !strings.Contains(out.Error.Message, "未就绪") {
		t.Fatalf("error = %+v, want -32000 LLM 未就绪", out.Error)
	}
}

// TestA2AMethodNotAllowed rejects non-POST with JSON-RPC -32600.
func TestA2AMethodNotAllowed(t *testing.T) {
	t.Setenv("ARTEX_A2A_TOKEN", "")
	s := &Server{}
	h := s.requireAuth(s.a2aHandler())

	rec := a2aDo(h, http.MethodGet, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (JSON-RPC error in body)", rec.Code)
	}
	if out := decodeA2A(t, rec); out.Error == nil || out.Error.Code != -32600 {
		t.Fatalf("error = %+v, want -32600 method not allowed", out.Error)
	}
}

// TestA2AParseError rejects malformed JSON with -32700.
func TestA2AParseError(t *testing.T) {
	t.Setenv("ARTEX_A2A_TOKEN", "")
	s := &Server{}
	h := s.requireAuth(s.a2aHandler())

	rec := a2aDo(h, http.MethodPost, "{not-json", "")
	if out := decodeA2A(t, rec); out.Error == nil || out.Error.Code != -32700 {
		t.Fatalf("error = %+v, want -32700 parse error", out.Error)
	}
}

// TestA2AUnknownMethod rejects unknown JSON-RPC methods with -32601.
func TestA2AUnknownMethod(t *testing.T) {
	t.Setenv("ARTEX_A2A_TOKEN", "")
	s := &Server{}
	h := s.requireAuth(s.a2aHandler())

	body := `{"jsonrpc":"2.0","id":2,"method":"task/get","params":{}}`
	rec := a2aDo(h, http.MethodPost, body, "")
	if out := decodeA2A(t, rec); out.Error == nil || out.Error.Code != -32601 {
		t.Fatalf("error = %+v, want -32601 method not found", out.Error)
	}
}
