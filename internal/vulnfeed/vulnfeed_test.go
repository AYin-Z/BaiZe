package vulnfeed

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// mockTransport 按 URL 关键字返回预设响应，记录请求次数。
type mockTransport struct {
	body  string
	code  int
	calls int
	urls  []string
}

func (m *mockTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	m.calls++
	m.urls = append(m.urls, r.URL.String())
	code := m.code
	if code == 0 {
		code = 200
	}
	return &http.Response{
		StatusCode: code,
		Body:       io.NopCloser(strings.NewReader(m.body)),
		Header:     http.Header{},
	}, nil
}

func newTestFetcher(body string, code int) (*Fetcher, *mockTransport) {
	mt := &mockTransport{body: body, code: code}
	return New(nil, Config{
		HTTPClient: &http.Client{Transport: mt},
		Sleep:      func(time.Duration) {}, // 跳过限速等待
	}), mt
}

func TestFetchNVD(t *testing.T) {
	body := `{"totalResults":2,"vulnerabilities":[
		{"cve":{"id":"CVE-2026-0001","published":"2026-12-01T10:00:00.000","lastModified":"2026-12-02T10:00:00.000",
		 "descriptions":[{"lang":"en","value":"sample vuln one"}],
		 "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}},
		{"cve":{"id":"CVE-2026-0002","published":"2026-12-01T11:00:00.000","lastModified":"2026-12-02T11:00:00.000",
		 "descriptions":[{"lang":"en","value":"sample vuln two"}],
		 "metrics":{"cvssMetricV2":[{"cvssData":{"baseScore":5.0},"baseSeverity":"MEDIUM"}]}}}
	]}`
	f, mt := newTestFetcher(body, 200)
	res, err := f.FetchNVD(context.Background(), "2026-12-01T00:00:00.000", "2026-12-03T00:00:00.000")
	if err != nil {
		t.Fatal(err)
	}
	if res.Fetched != 2 || res.Upserted != 2 || res.Errors != 0 {
		t.Fatalf("期望 2 条全部入库，got %+v", res)
	}
	if mt.calls != 1 || !strings.Contains(mt.urls[0], "resultsPerPage=2000") {
		t.Fatalf("应只请求 1 页且含分页参数，got calls=%d urls=%v", mt.calls, mt.urls)
	}
}

func TestFetchNVDHTTPError(t *testing.T) {
	f, _ := newTestFetcher(`{"error":"rate limited"}`, 429)
	res, err := f.FetchNVD(context.Background(), "2026-12-01T00:00:00.000", "2026-12-03T00:00:00.000")
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("HTTP 429 应报错，got err=%v res=%+v", err, res)
	}
	if res.Fetched != 0 {
		t.Errorf("失败不应计入 fetched，got %+v", res)
	}
}

func TestFetchKEV(t *testing.T) {
	body := `{"title":"Known Exploited Vulnerabilities","vulnerabilities":[
		{"cveID":"CVE-2026-87887","vendorProject":"Acronis","product":"Acronis Backup",
		 "vulnerabilityName":"Acronis Backup Incorrect Authorization Vulnerability",
		 "dateAdded":"2026-12-03","shortDescription":"auth bypass"},
		{"cveID":"not-a-cve","vulnerabilityName":"bad id","dateAdded":"2026-12-03"}
	]}`
	f, mt := newTestFetcher(body, 200)
	res, err := f.FetchKEV(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Fetched != 2 || res.Upserted != 1 || res.Skipped != 1 {
		t.Fatalf("KEV 应 2 条解析、1 条入库、1 条非法 CVE 跳过，got %+v", res)
	}
	if mt.calls != 1 || !strings.Contains(mt.urls[0], "known_exploited_vulnerabilities.json") {
		t.Fatalf("KEV 端点错误，got %v", mt.urls)
	}
}

func TestFetchGHSA(t *testing.T) {
	body := `[
		{"ghsa_id":"GHSA-m6qr-m48x-3xhh","cve_id":"CVE-2026-137198","summary":"cross-spawn argument injection",
		 "description":"detail","severity":"high","published_at":"2026-12-04T00:14:09Z",
		 "updated_at":"2026-12-04T01:00:00Z","cvss":{"score":7.5}},
		{"ghsa_id":"GHSA-xxxx","cve_id":"","summary":"no cve","severity":"low","published_at":"2026-12-04T00:00:00Z"}
	]`
	// MaxItems=2：mock 每次返回同样两条，避免翻页重复计入（真实 API 每页不同）。
	f, mt := newTestFetcher(body, 200)
	f.cfg.MaxItems = 2
	res, err := f.FetchGHSA(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Fetched != 2 || res.Upserted != 1 || res.Skipped != 1 {
		t.Fatalf("GHSA 应 2 条解析（其中 1 条无 CVE 跳过），got %+v", res)
	}
	if !strings.Contains(mt.urls[0], "sort=published") {
		t.Fatalf("GHSA 应按发布时间倒序，got %s", mt.urls[0])
	}
}

func TestFetchGHSAMaxItems(t *testing.T) {
	body := `[{"cve_id":"CVE-2026-0001","summary":"a"},{"cve_id":"CVE-2026-0002","summary":"b"}]`
	mt := &mockTransport{body: body}
	f := New(nil, Config{HTTPClient: &http.Client{Transport: mt}, MaxItems: 1})
	res, err := f.FetchGHSA(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Fetched != 1 || res.Upserted != 1 || mt.calls != 1 {
		t.Fatalf("MaxItems=1 应只拉 1 条 1 页，got res=%+v calls=%d", res, mt.calls)
	}
}

func TestParseTimeAndWindow(t *testing.T) {
	for _, s := range []string{"2026-12-03T10:00:00.000", "2026-12-03T10:00:00Z", "2026-12-03", ""} {
		got := parseTime(s)
		if s == "" && got != nil {
			t.Errorf("空串应返回 nil，got %v", got)
		}
		if s != "" && got == nil {
			t.Errorf("%q 应解析成功", s)
		}
	}
	start, end := RecentWindow(7)
	if start >= end || !strings.Contains(start, "T") {
		t.Fatalf("NVD 窗口格式错误: %s ~ %s", start, end)
	}
	if got := FormatDaysParam("abc"); got != 7 {
		t.Errorf("非法 days 应回退 7，got %d", got)
	}
	if got := FormatDaysParam("365"); got != 7 {
		t.Errorf("超限 days 应回退 7，got %d", got)
	}
	if got := FormatDaysParam("30"); got != 30 {
		t.Errorf("合法 days 应保留，got %d", got)
	}
}

func TestOversizedResponseRejected(t *testing.T) {
	mt := &mockTransport{body: strings.Repeat("x", maxResponseBytes+100)}
	f := New(nil, Config{HTTPClient: &http.Client{Transport: mt}})
	_, err := f.FetchKEV(context.Background())
	if err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("超限响应应被拒，got %v", err)
	}
}
