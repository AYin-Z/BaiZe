// Package vulnfeed 从公开漏洞情报源拉取数据，解析为统一的 db.VulnIntel 行。
//
// 设计要点：
//   - 不加载/不执行任何外部载荷——只做 HTTP GET + JSON 解析，纯数据；
//   - HTTPClient 可注入（离线单测用 mock Transport），无全局状态；
//   - 每源独立入库（UpsertVulnIntel 按 cve_id 幂等），单条失败不影响整批；
//   - 超时/上限/分页有界：默认 20s 超时、NVD 单页 2000、GHSA 单页 100、
//     总条数上限防止失控拉取；NVD 两请求间隔 >= 6s（官方 5 req/30s 限速）。
//
// 三个源（均无需 API key）：
//   - NVD 2.0：https://services.nvd.nist.gov/rest/json/cves/2.0
//   - CISA KEV：https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
//   - GitHub Advisory：https://api.github.com/advisories（匿名 60 req/hr）
package vulnfeed

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/baize/db"
)

const (
	defaultTimeout   = 20 * time.Second
	maxResponseBytes = 16 << 20 // 16 MiB：KEV 全包约 5 MiB，留足余量
	nvdPageSize      = 2000
	ghsaPageSize     = 100
	nvdMinInterval   = 6 * time.Second // NVD 官方限流 5 req / 30s
)

// Source 是情报源标识（落 db.vuln_intel.source）。
type Source string

const (
	SourceNVD  Source = "nvd"
	SourceKEV  Source = "kev"
	SourceGHSA Source = "ghsa"
)

// Config 是拉取器配置。
type Config struct {
	// HTTPClient 为空则用默认客户端（带 20s 超时）。
	HTTPClient *http.Client
	// MaxItems 是本源本次拉取的最大条数（<=0 用各源默认：NVD 2000 / KEV 全量 / GHSA 100）。
	MaxItems int
	// Now 为空用 time.Now（便于离线确定性测试）。
	Now func() time.Time
	// Sleep 为空用 time.Sleep（NVD 分页限速；测试可注入 no-op）。
	Sleep func(time.Duration)
}

// Fetcher 拉取并入库一个源。
type Fetcher struct {
	cfg    Config
	client *http.Client
	store  *db.DB
}

// New 构造拉取器。store 为 nil 时只拉取不入库（用于预览/单测）。
func New(store *db.DB, cfg Config) *Fetcher {
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	return &Fetcher{cfg: cfg, client: client, store: store}
}

// Result 是一次拉取的统计。
type Result struct {
	Source   Source `json:"source"`
	Fetched  int    `json:"fetched"`  // 解析出的条目数
	Upserted int    `json:"upserted"` // 成功入库数
	Skipped  int    `json:"skipped"`  // 无 CVE id / 解析失败跳过
	Errors   int    `json:"errors"`   // 入库失败数
	FirstErr string `json:"first_error,omitempty"`
}

func (f *Fetcher) now() time.Time {
	if f.cfg.Now != nil {
		return f.cfg.Now()
	}
	return time.Now()
}

func (f *Fetcher) sleep(d time.Duration) {
	if f.cfg.Sleep != nil {
		f.cfg.Sleep(d)
		return
	}
	time.Sleep(d)
}

// getJSON 发 GET 请求并解析 JSON，响应体有界。
func (f *Fetcher) getJSON(ctx context.Context, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "BaiZe-vulnfeed/1.0")
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(b) > maxResponseBytes {
		return fmt.Errorf("响应体超过 %d 字节上限", maxResponseBytes)
	}
	return json.Unmarshal(b, out)
}

// save 把一条情报入库（store=nil 时计数但不落库）。
func (f *Fetcher) save(ctx context.Context, res *Result, v db.VulnIntel) {
	if !strings.HasPrefix(strings.ToUpper(v.CVEID), "CVE-") {
		res.Skipped++
		return
	}
	if f.store == nil {
		res.Upserted++
		return
	}
	if _, err := f.store.UpsertVulnIntel(ctx, v); err != nil {
		res.Errors++
		if res.FirstErr == "" {
			res.FirstErr = err.Error()
		}
		return
	}
	res.Upserted++
}

// parseTime 解析常见时间格式（NVD "2026-12-03T00:00:00.000" / KEV "2026-12-03" / RFC3339）。
func parseTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.000", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

// ---- NVD 2.0 ----

type nvdResp struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				CVSSMetricV31 []struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						BaseSeverity string  `json:"baseSeverity"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
				CVSSMetricV30 []struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						BaseSeverity string  `json:"baseSeverity"`
					} `json:"cvssData"`
				} `json:"cvssMetricV30"`
				CVSSMetricV2 []struct {
					CVSSData struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"cvssData"`
					BaseSeverity string `json:"baseSeverity"`
				} `json:"cvssMetricV2"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// FetchNVD 按 published 日期区间拉取 NVD CVE（默认最近 7 天，最多 MaxItems 条）。
// 日期窗口参数由调用方传入（start/end 格式 "2006-01-02T15:04:05.000"）。
func (f *Fetcher) FetchNVD(ctx context.Context, start, end string) (*Result, error) {
	res := &Result{Source: SourceNVD}
	limit := f.cfg.MaxItems
	if limit <= 0 {
		limit = nvdPageSize
	}
	startIndex := 0
	pages := 0
	for res.Fetched < limit && pages < 20 { // 最多 20 页硬上限
		url := fmt.Sprintf("https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=%s&pubEndDate=%s&resultsPerPage=%d&startIndex=%d",
			start, end, nvdPageSize, startIndex)
		if pages > 0 {
			f.sleep(nvdMinInterval)
		}
		var resp nvdResp
		if err := f.getJSON(ctx, url, &resp); err != nil {
			return res, err
		}
		if len(resp.Vulnerabilities) == 0 {
			break
		}
		for _, v := range resp.Vulnerabilities {
			if res.Fetched >= limit {
				break
			}
			res.Fetched++
			item := db.VulnIntel{
				CVEID: v.CVE.ID, Source: string(SourceNVD),
				Published: parseTime(v.CVE.Published), Modified: parseTime(v.CVE.LastModified),
			}
			for _, d := range v.CVE.Descriptions {
				if d.Lang == "en" {
					item.Description = d.Value
					break
				}
			}
			if len(v.CVE.Descriptions) > 0 && item.Description == "" {
				item.Description = v.CVE.Descriptions[0].Value
			}
			switch {
			case len(v.CVE.Metrics.CVSSMetricV31) > 0:
				item.CVSS = v.CVE.Metrics.CVSSMetricV31[0].CVSSData.BaseScore
				item.Severity = v.CVE.Metrics.CVSSMetricV31[0].CVSSData.BaseSeverity
			case len(v.CVE.Metrics.CVSSMetricV30) > 0:
				item.CVSS = v.CVE.Metrics.CVSSMetricV30[0].CVSSData.BaseScore
				item.Severity = v.CVE.Metrics.CVSSMetricV30[0].CVSSData.BaseSeverity
			case len(v.CVE.Metrics.CVSSMetricV2) > 0:
				item.CVSS = v.CVE.Metrics.CVSSMetricV2[0].CVSSData.BaseScore
				item.Severity = v.CVE.Metrics.CVSSMetricV2[0].BaseSeverity
			}
			f.save(ctx, res, item)
		}
		startIndex += len(resp.Vulnerabilities)
		pages++
		if len(resp.Vulnerabilities) < nvdPageSize || startIndex >= resp.TotalResults {
			break
		}
	}
	return res, nil
}

// ---- CISA KEV ----

type kevResp struct {
	Vulnerabilities []struct {
		CVEID             string `json:"cveID"`
		VendorProject     string `json:"vendorProject"`
		Product           string `json:"product"`
		VulnerabilityName string `json:"vulnerabilityName"`
		DateAdded         string `json:"dateAdded"`
		ShortDescription  string `json:"shortDescription"`
	} `json:"vulnerabilities"`
}

// FetchKEV 拉取 CISA 已知被利用漏洞全量表。
func (f *Fetcher) FetchKEV(ctx context.Context) (*Result, error) {
	res := &Result{Source: SourceKEV}
	const url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	var resp kevResp
	if err := f.getJSON(ctx, url, &resp); err != nil {
		return res, err
	}
	for _, v := range resp.Vulnerabilities {
		if f.cfg.MaxItems > 0 && res.Fetched >= f.cfg.MaxItems {
			break
		}
		res.Fetched++
		title := v.VulnerabilityName
		if title == "" {
			title = strings.TrimSpace(v.VendorProject + " " + v.Product)
		}
		f.save(ctx, res, db.VulnIntel{
			CVEID: v.CVEID, Source: string(SourceKEV), Title: title,
			Description: v.ShortDescription, Published: parseTime(v.DateAdded),
		})
	}
	return res, nil
}

// ---- GitHub Advisory ----

type ghsaResp []struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	PublishedAt string `json:"published_at"`
	UpdatedAt   string `json:"updated_at"`
	CVSS        struct {
		Score float64 `json:"score"`
	} `json:"cvss"`
}

// FetchGHSA 按发布时间倒序拉取 GitHub Advisory（匿名限流 60/hr，默认 100 条）。
func (f *Fetcher) FetchGHSA(ctx context.Context) (*Result, error) {
	res := &Result{Source: SourceGHSA}
	limit := f.cfg.MaxItems
	if limit <= 0 {
		limit = ghsaPageSize
	}
	page := 1
	for res.Fetched < limit && page <= 10 { // 最多 10 页，防匿名限流打爆
		url := fmt.Sprintf("https://api.github.com/advisories?per_page=%d&page=%d&sort=published&direction=desc", ghsaPageSize, page)
		var resp ghsaResp
		if err := f.getJSON(ctx, url, &resp); err != nil {
			return res, err
		}
		if len(resp) == 0 {
			break
		}
		for _, v := range resp {
			if res.Fetched >= limit {
				break
			}
			res.Fetched++
			// 部分 advisory 无 CVE id（只有 GHSA id）——跳过，保持 cve_id 主键语义。
			if v.CVEID == "" {
				res.Skipped++
				continue
			}
			desc := v.Description
			if desc == "" {
				desc = v.Summary
			}
			f.save(ctx, res, db.VulnIntel{
				CVEID: v.CVEID, Source: string(SourceGHSA), Title: v.Summary,
				Severity: v.Severity, CVSS: v.CVSS.Score, Description: desc,
				Published: parseTime(v.PublishedAt), Modified: parseTime(v.UpdatedAt),
			})
		}
		page++
	}
	return res, nil
}

// RecentWindow 返回最近 days 天的 NVD 查询窗口（UTC），格式符合 NVD 2.0 API。
func RecentWindow(days int) (start, end string) {
	if days <= 0 {
		days = 7
	}
	now := time.Now().UTC()
	return now.AddDate(0, 0, -days).Format("2006-01-02T15:04:05.000"), now.Format("2006-01-02T15:04:05.000")
}

// FormatDaysParam 给 server 层把 days 查询参数安全转整数（非法回退 7，限 1..90）。
func FormatDaysParam(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 90 {
		return 7
	}
	return n
}
