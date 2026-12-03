package db

import (
	"context"
	"database/sql"
	"strconv"
	"time"
)

// VulnIntel 是漏洞情报时间流的一行（情报运营，对标破军 Pojun「NVD/KEV/GHSA/PoC 时间流」）。
// 一条情报一个 CVE，source 区分来源；published/modified 构成时间序列。
type VulnIntel struct {
	ID          int64      `json:"id"`
	CVEID       string     `json:"cve_id"`
	Source      string     `json:"source"` // nvd / kev / ghsa / poc
	Title       string     `json:"title"`
	Severity    string     `json:"severity"`
	CVSS        float64    `json:"cvss"`
	Description string     `json:"description"`
	Published   *time.Time `json:"published,omitempty"`
	Modified    *time.Time `json:"modified,omitempty"`
	FirstSeen   time.Time  `json:"first_seen"`
	LastSeen    time.Time  `json:"last_seen"`
}

const vulnIntelCols = `id,cve_id,source,COALESCE(title,''),COALESCE(severity,''),COALESCE(cvss,0),COALESCE(description,''),published,modified,first_seen,last_seen`

func scanVulnIntel(sc interface{ Scan(...any) error }, v *VulnIntel) error {
	return sc.Scan(&v.ID, &v.CVEID, &v.Source, &v.Title, &v.Severity, &v.CVSS, &v.Description,
		&v.Published, &v.Modified, &v.FirstSeen, &v.LastSeen)
}

// UpsertVulnIntel 录入/更新一条漏洞情报（按 cve_id upsert）。last_seen 刷新。
// 这是 NVD/KEV/GHSA/PoC feed 拉取后的核心写入。
func (d *DB) UpsertVulnIntel(ctx context.Context, v VulnIntel) (*VulnIntel, error) {
	if v.CVEID == "" {
		return nil, sql.ErrNoRows
	}
	row := d.QueryRowContext(ctx, `
		INSERT INTO vuln_intel (cve_id, source, title, severity, cvss, description, published, modified)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (cve_id) DO UPDATE SET
			source      = CASE WHEN $2 <> '' THEN $2 ELSE vuln_intel.source END,
			title       = CASE WHEN $3 <> '' THEN $3 ELSE vuln_intel.title END,
			severity    = CASE WHEN $4 <> '' THEN $4 ELSE vuln_intel.severity END,
			cvss        = CASE WHEN $5 > 0 THEN $5 ELSE vuln_intel.cvss END,
			description = CASE WHEN $6 <> '' THEN $6 ELSE vuln_intel.description END,
			published   = COALESCE($7, vuln_intel.published),
			modified    = COALESCE($8, vuln_intel.modified),
			last_seen   = now(),
			updated_at  = now()
		RETURNING `+vulnIntelCols,
		v.CVEID, v.Source, v.Title, v.Severity, v.CVSS, v.Description, v.Published, v.Modified)
	var out VulnIntel
	if err := scanVulnIntel(row, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListVulnIntel 列情报。source/severity 空不过滤；按 published DESC（时间流）排序。
func (d *DB) ListVulnIntel(ctx context.Context, source, severity string, limit int) ([]*VulnIntel, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + vulnIntelCols + ` FROM vuln_intel WHERE 1=1`
	var args []any
	if source != "" {
		args = append(args, source)
		q += ` AND source = $` + strconv.Itoa(len(args))
	}
	if severity != "" {
		args = append(args, severity)
		q += ` AND severity = $` + strconv.Itoa(len(args))
	}
	args = append(args, limit)
	q += ` ORDER BY COALESCE(published, first_seen) DESC LIMIT $` + strconv.Itoa(len(args))
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*VulnIntel
	for rows.Next() {
		var v VulnIntel
		if err := scanVulnIntel(rows, &v); err != nil {
			return nil, err
		}
		out = append(out, &v)
	}
	return out, rows.Err()
}

// GetVulnIntelByCVE 按 CVE id 取一行。
func (d *DB) GetVulnIntelByCVE(ctx context.Context, cveID string) (*VulnIntel, error) {
	row := d.QueryRowContext(ctx, `SELECT `+vulnIntelCols+` FROM vuln_intel WHERE cve_id=$1`, cveID)
	var v VulnIntel
	if err := scanVulnIntel(row, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// LinkVulnIntelToTask 关联一条情报到任务（多对多，幂等）。
func (d *DB) LinkVulnIntelToTask(ctx context.Context, intelID, taskID int64) error {
	_, err := d.ExecContext(ctx, `
		INSERT INTO vuln_intel_task_links (intel_id, task_id)
		VALUES ($1,$2) ON CONFLICT (intel_id, task_id) DO NOTHING`, intelID, taskID)
	return err
}

// UnlinkVulnIntelFromTask 解除情报与任务的关联。
func (d *DB) UnlinkVulnIntelFromTask(ctx context.Context, intelID, taskID int64) error {
	_, err := d.ExecContext(ctx, `DELETE FROM vuln_intel_task_links WHERE intel_id=$1 AND task_id=$2`, intelID, taskID)
	return err
}

// TaskVulnIntel 列出关联到某任务的情报（任务情报，按时间流排序）。
func (d *DB) TaskVulnIntel(ctx context.Context, taskID int64) ([]*VulnIntel, error) {
	rows, err := d.QueryContext(ctx, `
		SELECT `+vulnIntelCols+` FROM vuln_intel
		JOIN vuln_intel_task_links l ON l.intel_id = vuln_intel.id
		WHERE l.task_id = $1
		ORDER BY COALESCE(published, first_seen) DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*VulnIntel
	for rows.Next() {
		var v VulnIntel
		if err := scanVulnIntel(rows, &v); err != nil {
			return nil, err
		}
		out = append(out, &v)
	}
	return out, rows.Err()
}
