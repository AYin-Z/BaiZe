package db

import (
	"context"
	"database/sql"
	"strconv"
	"time"
)

// WebShellAsset 是 WebShell 台账的一行（后渗透起步，对标破军 Pojun 的「WebShell 台账」）。
// 资产级登记：探测/植入/回收的 WebShell 地址。与 findings（漏洞级结论）独立。
type WebShellAsset struct {
	ID          int64     `json:"id"`
	TaskID      *int64    `json:"task_id,omitempty"`
	URL         string    `json:"url"`
	ShellType   string    `json:"shell_type"`
	Path        string    `json:"path"`
	Status      string    `json:"status"` // active / dormant / killed
	Hits        int       `json:"hits"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	LastPayload string    `json:"last_payload,omitempty"`
	Notes       string    `json:"notes,omitempty"`
}

const webshellCols = `id,task_id,url,COALESCE(shell_type,''),COALESCE(path,''),status,hits,first_seen,last_seen,COALESCE(last_payload,''),COALESCE(notes,'')`

func scanWebShell(sc interface{ Scan(...any) error }, w *WebShellAsset) error {
	return sc.Scan(&w.ID, &w.TaskID, &w.URL, &w.ShellType, &w.Path, &w.Status,
		&w.Hits, &w.FirstSeen, &w.LastSeen, &w.LastPayload, &w.Notes)
}

// UpsertWebShellHeartbeat 注册一次回连：URL 已存在则刷新 last_seen/hits/last_payload，
// 否则新登记（status 默认 active）。返回登记后的资产行。这是回连接收器的核心写入。
func (d *DB) UpsertWebShellHeartbeat(ctx context.Context, url string, taskID *int64, shellType, path, payload string) (*WebShellAsset, error) {
	if url == "" {
		return nil, sql.ErrNoRows
	}
	row := d.QueryRowContext(ctx, `
		INSERT INTO webshell_assets (task_id, url, shell_type, path, last_payload, hits)
		VALUES ($1, $2, $3, $4, $5, 1)
		ON CONFLICT (url) DO UPDATE SET
			hits         = webshell_assets.hits + 1,
			last_seen    = now(),
			last_payload = CASE WHEN $5 <> '' THEN $5 ELSE webshell_assets.last_payload END,
			shell_type   = CASE WHEN $3 <> '' THEN $3 ELSE webshell_assets.shell_type END,
			path         = CASE WHEN $4 <> '' THEN $4 ELSE webshell_assets.path END,
			task_id      = COALESCE($1, webshell_assets.task_id),
			status       = CASE WHEN webshell_assets.status = 'killed' THEN webshell_assets.status ELSE 'active' END,
			updated_at   = now()
		RETURNING `+webshellCols,
		taskID, url, shellType, path, payload)
	var w WebShellAsset
	if err := scanWebShell(row, &w); err != nil {
		return nil, err
	}
	return &w, nil
}

// RegisterWebShell 显式登记一个 WebShell（探测/植入，非回连）。URL 已存在则更新元数据并 +1 hits。
func (d *DB) RegisterWebShell(ctx context.Context, url string, taskID *int64, shellType, path, notes string) (*WebShellAsset, error) {
	if url == "" {
		return nil, sql.ErrNoRows
	}
	row := d.QueryRowContext(ctx, `
		INSERT INTO webshell_assets (task_id, url, shell_type, path, notes, hits)
		VALUES ($1, $2, $3, $4, $5, 1)
		ON CONFLICT (url) DO UPDATE SET
			hits       = webshell_assets.hits + 1,
			shell_type = CASE WHEN $3 <> '' THEN $3 ELSE webshell_assets.shell_type END,
			path       = CASE WHEN $4 <> '' THEN $4 ELSE webshell_assets.path END,
			notes      = CASE WHEN $5 <> '' THEN $5 ELSE webshell_assets.notes END,
			task_id    = COALESCE($1, webshell_assets.task_id),
			updated_at = now()
		RETURNING `+webshellCols,
		taskID, url, shellType, path, notes)
	var w WebShellAsset
	if err := scanWebShell(row, &w); err != nil {
		return nil, err
	}
	return &w, nil
}

// ListWebShells 列出台账。taskID/status 为空时不过滤；按 last_seen DESC 排序（最近回连优先）。
func (d *DB) ListWebShells(ctx context.Context, taskID *int64, status string) ([]*WebShellAsset, error) {
	q := `SELECT ` + webshellCols + ` FROM webshell_assets WHERE 1=1`
	var args []any
	if taskID != nil {
		args = append(args, *taskID)
		q += ` AND task_id = $` + strconv.Itoa(len(args))
	}
	if status != "" {
		args = append(args, status)
		q += ` AND status = $` + strconv.Itoa(len(args))
	}
	q += ` ORDER BY last_seen DESC`
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*WebShellAsset
	for rows.Next() {
		var w WebShellAsset
		if err := scanWebShell(rows, &w); err != nil {
			return nil, err
		}
		out = append(out, &w)
	}
	return out, rows.Err()
}

// GetWebShell 按 id 取一行。
func (d *DB) GetWebShell(ctx context.Context, id int64) (*WebShellAsset, error) {
	row := d.QueryRowContext(ctx, `SELECT `+webshellCols+` FROM webshell_assets WHERE id=$1`, id)
	var w WebShellAsset
	if err := scanWebShell(row, &w); err != nil {
		return nil, err
	}
	return &w, nil
}

// UpdateWebShell 更新状态/备注（status: active/dormant/killed）。
func (d *DB) UpdateWebShell(ctx context.Context, id int64, status, notes string) error {
	_, err := d.ExecContext(ctx, `
		UPDATE webshell_assets SET
			status     = CASE WHEN $2 <> '' THEN $2 ELSE status END,
			notes      = CASE WHEN $3 <> '' THEN $3 ELSE notes END,
			updated_at = now()
		WHERE id = $1`, id, status, notes)
	return err
}

// DeleteWebShell 从台账移除一行。
func (d *DB) DeleteWebShell(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `DELETE FROM webshell_assets WHERE id = $1`, id)
	return err
}
