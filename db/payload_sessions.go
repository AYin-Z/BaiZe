package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"time"
)

// PayloadSession 是一条受控载荷台账记录（描述性配置的留痕，非可执行载荷）。
type PayloadSession struct {
	ID         int64             `json:"id"`
	TaskID     *int64            `json:"task_id,omitempty"`
	WebShellID *int64            `json:"webshell_id,omitempty"`
	TemplateID string            `json:"template_id"`
	Kind       string            `json:"kind"`
	Config     map[string]string `json:"config"`
	TextDigest string            `json:"text_digest"`
	CreatedAt  time.Time         `json:"created_at"`
	Operator   string            `json:"operator,omitempty"`
}

const payloadSessionCols = `id,task_id,webshell_id,template_id,kind,config,text_digest,created_at,operator`

func scanPayloadSession(sc interface{ Scan(...any) error }, p *PayloadSession) error {
	var raw []byte
	if err := sc.Scan(&p.ID, &p.TaskID, &p.WebShellID, &p.TemplateID, &p.Kind, &raw, &p.TextDigest, &p.CreatedAt, &p.Operator); err != nil {
		return err
	}
	p.Config = map[string]string{}
	_ = json.Unmarshal(raw, &p.Config)
	return nil
}

// CreatePayloadSession 登记一次受控模板渲染/派发。config 走 JSONB 参数化存储。
func (d *DB) CreatePayloadSession(ctx context.Context, p PayloadSession) (*PayloadSession, error) {
	if p.TemplateID == "" {
		return nil, sql.ErrNoRows
	}
	cfg, err := json.Marshal(p.Config)
	if err != nil {
		return nil, err
	}
	row := d.QueryRowContext(ctx, `
		INSERT INTO payload_sessions (task_id,webshell_id,template_id,kind,config,text_digest,operator)
		VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7)
		RETURNING `+payloadSessionCols,
		p.TaskID, p.WebShellID, p.TemplateID, p.Kind, string(cfg), p.TextDigest, p.Operator)
	var out PayloadSession
	if err := scanPayloadSession(row, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListPayloadSessions 列台账。taskID/webshellID 空不过滤；按 created_at DESC。
func (d *DB) ListPayloadSessions(ctx context.Context, taskID, webShellID *int64, limit int) ([]*PayloadSession, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + payloadSessionCols + ` FROM payload_sessions WHERE 1=1`
	var args []any
	if taskID != nil {
		args = append(args, *taskID)
		q += ` AND task_id = $` + strconv.Itoa(len(args))
	}
	if webShellID != nil {
		args = append(args, *webShellID)
		q += ` AND webshell_id = $` + strconv.Itoa(len(args))
	}
	args = append(args, limit)
	q += ` ORDER BY created_at DESC LIMIT $` + strconv.Itoa(len(args))
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*PayloadSession
	for rows.Next() {
		var p PayloadSession
		if err := scanPayloadSession(rows, &p); err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}
