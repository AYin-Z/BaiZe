// Package payloadlab 是受控载荷模板库——授权测试中的"载荷登记与模板渲染"。
//
// 定位边界（重要）：
//   - 本包【不生成可执行代码、不提供外联 C2 通道、不做免杀/编码绕过】；
//   - 只做：受控模板注册表 + 参数白名单校验 + 确定性文本模板渲染 + 审计留痕；
//   - 产物是"描述性载荷配置"（如心跳间隔、摘要格式、要记录的字段），用于
//     授权测试的载荷登记、回连台账关联与复核，不是可直接投放的攻击载荷。
//
// 所有模板内置固定，不接受调用方注入模板正文（防把本包变成通用载荷生成器）。
package payloadlab

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// TemplateKind 是模板类别（受控枚举，拒绝任意字符串）。
type TemplateKind string

const (
	KindHeartbeat TemplateKind = "heartbeat" // 回连心跳配置（间隔/摘要字段）
	KindProbe     TemplateKind = "probe"     // 只读探测配置（记录哪些只读字段）
	KindMarker    TemplateKind = "marker"    // 授权标记配置（任务/资产标识注入）
)

// Template 是一个内置受控模板的描述（注册表条目）。
type Template struct {
	ID          string       `json:"id"`
	Kind        TemplateKind `json:"kind"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	// Fields 是渲染所需参数及其约束（白名单）。
	Fields []FieldSpec `json:"fields"`
}

// FieldSpec 定义一个渲染参数的约束。
type FieldSpec struct {
	Name     string   `json:"name"`
	Required bool     `json:"required"`
	MaxLen   int      `json:"max_len"`
	Pattern  string   `json:"pattern,omitempty"` // 可选正则（锚定全串）
	Allowed  []string `json:"allowed,omitempty"` // 可选枚举白名单
}

// Rendered 是一次渲染的产物（描述性配置 + 文本模板，无可执行代码）。
type Rendered struct {
	TemplateID string            `json:"template_id"`
	Kind       TemplateKind      `json:"kind"`
	Config     map[string]string `json:"config"`
	Text       string            `json:"text"`
	RenderedAt time.Time         `json:"rendered_at"`
}

// builtins 是全部内置模板（不可从外部注入新模板）。
var builtins = []Template{
	{
		ID: "hb-basic", Kind: KindHeartbeat, Name: "基础回连心跳登记",
		Description: "登记一次回连心跳的间隔、标识与摘要字段；仅生成描述性配置，不含任何外联指令。",
		Fields: []FieldSpec{
			{Name: "task_id", Required: true, MaxLen: 32, Pattern: `^[A-Za-z0-9_-]+$`},
			{Name: "interval", Required: false, MaxLen: 8, Pattern: `^[0-9]+$`, Allowed: []string{"30", "60", "300"}},
			{Name: "summary_fields", Required: false, MaxLen: 120, Pattern: `^[A-Za-z0-9_, ]+$`},
		},
	},
	{
		ID: "probe-readonly", Kind: KindProbe, Name: "只读探测字段登记",
		Description: "登记授权测试中允许只读采集的字段清单（如 HTTP 状态码、响应头键名）；不含请求构造逻辑。",
		Fields: []FieldSpec{
			{Name: "task_id", Required: true, MaxLen: 32, Pattern: `^[A-Za-z0-9_-]+$`},
			{Name: "fields", Required: true, MaxLen: 200, Pattern: `^[A-Za-z0-9_, ]+$`},
			{Name: "target_url", Required: false, MaxLen: 512},
		},
	},
	{
		ID: "marker-task", Kind: KindMarker, Name: "任务授权标记",
		Description: "为载荷台账生成任务标识与授权范围摘要（仅标记文本，不注入到任何系统）。",
		Fields: []FieldSpec{
			{Name: "task_id", Required: true, MaxLen: 32, Pattern: `^[A-Za-z0-9_-]+$`},
			{Name: "scope", Required: true, MaxLen: 200},
			{Name: "operator", Required: false, MaxLen: 64, Pattern: `^[A-Za-z0-9_-]+$`},
		},
	},
}

// List 返回全部内置模板（按 ID 排序，稳定输出）。
func List() []Template {
	out := append([]Template(nil), builtins...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get 按 ID 取模板。
func Get(id string) (Template, bool) {
	for _, t := range builtins {
		if t.ID == id {
			return t, true
		}
	}
	return Template{}, false
}

// Validate 按 FieldSpec 白名单校验 params；返回规范化后的参数副本。
// 未知字段一律拒绝（防夹带额外指令）。
func Validate(t Template, params map[string]string) (map[string]string, error) {
	specs := map[string]FieldSpec{}
	for _, f := range t.Fields {
		specs[f.Name] = f
	}
	out := map[string]string{}
	for k, v := range params {
		spec, ok := specs[k]
		if !ok {
			return nil, fmt.Errorf("未知参数 %q（模板 %s 不接受该字段）", k, t.ID)
		}
		if len(v) > spec.MaxLen {
			return nil, fmt.Errorf("参数 %q 超过 %d 字符上限", k, spec.MaxLen)
		}
		if spec.Pattern != "" {
			re, err := regexp.Compile(spec.Pattern)
			if err != nil {
				return nil, fmt.Errorf("模板 %s 参数 %q 规则非法: %w", t.ID, k, err)
			}
			if !re.MatchString(v) {
				return nil, fmt.Errorf("参数 %q 值不符合规则 %s", k, spec.Pattern)
			}
		}
		if len(spec.Allowed) > 0 {
			hit := false
			for _, a := range spec.Allowed {
				if v == a {
					hit = true
					break
				}
			}
			if !hit {
				return nil, fmt.Errorf("参数 %q 只能取 %s", k, strings.Join(spec.Allowed, "/"))
			}
		}
		out[k] = v
	}
	for _, f := range t.Fields {
		if f.Required && out[f.Name] == "" {
			return nil, fmt.Errorf("缺少必填参数 %q", f.Name)
		}
	}
	// target_url 若提供必须是绝对 http(s) URL（防伪协议夹带）。
	if u := out["target_url"]; u != "" {
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, errors.New("target_url 必须是绝对 http(s) URL")
		}
	}
	return out, nil
}

// Render 渲染内置模板：参数白名单校验 → 确定性文本（无可执行代码）。
func Render(id string, params map[string]string, now time.Time) (*Rendered, error) {
	t, ok := Get(id)
	if !ok {
		return nil, fmt.Errorf("未知模板 %q", id)
	}
	cfg, err := Validate(t, params)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "[载荷台账·%s] 模板=%s 类别=%s\n", t.Name, t.ID, t.Kind)
	for _, k := range keys {
		fmt.Fprintf(&b, "  %s: %s\n", k, cfg[k])
	}
	b.WriteString("（本配置为授权测试登记用途的描述性文本，不含可执行载荷与外联指令。）")
	return &Rendered{
		TemplateID: t.ID, Kind: t.Kind, Config: cfg,
		Text: b.String(), RenderedAt: now,
	}, nil
}
