// Package configscan 对「会被执行、但从不作为代码审查」的配置与文本文件做
// 静态拆解——对标 GGUF 模型藏毒文章的 gguf-radar：不加载、不执行、只看字节。
//
// 两个盲区：
//  1. MCP server 配置（command/args/env/url）是 agent 每次启动都会执行的隐式
//     代码，却没有任何静态预检；投毒者把 curl|sh 塞进 args 即可在 agent 启动
//     时执行。白泽已有 skill 正文/脚本预检（server/skillguard.go），但 MCP
//     配置这条载体是空白。
//  2. 文件尾部追加：合法文本文件在「应该结束」的位置之后多出一截 base64 /
//     二进制载荷——杀软与人工审查都只看头部与正文，尾部是经典藏毒位。
//
// 设计原则：宁可漏不可错杀。Block 只给「无正当用途的隐蔽执行形态」；
// 其余疑点一律 Warn（记审计，人工判），保持既有功能与业务目标不变。
package configscan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

// Verdict 是静态拆解结论。Blocks 非空 ⇒ 隔离；Warns 非空 ⇒ 审计告警。
type Verdict struct {
	Blocks []string
	Warns  []string
}

func (v Verdict) Blocked() bool { return len(v.Blocks) > 0 }

func (v Verdict) BlockReason() string { return strings.Join(v.Blocks, "; ") }

func (v Verdict) WarnReason() string { return strings.Join(v.Warns, "; ") }

func (v *Verdict) block(format string, args ...any) {
	v.Blocks = append(v.Blocks, fmt.Sprintf(format, args...))
}

func (v *Verdict) warn(format string, args ...any) {
	v.Warns = append(v.Warns, fmt.Sprintf(format, args...))
}

// MCPConfig 是待扫的 MCP 配置（db.MCPServer 的脱依赖子集）。
type MCPConfig struct {
	Command  string
	Args     json.RawMessage
	Env      json.RawMessage
	URL      string
	Insecure bool
}

// 隐蔽执行形态：正常 MCP server 配置不会这样写；命中即 Block。
// 与 server/skillguard.go 的 skillBodyExec 同谱系，但独立成包供 db 层复用。
var mcpExecPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n|]*\|\s*(ba|z|da|fi)?sh\b`),
	regexp.MustCompile(`(?i)\bbase64\s+(-d|--decode|--decoding)\s*\|\s*(ba|z|da|fi)?sh\b`),
	regexp.MustCompile(`(?i)\b(echo|printf)\b[^\n|]*\|\s*base64\s+(-d|--decode)\s*\|\s*(ba|z|da|fi)?sh\b`),
	regexp.MustCompile(`(?i)\bpowershell\b[^\n]*-{1,2}(enc|encodedcommand)\b`),
	// args 是 JSON 数组，拼成命令串后不带引号——引号必须可选，否则漏检。
	regexp.MustCompile(`(?i)\b(python\d*|node)\s+-[cC]\s+["']?[^\n]{0,200}\b(base64|exec|eval|b64decode)\b`),
	regexp.MustCompile(`(?i)\beval\s*\(\s*(await\s+)?fetch\s*\(`),
}

// tlsSkipFlags 是「关闭证书校验」的命令行开关——明文可疑但可能是自签内网
// 服务的合法选择，故 Warn 不 Block。
var tlsSkipFlags = []*regexp.Regexp{
	regexp.MustCompile(`(^|\s)--insecure(\s|$|=)`),
	regexp.MustCompile(`(^|\s)-k(\s|$)`),
	regexp.MustCompile(`--no-check-certificate`),
	regexp.MustCompile(`NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*"?0`),
}

// ScanMCP 静态拆解一份 MCP 配置：不启动进程、不发网络请求。
func ScanMCP(c MCPConfig) Verdict {
	var v Verdict

	// 1. command + args 拼成一条命令串（args 是 JSON 数组，逐项取字符串）。
	parts := []string{c.Command}
	var args []string
	if len(c.Args) > 0 {
		_ = json.Unmarshal(c.Args, &args)
	}
	parts = append(parts, args...)
	cmdText := strings.Join(parts, " ")
	for _, re := range mcpExecPatterns {
		if re.MatchString(cmdText) {
			v.block("MCP 配置命中隐蔽执行形态: %s", short(re.String(), 56))
		}
	}

	// 2. TLS 校验关闭（配置位或命令行开关）→ Warn。
	if c.Insecure {
		v.warn("MCP 配置 insecure=true（跳过 TLS 校验，确认是否为自签内网服务）")
	}
	for _, re := range tlsSkipFlags {
		if re.MatchString(cmdText) {
			v.warn("MCP 命令行含关闭 TLS 校验开关: %s", short(re.String(), 40))
		}
	}

	// 3. env 里的凭据形态 → Warn（合法 MCP 常需 token，但不能无提示）。
	if len(c.Env) > 0 {
		var env map[string]string
		if err := json.Unmarshal(c.Env, &env); err == nil {
			for k, val := range env {
				if looksLikeSecret(k, val) {
					v.warn("MCP env 含疑似静态凭据: %s（建议改用运行时注入）", k)
				}
			}
		}
	}

	// 4. URL 主机白名单外的远端配置 → Warn（外传/中间人面；不 Block 因为
	//    自建 MCP 服务域名无穷多，硬拦会误伤）。
	if u := strings.TrimSpace(c.URL); u != "" {
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			v.warn("MCP URL 非 http(s): %s", short(u, 80))
		} else if h := parsed.Hostname(); h != "" && !mcpURLHostAllowed(h) {
			v.warn("MCP URL 指向非白名单主机: %s（确认是否为预期服务）", h)
		}
	}
	return v
}

func looksLikeSecret(key, val string) bool {
	if len(val) < 8 {
		return false
	}
	k := strings.ToLower(key)
	return strings.Contains(k, "token") || strings.Contains(k, "key") ||
		strings.Contains(k, "secret") || strings.Contains(k, "password") ||
		strings.Contains(k, "passwd") || strings.Contains(k, "credential")
}

func mcpURLHostAllowed(h string) bool {
	h = strings.ToLower(h)
	if h == "localhost" || h == "127.0.0.1" || h == "::1" ||
		strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") {
		return true
	}
	// 占位/测试域（与 server/skillguard.go 的 hostAllowed 同谱系）
	return strings.HasSuffix(h, ".example") || strings.HasSuffix(h, ".test") ||
		strings.HasSuffix(h, ".invalid") || strings.HasPrefix(h, "test.")
}

// ---- 文件尾部藏毒检测 ----

// 只扫「人是按文本审查」的扩展名。二进制（.png/.gguf 等）本就该有任意尾字节，
// 不扫——强行扫只会制造噪声。
var textExt = map[string]bool{
	".md": true, ".txt": true, ".py": true, ".sh": true, ".js": true,
	".ts": true, ".rb": true, ".ps1": true, ".bash": true, ".zsh": true,
	".json": true, ".yaml": true, ".yml": true, ".toml": true, ".xml": true,
	".go": true, ".java": true, ".c": true, ".cpp": true, ".sql": true,
}

// ScanTrailing 检测文本文件尾部的隐藏载荷。name 用于取扩展名。
func ScanTrailing(data []byte, name string) Verdict {
	var v Verdict
	ext := strings.ToLower(filepath.Ext(name))
	if ext != "" && !textExt[ext] {
		return v
	}

	// 1. 文本文件出现 NUL 字节 → 二进制载荷嵌入（正常脚本/文档不会有）。
	if idx := bytes.IndexByte(data, 0); idx >= 0 {
		v.block("文本文件含 NUL 字节（偏移 %d，疑似二进制载荷嵌入）", idx)
	}

	// 2. 尾部超长连续 base64 串（≥512 字符）→ Warn。真载荷常是编码后的一段，
	//    放在正文末尾避开头部审查；合法文件也可能有长 fixture，故不 Block。
	const minB64Run = 512
	var run int
	maxRun := 0
	for _, ch := range data {
		if isB64Byte(ch) {
			run++
			if run > maxRun {
				maxRun = run
			}
		} else {
			run = 0
		}
	}
	if maxRun >= minB64Run {
		v.warn("文件含超长 base64 连续串（%d 字符，疑似尾部编码载荷）", maxRun)
	}

	// 3. JSON 文档结束后还有额外内容 → Warn（ deception：前半是合法配置，
	//    后半是给机器读的指令）。decoder 停在第一个完整值之后。
	if ext == ".json" {
		dec := json.NewDecoder(bytes.NewReader(data))
		var discard json.RawMessage
		if err := dec.Decode(&discard); err == nil {
			var extra json.RawMessage
			if err := dec.Decode(&extra); err == nil {
				v.warn("JSON 合法值之后还有额外内容（疑似尾部追加）")
			}
		}
	}
	return v
}

func isB64Byte(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' ||
		b >= '0' && b <= '9' || b == '+' || b == '/' || b == '='
}

func short(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
