// Package egress 实现「运营方声明的出网白名单」纯函数判定（P2-1，2026-12-04，
// 对照 GHSA-9fqx-7xv3-gj58 文章「egress 白名单归运营方」）。
//
// 背景：文章修复 v0.7.1 的方向是「能力收窄」——模型能碰到什么由运营方声明，
// 而非靠提示词自觉。白泽已有 Fence（per-task 允许清单）与资产闸门，但**没有
// 全局的运营方级出网白名单**：WebFetch/Bash 的出网目标此前仅受 SSRF 拨号守卫
// （拦链路本地/组播）与 per-task Fence 约束，无「运营方声明允许抓取哪些域名」
// 这一层。本包提供该层的纯函数判定：
//
//   - ParseList 把运营方配置的字符串（逗号/空格/换行分隔）解析成 host glob 列表；
//   - Allowed 判定一个 host 是否命中白名单（glob，含 `*.example.com` 匹配 apex）。
//
// 关键语义：**空白名单 = 关闭（不限制）**，与白泽「默认不过度拦截」一致；
// 只有运营方显式声明了非空白名单，出网才受约束。这样不会破坏渗透侦察本职
// （agent 天天 curl 目标资产），又能让运营方在需要时收窄出网面。
package egress

import (
	"regexp"
	"strings"
	"sync"
)

// ParseList 把运营方声明的白名单字符串解析为 host glob 列表。
// 分隔符：逗号 / 空白 / 换行；每个条目 trim 后非空才保留。大小写不敏感。
// 空字符串或全空白 → nil（表示关闭，不限制出网）。
func ParseList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ';'
	})
	var out []string
	for _, f := range fields {
		f = strings.TrimSpace(strings.ToLower(f))
		if f != "" {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Allowed 判定 host 是否命中白名单 patterns。空 patterns → true（未启用，不限制）。
// host 会先 trim + 转小写；匹配大小写不敏感。
func Allowed(host string, patterns []string) bool {
	if len(patterns) == 0 {
		return true
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, p := range patterns {
		if globMatch(p, host) {
			return true
		}
	}
	return false
}

// globMatch 是域名/主机 glob 匹配（复用 guard 的语义）：
// `*.example.com` 同时匹配 `example.com`（apex）与其子域；其余按标准 glob。
func globMatch(pattern, s string) bool {
	if pattern == "" {
		return s == ""
	}
	if strings.HasPrefix(pattern, "*.") && strings.Index(pattern, "/") < 0 {
		apex := pattern[2:]
		if apex != "" && strings.EqualFold(apex, s) {
			return true
		}
	}
	re := globToRegex(pattern)
	return re.MatchString(s)
}

// globRegexCache 缓存 pattern → 编译后的正则。规则集小且来自运营方声明，缓存有界。
var globRegexCache sync.Map // pattern string → *regexp.Regexp

func globToRegex(pattern string) *regexp.Regexp {
	if v, ok := globRegexCache.Load(pattern); ok {
		return v.(*regexp.Regexp)
	}
	re := compileGlob(pattern)
	globRegexCache.Store(pattern, re)
	return re
}

// compileGlob 把 glob 编译成正则，与 guard/globMatch 语义一致（避免两处打架）：
// `*` → `.*`（任意序列，含跨点，故 `*.example.com` 匹配 `a.b.example.com`），
// `?` → `.`，其余转义。注意 `.example.com` 后缀锚定使 `*.example.com` 不会
// 匹配 `evil.com.attacker.net`（后者不以 `.example.com` 结尾）。
func compileGlob(pattern string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?i)^")
	i := 0
	for i < len(pattern) {
		c := pattern[i]
		switch c {
		case '*':
			// 连续 `*` 压缩为一个
			for i+1 < len(pattern) && pattern[i+1] == '*' {
				i++
			}
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
		i++
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		// 理论上不会发生（QuoteMeta 转义了所有特殊字符）；兜底为精确匹配。
		return regexp.MustCompile("(?i)^" + regexp.QuoteMeta(pattern) + "$")
	}
	return re
}
