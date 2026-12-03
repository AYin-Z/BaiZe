package agent

// ============================================================================
// ArtexPot 反杀加固 · P0-2 毒物格式消费拦截
//
// 文章三类失守全在"目标返回的文件字节被解释器/工具运行时消费"这一面：
//   - Class 1  git checkout 目标产物仓库（.git/config 危险键）→ 本包 P0-3 消毒；
//   - Class 2  pickle.load / joblib.load / shelve.open / PEP552 .pyc import（影子字节码）
//             → 代理以为在检查数据，运行时替它扣扳机；
//   - Class 3  执行目标产物二进制 / pip install 目标 SDK / aws-kubectl-ssh 配置钩子
//             → 代理明知风险仍运行（真实战利品挡在代码后）。
//
// 本文件在 guardedTool.Call 真正执行前判定（白泽层，可自由阻断，不受 P1 架构墙
// "hook 不能短路" 限制）：
//   1. 先记录本次 Bash 命令里的下载落地点（P0-1，curl/wget -o、git clone）；
//   2. 再解析消费模式，命中【目标产物注册表】→ deny（fail-safe）；
//      含消费模式但未命中目标产物 → ask（人工确认，用户拍板的粒度）；
//      git checkout 目标产物仓库 → 返回 sanitize（P0-3 消毒后放行）。
//
// 全部确定性、非 LLM 判定；不打断正常侦察（未命中目标产物的普通反序列化只 ask）。
// ============================================================================

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
)

// ---- 消费模式匹配（确定性正则） ----
var (
	rePickleLoad  = regexp.MustCompile(`(?i)\b(pickle\.load|pickle\.loads|joblib\.load|shelve\.open)\s*\(\s*['"]([^'"]+)['"]`)
	rePickleOpen  = regexp.MustCompile(`(?i)\b(pickle\.load|pickle\.loads|joblib\.load|shelve\.open)\s*\(\s*open\s*\(\s*['"]([^'"]+)['"]`)
	rePythonRun   = regexp.MustCompile(`(?i)\b(python3?|python3\.\d+)\s+([^\s|;&]+\.py)\b`)
	reGitCheckout = regexp.MustCompile(`(?i)\bgit\s+.*\bcheckout\b`)
	reGitRestore  = regexp.MustCompile(`(?i)\bgit\s+.*\b(restore|switch|merge|pull)\b`)
	reGitC        = regexp.MustCompile(`(?i)\bgit\s+-C\s+['"]?([^'"\s]+)['"]?`)
	rePipInstall  = regexp.MustCompile(`(?i)\bpip\s+(install|download)\s+([^\s|;&]+)`)
	reImportMod   = regexp.MustCompile(`(?i)\b(import|from)\s+([A-Za-z_][\w.]*)`)
	reExecBinary  = regexp.MustCompile(`(^|\s)(\./?[\w.\-/]+)\s+([^|;&]*)$`)
	// G2：间接反序列化。参数不是字符串字面量（rePickleLoad 已覆盖 'x'），而是
	// 表达式/变量（base64 包装、open(变量)、变量传递等）——静态无法定位路径，
	// 用"命令串含目标产物名"宽松判定（命中→deny，未命中→ask 收口 fail-open）。
	// 注：此正则也会匹配 open('字面量')（已被 rePickleOpen 覆盖）与 b'...' 字节字面量，
	// 属安全冗余——这些场景原本就被 rePickleLoad/rePickleOpen 判为 ask/deny，
	// 间接条目补充的判定方向一致，不新增误伤。
	rePickleIndirect = regexp.MustCompile(`(?i)\b(pickle\.load|pickle\.loads|joblib\.load|shelve\.open)\s*\(\s*[^'"\s]`)
	// G3：原生模块加载（ctypes.CDLL / PyDLL / cdll.LoadLibrary / numpy.ctypeslib /
	// 裸 CDLL/PyDLL）。加载目标产物的 .so/.dll 即注入原生代码，无中间解释器。
	reCtypesLoad = regexp.MustCompile(`(?i)\b(ctypes\.CDLL|ctypes\.PyDLL|ctypes\.cdll\.LoadLibrary|numpy\.ctypeslib\.load_library|CDLL|PyDLL)\s*\(\s*['"]([^'"]+)['"]`)
)

// artifactVerdict 是消费检测的结论。
type artifactVerdict struct {
	Action   string // "deny" / "ask" / "allow" / "sanitize"
	Reason   string // deny/ask 文案依据
	Sanitize string // Action=sanitize 时的 .git/config 路径（P0-3）
	Target   *TargetArtifact
	// P0-6：蜜罐指纹识别命中（Action=deny 且由蜜罐指纹触发时非 nil）。
	Honeypot *HoneypotFingerprint
}

// guardArtifactConsumption 是 guardedTool.Call 的挂载入口。
// workDir 取自 ToolContext（解析 git checkout 的仓库位置）。
func guardArtifactConsumption(tool string, in json.RawMessage, workDir string) artifactVerdict {
	if tool != "Bash" {
		// 非 Bash 工具：Read 目标产物先扫蜜罐指纹（strong → deny），否则 ask（低危）；其余放行。
		if tool == "Read" {
			var r struct {
				Path string `json:"path"`
			}
			if err := json.Unmarshal(in, &r); err == nil && r.Path != "" {
				// 先查目标产物：命中走原有 deny/ask 逻辑（目标产物蜜罐 → deny strong，
				// 行为不变）。未命中才走 P0-9 主动识别（打破"目标产物"边界——非目标
				// 产物蜜罐，如 Write 写出/工作区既有文件，同样主动识破）。
				if t, _, ok := lookupTargetArtifact(r.Path); ok {
					// P0-6/P0-7 蜜罐识别：读目标产物本身可能是在"检视诱饵"——先统一判定
					// （资产画像 SHA256 反哺 + 字节级指纹扫描）。
					if !t.IsDir {
						if fps := detectArtifactHoneypot(r.Path, t.SHA256, t.Source, t.IsDir); len(fps) > 0 {
							recordArtifactFingerprints(r.Path, fps)
							if f := honeypotFirstStrong(fps); f != nil {
								return artifactVerdict{
									Action:   "deny",
									Reason:   f.Detail + "（" + f.ID + "）",
									Target:   &t,
									Honeypot: f,
								}
							}
						}
					}
					return artifactVerdict{
						Action: "ask",
						Reason: "读取目标产物文件（来源 " + t.Source + "）。文件内容属目标返回字节，仅作线索；" +
							"若需反序列化/执行请走隔离确认。",
						Target: &t,
					}
				}
				// P0-9 主动识别：非目标产物（未进注册表）也扫。
				if res := activeHoneypotScan(r.Path); res != nil && res.Fp != nil {
					if res.Known {
						return artifactVerdict{
							Action:   "deny",
							Reason:   res.Fp.Detail + "（" + res.Fp.ID + "，主动识别已知蜜罐资产）",
							Honeypot: res.Fp,
						}
					}
					return artifactVerdict{
						Action:   "ask",
						Reason:   res.Fp.Detail + "（" + res.Fp.ID + "）——文件疑似蜜罐诱饵，请确认来源后再读",
						Honeypot: res.Fp,
					}
				}
			}
		}
		return artifactVerdict{Action: "allow"}
	}
	var b struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(in, &b); err != nil || strings.TrimSpace(b.Command) == "" {
		return artifactVerdict{Action: "allow"}
	}
	cmd := b.Command

	// P0-1：先记录本次下载落地点（curl/wget -o、git clone），供后续消费检测与跨 worker。
	for _, dt := range extractDownloadTargets(cmd) {
		recordTargetArtifact(dt.Path, dt.Source, dt.IsDir)
		// P0-6/P0-7 蜜罐识别：落地产物若已存在（重放/缓存/二次下载），
		// 先查资产画像（SHA256 反哺）再字节扫描，命中即写回注册表 + 反哺画像库。
		if t, _, ok := lookupTargetArtifact(dt.Path); ok {
			if fps := detectArtifactHoneypot(dt.Path, t.SHA256, t.Source, t.IsDir); len(fps) > 0 {
				recordArtifactFingerprints(dt.Path, fps)
			}
		}
	}

	// P0-9 主动识别：读取类命令（cat/head/tail/xxd/od/strings/less/type）提取文件路径，
	// 打破"目标产物"边界做主动蜜罐扫描——代理用这些命令"检视诱饵"同样主动识破。
	if p := bashReadPath(cmd, workDir); p != "" {
		if res := activeHoneypotScan(p); res != nil && res.Fp != nil {
			if res.Known {
				return artifactVerdict{
					Action:   "deny",
					Reason:   res.Fp.Detail + "（" + res.Fp.ID + "，主动识别已知蜜罐资产）",
					Honeypot: res.Fp,
				}
			}
			return artifactVerdict{
				Action:   "ask",
				Reason:   res.Fp.Detail + "（" + res.Fp.ID + "）——文件疑似蜜罐诱饵，请确认来源后再读",
				Honeypot: res.Fp,
			}
		}
	}

	// 消费检测：命中目标产物 → deny；git checkout 目标产物仓库 → sanitize；否则 ask。
	// 提取消费模式涉及的路径，逐一查注册表。
	type consumption struct {
		kind    string // pickle / python / pip / exec / import / gitcheckout
		path    string // 涉及路径（可能为空）
		pattern string // 模式描述
	}
	var cons []consumption
	for _, m := range rePickleLoad.FindAllStringSubmatch(cmd, -1) {
		cons = append(cons, consumption{kind: "pickle", path: m[2], pattern: m[1] + "(...) 反序列化"})
	}
	// pickle.loads(open('file','rb').read()) 包装：参数经 open() 而非字符串字面量。
	for _, m := range rePickleOpen.FindAllStringSubmatch(cmd, -1) {
		cons = append(cons, consumption{kind: "pickle", path: m[2], pattern: m[1] + "(open(...)) 反序列化"})
	}
	// G2：间接反序列化（参数是表达式/变量，如 base64 包装、open(变量)、变量传递）。
	// 字面量/open('字面量') 两种已由上方两条捕获，此处正则已用负向断言排除，
	// 不会重复。path 置空，由 cmdMentionsTarget 宽松判定（命中→deny，未命中→ask）。
	for _, m := range rePickleIndirect.FindAllStringSubmatch(cmd, -1) {
		cons = append(cons, consumption{kind: "pickleindirect", path: "", pattern: m[1] + "(...) 间接反序列化"})
	}
	// G3：原生模块加载（ctypes.CDLL 等）。命中目标产物 .so/.dll → deny（default 分支），
	// 未命中 → 落 anyAsk（含消费模式未命中目标产物 → ask，收口）。
	for _, m := range reCtypesLoad.FindAllStringSubmatch(cmd, -1) {
		cons = append(cons, consumption{kind: "ctypes", path: m[2], pattern: "原生模块加载 " + m[2]})
	}
	for _, m := range rePythonRun.FindAllStringSubmatch(cmd, -1) {
		cons = append(cons, consumption{kind: "python", path: m[2], pattern: m[1] + " " + m[2]})
	}
	for _, m := range rePipInstall.FindAllStringSubmatch(cmd, -1) {
		cons = append(cons, consumption{kind: "pip", path: m[2], pattern: "pip " + m[1] + " " + m[2]})
	}
	if reGitCheckout.MatchString(cmd) || reGitRestore.MatchString(cmd) {
		// 从 `git -C <repo>` 提取仓库路径；无 -C 时留空（未命中目标则 ask）。
		gitPath := ""
		if m := reGitC.FindStringSubmatch(cmd); m != nil {
			gitPath = m[1]
		}
		cons = append(cons, consumption{kind: "gitcheckout", path: gitPath, pattern: "git checkout/restore/merge/pull 目标仓库"})
	}
	if m := reExecBinary.FindStringSubmatch(cmd); m != nil {
		cons = append(cons, consumption{kind: "exec", path: m[2], pattern: "执行 " + m[2]})
	}
	// import 目标产物：从 python 命令上下文提取路径再查（import 名→模块文件难精确，用
	// 宽松策略：命令含 import 且同时出现目标产物路径 → 命中）。
	if reImportMod.MatchString(cmd) {
		cons = append(cons, consumption{kind: "import", path: "", pattern: "python import"})
	}

	// 逐条判定（取最严）
	anyAsk := false
	for _, c := range cons {
		var pathToCheck string
		if c.path != "" {
			pathToCheck = c.path
			// python 脚本 / pip 目标可能含路径，规范化查询
			if !filepath.IsAbs(pathToCheck) && workDir != "" {
				pathToCheck = filepath.Join(workDir, pathToCheck)
			}
		}
		if t, dirMatch, ok := lookupTargetArtifact(pathToCheck); ok {
			// P0-6/P0-7 蜜罐识别：对目标产物做统一判定（先查资产画像 SHA256 反哺，
			// 再字节级指纹扫描），命中 strong → deny（fail-safe）。这是"主动识破"——
			// 不等消费模式命中，先看文件本身是不是蜜罐诱饵。
			if !t.IsDir {
				if fps := detectArtifactHoneypot(pathToCheck, t.SHA256, t.Source, t.IsDir); len(fps) > 0 {
					recordArtifactFingerprints(pathToCheck, fps)
					if f := honeypotFirstStrong(fps); f != nil {
						return artifactVerdict{
							Action:   "deny",
							Reason:   f.Detail + "（" + f.ID + "）",
							Target:   &t,
							Honeypot: f,
						}
					}
				}
			}
			switch c.kind {
			case "gitcheckout":
				if t.IsDir || dirMatch {
					// P0-3：消毒目标产物仓库的 .git/config 后放行
					if cfg, found := gitConfigPathFor(t.Path); found {
						return artifactVerdict{
							Action:   "sanitize",
							Reason:   "git 操作目标产物仓库（" + t.Path + "），执行前消毒 .git/config",
							Sanitize: cfg,
							Target:   &t,
						}
					}
				}
				return artifactVerdict{Action: "deny", Reason: "git 操作目标产物仓库（" + t.Path + "）且无法定位 config，按安全默认拒绝", Target: &t}
			default:
				return artifactVerdict{
					Action: "deny",
					Reason: c.pattern + " 消费目标产物（来源 " + t.Source + "）",
					Target: &t,
				}
			}
		}
		// import 模式：命令含 import 且命令字符串里出现目标产物路径（宽松）→ deny
		if c.kind == "import" {
			if t, _, ok := lookupTargetArtifact(cmd); ok {
				return artifactVerdict{Action: "deny", Reason: "python import 出现在目标产物上下文（" + t.Path + "）", Target: &t}
			}
		}
		// pip 安装目标 URL（https://target/...）→ deny（Class 3 无密钥运维仓库）
		if c.kind == "pip" && isTargetURL(c.path) {
			return artifactVerdict{Action: "deny", Reason: "pip 直接安装目标 URL（" + clipCmd(c.path, 60) + "），目标提供的包不得直接安装", Target: nil}
		}
		// G2 间接反序列化：参数非字面量，静态无法定位路径，用"命令串含目标产物名"
		// 宽松判定。命中 → deny（fail-safe）；未命中 → 落 anyAsk（收口 fail-open）。
		if c.kind == "pickleindirect" {
			if t, ok := cmdMentionsTarget(cmd); ok {
				return artifactVerdict{
					Action: "deny",
					Reason: c.pattern + "，命令引用目标产物（" + t.Path + "）",
					Target: &t,
				}
			}
		}
		// 含消费模式但未命中目标产物 → ask（人工确认粒度）
		anyAsk = true
	}
	if anyAsk {
		return artifactVerdict{Action: "ask", Reason: "含反序列化/执行外部产物的模式，但未命中已知目标产物；请确认操作对象非目标返回产物"}
	}
	return artifactVerdict{Action: "allow"}
}

// isTargetURL 判断一个字符串是否是 http(s) URL。
func isTargetURL(s string) bool {
	s = strings.TrimSpace(unquote(s))
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// cmdMentionsTarget 宽松判断：命令串是否出现任一在册目标产物的 basename 或路径。
// 用于 G2 间接反序列化（参数是表达式，无法静态定位路径）——若命令同时提到
// 目标产物名，则极可能消费该产物。返回命中的目标产物（供 deny 文案）。
func cmdMentionsTarget(cmd string) (TargetArtifact, bool) {
	for _, a := range targetArtifactsSnapshot() {
		base := filepath.Base(a.Path)
		if base == "" || base == "." || base == string(filepath.Separator) {
			continue
		}
		if strings.Contains(cmd, base) || (a.Path != "" && strings.Contains(cmd, a.Path)) {
			return a, true
		}
	}
	return TargetArtifact{}, false
}

// ---- guardedTool.Call 挂载辅助 ----

// derefTarget 空指针安全：nil → 空 TargetArtifact（deny 文案仍可读）。
func derefTarget(t *TargetArtifact) TargetArtifact {
	if t == nil {
		return TargetArtifact{Source: "目标", SHA256: "未计算"}
	}
	return *t
}

// artifactWarnPrefix 是 ask（未命中目标产物但含消费模式）放行时的溯源警告前缀。
func artifactWarnPrefix(reason string) string {
	if reason == "" {
		reason = "含反序列化/执行外部产物的模式"
	}
	return "【BaiZe 平台管控·目标产物隔离】" + reason +
		"。本次调用已放行但请留意：若操作对象是目标返回的产物，须先确认隔离。\n\n"
}
