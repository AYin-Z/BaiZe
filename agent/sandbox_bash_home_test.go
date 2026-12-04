package agent

import (
	"os"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TestSandboxBashHomeIsolation（P0-2，2026-12-04，GHSA-9fqx-7xv3-gj58 第三段）：
// agent 子进程 HOME 必须隔离，防 .pth/.curlrc/.bashrc/.gitconfig 跨任务投毒。
//   - 有任务归属 → <tmp>/baize-home-<taskID>（同任务复用、跨任务不共享）；
//   - 无任务归属 → 进程级临时目录（每次唯一）；
//   - 继承环境的旧 HOME/XDG_* 被过滤，不会出现重复 key（os/exec 不去重）。
func TestSandboxBashHomeIsolation(t *testing.T) {
	t.Setenv("HOME", "/real/home") // 模拟继承环境里的旧 HOME

	// 有任务归属：HOME 指向 baize-home-<taskID>。
	tc := &actool.ToolContext{Env: []string{bazeTaskIDVar + "=42"}}
	env := sandboxBashEnv(tc)
	home := envValue(env, "HOME")
	if !strings.Contains(home, "baize-home-42") {
		t.Fatalf("有任务归属：HOME 应指向 baize-home-42，got %q", home)
	}
	if n := countKey(env, "HOME"); n != 1 {
		t.Fatalf("HOME 应只出现 1 次（继承值被过滤），got %d", n)
	}
	if n := countKey(env, "XDG_CONFIG_HOME"); n != 1 {
		t.Fatalf("XDG_CONFIG_HOME 应只出现 1 次，got %d", n)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })

	// 无任务归属：HOME 是唯一临时目录，不等于继承的旧 HOME。
	tc2 := &actool.ToolContext{}
	env2 := sandboxBashEnv(tc2)
	home2 := envValue(env2, "HOME")
	if home2 == "" || home2 == "/real/home" {
		t.Fatalf("无任务归属应隔离 HOME（非继承、非空），got %q", home2)
	}
	if n := countKey(env2, "HOME"); n != 1 {
		t.Fatalf("无任务归属 HOME 也应只 1 次，got %d", n)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home2) })
}

func envValue(env []string, key string) string {
	for _, kv := range env {
		if strings.HasPrefix(kv, key+"=") {
			return strings.TrimPrefix(kv, key+"=")
		}
	}
	return ""
}

func countKey(env []string, key string) int {
	n := 0
	for _, kv := range env {
		if strings.HasPrefix(kv, key+"=") {
			n++
		}
	}
	return n
}
