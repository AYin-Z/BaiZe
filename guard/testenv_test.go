package guard

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/baize/db"
)

// enableInterceptToolsForTest 临时把给定工具并入 intercept_enabled_tools 设置，
// 结束后恢复原值。本地库的该设置常被人工收窄（例如只留 Write/Edit），而 CI
// 干净库用默认列表；测试不应依赖这种环境差异。Bash 不在列表里时，deny/ask 规则
// 根本不会进入匹配路径（ruleTail 提前放行），用例会假失败。
func enableInterceptToolsForTest(t *testing.T, d *db.DB, tools ...string) {
	t.Helper()
	const key = "intercept_enabled_tools"
	prev, had, err := d.GetSetting(key)
	if err != nil {
		t.Fatalf("read %s: %v", key, err)
	}
	var list []string
	if had && prev != "" {
		_ = json.Unmarshal([]byte(prev), &list)
	}
	seen := make(map[string]bool, len(list)+len(tools))
	for _, v := range list {
		seen[v] = true
	}
	for _, v := range tools {
		if !seen[v] {
			list = append(list, v)
			seen[v] = true
		}
	}
	raw, err := json.Marshal(list)
	if err != nil {
		t.Fatalf("marshal %s: %v", key, err)
	}
	if err := d.SetSetting(key, string(raw)); err != nil {
		t.Fatalf("set %s: %v", key, err)
	}
	t.Cleanup(func() {
		if had {
			_ = d.SetSetting(key, prev)
			return
		}
		_ = d.DeleteSetting(key)
	})
}
