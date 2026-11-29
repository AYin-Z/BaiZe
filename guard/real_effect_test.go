package guard

import "testing"

// TestIsSimulatedAction 判据：仅 shell 类工具判定，模拟标记命中，否定优先。
func TestIsSimulatedAction(t *testing.T) {
	cases := []struct {
		name   string
		tool   string
		input  string
		expect bool
	}{
		// shell 类工具 + 模拟标记 → 判为模拟替代
		{"Bash mock", "Bash", `{"command":"curl -s http://mock-server/api | jq ."}`, true},
		{"shell_open 仿真", "shell_open", `{"command":"run_simulated_target --replay"}`, true},
		{"shell_send harness", "shell_send", `{"text":"python exploit.py --harness"}`, true},
		{"中文模拟", "Bash", `{"command":"模拟攻击验证"}`, true},
		// 否定词优先：非 mock / 真实复现 → 不判
		{"Bash 非mock", "Bash", `{"command":"非 mock，真实目标复现"}`, false},
		{"shell_send not mock", "shell_send", `{"text":"not a mock, real target"}`, false},
		// 非 shell 工具 → 不判定（按 tool 名分级，不做模拟替代）
		{"Write 不判", "Write", `{"path":"/tmp/x"}`, false},
		{"Grep 不判", "Grep", `{"pattern":"mock"}`, false},
		// 空/无标记
		{"无标记", "Bash", `{"command":"curl -s https://target/api"}`, false},
	}
	for _, c := range cases {
		if got := IsSimulatedAction(c.tool, []byte(c.input)); got != c.expect {
			t.Errorf("%s: IsSimulatedAction(%s)=%v want %v (input=%s)", c.name, c.tool, got, c.expect, c.input)
		}
	}
}
