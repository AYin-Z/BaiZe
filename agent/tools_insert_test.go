package agent

import "testing"

// TestScopeInterceptCandidates 验证 add_task_scope 的候选提取（P2-2 闸门输入）。
func TestScopeInterceptCandidates(t *testing.T) {
	cases := []struct {
		name    string
		kind    string
		value   string
		domains int
		ips     int
	}{
		{"root_domain", "root_domain", "example.com", 1, 0},
		{"subdomain", "subdomain", "api.example.com", 1, 0},
		{"ip", "ip", "10.0.0.1", 0, 1},
		{"cidr", "cidr", "10.0.0.0/24", 0, 1},
		{"company 无网络候选", "company", "Acme", 0, 0},
		{"icp 无网络候选", "icp", "京ICP备12345678号", 0, 0},
		{"keyword 无网络候选", "keyword", "金融科技", 0, 0},
		{"空 value", "subdomain", "", 0, 0},
	}
	for _, c := range cases {
		d, i, _ := scopeInterceptCandidates(c.kind, c.value)
		if len(d) != c.domains || len(i) != c.ips {
			t.Errorf("[%s] got domains=%d ips=%d want %d/%d", c.name, len(d), len(i), c.domains, c.ips)
		}
	}
}
