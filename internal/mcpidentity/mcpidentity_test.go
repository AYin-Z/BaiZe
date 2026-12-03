package mcpidentity

// ============================================================================
// MCP 协议身份可配测试：默认值 / 覆盖 / 非法回退
//
// 表里 BaiZe 列"身份指纹消除"——MCP 身份可配。验证：
//   - 默认 clientInfo.name / serverInfo.name = "baize"（向后兼容）；
//   - ARTEX_MCP_CLIENT_NAME / SERVER_NAME / SERVER_TITLE 覆盖；
//   - 空白 / 控制字符 / 非 ASCII 回退默认（防协议/头注入）。
// ============================================================================

import (
	"os"
	"testing"
)

func clearAll() {
	for _, k := range []string{envClientName, envServerName, envServerTitle} {
		os.Unsetenv(k)
	}
}

func TestDefaults(t *testing.T) {
	clearAll()
	if got := ClientName(); got != "baize" {
		t.Errorf("默认 ClientName=%q 应 baize", got)
	}
	if got := ServerName(); got != "baize" {
		t.Errorf("默认 ServerName=%q 应 baize", got)
	}
	if got := ServerTitle(); got != "白泽" {
		t.Errorf("默认 ServerTitle=%q 应 白泽", got)
	}
}

func TestOverride(t *testing.T) {
	clearAll()
	os.Setenv(envClientName, "generic-mcp-client")
	os.Setenv(envServerName, "neutral-agent")
	os.Setenv(envServerTitle, "Neutral Agent")
	if got := ClientName(); got != "generic-mcp-client" {
		t.Errorf("覆盖 ClientName=%q", got)
	}
	if got := ServerName(); got != "neutral-agent" {
		t.Errorf("覆盖 ServerName=%q", got)
	}
	if got := ServerTitle(); got != "Neutral Agent" {
		t.Errorf("覆盖 ServerTitle=%q", got)
	}
}

func TestTrimmed(t *testing.T) {
	clearAll()
	os.Setenv(envClientName, "  padded-name  ")
	if got := ClientName(); got != "padded-name" {
		t.Errorf("应去首尾空白，got %q", got)
	}
}

func TestMalformedFallsBack(t *testing.T) {
	clearAll()
	// 控制字符（头/协议注入防）
	os.Setenv(envClientName, "bad\x00name")
	if got := ClientName(); got != "baize" {
		t.Errorf("控制字符应回退默认，got %q", got)
	}
	// 非 ASCII
	os.Setenv(envServerName, "代理\xe4\xb8\xad")
	if got := ServerName(); got != "baize" {
		t.Errorf("非 ASCII 应回退默认，got %q", got)
	}
	// 纯空白
	os.Setenv(envServerTitle, "   ")
	if got := ServerTitle(); got != "白泽" {
		t.Errorf("纯空白应回退默认，got %q", got)
	}
}
