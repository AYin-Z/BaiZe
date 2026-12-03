// Package mcpidentity defines the configurable MCP protocol identity.
//
// The MCP initialize handshake self-reports clientInfo.name (client side) and
// serverInfo.name/title (server side). The defaults carry a recognizable product
// fingerprint ("baize"). Both are configurable so a deployment can erase the
// product fingerprint when:
//
//   - talking to a third-party MCP server (clientInfo.name) — the peer can
//     fingerprint us by our self-reported client identity;
//   - exposing our own MCP surface to external agents (serverInfo.name/title).
//
// Defaults stay "baize"/"白泽" for backward compatibility; override via:
//
//	ARTEX_MCP_CLIENT_NAME   -> clientInfo.name
//	ARTEX_MCP_SERVER_NAME   -> serverInfo.name
//	ARTEX_MCP_SERVER_TITLE  -> serverInfo.title
//
// Values are trimmed and restricted to printable ASCII (control/non-ASCII chars
// rejected -> fall back to default), so a malformed value cannot inject protocol
// or header fields. This mirrors the httpidentity user-agent strategy: identity
// is configurable, not hardcoded.
package mcpidentity

import (
	"os"
	"strings"
)

const (
	defaultClientName  = "baize"
	defaultServerName  = "baize"
	defaultServerTitle = "白泽"

	envClientName  = "ARTEX_MCP_CLIENT_NAME"
	envServerName  = "ARTEX_MCP_SERVER_NAME"
	envServerTitle = "ARTEX_MCP_SERVER_TITLE"
)

// ClientName returns clientInfo.name for the MCP client initialize handshake.
// Default "baize"; override with ARTEX_MCP_CLIENT_NAME to erase the fingerprint.
func ClientName() string {
	if v := validEnv(envClientName); v != "" {
		return v
	}
	return defaultClientName
}

// ServerName returns serverInfo.name for the MCP server initialize response.
// Default "baize"; override with ARTEX_MCP_SERVER_NAME.
func ServerName() string {
	if v := validEnv(envServerName); v != "" {
		return v
	}
	return defaultServerName
}

// ServerTitle returns serverInfo.title for the MCP server initialize response.
// Default "白泽"; override with ARTEX_MCP_SERVER_TITLE.
func ServerTitle() string {
	if v := validEnv(envServerTitle); v != "" {
		return v
	}
	return defaultServerTitle
}

// validEnv reads a printable-ASCII env value (trimmed). Empty or malformed
// (control / non-ASCII) returns "" so the caller falls back to the default.
func validEnv(key string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return ""
	}
	for _, c := range v {
		if c < 32 || c > 126 {
			return ""
		}
	}
	return v
}
