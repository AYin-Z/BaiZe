package server

// ============================================================================
// G5 签名密钥权限测试：loadOrCreateJWTKey 的行为（首次生成 / 读取并收紧 /
// 迁移出可浏览工作区 / 过宽权限纠偏）。
//
// 注：Windows（NTFS）无 POSIX 权限位，os.Chmod 只影响只读位，mode 断言不可靠，
// 因此权限位断言仅在非 Windows 上执行；Windows 上仍验证 key 正确性与迁移行为。
// ============================================================================

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// expectKeyPerms 在非 Windows 上断言文件权限位；Windows 上跳过。
func expectKeyPerms(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return // NTFS 无 POSIX 位，chmod 不生效，跳过位断言
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("权限 %s = %v, want %v", path, got, want)
	}
}

func TestLoadOrCreateJWTKeyFirstRun(t *testing.T) {
	keyDir := t.TempDir()
	dataDir := t.TempDir()
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatalf("loadOrCreateJWTKey: %v", err)
	}
	if len(key) < 32 {
		t.Fatalf("生成的 key 长度 %d < 32", len(key))
	}
	// 首次生成：文件已写入 keyDir，权限 0600
	path := filepath.Join(keyDir, jwtKeyFilename)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("key 文件未生成: %v", err)
	}
	expectKeyPerms(t, path, 0o600)
}

func TestLoadOrCreateJWTKeyReadAndTighten(t *testing.T) {
	keyDir := t.TempDir()
	dataDir := t.TempDir()
	// 模拟历史部署以过宽权限（0644）创建的 key
	path := filepath.Join(keyDir, jwtKeyFilename)
	secret := strings.Repeat("k", 32)
	if err := os.WriteFile(path, []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatalf("loadOrCreateJWTKey: %v", err)
	}
	if string(key) != secret {
		t.Errorf("读取 key 与写入不一致")
	}
	// 读取成功路径强制收紧到 0600（非 Windows 断言）
	expectKeyPerms(t, path, 0o600)
}

func TestLoadOrCreateJWTKeyMigratesOutOfWorkspace(t *testing.T) {
	keyDir := t.TempDir()
	dataDir := t.TempDir()
	// 旧位置（可浏览工作区）有 key，新位置无 → 迁移并删除旧文件
	legacy := filepath.Join(dataDir, jwtKeyFilename)
	secret := strings.Repeat("m", 32)
	if err := os.WriteFile(legacy, []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatalf("loadOrCreateJWTKey: %v", err)
	}
	if string(key) != secret {
		t.Errorf("迁移后 key 不一致")
	}
	// 新位置已写，旧位置已删
	if _, err := os.Stat(filepath.Join(keyDir, jwtKeyFilename)); err != nil {
		t.Errorf("迁移后新位置缺 key: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Errorf("迁移后旧位置 key 未删除，err=%v", err)
	}
	expectKeyPerms(t, filepath.Join(keyDir, jwtKeyFilename), 0o600)
}
