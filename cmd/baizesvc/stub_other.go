//go:build !windows

// baizesvc 是 Windows 服务包装器，非 Windows 平台上没有对应实现。
//
// 这个 stub 存在的意义是让 `go build ./...` / `go vet ./...` 在 Linux/macOS
// 上也能通过：真实实现（main.go）带 //go:build windows 约束，如果包内没有任何
// 可编译文件，`go vet ./...` 会报 "build constraints exclude all Go files"，
// 直接卡死 CI 的 vet 门禁（Linux runner）。这里给出一个可编译的入口，
// 运行时明确提示不支持，而不是让构建/静态检查失败。
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "baizesvc: Windows 服务包装器，当前平台不支持；请使用 start.sh / systemd 运行 artex。")
	os.Exit(2)
}
