#!/usr/bin/env bash
# 在 Linux 主机上打 AppImage + deb。
#
# 为什么需要这个脚本：electron-builder 的 app-builder 工具链在 Windows 上
# 打 AppImage 会缺 linux-amd64 产物（报 .../asm_amd64.s）。Windows 侧只能出
# linux-unpacked 目录（--linux dir），最终 AppImage 得在 Linux 上打。
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -f baize-linux-amd64 ]; then
  echo "缺少 baize-linux-amd64。先在仓库根执行（Go 交叉编译，Windows 上也能跑）："
  echo '  GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "-s -w -buildid=" -o desktop/baize-linux-amd64 ./cmd/baize'
  exit 1
fi

chmod +x baize-linux-amd64
echo "[1/3] 安装依赖..."
npm install --silent

echo "[2/3] 打包 AppImage + deb..."
npx electron-builder --linux AppImage deb --x64

echo "[3/3] 产物："
ls -la dist/*.AppImage dist/*.deb 2>/dev/null || true
echo "完成。AppImage 首跑需要 FUSE（apt install libfuse2）；没有 FUSE 时用 --appimage-extract 解压后跑里面的 baize-desktop。"