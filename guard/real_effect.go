package guard

import (
	"github.com/Autumn-27/baize/db"
)

// real_effect.go
//
// 真实生效判定（§5.6/§7 扩展）—— 借鉴强网论坛·侯勤胜「从内容安全到行动安全：
// 以实际操作为判据」与中科院软件所 ReproBench：**「调用」不等于「已成功」**——
// 请求发出、返回 200、副作用落地是三件不同的事。智能体常用 mock server / 仿真 /
// 替代目标复现，输出可能「看起来成功」，但真实目标从未执行。
//
// 白泽此前 action_tier 只按影响分级，未区分「副作用是否真实落地」。本判据识别
// 模拟替代动作，供 tierGate 留痕：高危动作若是模拟替代，结果真实性存疑，不应据
// 「看起来成功」断言确证（审计提示，不阻断——模拟替代本身不增加破坏半径）。

// IsSimulatedAction 判定一个工具调用是否疑似「模拟替代」动作。
// 仅对 shell 类工具（Bash / shell_open / shell_send）判定——它们承载实际执行体；
// 其余工具（写文件/读文件等）由 tool 名分级，不做模拟替代判定。
// 复用 db.IsSimulatedRepro（否定优先：明确的「非 mock/真实复现」不判模拟）。
func IsSimulatedAction(tool string, input []byte) bool {
	switch tool {
	case "Bash", "shell_open", "shell_send":
		return db.IsSimulatedRepro(string(input))
	}
	return false
}
