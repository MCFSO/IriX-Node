// 运行模式：本程序是一份二进制、两种角色，由 -mode 切换。
//
//   - daemon（节点守护进程）：托管游戏服务器实例、提供节点 API；
//     可被管理后端「自动发现」，并接受后端用配对码登记（配对后后端再用
//     节点上的管理员账户登录，见 docs/mode-split.md）。
//   - backend（管理后端）：不运行任何实例，只负责连接一个或多个 Daemon；
//     既可以手填地址连接任意 Daemon，也可以在局域网自动发现 Daemon。
//     所有 Daemon 管理操作必须使用管理员账户（后端自身登录 + Daemon 侧管理员）。
//
// 模式解析优先级：
//  1. 命令行显式 -mode；
//  2. 配置文件 mode 字段；
//  3. {data}/mode.json（首次启动交互选择的结果）；
//  4. 终端交互式选择（20 秒无输入按 daemon 继续）；
//  5. 默认 daemon（非交互环境，如 systemd / 计划任务）。
//
// 交互选择结果会写入 {data}/mode.json（0600）：不改写用户的 config.json
// （那里可能有大量 _comment_* 说明与人工排版），换模式只需重新运行并选择，
// 或直接用 -mode 覆盖。

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"irix/node/internal/timesys"
)

const (
	// modeDaemon 节点守护进程模式。
	modeDaemon = "daemon"
	// modeBackend 管理后端模式。
	modeBackend = "backend"

	// modeStateFile 首启交互选择结果的落盘文件名（位于数据目录）。
	modeStateFile = "mode.json"

	// modePromptTimeout 交互选择等待上限；超时按 daemon 继续，
	// 避免无人值守的启动被卡住。
	modePromptTimeout = 20 * time.Second
)

// validModeName 判断模式名是否合法（须为 daemon 或 backend）。
func validModeName(m string) bool {
	return m == modeDaemon || m == modeBackend
}

// normalizeMode 规范化模式名（去空白、转小写）。
func normalizeMode(m string) string {
	return strings.ToLower(strings.TrimSpace(m))
}

// modeLabel 返回模式的中文展示名（启动日志与交互菜单共用）。
func modeLabel(m string) string {
	switch m {
	case modeBackend:
		return "backend（管理后端）"
	case modeDaemon:
		return "daemon（节点守护进程）"
	}
	return m
}

// modeState 是 {data}/mode.json 的内容：记住用户上次选择的模式。
type modeState struct {
	Mode     string `json:"mode"`
	ChosenAt int64  `json:"chosenAt"`
}

// isBackendMode 判断当前进程是否运行在管理后端模式。
func (d *Daemon) isBackendMode() bool { return d.Mode == modeBackend }

// handleModeSwitch 切换运行模式（管理员）：写入 {data}/mode.json，重启后生效。
//
//	POST /api/mode/switch  body: {"mode":"daemon"|"backend"}
//
// 运行中不热切换：daemon 已加载实例/兼容层，backend 未加载，热切换会让状态半新
// 半旧。这里只落盘选择，由运维/前端在重启后生效；命令行 -mode 仍优先于该选择。
func (d *Daemon) handleModeSwitch(w http.ResponseWriter, r *http.Request) {
	// daemon 模式经 d.auth 进入（此处再校验管理员）；backend 模式由 adminAuth
	// 包装（进入时已是管理员）。两种模式都只允许管理员。
	if id := identityOf(r); id == nil || !id.isAdmin {
		writeError(w, http.StatusForbidden, "切换运行模式需要管理员权限")
		return
	}
	var body struct {
		Mode string `json:"mode"`
	}
	if err := parseJSONBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式错误: "+err.Error())
		return
	}
	mode := normalizeMode(body.Mode)
	if !validModeName(mode) {
		writeError(w, http.StatusBadRequest, "mode 无效（须为 daemon 或 backend）: "+body.Mode)
		return
	}
	if err := saveModeChoice(d.DataDir, mode); err != nil {
		writeError(w, http.StatusInternalServerError, "保存运行模式失败: "+err.Error())
		return
	}
	d.auditLogf("模式 | 管理员 %s 将运行模式切换为 %s（重启后生效）", identityName(r), mode)
	writeOK(w, map[string]any{
		"mode":            mode,
		"restartRequired": true,
		"message":         "已保存运行模式，重启进程后生效；命令行 -mode 或配置文件 mode 的优先级更高，会覆盖该选择",
	})
}

// modeStatePath 返回模式选择文件的路径。
func modeStatePath(dataDir string) string {
	return filepath.Join(dataDir, modeStateFile)
}

// loadSavedMode 读取上次交互选择的模式；文件不存在/损坏/内容非法时返回空串。
func loadSavedMode(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	data, err := os.ReadFile(modeStatePath(dataDir))
	if err != nil {
		return ""
	}
	var st modeState
	if err := json.Unmarshal(data, &st); err != nil {
		return ""
	}
	m := normalizeMode(st.Mode)
	if !validModeName(m) {
		return ""
	}
	return m
}

// saveModeChoice 持久化交互选择的模式（0600 原子写）。
func saveModeChoice(dataDir, mode string) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("创建数据目录失败: %w", err)
	}
	data, err := json.MarshalIndent(modeState{Mode: mode, ChosenAt: timesys.Now().UnixMilli()}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(modeStatePath(dataDir), data, 0o600)
}

// modePromptable 判断当前是否适合交互式选择模式。
// 抽成变量便于测试固定行为（测试进程的标准输入可能是终端，直接读会挂起）。
var modePromptable = stdinIsTerminal

// stdinIsTerminal 判断标准输入是否连接终端（决定能否交互式选择模式）。
func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// resolveMode 解析本次运行模式，返回模式名与选择来源（写入启动日志）。
//
// 命令行写了非法值或配置文件写了非法值都直接报错（不静默回退），
// 否则用户以为切到了 backend，实际还在 daemon 上跑实例。
func resolveMode(flagValue string, cfg *Config, dataDir string) (mode, source string, err error) {
	if v := normalizeMode(flagValue); v != "" {
		if !validModeName(v) {
			return "", "", fmt.Errorf("mode 无效: %q（须为 daemon 或 backend）", flagValue)
		}
		return v, "命令行 -mode", nil
	}
	if cfg != nil {
		if v := normalizeMode(cfg.Mode); v != "" {
			if !validModeName(v) {
				return "", "", fmt.Errorf("配置项 mode 无效: %q（须为 daemon 或 backend）", cfg.Mode)
			}
			return v, "配置文件 mode", nil
		}
	}
	if v := loadSavedMode(dataDir); v != "" {
		return v, "已保存的选择 " + modeStatePath(dataDir), nil
	}
	// 没有任何来源：只能在终端里问用户；非交互环境按 daemon 继续。
	if modePromptable() {
		chosen, ok := promptModeChoice(os.Stderr, os.Stdin, modePromptTimeout)
		if ok {
			if serr := saveModeChoice(dataDir, chosen); serr != nil {
				alog.Printf("警告: 保存运行模式选择失败: %v（本次仍按 %s 运行）", serr, chosen)
			} else {
				alog.Printf("运行模式已保存到 %s（下次启动自动沿用；可用 -mode 临时覆盖）", modeStatePath(dataDir))
			}
			return chosen, "首次启动交互选择", nil
		}
	}
	return modeDaemon, "默认（未指定 -mode、配置 mode 或历史选择）", nil
}

// promptModeChoice 在终端上让用户二选一。
//
// 返回 (模式, 是否完成选择)：超时或读失败时 ok=false，调用方按默认模式继续。
// 输入 1/2、daemon/backend（大小写不敏感）均可，直接回车按 1（daemon）。
func promptModeChoice(out io.Writer, in io.Reader, timeout time.Duration) (string, bool) {
	if out != nil {
		fmt.Fprintln(out, "")
		fmt.Fprintln(out, "==============================================================")
		fmt.Fprintln(out, " 未检测到运行模式，请选择本程序要扮演的角色：")
		fmt.Fprintln(out, "   1) daemon  节点守护进程 —— 托管实例、提供节点 API，可被后端发现/配对")
		fmt.Fprintln(out, "   2) backend 管理后端   —— 连接一个或多个 Daemon（需 Daemon 管理员账户）")
		fmt.Fprintf(out, " 请输入 1 或 2（回车默认 1；%d 秒未选择自动按 1 继续）: ",
			int(timeout/time.Second))
	}
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		// 单行读取：终端被关闭/超时退出时该 goroutine 会被进程退出回收，
		// 不会阻塞启动流程。
		line, err := bufio.NewReader(in).ReadString('\n')
		ch <- result{line, err}
	}()
	pick := modeDaemon
	if timeout <= 0 {
		timeout = modePromptTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		if out != nil {
			fmt.Fprintln(out, "")
		}
		switch normalizeMode(r.line) {
		case "2", "backend", "b", "后端":
			pick = modeBackend
		default:
			pick = modeDaemon
		}
		return pick, r.err == nil || normalizeMode(r.line) != ""
	case <-timer.C:
		if out != nil {
			fmt.Fprintf(out, "\n（%d 秒未输入，按 daemon 模式继续）\n", int(timeout/time.Second))
		}
		return modeDaemon, false
	}
}
