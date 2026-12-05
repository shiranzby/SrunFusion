package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

// One process-wide reader services every page. Tickers never spawn readers.
type inputLine struct {
	value string
	err   error
}

var inputOnce sync.Once
var inputLines chan inputLine

func stdinLines() <-chan inputLine {
	inputOnce.Do(func() {
		inputLines = make(chan inputLine)
		go func() {
			reader := bufio.NewReader(os.Stdin)
			defer close(inputLines)
			for {
				line, err := reader.ReadString('\n')
				if line != "" {
					inputLines <- inputLine{strings.TrimRight(line, "\r\n"), nil}
				}
				if err != nil {
					inputLines <- inputLine{"", err}
					return
				}
			}
		}()
	})
	return inputLines
}

func consoleAsk(prompt string) (string, error) {
	fmt.Fprint(os.Stdout, prompt)
	line, ok := <-stdinLines()
	if !ok {
		return "", io.EOF
	}
	return strings.TrimSpace(line.value), line.err
}

func consolePassword(prompt string) (string, error) {
	if err := TerminalEcho(false); err != nil {
		return "", errors.New("当前终端无法关闭密码回显，请通过交互SSH终端设置密码")
	}
	defer func() { _ = TerminalEcho(true); fmt.Fprintln(os.Stdout) }()
	interrupt := make(chan os.Signal, 2)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupt)
	fmt.Fprint(os.Stdout, prompt)
	select {
	case line, ok := <-stdinLines():
		if !ok {
			return "", io.EOF
		}
		return line.value, line.err
	case <-interrupt:
		return "", errors.New("已取消密码输入")
	}
}

func tty() bool {
	_, _, err := TerminalInfo()
	return err == nil
}
func screenSize() (int, int) {
	columns, rows, err := TerminalInfo()
	if err == nil && columns > 0 && rows > 0 {
		return columns, rows
	}
	return 80, 24
}

// Query terminal geometry once, then only after a resize notification.
func cachedScreenSize() (func() (int, int), func()) {
	columns, rows := screenSize()
	changed := make(chan os.Signal, 1)
	if resize := ResizeSignal(); resize != nil {
		signal.Notify(changed, resize)
	}
	return func() (int, int) {
		select {
		case <-changed:
			columns, rows = screenSize()
		default:
		}
		return columns, rows
	}, func() { signal.Stop(changed) }
}

func cleanText(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
}
func clipLine(value string, width int) string {
	var b strings.Builder
	used := 0
	for _, r := range cleanText(value) {
		w := 1
		if r >= 0x2e80 {
			w = 2
		}
		if used+w > width {
			break
		}
		b.WriteRune(r)
		used += w
	}
	return b.String()
}

type lineRenderer struct {
	previous      []string
	columns, rows int
	initialized   bool
}

func (r *lineRenderer) update(value string, columns, rows int, preserveCursor bool) string {
	lines := strings.Split(value, "\n")
	if rows > 0 && len(lines) > rows {
		lines = lines[:rows]
	}
	for i := range lines {
		if columns > 0 {
			lines[i] = clipLine(lines[i], columns-1)
		}
	}
	full := !r.initialized || r.columns != columns || r.rows != rows
	old := r.previous
	var b strings.Builder
	if full {
		b.WriteString("\x1b[H\x1b[2J")
		old = nil
	}
	count := len(lines)
	if len(old) > count {
		count = len(old)
	}
	for i := 0; i < count; i++ {
		current := ""
		if i < len(lines) {
			current = lines[i]
		}
		if i >= len(old) || current != old[i] {
			fmt.Fprintf(&b, "\x1b[%d;1H%s\x1b[K", i+1, current)
		}
	}
	r.previous = lines
	r.columns = columns
	r.rows = rows
	r.initialized = true
	result := b.String()
	if preserveCursor && !full && result != "" {
		result = "\x1b7" + result + "\x1b8"
	}
	return result
}

func serviceLabel(snapshot M) string {
	if !boolean(snapshot, "service_running", text(snapshot, "state", "") == "online") {
		return "停止"
	}
	switch text(snapshot, "state", "") {
	case "degraded":
		return "部分线路重连中"
	case "waiting_for_real_time":
		return "等待真实校时"
	case "getting_network_time":
		return "正在取时"
	case "wired_srun3_time_bootstrap":
		return "临时拨号取时"
	default:
		return "运行中"
	}
}
func enabledLabel(enabled bool) string {
	if enabled {
		return "开启"
	}
	return "关闭"
}

func renderMainMenu(snapshot M) string {
	sessions := objectList(snapshot["sessions"])
	online := 0
	for _, row := range sessions {
		if boolean(row, "up", false) {
			online++
		}
	}
	return fmt.Sprintf("\n========== SrunFusion 管理 v%s ==========\n  服务: %s    自启: %s    在线线路: %d/%d\n\n  1) 启动连接\n  2) 断开连接\n  3) 账号连接配置\n  4) 查看日志\n  5) 监控面板\n  6) 安装开机自启\n  7) 卸载服务\n  8) 设置时间\n  9) 重新连接\n  0) 退出\n========================================\n", Version, serviceLabel(snapshot), enabledLabel(boolean(snapshot, "autostart_enabled", false)), online, len(sessions))
}

func ensureAutostart(configPath string, ask func(string) (string, error), out io.Writer,
	status func(string) M, action func(string, string, bool) (M, error)) error {
	current := status(configPath)
	if boolean(current, "installed", false) {
		if boolean(current, "enabled", false) {
			fmt.Fprintln(out, "开机自启已安装并启用，无需重复安装。")
		} else {
			if _, err := action("enable", configPath, false); err != nil {
				return err
			}
			fmt.Fprintln(out, "服务已安装，现已启用开机自启。")
		}
		if boolean(current, "running", false) {
			fmt.Fprintln(out, "当前连接保持；服务运行中。")
		} else {
			fmt.Fprintln(out, "当前连接保持；服务未运行，可用菜单 1 启动。")
		}
		return nil
	}
	answer, err := ask("现在启动服务？[Y/n]: ")
	if err != nil {
		return err
	}
	start := strings.ToLower(answer) != "n" && strings.ToLower(answer) != "no"
	if _, err = action("install", configPath, start); err != nil {
		return err
	}
	fmt.Fprintln(out, "单文件与开机自启已安装。")
	return nil
}

func Menu(configPath string) error {
	for {
		snapshot, err := PublicSnapshot(configPath)
		if err != nil {
			return err
		}
		fmt.Fprint(os.Stdout, renderMainMenu(snapshot))
		choice, err := consoleAsk("请选择: ")
		if err != nil {
			return nil
		}
		switch choice {
		case "0":
			return nil
		case "1", "2", "9":
			action := map[string]string{"1": "start", "2": "stop", "9": "restart"}[choice]
			_, err = ServiceAction(action, configPath, true)
			if err == nil {
				fmt.Fprintln(os.Stdout, "操作已提交，请在监控面板查看连接状态。")
			}
		case "3":
			err = Configure(configPath)
		case "4":
			err = showLogs(configPath)
		case "5":
			err = Monitor(configPath)
		case "6":
			err = ensureAutostart(configPath, consoleAsk, os.Stdout, ServiceStatus, ServiceAction)
		case "7":
			var confirm string
			confirm, err = consoleAsk("确认卸载服务？输入 yes 确认: ")
			if err == nil && confirm == "yes" {
				_, err = ServiceAction("uninstall", configPath, false)
				if err == nil {
					fmt.Fprintln(os.Stdout, "服务已卸载，主文件和账号配置保留。")
				}
			}
		case "8":
			err = TimeMenu(configPath)
		default:
			fmt.Fprintln(os.Stdout, "请选择列表中的选项。")
		}
		if err != nil {
			fmt.Fprintln(os.Stdout, "操作未完成："+err.Error())
		}
		if choice != "5" {
			if _, e := consoleAsk("\n按回车继续..."); e != nil {
				return nil
			}
		}
	}
}

func showLogs(configPath string) error {
	return ShowLogs(configPath)
}

type trafficCounter struct {
	Index    int64
	RX, TX   uint64
	Down, Up float64
}
type trafficTracker struct {
	previous map[string]trafficCounter
	at       time.Time
}

func (tracker *trafficTracker) update(counters map[string]trafficCounter, now time.Time) map[string]trafficCounter {
	result := map[string]trafficCounter{}
	elapsed := now.Sub(tracker.at).Seconds()
	for iface, current := range counters {
		old, ok := tracker.previous[iface]
		if ok && elapsed > 0 && old.Index == current.Index {
			if current.RX >= old.RX {
				current.Down = float64(current.RX-old.RX) / elapsed
			}
			if current.TX >= old.TX {
				current.Up = float64(current.TX-old.TX) / elapsed
			}
		}
		result[iface] = current
	}
	tracker.previous = counters
	tracker.at = now
	return result
}
func interfaceCounters(rows []M) map[string]trafficCounter {
	result := map[string]trafficCounter{}
	read := func(path string) uint64 {
		data, _ := os.ReadFile(path)
		value, _ := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
		return value
	}
	for _, row := range rows {
		name := text(row, "interface", "")
		if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
			continue
		}
		root := filepath.Join("/sys/class/net", name)
		result[name] = trafficCounter{Index: int64(read(filepath.Join(root, "ifindex"))), RX: read(filepath.Join(root, "statistics/rx_bytes")), TX: read(filepath.Join(root, "statistics/tx_bytes"))}
	}
	return result
}
func formatBytes(value float64) string {
	if value < 0 {
		value = 0
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	for value >= 1024 && i < len(units)-1 {
		value /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f %s", value, units[i])
	}
	return fmt.Sprintf("%.2f %s", value, units[i])
}
func durationText(seconds float64) string {
	if seconds < 0 {
		return "-"
	}
	n := int64(seconds)
	return fmt.Sprintf("%02d:%02d:%02d", n/3600, n/60%60, n%60)
}
func sessionUptime(snapshot, row M) float64 {
	if !boolean(row, "up", false) {
		return -1
	}
	if _, ok := row["uptime_seconds"]; ok {
		return number(row, "uptime_seconds", 0)
	}
	identity := text(row, "id", "")
	if identity == "" || strings.ContainsAny(identity, "/\\") {
		return -1
	}
	var owner M
	if ReadJSON(filepath.Join(text(snapshot, "runtime_dir", RuntimeRoot), identity, "owner.json"), &owner) != nil {
		return -1
	}
	if int(number(owner, "pid", 0)) != int(number(row, "pid", 0)) {
		return -1
	}
	if started := number(owner, "started_monotonic", -1); started >= 0 {
		return Mono() - started
	}
	if ticks, err := strconv.ParseFloat(text(owner, "start_ticks", ""), 64); err == nil {
		return Mono() - ticks/100 // Linux /proc uses USER_HZ ticks (100).
	}
	return -1
}
func renderMonitor(snapshot M, traffic map[string]trafficCounter, now time.Time) string {
	clock := object(snapshot["time"])
	clockText := "尚未校准"
	if boolean(clock, "synchronized", false) {
		clockText = "已校准"
	}
	if protocol := text(clock, "protocol", ""); protocol != "" {
		clockText += "/" + protocol
	}
	lines := []string{strings.Repeat("=", 64), "  SrunFusion 监控面板 v" + Version + "  (回车返回)", strings.Repeat("-", 64), fmt.Sprintf("  时间: %s  校时: %s", now.Format("01-02 15:04:05"), clockText), fmt.Sprintf("  服务: %s    自启: %s", serviceLabel(snapshot), enabledLabel(boolean(snapshot, "autostart_enabled", false)))}
	routing := object(snapshot["routing"])
	ipv6 := object(snapshot["ipv6"])
	plan := object(ipv6["plan"])
	summary := "  出口: " + text(snapshot, "physical_interface", "-") + "  负载: " + policyLabels[text(routing, "policy", "")]
	mode := text(plan, "effective_mode", text(plan, "mode", ""))
	if mode != "" {
		summary += "  IPv6: " + mode + "/" + text(ipv6, "state", "")
	}
	lines = append(lines, summary)
	rows := objectList(snapshot["sessions"])
	var rx, tx uint64
	var down, up float64
	if len(rows) == 0 {
		lines = append(lines, strings.Repeat("-", 64), "  暂无运行线路；请返回菜单配置账号或启动连接。")
	}
	for index, row := range rows {
		counter := traffic[text(row, "interface", "")]
		rx += counter.RX
		tx += counter.TX
		down += counter.Down
		up += counter.Up
		state := "停止"
		if boolean(row, "up", false) {
			state = "在线"
		} else if !boolean(row, "enabled", true) {
			state = "停用"
		} else if boolean(snapshot, "service_running", false) {
			state = "重连中"
		}
		name := text(row, "display_name", fmt.Sprintf("账号%d", index+1))
		lines = append(lines, strings.Repeat("-", 64), "  "+clipLine(name, 62)+"  "+state, fmt.Sprintf("  IPv4: %s    在线: %s", text(row, "ipv4", "无"), durationText(sessionUptime(snapshot, row))), "  IPv6: "+text(row, "ipv6", "无"), fmt.Sprintf("  下行: %s/s    上行: %s/s", formatBytes(counter.Down), formatBytes(counter.Up)), fmt.Sprintf("  流量: 下载 %s    上传 %s", formatBytes(float64(counter.RX)), formatBytes(float64(counter.TX))))
	}
	lines = append(lines, strings.Repeat("-", 64), fmt.Sprintf("  合计: 下行 %s/s    上行 %s/s", formatBytes(down), formatBytes(up)), fmt.Sprintf("  本次会话流量: 下载 %s    上传 %s", formatBytes(float64(rx)), formatBytes(float64(tx))), strings.Repeat("=", 64))
	return strings.Join(lines, "\n")
}

func livePage(draw func() (string, error), input <-chan inputLine, out io.Writer, ticks <-chan time.Time, interrupt <-chan os.Signal, size func() (int, int), cursor bool) (string, error) {
	renderer := lineRenderer{}
	fmt.Fprint(out, "\x1b[?1049h")
	if !cursor {
		fmt.Fprint(out, "\x1b[?25l")
	}
	defer fmt.Fprint(out, "\x1b[?25h\x1b[?1049l")
	for {
		page, err := draw()
		if err != nil {
			return "", err
		}
		columns, rows := size()
		first := !renderer.initialized || renderer.columns != columns || renderer.rows != rows
		update := renderer.update(page, columns, rows, cursor)
		if cursor && first {
			promptRow := len(strings.Split(page, "\n"))
			if promptRow > rows {
				promptRow = rows
			}
			update += fmt.Sprintf("\x1b[%d;9H", promptRow)
		}
		if update != "" {
			if _, err = io.WriteString(out, update); err != nil {
				return "", err
			}
		}
		select {
		case line, ok := <-input:
			if !ok || line.err == io.EOF {
				return "0", nil
			}
			return line.value, line.err
		case <-ticks:
		case <-interrupt:
			return "0", nil
		}
	}
}
func Monitor(configPath string) error {
	if !tty() {
		fmt.Fprintln(os.Stdout, "面板需要交互终端")
		return nil
	}
	tracker := trafficTracker{}
	draw := func() (string, error) {
		snapshot, err := PublicSnapshot(configPath)
		if err != nil {
			return "", err
		}
		traffic := tracker.update(interfaceCounters(objectList(snapshot["sessions"])), time.Now())
		return renderMonitor(snapshot, traffic, time.Now()), nil
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	defer signal.Stop(interrupt)
	size, stopSize := cachedScreenSize()
	defer stopSize()
	_, err := livePage(draw, stdinLines(), os.Stdout, ticker.C, interrupt, size, false)
	return err
}

func renderTimePage(c *Config, recent M, now time.Time) string {
	sources := configuredTimeSources(c)
	state := "尚未成功校时"
	if boolean(recent, "synchronized", false) {
		state = "已校准"
	} else if boolean(recent, "queried", false) {
		state = "已取得时间，尚未应用"
	}
	mode := "自定义取时"
	if strings.Join(sources, "\x00") == strings.Join(campusTimeSources, "\x00") {
		mode = "自动校园取时"
	}
	lines := []string{strings.Repeat("=", 64), "  自动校时 / 时间源设置", strings.Repeat("-", 64), "  当前时间: " + now.Format("2006-01-02 15:04:05"), "  配置模式: " + mode, "  最近取时来源: " + text(recent, "source", "暂无有效结果"), "  最近取时协议: " + text(recent, "protocol", "暂无有效结果"), "  校时状态: " + state, "  当前时间源:"}
	for i, source := range sources {
		lines = append(lines, fmt.Sprintf("    %d. %s", i+1, source))
	}
	lines = append(lines, strings.Repeat("-", 64), "  1) 自动校时", "  2) 修改时间源", "  3) 手动时间", "  0) 返回", strings.Repeat("=", 64), "请选择: ")
	return strings.Join(lines, "\n")
}
func TimeMenu(configPath string) error {
	var c *Config
	var recent M
	draw := func() (string, error) {
		var err error
		c, err = LoadConfig(configPath)
		if !Exists(configPath) {
			c, err = DefaultConfig(), nil
		}
		if err != nil {
			return "", err
		}
		snapshot, err := PublicSnapshot(configPath)
		if err != nil {
			return "", err
		}
		recent = object(snapshot["time"])
		_ = ReadJSON(filepath.Join(text(snapshot, "runtime_dir", RuntimeRoot), "time-status.json"), &recent)
		return renderTimePage(c, recent, time.Now()), nil
	}
	choice := ""
	var err error
	if tty() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		interrupt := make(chan os.Signal, 1)
		signal.Notify(interrupt, os.Interrupt)
		defer signal.Stop(interrupt)
		size, stopSize := cachedScreenSize()
		defer stopSize()
		choice, err = livePage(draw, stdinLines(), os.Stdout, ticker.C, interrupt, size, true)
	} else {
		var page string
		page, err = draw()
		if err == nil {
			fmt.Fprintln(os.Stdout, page)
			choice, err = consoleAsk("")
		}
	}
	if err != nil {
		return err
	}
	switch choice {
	case "1":
		result, e := SynchronizeNow(configPath)
		if e != nil {
			return e
		}
		if boolean(result, "synchronized", false) {
			fmt.Fprintf(os.Stdout, "校时成功：%s / %s\n", text(result, "protocol", ""), text(result, "source", ""))
		} else {
			fmt.Fprintln(os.Stdout, "未取得有效时间，请检查校园时间源。")
		}
	case "2":
		fmt.Fprintf(os.Stdout, "当前取时来源: %s / %s\n", text(recent, "source", "尚未取得"), text(recent, "protocol", "-"))
		ui := defaultConfigUI()
		if err = timeSourceSettings(c, ui, true); err != nil {
			return err
		}
		return SaveConfig(configPath, c)
	case "3":
		var value string
		value, err = consoleAsk("新时间 YYYYMMDDHHMMSS（留空取消）: ")
		if err != nil {
			return err
		}
		if value != "" {
			stamp, e := time.ParseInLocation("20060102150405", value, time.Local)
			if e != nil {
				return errors.New("请输入14位年月日时分秒")
			}
			_, err = Run("date", "-s", stamp.Format("2006-01-02 15:04:05"))
			return err
		}
	}
	return nil
}
