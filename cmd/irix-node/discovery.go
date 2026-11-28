// Daemon 自动发现（局域网）：UDP 信标 + 主动探测。
//
// 协议是自有的极简 UDP 文本/JSON，只用标准库（不引入 mDNS 依赖）：
//
//	探测（后端 → 广播/单播）：载荷恰好为 "IRIX-DISCOVER/1"
//	应答（Daemon → 单播）：一行 JSON（discoveryAnnouncement），最大 1 KiB
//	信标（Daemon → 广播）：同一行 JSON，每 5 秒一次，便于后端被动收集
//
// 端口默认 12347（pairing.port / backend.discoveryPort 可改）。
// 应答只含节点 id/名称/版本/API 地址/是否可配对，不含任何凭据：
// 真正的配对仍必须出示配对码（POST /api/pair/claim），然后用管理员账户登录。
//
// 安全性说明：
//   - 信标/探测都是「谁都能发、谁都能收」的明文 UDP，因此它只用来**发现**，
//     绝不用来鉴权；配对码与管理员凭据走 HTTP（建议开 TLS）。
//   - 应答内容不含内网拓扑以外的信息，且可被 pairing.discovery=false 关闭。
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// defaultDiscoveryPort 自动发现默认 UDP 端口。
	defaultDiscoveryPort = 12347
	// discoveryProto 协议标识（应答里的 proto 字段）。
	discoveryProto = "irix-daemon"
	// discoveryVersion 协议版本。
	discoveryVersion = 1
	// discoveryProbe 主动探测载荷（精确匹配才应答，避免误触发）。
	discoveryProbe = "IRIX-DISCOVER/1"
	// discoveryBeaconInterval 信标间隔。
	discoveryBeaconInterval = 5 * time.Second
	// discoveryMaxPacket 单个 UDP 包读取上限。
	discoveryMaxPacket = 2048
	// discoveryDefaultTimeout 后端扫描默认等待时间。
	discoveryDefaultTimeout = 1500 * time.Millisecond
)

// discoveryAnnouncement Daemon 的发现应答/信标内容（公开信息，不含凭据）。
type discoveryAnnouncement struct {
	Proto             string `json:"proto"`                   // 恒为 irix-daemon
	Version           int    `json:"ver"`                     // 协议版本
	ID                string `json:"id"`                      // 节点 uuid
	Name              string `json:"name"`                    // 节点名（默认主机名）
	Hostname          string `json:"hostname,omitempty"`      // 主机名
	OS                string `json:"os,omitempty"`            // 操作系统
	NodeVersion       string `json:"nodeVersion"`             // 节点版本号
	Address           string `json:"address"`                 // API 基址（含 scheme）
	Port              int    `json:"port"`                    // API 端口
	TLS               string `json:"tls"`                     // off | auto | manual
	Pairing           bool   `json:"pairing"`                 // 是否接受配对
	RequiresPairToken bool   `json:"requiresPairToken"`       // 非内网管理员登录是否必须配对令牌
	DiscoveryPort     int    `json:"discoveryPort,omitempty"` // 本节点使用的发现端口
}

// discoveredDaemon 后端扫描到的候选节点：应答本体 + 实际回包来源。
type discoveredDaemon struct {
	discoveryAnnouncement
	Source string `json:"source"` // 实际回包来源（IP:端口）
}

// discoveryService Daemon 侧发现服务（一个 UDP 监听 + 读循环 + 信标循环）。
type discoveryService struct {
	conn *net.UDPConn
	port int
	d    *Daemon

	closeOnce sync.Once
	done      chan struct{}
}

// startDiscovery 在 addr（如 "0.0.0.0:12347"）上启动发现服务。
// 返回的服务由 stopPairing 关闭；监听失败时返回错误（调用方只告警）。
func (d *Daemon) startDiscovery(addr string) (*discoveryService, error) {
	udpAddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, fmt.Errorf("发现服务地址无效 %q: %w", addr, err)
	}
	conn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("发现服务监听 %s 失败: %w", addr, err)
	}
	s := &discoveryService{conn: conn, port: conn.LocalAddr().(*net.UDPAddr).Port, d: d, done: make(chan struct{})}
	if err := conn.SetReadBuffer(1 << 20); err != nil {
		alog.Printf("提示: 发现服务读缓冲设置失败（%v），大量信标时可能丢包", err)
	}
	safeGo("发现服务读循环", s.readLoop)
	safeGo("发现服务信标", s.beaconLoop)
	return s, nil
}

// stop 关闭发现服务并等待循环退出（幂等）。
func (s *discoveryService) stop() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		_ = s.conn.Close()
		close(s.done)
	})
}

// localAddr 返回实际监听地址（测试与日志使用）。
func (s *discoveryService) localAddr() string {
	if s == nil || s.conn == nil {
		return ""
	}
	return s.conn.LocalAddr().String()
}

// readLoop 接收探测包并单播应答。
// 读超时用于周期性检查退出信号，不会漏包（没有读操作时包会留在内核缓冲）。
func (s *discoveryService) readLoop() {
	buf := make([]byte, discoveryMaxPacket)
	for {
		select {
		case <-s.done:
			return
		default:
		}
		if err := s.conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return
		}
		n, src, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return // 连接已关闭
		}
		if string(buf[:n]) != discoveryProbe {
			continue // 静默丢弃非本协议载荷
		}
		payload, err := json.Marshal(s.d.discoveryAnnouncement())
		if err != nil {
			continue
		}
		if _, err := s.conn.WriteToUDP(payload, src); err != nil {
			continue
		}
	}
}

// beaconLoop 周期性向广播地址发送信标（后端可被动收集，不必主动扫）。
func (s *discoveryService) beaconLoop() {
	ticker := time.NewTicker(discoveryBeaconInterval)
	defer ticker.Stop()
	// 启动立即发一轮，避免后端要等 5 秒才看到节点。
	s.beacon()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			s.beacon()
		}
	}
}

// beacon 向全部广播地址发送一次信标。
func (s *discoveryService) beacon() {
	if s.d == nil || s.d.pairing == nil || !s.d.pairing.enabled {
		return
	}
	payload, err := json.Marshal(s.d.discoveryAnnouncement())
	if err != nil {
		return
	}
	for _, target := range discoveryBroadcastTargets(s.port) {
		addr, err := net.ResolveUDPAddr("udp4", target)
		if err != nil {
			continue
		}
		// 单播目标（127.0.0.1）失败无所谓，广播目标失败也继续。
		_, _ = s.conn.WriteToUDP(payload, addr)
	}
}

// discoveryAnnouncement 组装本节点的发现应答。
func (d *Daemon) discoveryAnnouncement() discoveryAnnouncement {
	hostname, _ := hostName()
	ann := discoveryAnnouncement{
		Proto:       discoveryProto,
		Version:     discoveryVersion,
		ID:          d.UUID,
		Name:        hostname,
		Hostname:    hostname,
		OS:          runtime.GOOS,
		NodeVersion: Version,
		Port:        d.Port,
		TLS:         d.tlsModeValue(),
	}
	if ann.Name == "" {
		ann.Name = "IriX 节点"
	}
	p := d.pairing
	if p != nil {
		ann.Pairing = p.enabled
		ann.RequiresPairToken = p.requirePairToken
		ann.DiscoveryPort = p.discoveryPort
		ann.Address = p.pairingAddress()
	}
	if ann.Address == "" {
		scheme := "http"
		if d.tlsFingerprintValue() != "" {
			scheme = "https"
		}
		ann.Address = scheme + "://" + d.publicAddr()
	}
	return ann
}

// tlsModeValue 读取当前 TLS 模式（off/auto/manual）。
func (d *Daemon) tlsModeValue() string {
	d.tlsMu.RLock()
	defer d.tlsMu.RUnlock()
	if d.tlsMode == "" {
		return "off"
	}
	return d.tlsMode
}

// hostName 读取主机名（失败返回空串）。
func hostName() (string, error) {
	name, err := os.Hostname()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(name), nil
}

// discoveryBroadcastTargets 返回本机全部广播目标 + 环回单播（同机部署）。
func discoveryBroadcastTargets(port int) []string {
	p := strconv.Itoa(port)
	set := map[string]bool{
		net.JoinHostPort("255.255.255.255", p): false,
		net.JoinHostPort("127.0.0.1", p):       false,
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, ifi := range ifaces {
			if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := ifi.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipnet, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				ip4 := ipnet.IP.To4()
				mask := ipnet.Mask
				if ip4 == nil || len(mask) != 4 {
					continue
				}
				b := make(net.IP, 4)
				for i := 0; i < 4; i++ {
					b[i] = ip4[i] | ^mask[i]
				}
				set[net.JoinHostPort(b.String(), p)] = false
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// scanDaemons 在局域网内探测 Daemon（默认 1.5 秒等待）。
func scanDaemons(port int, timeout time.Duration) ([]discoveredDaemon, error) {
	return scanDaemonsAt(discoveryBroadcastTargets(port), timeout)
}

// scanDaemonsAt 向指定目标发探测并收集应答（测试可只指向 127.0.0.1）。
//
// 探测包发两轮（首轮 + 1/3 超时处重发），降低 UDP 丢包导致的漏发现。
func scanDaemonsAt(targets []string, timeout time.Duration) ([]discoveredDaemon, error) {
	if timeout <= 0 {
		timeout = discoveryDefaultTimeout
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("发现扫描套接字创建失败: %w", err)
	}
	defer conn.Close()
	if err := conn.SetReadBuffer(1 << 20); err != nil {
		alog.Printf("提示: 发现扫描读缓冲设置失败（%v）", err)
	}
	payload := []byte(discoveryProbe)
	send := func() {
		for _, t := range targets {
			addr, err := net.ResolveUDPAddr("udp4", t)
			if err != nil {
				continue
			}
			_, _ = conn.WriteToUDP(payload, addr)
		}
	}
	send()
	deadline := time.Now().Add(timeout)
	resend := time.Now().Add(timeout / 3)
	resent := false
	buf := make([]byte, discoveryMaxPacket)
	seen := map[string]bool{}
	var out []discoveredDaemon
	for {
		now := time.Now()
		if !resent && !now.Before(resend) {
			send()
			resent = true
		}
		if !now.Before(deadline) {
			break
		}
		next := deadline
		if !resent && resend.Before(next) {
			next = resend
		}
		_ = conn.SetReadDeadline(next)
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return out, nil
		}
		var ann discoveryAnnouncement
		if err := json.Unmarshal(buf[:n], &ann); err != nil {
			continue
		}
		if ann.Proto != discoveryProto || ann.Version != discoveryVersion {
			continue
		}
		key := ann.ID
		if key == "" {
			key = src.String()
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		// 自报地址可能是 0.0.0.0 / 127.0.0.1（监听全部网卡或本机部署），
		// 回包来源 IP 才是后端真正可达的地址。
		fixAnnouncementAddress(&ann, src)
		out = append(out, discoveredDaemon{discoveryAnnouncement: ann, Source: src.String()})
	}
	return out, nil
}

// fixAnnouncementAddress 用回包来源 IP 修正应答里的不可达地址。
func fixAnnouncementAddress(ann *discoveryAnnouncement, src *net.UDPAddr) {
	if src == nil || src.IP == nil || src.IP.IsUnspecified() {
		return
	}
	scheme := "http"
	if ann.TLS == "auto" || ann.TLS == "manual" || ann.TLS == "https" {
		scheme = "https"
	}
	port := ann.Port
	if port <= 0 {
		port = 12346
	}
	host := ""
	if u, err := parseAnnouncementHost(ann.Address); err == nil {
		host = u
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "127.0.0.1" || host == "localhost" {
		ann.Address = fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(src.IP.String(), strconv.Itoa(port)))
	}
}

// parseAnnouncementHost 取出应答地址里的主机名（仅用于判断是否可用）。
func parseAnnouncementHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("空地址")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	return u.Hostname(), nil
}
