package internal

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"
)

func getenv(k, d string) string {
	v := os.Getenv(k)
	if v == "" {
		return d
	}
	return v
}

var upgrader = websocket.Upgrader{
	// NOTE: Origin checks are not a security boundary on their own for non-browser clients.
	// We also require an explicit token.
	CheckOrigin: sameHostOrigin,
}

func sameHostOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func isPlaceholderTerminalToken(value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return false
	}
	return v == "changeme" ||
		v == "change-me" ||
		v == "change_me" ||
		v == "change-me-terminal-token" ||
		strings.HasPrefix(v, "change-me")
}

func terminalSharedToken() string {
	token := getenv("FLEET_TERMINAL_TOKEN", "")
	if token == "" {
		token = getenv("AGENT_TERMINAL_TOKEN", "")
	}
	if token == "" {
		token = getenv("TERM_TOKEN", "")
	}
	return strings.TrimSpace(token)
}

func terminalListenAddr() string {
	return resolveTerminalListenAddr(getenv("FLEET_TERMINAL_LISTEN", "auto:18080"))
}

// TerminalFirewallPort uses the same opt-in and listen settings as the server.
// A loopback-only Console does not need an inbound firewall exception.
func TerminalFirewallPort() (int, bool, error) {
	token := terminalSharedToken()
	if token == "" || isPlaceholderTerminalToken(token) {
		return 0, false, nil
	}
	host, rawPort, err := net.SplitHostPort(terminalListenAddr())
	if err != nil {
		return 0, false, fmt.Errorf("cannot determine Console port: %w", err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return 0, false, fmt.Errorf("invalid Console listen port %q", rawPort)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return 0, false, nil
	}
	return port, true, nil
}

func resolveTerminalListenAddr(value string) string {
	listen := strings.TrimSpace(value)
	if listen == "" {
		listen = "auto:18080"
	}
	if strings.HasPrefix(strings.ToLower(listen), "auto:") {
		parts := strings.SplitN(listen, ":", 2)
		port := ""
		if len(parts) == 2 {
			port = strings.TrimSpace(parts[1])
		}
		if port == "" {
			port = "18080"
		}
		return net.JoinHostPort(terminalSSHTarget(), port)
	}
	return listen
}

func terminalTokenFromRequest(r *http.Request) string {
	return strings.TrimSpace(r.Header.Get("X-Fleet-Terminal-Token"))
}

func commandPath(candidates ...string) string {
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	return ""
}

// Console authentication is separate from agent transport and deployment SSH.
// Legacy "auto" settings also use local login, regardless of distro or SSH policy.
func prefersSSHConsoleBackend() bool {
	return strings.EqualFold(strings.TrimSpace(getenv("FLEET_TERMINAL_BACKEND", "login")), "ssh")
}

func loginCommand() *exec.Cmd {
	loginPath := commandPath("/bin/login", "/usr/bin/login", "login")
	agettyPath := commandPath("/sbin/agetty", "/usr/sbin/agetty", "agetty")
	if loginPath == "" {
		loginPath = "/bin/login"
	}

	if os.Geteuid() == 0 {
		if agettyPath != "" && prefersSSHConsoleBackend() {
			if self, err := os.Executable(); err == nil && self != "" {
				// The login program is this installed agent and agetty is resolved from fixed system tool names.
				// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
				return exec.Command(
					agettyPath,
					"--noclear",
					"--login-program", self,
					"--login-options", "terminal-ssh-login \\u",
					"-",
					"xterm",
				)
			}
		}
		if agettyPath != "" {
			// agetty and login are resolved from fixed system tool names with fixed arguments.
			// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
			return exec.Command(agettyPath, "--noclear", "--login-program", loginPath, "-", "xterm")
		}
		// login is resolved from fixed system tool names and receives no arguments.
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		return exec.Command(loginPath)
	}
	if agettyPath != "" {
		return exec.Command("sudo", "-n", agettyPath, "--noclear", "--login-program", loginPath, "-", "xterm")
	}
	return exec.Command("sudo", "-n", loginPath)
}

func terminalSSHTarget() string {
	if target := strings.TrimSpace(os.Getenv("FLEET_TERMINAL_SSH_HOST")); target != "" {
		return target
	}
	if target := firstIPv4FromHostnameI(); target != "" {
		return target
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() {
					continue
				}
				if v4 := ip.To4(); v4 != nil {
					return v4.String()
				}
			}
		}
	}
	return "127.0.0.1"
}

func firstIPv4FromHostnameI() string {
	hostnamePath := commandPath("/usr/bin/hostname", "/bin/hostname", "hostname")
	if hostnamePath == "" {
		return ""
	}
	// hostname is resolved from fixed system tool names and is invoked with a fixed flag.
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	out, err := exec.Command(hostnamePath, "-I").Output()
	if err != nil {
		return ""
	}
	for _, field := range strings.Fields(string(out)) {
		ip := net.ParseIP(strings.TrimSpace(field))
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
	}
	return ""
}

func terminalSSHCommand(username string) *exec.Cmd {
	sshPath := commandPath("/usr/bin/ssh", "/bin/ssh", "ssh")
	if sshPath == "" {
		sshPath = "ssh"
	}
	// ssh resolves a fixed system tool name. User and host are separate operands and host keys must be trusted.
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	return exec.Command(
		sshPath,
		"-tt",
		"-o", "LogLevel=ERROR",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "PreferredAuthentications=password,keyboard-interactive",
		"-o", "PubkeyAuthentication=no",
		"-o", "NumberOfPasswordPrompts=3",
		"-l", username, "--", terminalSSHTarget(),
	)
}

func RunTerminalSSHLoginFromArgs(args []string) bool {
	if len(args) < 2 || args[1] != "terminal-ssh-login" {
		return false
	}
	if len(args) < 3 {
		os.Exit(2)
	}
	username := strings.TrimSpace(args[2])
	if username == "" || strings.HasPrefix(username, "-") || strings.ContainsAny(username, "\x00\r\n") {
		os.Exit(2)
	}

	cmd := terminalSSHCommand(username)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		os.Exit(1)
	}
	os.Exit(0)
	return true
}

func relayTerminalOutput(terminal io.Reader, sessionDone <-chan struct{}, running func() bool, send func([]byte) error) {
	buf := make([]byte, 8192)
	for {
		n, err := terminal.Read(buf)
		if n > 0 && send(buf[:n]) != nil {
			return
		}
		if err == nil {
			continue
		}
		if !errors.Is(err, syscall.EIO) {
			return
		}

		// util-linux login can close and reopen the PTY slave after agetty.
		// The master reports EIO during that interval and after process exit.
		retry := time.NewTimer(25 * time.Millisecond)
		select {
		case <-sessionDone:
			retry.Stop()
			return
		case <-retry.C:
		}
		if !running() {
			return
		}
	}
}

func startLoginPTY() (*os.File, func() bool, func(), error) {
	cmd := loginCommand()
	if os.Geteuid() == 0 && !prefersSSHConsoleBackend() {
		_, selinux := os.Stat("/sys/fs/selinux/enforce")
		_, systemd := os.Stat("/run/systemd/system")
		if selinux == nil && systemd == nil {
			return startSystemdLoginPTY(cmd)
		}
	}

	master, err := pty.Start(cmd)
	if err != nil {
		return nil, nil, nil, err
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	running := func() bool {
		select {
		case <-done:
			return false
		default:
			return true
		}
	}
	return master, running, func() { master.Close() }, nil
}

func startSystemdLoginPTY(login *exec.Cmd) (*os.File, func() bool, func(), error) {
	// Starting getty directly would inherit the agent's SELinux domain.
	// PID 1 can start getty in its normal domain and PAM can then open the user shell.
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, nil, nil, err
	}
	unit := fmt.Sprintf("fleet-console-%x.service", id)
	master, tty, err := pty.Open()
	if err != nil {
		return nil, nil, nil, err
	}
	defer tty.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// PID 1 can open a login PTY with the user terminal type. A PTY
	// allocated by the agent service has the generic devpts_t type.
	if output, err := exec.CommandContext(ctx, "chcon", "-t", "user_devpts_t", "--", tty.Name()).CombinedOutput(); err != nil {
		master.Close()
		return nil, nil, nil, fmt.Errorf("label local login PTY: %w: %s", err, strings.TrimSpace(string(output)))
	}

	runSystemctl := func(args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "systemctl", args...).Run()
	}
	stop := func() {
		_ = runSystemctl("stop", unit)
		_ = master.Close()
	}
	args := []string{"--quiet", "--collect", "--no-ask-password", "--service-type=exec", "--unit=" + unit,
		"-p", "TimeoutStartSec=5s", "-p", "TTYPath=" + tty.Name(), "-p", "StandardInput=tty-fail",
		"-p", "StandardOutput=tty", "-p", "StandardError=tty", "--", login.Path}
	args = append(args, login.Args[1:]...)
	if output, err := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput(); err != nil {
		stop()
		return nil, nil, nil, fmt.Errorf("start local login service: %w: %s", err, strings.TrimSpace(string(output)))
	}
	running := func() bool { return runSystemctl("is-active", "--quiet", unit) == nil }
	return master, running, stop, nil
}

func StartTerminalServer() {
	// Terminal feature is intentionally opt-in.
	// Back-compat env var names:
	// - preferred: FLEET_TERMINAL_TOKEN (agent-side)
	// - legacy:   AGENT_TERMINAL_TOKEN (server-side name; some deploys reused it)
	// - legacy:   TERM_TOKEN (older helper environments)
	token := terminalSharedToken()
	if token == "" {
		log.Println("Terminal server disabled (set FLEET_TERMINAL_TOKEN)")
		return
	}
	if isPlaceholderTerminalToken(token) {
		log.Println("Terminal server disabled (FLEET_TERMINAL_TOKEN is a placeholder)")
		return
	}
	listenAddr := terminalListenAddr()
	tlsCert := strings.TrimSpace(os.Getenv("FLEET_TERMINAL_TLS_CERT"))
	tlsKey := strings.TrimSpace(os.Getenv("FLEET_TERMINAL_TLS_KEY"))
	if (tlsCert == "") != (tlsKey == "") {
		log.Println("Terminal server disabled (both FLEET_TERMINAL_TLS_CERT and FLEET_TERMINAL_TLS_KEY are required)")
		return
	}

	if tlsCert == "" {
		host, _, err := net.SplitHostPort(listenAddr)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			log.Println("Terminal server disabled (TLS is required for non-loopback connections)")
			return
		}
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/terminal/ws", func(w http.ResponseWriter, r *http.Request) {
		got := terminalTokenFromRequest(r)
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		// VMware-console style: always present a real login prompt. agetty is
		// preferred because direct login(1) can attach silently on some RHEL PTYs.
		ptmx, running, stop, err := startLoginPTY()
		if err != nil {
			log.Printf("Cannot start Console login: %v", err)
			// Best-effort error to the client before closing.
			conn.WriteMessage(websocket.TextMessage, []byte("[ERROR] Cannot start login. Ensure agent runs as root or allow sudo NOPASSWD for login/agetty.\r\n"))
			return
		}
		defer stop()
		sessionDone := make(chan struct{})
		defer close(sessionDone)

		// PTY → Browser
		go func() {
			defer conn.Close()
			relayTerminalOutput(ptmx, sessionDone, running, func(data []byte) error {
				return conn.WriteMessage(websocket.BinaryMessage, data)
			})
		}()

		// Browser → PTY
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				break
			}
			ptmx.Write(msg)
		}
	})

	server := &http.Server{Addr: listenAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
	if tlsCert != "" {
		log.Printf("Terminal listening with TLS on %s/terminal/ws", listenAddr)
		go func() {
			if err := server.ListenAndServeTLS(tlsCert, tlsKey); err != nil {
				log.Printf("Terminal TLS server stopped: %v", err)
			}
		}()
		return
	}
	log.Printf("Terminal listening on %s/terminal/ws", listenAddr)
	go func() {
		if err := server.ListenAndServe(); err != nil {
			log.Printf("Terminal server stopped: %v", err)
		}
	}()
}
