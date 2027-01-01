// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package sshd provides an embeddable SSH server for the nfltr agent.
//
// It uses [golang.org/x/crypto/ssh] to accept SSH connections and spawn
// a local shell (PTY on Unix) without requiring an external sshd daemon.
// The server listens on localhost only — remote access is provided by the
// existing TCP tunnel infrastructure in pkg/agent.
//
// # Authentication
//
// Four methods are supported (configured via [Config]):
//   - Password — a static password set via Config.Password
//   - Public key — authorized keys read from Config.AuthorizedKeysFile at
//     each authentication; a file that does not load refuses every key
//   - Organisation rule — Config.OrgLogin: the caller the agent handed
//     over is logged in with no key when an access rule names it, this
//     machine and this service ([OrgLogin])
//   - No auth — Config.NoAuth = true (for containerised smoke tests only)
//
// At least one method must be enabled or NoAuth must be true.
//
// # Host keys
//
// Config.HostSigner, required, is the host key of every handshake: the
// organisation machine's key with its SSH host certificate, renewed while
// the server runs (nfltr serve --ssh). There is no other host key: no file, no
// generated key, so a client never meets a key it must trust on first use.
//
// # Multi-pod compatibility
//
// The SSH server itself is stateless — all state lives in the PTY process.
// Multi-pod routing is handled by the TCP tunnel layer: the agent's ConnectTCP
// stream carries SSH traffic to whichever pod the client connects to, and
// Redis-based cross-pod relay forwards it to the correct agent pod.
package sshd

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nfltr/nfltr/internal/platform/agentenv"
	"github.com/nfltr/nfltr/internal/platform/ptypair"
)

// Config holds parameters for the embedded SSH server.
type Config struct {
	// Password is a static password for password authentication.
	// Empty disables password auth.
	Password string

	// AuthorizedKeysFile is the path to an authorized_keys file for public
	// key authentication. Empty disables pubkey auth.
	AuthorizedKeysFile string

	// OrgLogin, when set, logs in with no key the caller an organisation
	// rule names for this service; every connection then starts with the
	// agent's hand-off of its caller. With it a missing AuthorizedKeysFile,
	// or one with no key, is no error: keys are then refused until the file
	// holds one.
	OrgLogin *OrgLogin

	// NoAuth disables all authentication checks. Use only for
	// containerised smoke tests.
	NoAuth bool

	// HostSigner is the host key of each handshake (a host certificate).
	// Required.
	HostSigner func() (ssh.Signer, error)

	// Shell is the command to spawn for interactive sessions.
	// Default: $SHELL, falling back to /bin/sh (Unix) or cmd.exe (Windows).
	Shell string

	// Logger is the structured logger. When nil slog.Default() is used.
	Logger *slog.Logger
}

// The algorithms the server offers: no SHA-1, no NIST-curve ECDH, no 2048-bit
// DH, MACs only encrypt-then-MAC (x/crypto's defaults offer all of these).
// curve25519 and diffie-hellman-group16-sha512 stay for OpenSSH < 9.9 (no
// mlkem768x25519) and FIPS-mode clients (no curve25519). Checked by
// ssh-audit and an OpenSSH 8.9/9.2/10.0 + PuTTY interop matrix.
var serverAlgorithms = ssh.Config{
	KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519, ssh.KeyExchangeDH16SHA512},
	Ciphers: []string{ssh.CipherChaCha20Poly1305, ssh.CipherAES256GCM, ssh.CipherAES128GCM,
		ssh.CipherAES256CTR, ssh.CipherAES192CTR, ssh.CipherAES128CTR},
	MACs: []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM},
}

// publicKeyAuthAlgorithms are the user-key signatures accepted: x/crypto's
// defaults less ssh-rsa (SHA-1) and ssh-dss.
var publicKeyAuthAlgorithms = []string{
	ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
}

// Server is an embedded SSH server that spawns local shell sessions.
type Server struct {
	cfg    Config
	sshCfg *ssh.ServerConfig
	logger *slog.Logger
}

// New creates a Server from the given Config; ServeConn serves each
// connection.
func New(cfg Config) (*Server, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	sshCfg := &ssh.ServerConfig{Config: serverAlgorithms, PublicKeyAuthAlgorithms: publicKeyAuthAlgorithms}

	// Wire authentication callbacks.
	if cfg.NoAuth {
		sshCfg.NoClientAuth = true
	} else {
		authCount := 0
		if cfg.Password != "" {
			pw := cfg.Password
			sshCfg.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
				if subtle.ConstantTimeCompare(pass, []byte(pw)) == 1 {
					return nil, nil
				}
				return nil, fmt.Errorf("password rejected for %q", c.User())
			}
			authCount++
		}
		if path := cfg.AuthorizedKeysFile; path != "" {
			if _, err := loadAuthorizedKeys(path); err != nil && (cfg.OrgLogin == nil || !noKeysYet(err)) {
				return nil, fmt.Errorf("load authorized keys: %w", err)
			}
			// Read at each authentication, as sshd does: a key removed from
			// the file is refused on the next login.
			sshCfg.PublicKeyCallback = func(c ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
				authorizedKeys, err := loadAuthorizedKeys(path)
				if err != nil {
					logger.Warn("sshd: authorized_keys does not load, refusing every key", "error", err)
					return nil, fmt.Errorf("load authorized keys: %w", err)
				}
				opts, ok := authorizedKeys[string(pubKey.Marshal())]
				if !ok {
					return nil, fmt.Errorf("unknown public key for %q", c.User())
				}
				if opts.hasExpiry && time.Now().After(opts.expiry) {
					return nil, fmt.Errorf("public key for %q expired at %s (expiry-time)", c.User(), opts.expiry)
				}
				return &ssh.Permissions{ExtraData: map[any]any{keyOptionsKey{}: opts}}, nil
			}
			authCount++
		}
		if o := cfg.OrgLogin; o != nil {
			if o.Service == "" || o.Check == nil || o.Changed == nil {
				return nil, errors.New("sshd: OrgLogin needs its Service, Check and Changed")
			}
			authCount++
		}
		if authCount == 0 {
			return nil, errors.New("sshd: at least one of Password, AuthorizedKeysFile, OrgLogin, or NoAuth must be set")
		}
	}
	if cfg.NoAuth && cfg.OrgLogin != nil {
		return nil, errors.New("sshd: NoAuth admits everyone: not with OrgLogin")
	}

	if cfg.HostSigner == nil {
		return nil, errors.New("sshd: no HostSigner: the host key is the organisation machine's (nfltr org join)")
	}
	// No host key in sshCfg: ServeConn adds the signer's to a copy.
	return &Server{cfg: cfg, sshCfg: sshCfg, logger: logger.With("component", "sshd")}, nil
}

// noKeysYet: err is an authorized_keys file that is missing or holds no
// key line (not one with a line the server refuses).
func noKeysYet(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrNoKeys)
}

// handshakeConfig is the server configuration of one handshake: a copy of
// sshCfg holding the HostSigner's current key and, for caller (OrgLogin's
// hand-off; nil without OrgLogin), the "none" method that logs it in when
// a rule names it. The copy is safe: sshCfg holds no host key, so
// AddHostKey grows the copy's own slice.
func (s *Server) handshakeConfig(caller *Caller) (*ssh.ServerConfig, error) {
	k, err := s.cfg.HostSigner()
	if err != nil {
		return nil, err
	}
	c := *s.sshCfg
	c.AddHostKey(k)
	if caller != nil {
		c.NoClientAuth, c.NoClientAuthCallback = true, s.noneAuth(*caller)
		if s.cfg.OrgLogin.Denied != nil {
			c.KeyboardInteractiveCallback = s.deniedAuth(*caller)
		}
	}
	return &c, nil
}

// ServeConn serves one SSH connection until it ends (nfltr serve
// --ssh: a session of the agent's queue, no loopback port).
func (s *Server) ServeConn(nConn net.Conn) {
	defer nConn.Close() //nolint:errcheck

	var caller *Caller
	var changed <-chan struct{}
	if o := s.cfg.OrgLogin; o != nil {
		who, after, err := readCaller(nConn, o.Service)
		if err != nil {
			s.logger.Warn("ssh: session refused, key or no key", "error", err)
			return // no hand-off, no caller: nothing is served
		}
		caller, nConn = &who, after
		changed = o.Changed() // before the check that admits: a change after it is seen
	}
	cfg, err := s.handshakeConfig(caller)
	if err != nil {
		s.logger.Warn("ssh host key", "error", err)
		return
	}
	sshConn, chans, reqs, err := ssh.NewServerConn(nConn, cfg)
	if err != nil {
		s.logger.Debug("ssh handshake failed", "remote", nConn.RemoteAddr(), "error", err)
		return
	}
	defer sshConn.Close() //nolint:errcheck

	go ssh.DiscardRequests(reqs)

	var opts keyOptions
	ps := &procs{}
	by := "key"
	if p := sshConn.Permissions; p != nil {
		opts, _ = p.ExtraData[keyOptionsKey{}].(keyOptions)
		if until, ok := p.ExtraData[orgLoginKey{}].(time.Time); ok {
			by = "rule"
			done := make(chan struct{})
			defer close(done)
			go s.holdLogin(*caller, until, changed, func(why error) {
				s.logger.Info("ssh: the login's rule ended, session cut", "machine", caller.Machine, "why", why)
				ps.kill()
				_ = sshConn.Close()
			}, done)
		}
	}
	if caller != nil {
		s.logger.Info("ssh session started", "user", sshConn.User(), "by", by, "machine", caller.Machine, "person", caller.Person)
	} else {
		s.logger.Info("ssh session started", "user", sshConn.User(), "remote", sshConn.RemoteAddr())
	}

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported channel type")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			s.logger.Debug("channel accept error", "error", err)
			continue
		}
		go s.handleSession(ch, requests, opts, ps)
	}
}

func (s *Server) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request, opts keyOptions, ps *procs) {
	defer ch.Close()                                //nolint:errcheck
	defer func() { go ssh.DiscardRequests(reqs) }() // unread ones stop the whole connection

	shell := s.resolveShell()
	// The server's environment, so USER/LOGNAME are the local account's
	// (the client's user name is the client's to choose), less the
	// machine's key (agentenv.ForChild) and an SSH_ORIGINAL_COMMAND the
	// server process inherited.
	env := slices.DeleteFunc(agentenv.ForChild(os.Environ()), func(kv string) bool {
		return strings.HasPrefix(kv, "SSH_ORIGINAL_COMMAND=")
	})

	// Track window size for PTY resize.
	var winW, winH uint32 = 80, 24

	for req := range reqs {
		switch req.Type {
		case "pty-req":
			if opts.noPTY {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			// Parse terminal, cols, rows from the payload.
			// RFC 4254 §6.2: string term, uint32 cols, uint32 rows, ...
			if len(req.Payload) > 4 {
				termLen := int(req.Payload[0])<<24 | int(req.Payload[1])<<16 |
					int(req.Payload[2])<<8 | int(req.Payload[3])
				if 4+termLen+8 <= len(req.Payload) {
					off := 4 + termLen
					winW = uint32(req.Payload[off])<<24 | uint32(req.Payload[off+1])<<16 |
						uint32(req.Payload[off+2])<<8 | uint32(req.Payload[off+3])
					winH = uint32(req.Payload[off+4])<<24 | uint32(req.Payload[off+5])<<16 |
						uint32(req.Payload[off+6])<<8 | uint32(req.Payload[off+7])
					termName := string(req.Payload[4 : 4+termLen])
					env = append(env, "TERM="+termName)
				}
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "window-change":
			if w, h, ok := windowChange(req.Payload); ok {
				winW, winH = w, h
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "shell":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			if opts.noPTY {
				s.runExec(ch, reqs, shell, opts, opts.command, env, ps)
			} else {
				s.runShell(ch, reqs, shell, opts, env, winW, winH, ps)
			}
			return

		case "exec":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			// Parse command from payload: uint32 len + string.
			if len(req.Payload) < 4 {
				return
			}
			cmdLen := int(req.Payload[0])<<24 | int(req.Payload[1])<<16 |
				int(req.Payload[2])<<8 | int(req.Payload[3])
			if 4+cmdLen > len(req.Payload) {
				return
			}
			command := string(req.Payload[4 : 4+cmdLen])
			if opts.command != "" {
				env = append(env, "SSH_ORIGINAL_COMMAND="+command)
				command = opts.command
			}
			s.runExec(ch, reqs, shell, opts, command, env, ps)
			return

		case "env":
			if opts.command != "" { // the client sets nothing the forced command reads
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			// Parse env var: string name + string value.
			if len(req.Payload) >= 4 {
				nameLen := int(req.Payload[0])<<24 | int(req.Payload[1])<<16 |
					int(req.Payload[2])<<8 | int(req.Payload[3])
				if 4+nameLen+4 <= len(req.Payload) {
					name := string(req.Payload[4 : 4+nameLen])
					valOff := 4 + nameLen
					valLen := int(req.Payload[valOff])<<24 | int(req.Payload[valOff+1])<<16 |
						int(req.Payload[valOff+2])<<8 | int(req.Payload[valOff+3])
					if valOff+4+valLen <= len(req.Payload) {
						value := string(req.Payload[valOff+4 : valOff+4+valLen])
						env = append(env, name+"="+value)
					}
				}
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// windowChange is the size a window-change request gives (RFC 4254 6.7).
func windowChange(payload []byte) (w, h uint32, ok bool) {
	if len(payload) < 8 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint32(payload), binary.BigEndian.Uint32(payload[4:]), true
}

// whileRunning reads the session's requests once p runs, until the client
// is gone: a window-change goes to resize, a signal to p's process group
// (not to a key's forced command, as under OpenSSH). Then it calls hangup.
func (s *Server) whileRunning(reqs <-chan *ssh.Request, p *os.Process, opts keyOptions, ps *procs, resize func(w, h uint32), hangup func()) {
	for req := range reqs {
		ok := false
		switch req.Type {
		case "window-change":
			var w, h uint32
			if w, h, ok = windowChange(req.Payload); ok {
				resize(w, h)
			}
		case "signal":
			var sig struct{ Name string }
			if ok = opts.command == "" && ssh.Unmarshal(req.Payload, &sig) == nil; ok {
				ps.signal(p, ssh.Signal(sig.Name))
			}
		}
		if req.WantReply {
			_ = req.Reply(ok, nil)
		}
	}
	hangup()
}

// runShell spawns an interactive shell (or the key's forced command) with a
// PTY.
func (s *Server) runShell(ch ssh.Channel, reqs <-chan *ssh.Request, shell string, opts keyOptions, env []string, cols, rows uint32, ps *procs) {
	if runtime.GOOS == "windows" {
		// On Windows, fall back to a simple pipe-based shell.
		s.runExec(ch, reqs, shell, opts, opts.command, env, ps)
		return
	}
	s.runPTYShell(ch, reqs, shell, opts, env, cols, rows, ps)
}

// runExec runs a single command (or shell with no PTY) and streams I/O.
func (s *Server) runExec(ch ssh.Channel, reqs <-chan *ssh.Request, shell string, opts keyOptions, command string, env []string, ps *procs) {
	var cmd *exec.Cmd
	if command != "" {
		cmd = exec.Command(shell, "-c", command) //nolint:gosec // user-requested command via SSH
	} else {
		cmd = exec.Command(shell) //nolint:gosec // user-requested shell
	}
	cmd.Env = env
	ownSession(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		s.logger.Warn("exec stdout pipe", "error", err)
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		s.logger.Warn("exec stderr pipe", "error", err)
		return
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		s.logger.Warn("exec stdin pipe", "error", err)
		return
	}

	if err := cmd.Start(); err != nil {
		s.logger.Warn("exec start", "error", err)
		return
	}
	defer ps.add(cmd.Process, nil)()
	go s.whileRunning(reqs, cmd.Process, opts, ps, func(_, _ uint32) {}, func() {}) // no terminal: a client that goes ends nothing

	var wg sync.WaitGroup // the output's copies: the input's ends with the channel, after the exit status
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, stdout)
		_ = stdout.Close() // the client is gone: a command that writes on gets SIGPIPE, as under OpenSSH
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch.Stderr(), stderr)
		_ = stderr.Close()
	}()
	go func() {
		_, _ = io.Copy(stdin, ch)
		stdin.Close() //nolint:errcheck
	}()

	wg.Wait()

	exitCode := 0
	if err := cmd.Wait(); err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}

	// Send exit-status.
	exitPayload := []byte{0, 0, 0, byte(exitCode)}
	_, _ = ch.SendRequest("exit-status", false, exitPayload)
}

// resolveShell determines the shell binary to use.
func (s *Server) resolveShell() string {
	if s.cfg.Shell != "" {
		return s.cfg.Shell
	}
	if sh := os.Getenv("SHELL"); sh != "" {
		return sh
	}
	if runtime.GOOS == "windows" {
		return "cmd.exe"
	}
	return "/bin/sh"
}

// ErrNoKeys: the authorized_keys file holds no key line.
var ErrNoKeys = errors.New("no valid keys found")

// loadAuthorizedKeys reads an authorized_keys file and returns each key's
// options, by marshalled public key (the first line of a key wins, as in
// OpenSSH). A line with an option the server does not honour fails the load.
func loadAuthorizedKeys(path string) (map[string]keyOptions, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	keys := make(map[string]keyOptions)
	for i, line := range bytes.Split(data, []byte("\n")) {
		pubKey, _, options, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			continue // blank, comment or not a key line
		}
		opts, err := parseKeyOptions(options)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, i+1, err)
		}
		if _, dup := keys[string(pubKey.Marshal())]; !dup {
			keys[string(pubKey.Marshal())] = opts
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w in %s", ErrNoKeys, path)
	}
	return keys, nil
}

// runPTYShell spawns a shell with a pseudo-terminal and relays I/O.
// Platform-specific PTY functions are in pty_unix.go / pty_other.go.
func (s *Server) runPTYShell(ch ssh.Channel, reqs <-chan *ssh.Request, shell string, opts keyOptions, env []string, cols, rows uint32, ps *procs) {
	ptmx, tty, err := ptypair.Open()
	if err != nil {
		s.logger.Warn("open pty", "error", err)
		s.runExec(ch, reqs, shell, opts, opts.command, env, ps) // fallback to pipe mode
		return
	}
	defer ptmx.Close() //nolint:errcheck
	defer tty.Close()  //nolint:errcheck

	setWinSize(ptmx, cols, rows)

	cmd := exec.Command(shell) //nolint:gosec // user-requested shell
	if opts.command != "" {
		cmd = exec.Command(shell, "-c", opts.command) //nolint:gosec // the key's forced command
	}
	cmd.Env = env
	cmd.Stdin = tty
	cmd.Stdout = tty
	cmd.Stderr = tty
	setProcAttr(cmd)

	if err := cmd.Start(); err != nil {
		s.logger.Warn("pty shell start", "error", err)
		return
	}
	tty.Close() //nolint:errcheck // parent doesn't need the slave side
	defer ps.add(cmd.Process, func() { killForeground(ptmx); _ = ptmx.Close() })()
	// A client that goes away hangs up the terminal: the shell gets SIGHUP.
	go s.whileRunning(reqs, cmd.Process, opts, ps, func(w, h uint32) { setWinSize(ptmx, w, h) }, func() { _ = ptmx.Close() })

	var wg sync.WaitGroup // the output's copy: the input's ends with the channel, after the exit status
	wg.Add(1)

	// pty → channel
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, ptmx)
	}()
	// channel → pty
	go func() {
		_, _ = io.Copy(ptmx, ch)
	}()

	_ = cmd.Wait()
	wg.Wait()

	exitCode := 0
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	}
	exitPayload := []byte{0, 0, 0, byte(exitCode)}
	_, _ = ch.SendRequest("exit-status", false, exitPayload)
}
