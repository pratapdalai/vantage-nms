package devconf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// Reaching a network device over SSH is not the same problem as reaching a server.
//
// Devices rarely implement the exec channel correctly -- many accept it and then return
// nothing, or return the output of a login shell instead -- so everything here goes
// through an interactive PTY session and reads until the prompt comes back. That is
// what every tool in this space does, and the reason is the equipment rather than
// taste.
//
// Two consequences follow, and both are handled rather than hoped away. A device that
// accepts the connection and then goes quiet will block a reader waiting for a prompt
// that never arrives, so every phase has its own deadline. And a device that pages its
// output will stop after a screenful, so the pager is turned off first -- and if the
// device ignores that, the pager artefacts are stripped in normalise.go rather than
// being stored as configuration.

// Errors the transport distinguishes, because they mean different things to an
// operator and only one of them is a device problem.
var (
	// ErrHostKeyChanged means the device presented a different host key than the one
	// recorded. This is refused rather than trusted: it is either a device that was
	// replaced or reimaged, or somebody sitting between the collector and the device
	// collecting the credential to every device in the estate. The product cannot tell
	// those apart, and only one of them is safe to guess.
	ErrHostKeyChanged = errors.New("the device's SSH host key has changed")
	// ErrNoCredential means no usable SSH credential is attached. Reported as skipped,
	// not failed: an estate where two hundred devices have no credential is a setup
	// problem, and reporting it as two hundred failures buries that in noise.
	ErrNoCredential = errors.New("no SSH credential is attached to this device")
	// ErrPromptNotFound means the session connected but never produced a prompt.
	ErrPromptNotFound = errors.New("connected, but the device never returned a prompt")
	// ErrEnableFailed means privileged mode was refused.
	ErrEnableFailed = errors.New("the device refused to enter privileged mode")
)

// Host-key policies.
const (
	// HostKeyTOFU records the key on first contact and refuses a change thereafter.
	// This is the default: an estate is onboarded without an out-of-band key
	// distribution exercise nobody would complete, and from that point on a swapped
	// key is a finding.
	HostKeyTOFU = "tofu"
	// HostKeyStrict requires the key to be known already.
	HostKeyStrict = "strict"
	// HostKeyInsecure accepts anything. Present because some estates genuinely cannot
	// be onboarded any other way, and absent from the default because a product that
	// ships with host-key checking off has made that decision for the operator.
	HostKeyInsecure = "insecure"
)

// SSHOptions tunes the transport.
// The yaml tags are not decoration: the loader validates backup.ssh.host_key_policy by
// that name and refuses to start on a value it does not recognise, so the key has to
// bind to this field. Without the tag, yaml.v3 matches the lowercased field name --
// "hostkeypolicy" -- and a file that sets host_key_policy is accepted, ignored, and
// leaves the collector trusting a key it was told to pin.
type SSHOptions struct {
	Port int `yaml:"port"`

	// ConnectTimeout bounds the TCP connection and the SSH handshake.
	ConnectTimeout time.Duration `yaml:"connect_timeout"`
	// CommandTimeout bounds one command, from sending it to seeing the prompt again.
	// A configuration read on a large chassis is slow; this is not a round-trip.
	CommandTimeout time.Duration `yaml:"command_timeout"`
	// IdleTimeout is how long a silent stream is waited on before the read is
	// considered finished. Used to settle the banner and to find the prompt.
	IdleTimeout time.Duration `yaml:"idle_timeout"`

	HostKeyPolicy string `yaml:"host_key_policy"`

	// LegacyAlgorithms adds the key exchanges, host-key algorithms and ciphers that
	// Go removed as unsafe and that a great deal of deployed network equipment still
	// only speaks. Off by default, and the server logs when it is on, because turning
	// it on weakens the collector's own connections and the operator should be the one
	// deciding that.
	LegacyAlgorithms bool `yaml:"legacy_algorithms"`
}

// DefaultSSHOptions are conservative on timing and safe on keys.
func DefaultSSHOptions() SSHOptions {
	return SSHOptions{
		Port:           22,
		ConnectTimeout: 15 * time.Second,
		CommandTimeout: 180 * time.Second,
		IdleTimeout:    1500 * time.Millisecond,
		HostKeyPolicy:  HostKeyTOFU,
	}
}

// HostKeys records what a device presented last time.
type HostKeys interface {
	Lookup(ctx context.Context, deviceID int64) (fingerprint string, known bool, err error)
	Record(ctx context.Context, deviceID int64, fingerprint, keyType string) error
}

// Session is a live interactive session with a device.
type Session struct {
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	stdout io.Reader

	prompt  *regexp.Regexp
	promptS string
	opts    SSHOptions

	// One reader goroutine fills buf; every read below drains it. See pump().
	mu      sync.Mutex
	buf     bytes.Buffer
	readErr error
	notify  chan struct{}

	// secrets are redacted out of any error this session produces.
	secrets []string
}

// Prompt is what the device called itself, for diagnostics.
func (s *Session) Prompt() string { return s.promptS }

// legacyKex, legacyHostKeys and legacyCiphers are what deployed equipment speaks. Each
// is weaker than Go's default set; they exist here so an operator can choose to reach
// a 2012 switch, not because they are good.
var (
	legacyKex = []string{
		"curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group14-sha256",
		"diffie-hellman-group14-sha1",
		"diffie-hellman-group1-sha1",
	}
	legacyHostKeys = []string{
		"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-dss",
	}
	legacyCiphers = []string{
		"aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
		"chacha20-poly1305@openssh.com",
		"aes128-ctr", "aes192-ctr", "aes256-ctr",
		"aes128-cbc", "aes256-cbc", "3des-cbc",
	}
)

// Dial opens a session to a device.
func Dial(ctx context.Context, host string, username string, sec vault.Secret,
	deviceID int64, keys HostKeys, opts SSHOptions) (*Session, error) {

	if username == "" || (sec.Password == "" && sec.PrivateKey == "") {
		return nil, ErrNoCredential
	}
	if opts.Port == 0 {
		opts.Port = 22
	}

	auths := make([]ssh.AuthMethod, 0, 3)
	if sec.PrivateKey != "" {
		signer, err := parseKey(sec.PrivateKey, sec.Password)
		if err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if sec.Password != "" {
		auths = append(auths, ssh.Password(sec.Password))
		// Several platforms present the password as a keyboard-interactive challenge
		// rather than accepting the password method, and refuse the connection if only
		// the latter is offered.
		auths = append(auths, ssh.KeyboardInteractive(
			func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = sec.Password
				}
				return answers, nil
			}))
	}

	cb, capture, err := hostKeyCallback(ctx, deviceID, keys, opts.HostKeyPolicy)
	if err != nil {
		return nil, err
	}

	cfg := &ssh.ClientConfig{
		User:            username,
		Auth:            auths,
		HostKeyCallback: cb,
		Timeout:         opts.ConnectTimeout,
	}
	if opts.LegacyAlgorithms {
		cfg.KeyExchanges = legacyKex
		cfg.HostKeyAlgorithms = legacyHostKeys
		cfg.Ciphers = legacyCiphers
	}

	addr := net.JoinHostPort(host, strconv.Itoa(opts.Port))
	dialer := &net.Dialer{Timeout: opts.ConnectTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// The handshake has no context of its own, so the deadline on the raw connection is
	// what stops a device that completes the TCP connection and then says nothing from
	// holding a worker open.
	_ = conn.SetDeadline(time.Now().Add(opts.ConnectTimeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)

	s := &Session{client: client, opts: opts}
	if sec.Password != "" {
		s.secrets = append(s.secrets, sec.Password)
	}
	if sec.EnablePassword != "" {
		s.secrets = append(s.secrets, sec.EnablePassword)
	}

	if err := s.openShell(ctx); err != nil {
		s.Close()
		return nil, err
	}

	// Record the key only after the session is proven usable. Recording it during the
	// handshake would pin whatever answered port 22, including something that answered
	// and then failed to authenticate us.
	if capture != nil && capture.fingerprint != "" {
		if err := keys.Record(ctx, deviceID, capture.fingerprint, capture.keyType); err != nil {
			s.Close()
			return nil, fmt.Errorf("record host key: %w", err)
		}
	}
	return s, nil
}

func parseKey(pem, passphrase string) (ssh.Signer, error) {
	if passphrase != "" {
		if signer, err := ssh.ParsePrivateKeyWithPassphrase([]byte(pem), []byte(passphrase)); err == nil {
			return signer, nil
		}
	}
	return ssh.ParsePrivateKey([]byte(pem))
}

type captured struct{ fingerprint, keyType string }

func hostKeyCallback(ctx context.Context, deviceID int64, keys HostKeys, policy string) (
	ssh.HostKeyCallback, *captured, error) {

	if policy == HostKeyInsecure || keys == nil {
		return ssh.InsecureIgnoreHostKey(), nil, nil
	}
	known, found, err := keys.Lookup(ctx, deviceID)
	if err != nil {
		return nil, nil, fmt.Errorf("look up host key: %w", err)
	}
	seen := &captured{}
	cb := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		switch {
		case found && fp == known:
			return nil
		case found:
			// Deliberately not reporting the two fingerprints in the error an operator
			// sees first: the message is about what to do, and the fingerprints are on
			// the device record for whoever is comparing them.
			return ErrHostKeyChanged
		case policy == HostKeyStrict:
			return fmt.Errorf("the device's SSH host key is not known and the policy is strict")
		default:
			seen.fingerprint = fp
			seen.keyType = key.Type()
			return nil
		}
	}
	return cb, seen, nil
}

func (s *Session) openShell(ctx context.Context) error {
	sess, err := s.client.NewSession()
	if err != nil {
		return err
	}
	s.sess = sess

	// A wide terminal with no height. Several platforms wrap their output at the
	// terminal width and then the wrapped lines differ from capture to capture; asking
	// for 0 rows is also the most portable way to ask for no pager.
	modes := ssh.TerminalModes{ssh.ECHO: 0, ssh.TTY_OP_ISPEED: 115200, ssh.TTY_OP_OSPEED: 115200}
	if err := sess.RequestPty("vt100", 0, 32768, modes); err != nil {
		return fmt.Errorf("request pty: %w", err)
	}
	if s.stdin, err = sess.StdinPipe(); err != nil {
		return err
	}
	out, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	// Device CLIs write errors to the same stream a human reads, so stderr is merged
	// rather than discarded: "% Invalid input" arriving on stderr and being dropped
	// would leave the product treating a refusal as an empty configuration.
	errPipe, err := sess.StderrPipe()
	if err != nil {
		return err
	}
	s.stdout = io.MultiReader(out, errPipe)

	if err := sess.Shell(); err != nil {
		return err
	}
	s.notify = make(chan struct{}, 1)
	go s.pump()
	return s.findPrompt(ctx)
}

// findPrompt settles the login banner and takes the prompt from the end of it.
//
// Matching on the prompt the device actually printed, rather than on a guessed pattern
// per platform, is what makes this work on equipment nobody wrote a driver for -- and
// on a device whose prompt an operator changed to something unlike a hostname.
func (s *Session) findPrompt(ctx context.Context) error {
	if _, err := io.WriteString(s.stdin, "\n"); err != nil {
		return err
	}
	text, err := s.readUntilQuiet(ctx, 10*time.Second)
	if err != nil && text == "" {
		return err
	}
	text = cleanTransport(text)
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		cand := strings.TrimSpace(lines[i])
		if cand == "" {
			continue
		}
		if len(cand) > 120 {
			// Not a prompt; a banner line.
			continue
		}
		s.promptS = cand
		s.prompt = promptPattern(cand)
		return nil
	}
	return ErrPromptNotFound
}

// promptPattern builds a matcher from the observed prompt. The trailing mode character
// is made flexible so that entering privileged mode -- which turns "sw1>" into "sw1#"
// -- does not stop the prompt being recognised.
func promptPattern(prompt string) *regexp.Regexp {
	body := strings.TrimRight(prompt, ">#$%")
	if body == "" {
		body = prompt
	}
	return regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(body) + `[^\n]{0,40}?[>#$%]\s*$`)
}

// Run sends one command and returns what the device printed in reply, with the echoed
// command and the trailing prompt removed.
func (s *Session) Run(ctx context.Context, cmd string) (string, error) {
	if s.prompt == nil {
		return "", ErrPromptNotFound
	}
	if _, err := io.WriteString(s.stdin, cmd+"\n"); err != nil {
		return "", err
	}
	raw, err := s.readUntilPrompt(ctx, s.opts.CommandTimeout)
	if err != nil {
		return "", err
	}
	return trimEcho(raw, cmd, s.prompt), nil
}

// RunSetup sends a command and does not care what came back. The pager commands are
// the use: a platform that does not have "terminal length 0" answers with an error, and
// that error is not a reason to abandon the backup.
func (s *Session) RunSetup(ctx context.Context, cmd string) {
	if _, err := io.WriteString(s.stdin, cmd+"\n"); err != nil {
		return
	}
	_, _ = s.readUntilPrompt(ctx, 20*time.Second)
}

// Enable enters privileged mode, which IOS needs before it will show a running
// configuration at all. On a device that is already privileged -- the prompt ends in
// "#" -- it is skipped, because sending "enable" there is harmless but asking for a
// password that will not be prompted for is not.
func (s *Session) Enable(ctx context.Context, password string) error {
	if strings.HasSuffix(s.promptS, "#") {
		return nil
	}
	if _, err := io.WriteString(s.stdin, "enable\n"); err != nil {
		return err
	}
	text, err := s.readUntilQuiet(ctx, 20*time.Second)
	if err != nil && text == "" {
		return err
	}
	if regexp.MustCompile(`(?i)password:`).MatchString(text) {
		if password == "" {
			return fmt.Errorf("%w: it asked for an enable password and none is stored", ErrEnableFailed)
		}
		if _, err := io.WriteString(s.stdin, password+"\n"); err != nil {
			return err
		}
		text, err = s.readUntilQuiet(ctx, 20*time.Second)
		if err != nil && text == "" {
			return err
		}
	}
	if regexp.MustCompile(`(?i)(denied|incorrect|bad secrets|% error)`).MatchString(text) {
		return ErrEnableFailed
	}
	// The prompt has changed from ">" to "#"; re-read it so later commands still match.
	if err := s.findPrompt(ctx); err != nil {
		return err
	}
	return nil
}

// The session owns ONE reader goroutine, not one per read.
//
// It began the other way round -- each read spawning its own goroutine on the shared
// stream -- and that loses data. A read that returns because it has seen the prompt
// leaves its goroutine still blocked in Read; the next phase starts another one; and
// when the device sends the configuration, whichever goroutine wins takes it while the
// other discards what it got. In practice that removed the first few lines of a
// configuration, so two captures of an unchanged device disagreed and the product
// reported a change that had not happened.
//
// One pump, one buffer, and the readers below consume from it.
func (s *Session) pump() {
	chunk := make([]byte, 32*1024)
	for {
		n, err := s.stdout.Read(chunk)
		if n > 0 {
			s.mu.Lock()
			s.buf.Write(chunk[:n])
			s.mu.Unlock()
			s.wake()
		}
		if err != nil {
			s.mu.Lock()
			s.readErr = err
			s.mu.Unlock()
			s.wake()
			return
		}
	}
}

func (s *Session) wake() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// take removes and returns everything buffered so far.
func (s *Session) take() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.buf.String()
	s.buf.Reset()
	return out, s.readErr
}

// pollInterval is a floor under the wait, so a signal that arrives in the window
// between a take and a select cannot stall a read until its deadline.
const pollInterval = 40 * time.Millisecond

// readUntilPrompt reads until the device's prompt reappears or the deadline passes.
func (s *Session) readUntilPrompt(ctx context.Context, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	var acc strings.Builder

	for {
		text, rerr := s.take()
		if text != "" {
			acc.WriteString(text)
			if acc.Len() > maxReadBytes {
				return acc.String(), fmt.Errorf("%w: over %d bytes", ErrTooLarge, maxReadBytes)
			}
			// Only the tail can hold the prompt. Scanning the whole buffer on every
			// chunk makes reading a 10MB configuration quadratic.
			if s.prompt.MatchString(tailOf([]byte(acc.String()), 512)) {
				return acc.String(), nil
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return acc.String(), nil
			}
			return acc.String(), rerr
		}
		select {
		case <-ctx.Done():
			return acc.String(), ctx.Err()
		case <-time.After(time.Until(deadline)):
			// A device that connects and then goes silent is the failure this guards:
			// without it the worker waits for a prompt that is never coming.
			return acc.String(), fmt.Errorf("timed out after %s waiting for the prompt", timeout)
		case <-s.notify:
		case <-time.After(pollInterval):
		}
	}
}

// readUntilQuiet reads until the stream has been silent for IdleTimeout. Used where
// there is no prompt to wait for yet.
func (s *Session) readUntilQuiet(ctx context.Context, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	idle := s.opts.IdleTimeout
	if idle <= 0 {
		idle = 1500 * time.Millisecond
	}
	var acc strings.Builder
	lastData := time.Now()

	for {
		text, rerr := s.take()
		if text != "" {
			acc.WriteString(text)
			lastData = time.Now()
			if acc.Len() > maxReadBytes {
				return acc.String(), fmt.Errorf("%w: over %d bytes", ErrTooLarge, maxReadBytes)
			}
		}
		if rerr != nil {
			return acc.String(), nil
		}
		if acc.Len() > 0 && time.Since(lastData) >= idle {
			return acc.String(), nil
		}
		select {
		case <-ctx.Done():
			return acc.String(), ctx.Err()
		case <-time.After(time.Until(deadline)):
			return acc.String(), fmt.Errorf("timed out after %s", timeout)
		case <-s.notify:
		case <-time.After(pollInterval):
		}
	}
}

const maxReadBytes = 24 << 20

func tailOf(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[len(b)-n:])
}

// trimEcho removes the command the device echoed back and the prompt it printed after.
// Both would otherwise be stored as the first and last lines of the configuration, and
// the prompt in particular would make a hostname change look like a configuration
// change on a device whose configuration had not changed.
func trimEcho(raw, cmd string, prompt *regexp.Regexp) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")

	start := 0
	for i, ln := range lines {
		if strings.Contains(strings.TrimSpace(ln), strings.TrimSpace(cmd)) {
			start = i + 1
			break
		}
		if i > 4 {
			break
		}
	}
	end := len(lines)
	for i := len(lines) - 1; i >= start; i-- {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		if prompt != nil && prompt.MatchString(lines[i]) {
			end = i
		}
		break
	}
	if start > end {
		start = 0
	}
	return strings.Join(lines[start:end], "\n")
}

// Close ends the session. Errors are ignored: the device is being left, and a failure
// to close politely changes nothing about the configuration already captured.
func (s *Session) Close() {
	if s.sess != nil {
		_, _ = io.WriteString(s.stdin, "exit\n")
		_ = s.sess.Close()
	}
	if s.client != nil {
		_ = s.client.Close()
	}
}

// Err renders an error from this session with its credentials removed.
func (s *Session) Err(err error) string { return SafeError(err, s.secrets...) }
