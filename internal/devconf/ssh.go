package devconf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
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
	// errHungUp is a connection that ended where an answer should have been. Whether the
	// command was carried out is not known, so it is not to be taken for an empty answer.
	errHungUp = errors.New("the device closed the connection before it answered")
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
	// mode is what the last prompt said in brackets: "config-if", or nothing.
	mode string
	// echoes says that the device repeats what is typed.
	echoes bool
	// answered says that the last reply is known to be the answer: the prompt in it came
	// after the command was repeated.
	answered bool
	// proceed reports a question that the return key answers, nil if none is expected.
	proceed func(reply string) bool
	// said is the end of what came since such a question was last answered.
	said string
	opts SSHOptions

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
//
// In a block the prompt says which one, and EOS spells that out in full:
// "sw1(config-router-bgp-vrf-CUSTOMER-NORTH)#". IOS shortens a long hostname there.
func promptPattern(prompt string) *regexp.Regexp {
	body := strings.TrimRight(prompt, ">#$%")
	if body == "" {
		body = prompt
	}
	name := regexp.QuoteMeta(body)
	any := name + `(?:\([^()\n]{1,200}\)|[^\n]{0,40}?)[>#$%]`
	if short := []rune(body); len(short) > shortestName {
		any += `|` + regexp.QuoteMeta(string(short[:shortestName])) + `[^\s()]*\([^\s()]{1,200}\)#`
	}
	return regexp.MustCompile(`(?m)^\s*(?:` + any + `)\s*$`)
}

// renameRe is a command after which a device goes by another name. Of a name with a domain
// some show only the first part.
var renameRe = regexp.MustCompile(`^(?:hostname|switchname)\s+"?([^\s".]+)`)

// shortestName is how much of a hostname is left in a prompt at the least.
const shortestName = 16

// Run sends one command and returns what the device printed in reply, with the echoed
// command and the trailing prompt removed.
func (s *Session) Run(ctx context.Context, cmd string) (string, error) {
	return s.RunText(ctx, []string{cmd})
}

// RunText is Run for a command that goes on over several lines. None of them is in what
// is returned: the text of a banner is not something the device said.
func (s *Session) RunText(ctx context.Context, text []string) (string, error) {
	if s.prompt == nil {
		return "", ErrPromptNotFound
	}
	if m := renameRe.FindStringSubmatch(text[0]); m != nil {
		// The answer comes under the new name, or if it is not taken under the old one.
		s.prompt = regexp.MustCompile(s.prompt.String() + "|" + promptPattern(m[1]+"#").String())
	}
	if _, err := io.WriteString(s.stdin, text[0]+"\n"); err != nil {
		return "", err
	}
	if len(text) > 1 {
		if opened, err := s.readOpening(ctx, s.opts.CommandTimeout, text[0]); err != nil {
			s.mode = modeOf(opened, s.prompt)
			return trimEcho(opened, text[0], s.prompt), err
		}
		if _, err := io.WriteString(s.stdin, strings.Join(text[1:], "\n")+"\n"); err != nil {
			return "", err
		}
	}
	raw, err := s.readReply(ctx, s.opts.CommandTimeout, text[len(text)-1])
	if err == nil && s.hungUp(raw) {
		err = errHungUp
	}
	if err != nil && s.echoes && echoOf(text[len(text)-1]).find(raw) == nil {
		// It stopped in the middle of repeating the command. That is no answer, and nobody
		// can tell that a piece of a password is one.
		return "", err
	}
	reply := trimEcho(raw, text[0], s.prompt)
	if err == nil {
		s.mode = modeOf(raw, s.prompt)
	}
	if len(text) == 1 {
		return reply, err // half an answer can say why there is no more
	}
	typed := map[string]bool{}
	for _, ln := range text {
		typed[strings.TrimSpace(ln)] = true
	}
	kept := slices.DeleteFunc(strings.Split(reply, "\n"), func(ln string) bool { return typed[strings.TrimSpace(ln)] })
	return strings.Join(kept, "\n"), err
}

// errTextNotTaken is a prompt where the device should be waiting for text.
var errTextNotTaken = errors.New("the device did not ask for the text, so the text was not sent")

// readOpening reads what a device says to the first line of a text. Only once it is waiting
// for the rest may that be sent: any other device takes the rest for commands.
func (s *Session) readOpening(ctx context.Context, timeout time.Duration, typed string) (string, error) {
	deadline, echo, raw := time.Now().Add(timeout), echoOf(typed), ""
	for {
		more := s.readMore(ctx, min(s.idle(), time.Until(deadline)))
		raw += more
		at, said := echo.find(raw), raw
		if at != nil {
			s.echoes, said = true, raw[at[1]:]
		}
		known := at != nil || !s.echoes // whether that is about this line
		switch {
		case known && s.prompt.MatchString(tailOf([]byte(said), promptTail)):
			return raw, errTextNotTaken
		case more != "" && len(raw) <= maxReadBytes && time.Now().Before(deadline):
		case more == "" && known && strings.TrimSpace(said) != "":
			return raw, nil
		case ctx.Err() != nil:
			return raw, ctx.Err()
		case !time.Now().Before(deadline), s.ended(), len(raw) > maxReadBytes:
			return raw, fmt.Errorf("timed out after %s waiting for the device to ask for the text", timeout)
		}
	}
}

// ended reports a connection that nothing more comes from.
func (s *Session) ended() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readErr != nil && s.buf.Len() == 0
}

// hungUp reports a connection that ended before there was a prompt after an answer.
func (s *Session) hungUp(raw string) bool {
	return s.ended() && !s.prompt.MatchString(tailOf([]byte(raw), promptTail))
}

// echoTail is how much of the end of a long command is enough to know it by. A device that
// scrolls the line that is typed, or wraps it, does not repeat all of it in one piece.
const echoTail = 16

// echo finds a command in what a device prints on being given it.
type echo struct{ re *regexp.Regexp }

func echoOf(typed string) echo {
	text := []rune(strings.TrimSpace(typed))
	if len(text) < 2*echoTail {
		return echo{regexp.MustCompile(`(?m)(?:^|[>#$%])[ \t]*` + regexp.QuoteMeta(string(text)) + `[ \t]*\r?$`)}
	}
	var b strings.Builder
	for i, r := range text[len(text)-echoTail:] {
		if i > 0 {
			b.WriteString(`[\r\n\x08]*`)
		}
		b.WriteString(regexp.QuoteMeta(string(r)))
	}
	return echo{regexp.MustCompile(`(?m)` + b.String() + `[ \t]*\r?$`)}
}

// logRe is the name of a message. A device can log the commands it is given, and then the
// one before, which can end like this one, is in what it prints.
var logRe = regexp.MustCompile(`%[A-Z0-9_]+(?:-[A-Z0-9_]+)*-\d-[A-Z0-9_]+:`)

// find is where the command stands, nil if it does not.
func (e echo) find(raw string) []int {
	for from := 0; ; {
		at := e.re.FindStringIndex(raw[from:])
		if at == nil {
			return nil
		}
		at[0], at[1] = at[0]+from, at[1]+from
		if !logRe.MatchString(raw[strings.LastIndexByte(raw[:at[0]], '\n')+1 : at[0]]) {
			return at
		}
		from = at[1]
	}
}

// echoWithin is how much of the beginning of an answer the command is looked for in.
const echoWithin = 64 << 10

// readReply reads the answer to a command.
//
// A prompt is not always the answer. A device that has something to report prints it, and
// its prompt again, in the middle of what is being typed, and a line of a banner can look
// like a prompt. Taken for the answer it puts every reply after it one command behind. So
// where a device repeats what is typed, the prompt that counts is the one after that.
func (s *Session) readReply(ctx context.Context, timeout time.Duration, typed string) (string, error) {
	s.answered = false
	if typed = strings.TrimSpace(typed); typed == "" {
		return s.readUntilPrompt(ctx, timeout)
	}
	deadline, echo := time.Now().Add(timeout), echoOf(typed)
	raw, err := s.readUntilPrompt(ctx, timeout)
	if err != nil {
		return raw, err
	}
	for {
		at := echo.find(raw[:min(len(raw), echoWithin)])
		if at != nil {
			s.echoes = true
			if s.prompt.MatchString(raw[max(at[1], len(raw)-promptTail):]) {
				s.answered = true
				return raw, ctx.Err()
			}
		}
		left := time.Until(deadline)
		if !s.echoes || len(raw) > maxReadBytes || left <= 0 {
			return raw, ctx.Err()
		}
		if at == nil {
			// Perhaps this device does not repeat everything.
			left = min(left, s.idle())
		}
		more := s.readMore(ctx, left)
		raw += more
		if more != "" {
			continue
		}
		if at != nil && ctx.Err() == nil && !s.ended() {
			// It has taken the command and is not done with it.
			return raw, fmt.Errorf("timed out after %s waiting for the prompt", timeout)
		}
		return raw, ctx.Err()
	}
}

// readLate reads on after a prompt that may not have been the answer to a command: until
// the device has repeated the command and prints a prompt, or is somewhere else.
func (s *Session) readLate(ctx context.Context, timeout time.Duration, typed string) string {
	deadline, echo, was, raw := time.Now().Add(timeout), echoOf(typed), s.mode, ""
	for ctx.Err() == nil && time.Now().Before(deadline) && len(raw) <= maxReadBytes {
		more := s.readMore(ctx, time.Until(deadline))
		if raw += more; more == "" && s.ended() {
			break
		}
		at, tail := echo.find(raw), raw
		if at != nil {
			tail = raw[at[1]:]
		}
		if !s.prompt.MatchString(tailOf([]byte(tail), promptTail)) {
			continue
		}
		s.mode = modeOf(tail, s.prompt)
		if s.answered = at != nil; s.answered || s.mode != was {
			break
		}
	}
	return raw
}

// readMore waits a while for the device to say anything more, and returns that.
func (s *Session) readMore(ctx context.Context, wait time.Duration) string {
	deadline := time.Now().Add(wait)
	for {
		text, err := s.take()
		if text != "" || err != nil || ctx.Err() != nil || !time.Now().Before(deadline) {
			return text
		}
		select {
		case <-ctx.Done():
		case <-s.notify:
		case <-time.After(pollInterval):
		}
	}
}

// settle waits until the device has said everything, and takes where it is from the last
// prompt in that. It returns what it said.
func (s *Session) settle(ctx context.Context) string {
	text := ""
	for more := "."; more != "" && len(text) <= maxReadBytes; text += more {
		more = s.readMore(ctx, s.idle())
	}
	if s.prompt.MatchString(tailOf([]byte(text), promptTail)) {
		s.mode = modeOf(text, s.prompt)
	}
	return text
}

func (s *Session) idle() time.Duration {
	if s.opts.IdleTimeout > 0 {
		return s.opts.IdleTimeout
	}
	return 1500 * time.Millisecond
}

// promptTail is how much of the end of an answer a prompt is looked for in.
const promptTail = 512

var modeRe = regexp.MustCompile(`\(([^()\s]+)\)\s*[>#$%]\s*$`)

// modeOf is what the last prompt in a text says about where the device is: "config-if" in
// "sw1(config-if)#", nothing where it says nothing. A message can stand after it.
func modeOf(text string, prompt *regexp.Regexp) string {
	seen := prompt.FindAllString(tailOf([]byte(text), promptTail), -1)
	if len(seen) == 0 {
		return ""
	}
	if m := modeRe.FindStringSubmatch(seen[len(seen)-1]); m != nil {
		return m[1]
	}
	return ""
}

// RunSetup sends a command and does not care what came back. The pager commands are
// the use: a platform that does not have "terminal length 0" answers with an error, and
// that error is not a reason to abandon the backup.
func (s *Session) RunSetup(ctx context.Context, cmd string) {
	if _, err := io.WriteString(s.stdin, cmd+"\n"); err != nil {
		return
	}
	_, _ = s.readReply(ctx, 20*time.Second, cmd)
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
	out, err := s.buf.String(), s.readErr
	s.buf.Reset()
	s.mu.Unlock()
	if out != "" && s.proceed != nil {
		// Here, because a question can come wherever an answer can.
		if s.said = tailOf([]byte(s.said+out), promptTail); s.proceed(s.said) {
			s.said = ""
			if _, err := io.WriteString(s.stdin, "\n"); err != nil {
				return out, err
			}
		}
	}
	return out, err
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
			if s.prompt.MatchString(tailOf([]byte(acc.String()), promptTail)) {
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
	idle := s.idle()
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
	head := raw[:min(len(raw), echoWithin)]
	if at := echoOf(cmd).find(head); at != nil && len([]rune(cmd)) >= 2*echoTail && !strings.Contains(head, strings.TrimSpace(cmd)) {
		raw = raw[at[1]:] // it wrapped, and what is left of it can be half a password
	}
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
