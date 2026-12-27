package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/notifysim"
)

// Notification sinks, so a shell harness can assert on what actually left the product.
//
// The alternative is to assert from the product's own delivery log, which proves only
// that the product believes it delivered something. A sink proves the request arrived,
// that it was shaped the way the far end expects, and -- the part no internal assertion
// can reach -- that a burst of forty alerts turned up as one message rather than forty.
//
// Each received item is written as one JSON line, flushed immediately, because the
// harness reads the file while the server is still running and a buffered writer would
// make a passing test depend on when the buffer happened to fill.

// runNotifySink serves HTTP and appends every request to a file as JSON lines.
func runNotifySink(addr, outPath string, status int, failTimes int, delay time.Duration) error {
	rx, err := notifysim.NewReceiverOn(addr)
	if err != nil {
		return err
	}
	defer rx.Close()

	if status != 0 || failTimes != 0 || delay != 0 {
		rx.SetBehaviour(notifysim.Behaviour{Status: status, FailTimes: failTimes, Delay: delay})
	}

	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()

	fmt.Fprintf(os.Stderr, "notification sink listening on %s, writing %s\n", rx.Addr(), outPath)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	seen := 0
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return nil
		case <-ticker.C:
			all := rx.Received()
			for _, r := range all[seen:] {
				rec := map[string]any{
					"at":           r.At.UTC().Format(time.RFC3339Nano),
					"path":         r.Path,
					"method":       r.Method,
					"content_type": r.ContentType,
					"auth":         r.Auth,
					"body":         string(r.Body),
				}
				if r.Parsed != nil {
					rec["parsed"] = r.Parsed
				}
				line, _ := json.Marshal(rec)
				_, _ = out.Write(append(line, '\n'))
				_ = out.Sync()
			}
			seen = len(all)
		}
	}
}

// runSMTPSink serves SMTP and appends every accepted message to a file as JSON lines.
func runSMTPSink(addr, outPath string, advertiseSTARTTLS bool) error {
	sink, err := notifysim.NewSMTPSinkOn(addr, advertiseSTARTTLS)
	if err != nil {
		return err
	}
	defer sink.Close()

	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()

	fmt.Fprintf(os.Stderr, "SMTP sink listening on %s, writing %s (starttls advertised: %v)\n",
		sink.Addr(), outPath, advertiseSTARTTLS)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	seen := 0
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return nil
		case <-ticker.C:
			all := sink.Mails()
			for _, m := range all[seen:] {
				line, _ := json.Marshal(map[string]any{
					"at":      m.At.UTC().Format(time.RFC3339Nano),
					"from":    m.From,
					"to":      m.To,
					"subject": m.Subject(),
					"headers": m.HeaderBlock(),
					"data":    m.Data,
				})
				_, _ = out.Write(append(line, '\n'))
				_ = out.Sync()
			}
			seen = len(all)
		}
	}
}
