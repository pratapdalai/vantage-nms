package trapd

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/pratapdalai/vantage-nms/internal/config"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Debug logging is turned on by somebody whose traps are not arriving, and the file goes
// into a support case. The SNMP library reports every packet's community, right or wrong.
func TestDebugLoggingDoesNotWriteCommunities(t *testing.T) {
	const right, wrong, relayed = "Falcon62trap", "Heron-Basalt-12", "Zebra-Quartz-77"
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.LocalAddr().(*net.UDPAddr)
	probe.Close()

	out := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	got := make(chan Notification, 10)
	r := New(config.TrapConfig{Listen: addr.String(), Communities: []string{right}}, log, func(n Notification) { got <- n })
	done, ended := make(chan struct{}), make(chan error, 1)
	go func() { ended <- r.Run(done) }()
	defer func() {
		close(done)
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	for i := 0; !strings.Contains(out.String(), "listening for SNMP"); i++ {
		if i > 200 {
			t.Fatal("never listened")
		}
		time.Sleep(10 * time.Millisecond)
	}

	for _, community := range []string{wrong, right} {
		c := &gosnmp.GoSNMP{Target: "127.0.0.1", Port: uint16(addr.Port), Community: community,
			Version: gosnmp.Version2c, Timeout: time.Second, MaxOids: 10, Logger: gosnmp.NewLogger(slogAdapter{slog.New(slog.NewTextHandler(io.Discard, nil))})}
		if err := c.Connect(); err != nil {
			t.Fatal(err)
		}
		_, err := c.SendTrap(gosnmp.SnmpTrap{Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.1"},
			{Name: ".1.3.6.1.6.3.18.1.4.0", Type: gosnmp.OctetString, Value: relayed},
		}})
		c.Conn.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the trap never arrived, so this shows nothing")
	}
	text := out.String()
	if !strings.Contains(text, "level=DEBUG") || !strings.Contains(text, "(not logged)") {
		t.Fatalf("nothing was logged, so this shows nothing: %s", text)
	}
	for _, secret := range []string{right, wrong, relayed, "Falcon62", "Heron", "Zebra"} {
		if strings.Contains(text, secret) {
			t.Errorf("%s is in the log", secret)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		// The last bytes of a packet, or all of it, printed as numbers.
		if strings.Contains(line, "70 97 108 99 111 110") || strings.Contains(strings.ToLower(line), "46616c636f6e") {
			t.Errorf("the community is in the log as bytes: %.200s", line)
		}
	}
}
