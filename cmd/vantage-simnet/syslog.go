package main

import (
	"fmt"
	"net"
	"time"
)

// sendSyslog sends syslog payloads from a chosen local address.
//
// This exists so verification does not depend on netcat. Two reasons that matters
// more than it sounds: netcat is absent from Git Bash on Windows and from minimal CI
// images, and the variants that do exist disagree about the flag for binding a source
// address -- which is the one thing these sends actually need. Source resolution is
// matched on the datagram's source address, so a harness that cannot choose it cannot
// test the feature at all.
func sendSyslog(target, source, payload string, count int, useTCP bool) error {
	if useTCP {
		return sendSyslogTCP(target, source, payload, count)
	}

	var laddr *net.UDPAddr
	if source != "" {
		var err error
		laddr, err = net.ResolveUDPAddr("udp", source+":0")
		if err != nil {
			return fmt.Errorf("source %q: %w", source, err)
		}
	}
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return fmt.Errorf("target %q: %w", target, err)
	}

	conn, err := net.DialUDP("udp", laddr, raddr)
	if err != nil {
		return fmt.Errorf("dial %s from %s: %w", target, source, err)
	}
	defer conn.Close()

	for i := 0; i < count; i++ {
		if _, err := conn.Write([]byte(payload)); err != nil {
			return fmt.Errorf("write %d of %d: %w", i+1, count, err)
		}
	}
	return nil
}

// sendSyslogTCP frames the payload per RFC 6587 octet counting.
//
// Octet counting rather than newline framing, because it is the only one of the two
// that can carry a message containing a newline, and because it is the framing whose
// length prefix a receiver must refuse to trust -- which is worth exercising.
func sendSyslogTCP(target, source, payload string, count int) error {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if source != "" {
		laddr, err := net.ResolveTCPAddr("tcp", source+":0")
		if err != nil {
			return fmt.Errorf("source %q: %w", source, err)
		}
		d.LocalAddr = laddr
	}

	conn, err := d.Dial("tcp", target)
	if err != nil {
		return fmt.Errorf("dial %s: %w", target, err)
	}
	defer conn.Close()

	for i := 0; i < count; i++ {
		if _, err := fmt.Fprintf(conn, "%d %s", len(payload), payload); err != nil {
			return fmt.Errorf("write %d of %d: %w", i+1, count, err)
		}
	}
	// Give the receiver a moment to read before the close tears the connection down.
	time.Sleep(100 * time.Millisecond)
	return nil
}
