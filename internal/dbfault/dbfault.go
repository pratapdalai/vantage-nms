// Package dbfault stands between a test and its PostgreSQL and loses connections on purpose.
//
// What a program does about a database that goes away depends on the moment: before a statement
// has arrived, or after it has been committed and before the answer is back. The second cannot
// be told from the first by the one who asked, and it is where things are done twice. Neither
// can be brought about by stopping a real database, so this passes the protocol on and cuts it
// at a statement that is named by a piece of its text.
package dbfault

import (
	"encoding/binary"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
)

// Proxy passes connections on to a database.
type Proxy struct {
	ln     net.Listener
	target string

	mu    sync.Mutex
	down  bool
	asked int
	rules []*rule
	conns map[*link]struct{}
}

type rule struct {
	sql    string
	left   int // how often it is still to be applied; negative for always
	answer bool
	then   func()
}

// link is one connection of a client, and the one made for it.
type link struct {
	client, server net.Conn

	mu      sync.Mutex
	inTx    bool
	losing  *rule // the answer of the statement being run, or of its commit, is not to arrive
	settled bool  // the database has been told to do it
}

func (l *link) close() {
	_ = l.client.Close()
	_ = l.server.Close()
}

// Open starts a proxy to the database of a connection string, and returns the string to
// connect through it.
func Open(dsn string) (*Proxy, string, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, "", err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	p := &Proxy{ln: ln, target: u.Host, conns: map[*link]struct{}{}}
	if u.Port() == "" {
		p.target = net.JoinHostPort(u.Hostname(), "5432")
	}
	u.Host = ln.Addr().String()
	q := u.Query()
	q.Set("sslmode", "disable")
	// Otherwise the text of a statement is only sent the first time it is used on a connection.
	q.Set("default_query_exec_mode", "describe_exec")
	u.RawQuery = q.Encode()
	go p.serve()
	return p, u.String(), nil
}

// Close ends it, and every connection.
func (p *Proxy) Close() {
	_ = p.ln.Close()
	p.Down(true)
}

// Down has the database unreachable, or reachable again.
func (p *Proxy) Down(down bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = down
	if down {
		for l := range p.conns {
			l.close()
		}
	}
}

// Fail loses the connection when a statement with sql in it is about to be passed on, which it
// then is not. It does so a number of times, or always if that is negative.
func (p *Proxy) Fail(sql string, times int) { p.add(&rule{sql: sql, left: times}) }

// LoseAnswer has a statement with sql in it carried out, and committed where it is part of a
// transaction, and then loses the connection instead of saying so. Once. then, if not nil, is
// called in between.
func (p *Proxy) LoseAnswer(sql string, then func()) {
	p.add(&rule{sql: sql, left: 1, answer: true, then: then})
}

// Before calls do when a statement with sql in it is about to be passed on, and passes it on
// after that. Once.
func (p *Proxy) Before(sql string, do func()) { p.add(&rule{sql: sql, left: 1, then: do}) }

// Asked returns how many statements have been passed on so far.
func (p *Proxy) Asked() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked
}

// Clear forgets every rule.
func (p *Proxy) Clear() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rules = nil
}

func (p *Proxy) add(r *rule) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rules = append(p.rules, r)
}

// match returns the rule that applies to a statement, and counts it as applied.
func (p *Proxy) match(sql string) *rule {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked++
	for _, r := range p.rules {
		if r.left != 0 && strings.Contains(sql, r.sql) {
			r.left--
			return r
		}
	}
	return nil
}

func (p *Proxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.link(c)
	}
}

func (p *Proxy) link(c net.Conn) {
	s, err := net.Dial("tcp", p.target)
	if err != nil {
		_ = c.Close()
		return
	}
	l := &link{client: c, server: s}
	defer l.close()
	p.mu.Lock()
	if p.down {
		p.mu.Unlock()
		return
	}
	p.conns[l] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.conns, l)
		p.mu.Unlock()
	}()
	go func() {
		defer l.close()
		p.answers(l)
	}()
	p.questions(l)
}

// frame reads one message. The first of a connection has no type.
func frame(r io.Reader, typed bool) (kind byte, all []byte, err error) {
	head := make([]byte, 4, 5)
	if typed {
		head = head[:5]
	}
	if _, err := io.ReadFull(r, head); err != nil {
		return 0, nil, err
	}
	if typed {
		kind = head[0]
	}
	size := int(binary.BigEndian.Uint32(head[len(head)-4:])) - 4
	if size < 0 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	all = append(head, make([]byte, size)...)
	_, err = io.ReadFull(r, all[len(head):])
	return kind, all, err
}

func (p *Proxy) questions(l *link) {
	for typed := false; ; typed = true {
		kind, msg, err := frame(l.client, typed)
		if err != nil {
			return
		}
		if kind == 'P' || kind == 'Q' {
			sql := string(msg)
			if r := p.match(sql); r != nil {
				switch {
				case r.answer:
					l.mu.Lock()
					l.losing = r
					l.mu.Unlock()
				case r.then != nil:
					r.then()
				default:
					return
				}
			}
			if kind == 'Q' {
				word := strings.ToLower(strings.Trim(sql[5:], " \x00;"))
				l.mu.Lock()
				switch {
				case strings.HasPrefix(word, "begin"):
					l.inTx = true
				case strings.HasPrefix(word, "commit"), strings.HasPrefix(word, "rollback"):
					l.inTx = false
				}
				l.mu.Unlock()
			}
		}
		if kind == 'E' || kind == 'Q' {
			l.mu.Lock()
			l.settled = l.losing != nil && !l.inTx
			l.mu.Unlock()
		}
		if _, err := l.server.Write(msg); err != nil {
			return
		}
	}
}

func (p *Proxy) answers(l *link) {
	for {
		kind, msg, err := frame(l.server, true)
		if err != nil {
			return
		}
		l.mu.Lock()
		lost, r := l.settled, l.losing
		l.mu.Unlock()
		if lost {
			// Until the database says that it is ready for the next one, it is not done.
			if kind != 'Z' {
				continue
			}
			if r.then != nil {
				r.then()
			}
			return
		}
		if _, err := l.client.Write(msg); err != nil {
			return
		}
	}
}
