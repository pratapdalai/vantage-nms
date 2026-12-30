package flow

import (
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// Format is what an exporter speaks.
type Format string

// Formats.
const (
	FormatV5    Format = "netflow5"
	FormatV9    Format = "netflow9"
	FormatIPFIX Format = "ipfix"
	FormatSFlow Format = "sflow"
)

// Errors a datagram can be refused with.
var (
	ErrNotFlow   = errors.New("not a flow datagram this collector reads")
	ErrTruncated = errors.New("the datagram ends before what it says it holds")
)

// Limits on what one exporter can make this process keep. The port has no
// authentication, and what is kept is decided by what arrives.
const (
	// maxDomains is more than the largest chassis has forwarding engines, each of which can
	// number its own.
	maxDomains = 1024
	// maxProcesses is how many processes behind one address are told apart in a domain.
	maxProcesses = 16
	maxHeldBytes = 4 << 20
	// heldSetCost is what a set takes that waits, besides what is in it.
	heldSetCost = 160
	fieldCost   = 12
	// maxFields is how many fields the templates of one exporter may have together, and
	// sampling rates count as one each.
	maxFields = 1 << 16
	// The same for all exporters together.
	maxHeldTogether   = 128 << 20
	maxFieldsTogether = 1 << 22
	// maxDomainsTogether is what all exporters may have of them. One that has any at all
	// then only gets another in place of its oldest.
	maxDomainsTogether = 1 << 15
	// forgetEmpty is when a domain has gone that nothing is known about.
	forgetEmpty = time.Hour
	// forgetAfter is when a description that is neither repeated nor used has gone.
	forgetAfter = 24 * time.Hour
	// holdFor is longer than the half hour after which Cisco devices repeat a template.
	holdFor = 35 * time.Minute
	// holdSampler is shorter: these figures can be shown, if marked.
	holdSampler = 11 * time.Minute
	maxSamplers = 256
	maxUnrated  = 64
	// sinkFrom is how many records are handed on without waiting for the rest.
	sinkFrom = 4096
)

// Result is what was in a datagram.
type Result struct {
	Format  Format
	Records []Record

	// Exported is the exporter's idea of the time, zero for sFlow, which does not say.
	Exported time.Time
	// Agent is what an sFlow agent calls itself. It is a claim, and only shown.
	Agent netip.Addr

	// Seen and Lost count what the sequence numbers count: flows for v5 and IPFIX,
	// datagrams for v9 and sFlow.
	Seen, Lost int64

	// Held is how many sets have to wait for a description of them, and Expired how many
	// were given up on.
	Held, Expired int
	// Unrated is how many earlier records turn out to have been sampled, now that the
	// exporter has said so. Their figures are too small.
	Unrated int
	// Skipped counts records that are not about IP traffic with a volume.
	Skipped int
}

// Decoder holds what one exporter has said about its own records. It is not safe for
// concurrent use.
type Decoder struct {
	// Override is a sampling rate an operator has set, which is believed over anything
	// the exporter says. 0 for none.
	Override uint32
	// Sink takes records off a result that is getting large, if there is one. A few hundred
	// bytes can release megabytes that waited for them, and those make a hundred times as
	// much of records.
	Sink func(*Result)

	// domains has one of each, except where several processes of version 9 share a number.
	domains   map[domainKey][]*domain
	count     int // of them all
	heldBytes int
	fields    int
	// changed is that there is something to keep that was not there the last time.
	changed bool
	swept   time.Time
	// lost is how many held sets went with a domain there was no room for.
	lost int
	// pairs are the interfaces of the records in the set being read that have no rate.
	pairs []ifPair
	// said is that the datagram being read has records about the exporter itself.
	said bool
	// room is what all exporters share.
	room *room
}

// room is what has been taken by all the decoders that share it, which one goroutine uses.
type room struct{ held, fields, domains int }

type domainKey struct {
	format Format
	id     uint64
}

// domain is one numbering space inside an exporter: a line card, a supervisor, a cache.
//
// In version 9 it is also one process, told by when it began. Two processes on a host, one
// for each interface, can have the address and the number of the domain in common. And one
// that has started again numbers its templates afresh: reading its records by the old ones
// would produce numbers that look like traffic.
type domain struct {
	key       domainKey
	templates map[uint16]*template
	samplers  map[uint64]uint32
	ifRates   map[uint32]uint32
	rate      uint32 // for records that do not name a sampler, 0 if nobody said
	held      []heldSet
	waits     map[uint16]int // how many of those wait for each template
	// override is the rate an operator had set when what is held was last looked at.
	override uint32
	seqs     sequences

	// uptime is what it said last, when it was heard, from port. The port is -1 if that was
	// before this server started. Only version 9 is told apart by it.
	uptime uint32
	heard  time.Time
	port   int

	// unrated counts records that were passed on without anything having been said about
	// sampling, by their interfaces. What has long been so is no longer waiting for it: the
	// counts of the time before the last are forgotten.
	unrated, unratedBefore map[ifPair]int
	unratedSince           time.Time

	lastSeen time.Time
}

type ifPair struct{ in, out uint32 }

// otherPairs is where records are counted when there are too many interfaces.
var otherPairs = ifPair{1<<32 - 1, 1<<32 - 1}

// heldSet is data that cannot be read yet.
type heldSet struct {
	id   uint16
	body []byte
	m    message
	// t is its template, where only the sampler is missing. It is this one that it has to be
	// read by, whatever the number stands for by then. since is when that was found out.
	t     *template
	since time.Time
	// sampler is one that is missing then, for the record that begins at at-1. That is 0 if
	// nobody has looked.
	sampler uint64
	at      int
}

// NewDecoder returns a decoder for one exporter.
func NewDecoder() *Decoder {
	return &Decoder{domains: map[domainKey][]*domain{}, room: &room{}}
}

// Close gives back what this decoder has taken of the room it shares.
func (d *Decoder) Close() {
	d.room.held -= d.heldBytes
	d.room.fields -= d.fields
	d.room.domains -= d.count
	d.domains, d.count, d.heldBytes, d.fields = map[domainKey][]*domain{}, 0, 0, 0
}

// Decode reads one datagram. What could be read before an error is returned with it.
func (d *Decoder) Decode(b []byte, received time.Time) (Result, error) {
	return d.DecodeFrom(0, b, received)
}

// DecodeFrom is Decode for a datagram from a known port.
func (d *Decoder) DecodeFrom(port uint16, b []byte, received time.Time) (Result, error) {
	if len(b) < 4 {
		return Result{}, ErrNotFlow
	}
	switch binary.BigEndian.Uint16(b) {
	case 5:
		return d.v5(port, b, received)
	case 9:
		return d.v9(port, b, received)
	case 10:
		return d.ipfix(port, b, received)
	case 0:
		if binary.BigEndian.Uint16(b[2:]) == 5 {
			return d.sflow(port, b, received)
		}
	}
	return Result{}, ErrNotFlow
}

// all goes through the domains. The one that is given may be forgotten.
func (d *Decoder) all() iter.Seq[*domain] {
	return func(yield func(*domain) bool) {
		for _, of := range d.domains {
			for _, dom := range slices.Clone(of) {
				if !yield(dom) {
					return
				}
			}
		}
	}
}

func (d *Decoder) domain(f Format, id uint64, now time.Time) *domain {
	k := domainKey{f, id}
	if of := d.domains[k]; len(of) > 0 {
		of[0].lastSeen = now
		return of[0]
	}
	return d.add(k, now)
}

func (d *Decoder) add(k domainKey, now time.Time) *domain {
	if d.count >= maxDomains || d.count > 0 && d.room.domains >= maxDomainsTogether {
		d.forget(oldest(d.all()))
	}
	if of := d.domains[k]; len(of) >= maxProcesses {
		d.forget(oldest(slices.Values(of)))
	}
	dom := &domain{
		key: k, waits: map[uint16]int{}, templates: map[uint16]*template{}, samplers: map[uint64]uint32{},
		ifRates: map[uint32]uint32{}, port: -1, lastSeen: now,
	}
	d.domains[k] = append(d.domains[k], dom)
	d.count++
	d.room.domains++
	return dom
}

func oldest(of iter.Seq[*domain]) (found *domain) {
	for dom := range of {
		if found == nil || dom.lastSeen.Before(found.lastSeen) {
			found = dom
		}
	}
	return found
}

// process finds the domain of version 9 that has been up for as long as this one says, and
// begins another if there is none.
func (d *Decoder) process(id uint64, uptime uint32, port uint16, now time.Time, res *Result) *domain {
	k := domainKey{FormatV9, id}
	var (
		found, last *domain
		off         = 5*time.Minute + 1
	)
	for _, dom := range d.domains[k] {
		// Counted in milliseconds that run over after 49 days, as the uptime does.
		by := time.Duration(int32(uptime-dom.uptime-uint32(now.Sub(dom.heard)/time.Millisecond))) * time.Millisecond
		if by.Abs() < off {
			found, off = dom, by.Abs()
		}
		// One that was heard after this one had begun is another that is still there.
		if dom.port != int(port) && dom.heard.After(now.Add(-time.Duration(uptime)*time.Millisecond)) {
			continue
		}
		// The one from the same port, if there is one, whichever was heard last.
		if last == nil || last.port != int(port) && (dom.port == int(port) || dom.lastSeen.After(last.lastSeen)) {
			last = dom
		}
	}
	if found == nil {
		var rate uint32
		var ifRates map[uint32]uint32
		if last != nil {
			// How it samples is in its configuration, which has survived. It says so again
			// some minutes after it has begun to send, and until then this is a far better
			// guess than none.
			rate, ifRates = last.rate, maps.Clone(last.ifRates)
		}
		for _, dom := range slices.Clone(d.domains[k]) {
			if dom.port == int(port) {
				// It was this one, before it started again. What waited for a description
				// from then will not get it.
				d.giveUp(dom, res)
				d.forget(dom)
			}
		}
		found = d.add(k, now)
		found.rate = rate
		if d.more(len(ifRates)) {
			found.ifRates = ifRates
		}
		if found.ifRates == nil {
			found.ifRates = map[uint32]uint32{}
		}
		d.changed = true
	}
	found.uptime, found.heard, found.port, found.lastSeen = uptime, now, int(port), now
	return found
}

func (d *Decoder) forget(dom *domain) {
	d.lost += len(dom.held)
	for _, h := range dom.held {
		d.holding(-h.cost())
	}
	d.keeping(-dom.kept())
	of := slices.DeleteFunc(slices.Clone(d.domains[dom.key]), func(o *domain) bool { return o == dom })
	if d.domains[dom.key] = of; len(of) == 0 {
		delete(d.domains, dom.key)
	}
	d.count--
	d.room.domains--
	d.changed = true
}

// kept is what a domain has of the room for descriptions.
func (dom *domain) kept() int {
	n := len(dom.samplers) + len(dom.ifRates)
	for _, t := range dom.templates {
		n += len(t.fields)
	}
	return n
}

// more takes room for so many fields, if there is any.
func (d *Decoder) more(n int) bool {
	if n > 0 && (d.fields+n > maxFields || d.room.fields+n > maxFieldsTogether) {
		return false
	}
	d.keeping(n)
	return true
}

func (d *Decoder) holding(n int) { d.heldBytes += n; d.room.held += n }
func (d *Decoder) keeping(n int) { d.fields += n; d.room.fields += n }

const (
	v5HeaderLen = 24
	v5RecordLen = 48
)

func (d *Decoder) v5(port uint16, b []byte, received time.Time) (Result, error) {
	res := Result{Format: FormatV5}
	if len(b) < v5HeaderLen {
		return res, ErrTruncated
	}
	count := int(binary.BigEndian.Uint16(b[2:]))
	m := message{
		received: received,
		uptime:   binary.BigEndian.Uint32(b[4:]),
		exported: time.Unix(int64(binary.BigEndian.Uint32(b[8:])), int64(min(binary.BigEndian.Uint32(b[12:]), 999999999))),
	}
	res.Exported = m.exported
	dom := d.domain(FormatV5, uint64(binary.BigEndian.Uint16(b[20:])), received)

	// The upper two bits say how packets are picked, the rest one in how many. A device
	// that does not sample leaves all of them at zero, and so does one that samples and
	// does not say so.
	rate := uint32(binary.BigEndian.Uint16(b[22:]) & 0x3fff)
	if d.Override > 0 {
		rate = d.Override
	}

	seq := binary.BigEndian.Uint32(b[16:])
	res.Lost = dom.seqs.next(port, received, func(n *numbering) step { return n.follow(seq, count) })
	for b = b[v5HeaderLen:]; count > 0; count-- {
		if len(b) < v5RecordLen {
			return res, ErrTruncated
		}
		r := b[:v5RecordLen]
		b = b[v5RecordLen:]
		res.Seen++

		v := values{
			src: netip.AddrFrom4([4]byte(r[0:4])), dst: netip.AddrFrom4([4]byte(r[4:8])),
			in: uint32(binary.BigEndian.Uint16(r[12:])), out: uint32(binary.BigEndian.Uint16(r[14:])),
			packets: counter{uint64(binary.BigEndian.Uint32(r[16:])), true},
			bytes:   counter{uint64(binary.BigEndian.Uint32(r[20:])), true},
			first:   counter{uint64(binary.BigEndian.Uint32(r[24:])), true},
			last:    counter{uint64(binary.BigEndian.Uint32(r[28:])), true},
			sport:   binary.BigEndian.Uint16(r[32:]), dport: binary.BigEndian.Uint16(r[34:]),
			flags: r[37], proto: r[38], tos: r[39],
			srcAS: uint32(binary.BigEndian.Uint16(r[40:])), dstAS: uint32(binary.BigEndian.Uint16(r[42:])),
			dir: DirUnknown, icmp: -1,
		}
		v.emit(m, rate, false, &res)
	}
	return res, nil
}

func (d *Decoder) v9(port uint16, b []byte, received time.Time) (Result, error) {
	res := Result{Format: FormatV9}
	if len(b) < 20 {
		return res, ErrTruncated
	}
	m := message{
		received: received,
		uptime:   binary.BigEndian.Uint32(b[4:]),
		exported: time.Unix(int64(binary.BigEndian.Uint32(b[8:])), 0),
	}
	res.Exported = m.exported
	dom := d.process(uint64(binary.BigEndian.Uint32(b[16:])), m.uptime, port, received, &res)
	n, err := d.sets(dom, b[20:], m, &res)
	if d.said {
		n = 0 // what a device says about itself is in some of these numbers, and not in others
	}
	seq := binary.BigEndian.Uint32(b[12:])
	res.Seen, res.Lost = 1, dom.seqs.next(port, received, func(s *numbering) step { return s.followV9(seq, n) })
	return res, err
}

func (d *Decoder) ipfix(port uint16, b []byte, received time.Time) (Result, error) {
	res := Result{Format: FormatIPFIX}
	if len(b) < 16 {
		return res, ErrTruncated
	}
	var err error
	switch length := int(binary.BigEndian.Uint16(b[2:])); {
	case length < 16:
		return res, ErrTruncated
	case length > len(b):
		err = ErrTruncated
	default:
		b = b[:length]
	}
	m := message{received: received, exported: time.Unix(int64(binary.BigEndian.Uint32(b[4:])), 0), ipfix: true}
	res.Exported = m.exported
	dom := d.domain(FormatIPFIX, uint64(binary.BigEndian.Uint32(b[12:])), received)

	n, setErr := d.sets(dom, b[16:], m, &res)
	if err == nil {
		err = setErr
	}
	// The number is of the records in earlier messages, so this one has to have been
	// read to know what the next should say. Where some of it could not be, the count
	// starts again from the next.
	seq := binary.BigEndian.Uint32(b[8:])
	if n < 0 || err != nil {
		dom.seqs.unread(port, received)
		return res, err
	}
	res.Seen, res.Lost = int64(n), dom.seqs.next(port, received, func(s *numbering) step { return s.follow(seq, n) })
	return res, err
}

// sets reads everything after the header. It returns how many data records there were, or
// -1 where that cannot be told.
func (d *Decoder) sets(dom *domain, b []byte, m message, res *Result) (records int, err error) {
	res.Expired, d.lost = res.Expired+d.lost, 0
	unknown, learned := false, false
	d.said = false
	// Data is read last. What it is sampled at can come after it in the same datagram.
	var data []heldSet
	for len(b) >= 4 {
		id := binary.BigEndian.Uint16(b)
		length := int(binary.BigEndian.Uint16(b[2:]))
		if length < 4 || length > len(b) {
			err = ErrTruncated
			break
		}
		body := b[4:length]
		b = b[length:]

		news := false
		switch t := dom.templates[id]; {
		case id == 0 && !m.ipfix, id == 2 && m.ipfix:
			news, err = d.learn(dom, body, m)
		case id == 1 && !m.ipfix:
			news, err = d.learnV9Options(dom, body, m)
		case id == 3 && m.ipfix:
			news, err = d.learnOptions(dom, body, m)
		case id < 256:
		case t == nil:
			d.hold(dom, heldSet{id: id, body: body, m: m}, res)
			unknown = true
		case t.options:
			d.said = true
			t.used = m.received
			var n int
			n, news = d.options(dom, t, body, m.ipfix, res)
			records += n
		default:
			t.used = m.received
			data = append(data, heldSet{id: id, body: body, m: m, t: t})
		}
		learned = learned || news
		if err != nil {
			break
		}
	}
	if learned || dom.override != d.Override {
		dom.override = d.Override
		d.release(dom, m.received, res)
	}
	for _, h := range data {
		n, complete := d.read(dom, h.t, h.body, m, false, res)
		if !complete {
			d.hold(dom, h, res)
		}
		records += n
	}
	if unknown {
		records = -1
	}
	return records, err
}

// read turns a set into records. Unless it is told to go ahead, it leaves a set alone that
// names a sampler nobody has described yet.
func (d *Decoder) read(dom *domain, t *template, body []byte, m message, goAhead bool, res *Result) (records int, complete bool) {
	kept, skipped := len(res.Records), res.Skipped
	d.pairs = d.pairs[:0]
	for {
		v := values{dir: DirUnknown, icmp: -1}
		rest, ok := t.next(body, func(f field, b []byte) { v.take(f, b, m.ipfix) })
		if !ok {
			for _, p := range d.pairs {
				dom.countUnrated(p, m.received)
			}
			if d.Sink != nil && len(res.Records) >= sinkFrom {
				d.Sink(res)
			}
			return records, true
		}
		body = rest
		records++

		rate, known := d.rateOf(dom, &v)
		if !known && !goAhead {
			res.Records, res.Skipped = res.Records[:kept], skipped
			for {
				if body, ok = t.next(body, nil); !ok {
					return records, false
				}
				records++
			}
		}
		before := len(res.Records)
		v.emit(m, rate, !known, res)
		if known && rate == 0 {
			for range len(res.Records) - before {
				d.pairs = append(d.pairs, ifPair{v.in, v.out})
			}
		}
	}
}

func (dom *domain) countUnrated(p ifPair, now time.Time) {
	if now.Sub(dom.unratedSince) > holdFor {
		// Exporters repeat what they say about themselves within that time.
		if dom.unratedBefore = dom.unrated; now.Sub(dom.unratedSince) > 2*holdFor {
			dom.unratedBefore = nil
		}
		dom.unrated, dom.unratedSince = map[ifPair]int{}, now
	}
	if _, ok := dom.unrated[p]; !ok && len(dom.unrated) >= maxUnrated {
		p = otherPairs
	}
	dom.unrated[p]++
}

// settle takes the counts of the records that a rate is about, now that it is known.
func (dom *domain) settle(about func(ifPair) bool) (n int) {
	for _, counts := range []map[ifPair]int{dom.unrated, dom.unratedBefore} {
		for p, c := range counts {
			if about(p) {
				n += c
				delete(counts, p)
			}
		}
	}
	return n
}

// rateOf is the sampling rate that applies to a record, and 0 where nobody has said. known
// is false where the record says that it was sampled, by something unknown.
func (d *Decoder) rateOf(dom *domain, v *values) (rate uint32, known bool) {
	if d.Override > 0 {
		return d.Override, true
	}
	if rate, ok := v.sampling(); ok {
		return rate, true
	}
	if v.sampler.ok {
		if rate, ok := dom.samplers[v.sampler.v]; ok {
			return rate, true
		}
		if v.sampler.v != 0 {
			return 0, false
		}
		// Sampler 0 is how Cisco devices say that there is none.
		return 1, true
	}
	for _, i := range []uint32{v.in, v.out} {
		if rate, ok := dom.ifRates[i]; ok {
			return rate, true
		}
	}
	return dom.rate, true
}

// options reads what an exporter says about itself. Only sampling is of interest. learned is
// that it has described a sampler it had not.
func (d *Decoder) options(dom *domain, t *template, body []byte, ipfix bool, res *Result) (records int, learned bool) {
	for {
		v := values{icmp: -1}
		rest, ok := t.next(body, func(f field, b []byte) { v.take(f, b, ipfix) })
		if !ok {
			return records, learned
		}
		body = rest
		records++
		rate, ok := v.sampling()
		if !ok {
			continue
		}
		about := func(ifPair) bool { return true }
		switch {
		case v.sampler.ok:
			if had, ok := dom.samplers[v.sampler.v]; ok || len(dom.samplers) < maxSamplers && d.more(1) {
				learned = learned || !ok
				d.changed = d.changed || had != rate
				dom.samplers[v.sampler.v] = rate
			}
			continue
		case v.scopeIf.ok:
			i := uint32(v.scopeIf.v)
			if had, ok := dom.ifRates[i]; ok || len(dom.ifRates) < maxTemplates && d.more(1) {
				d.changed = d.changed || had != rate
				dom.ifRates[i] = rate
			}
			about = func(p ifPair) bool { return p.in == i || p.out == i }
		default:
			d.changed = d.changed || dom.rate != rate
			dom.rate = rate
		}
		// The records before this one were passed on as if every packet had been looked at.
		if n := dom.settle(about); rate > 1 {
			res.Unrated += n
		}
	}
}

// cost is what a held set takes. One that keeps its template may be the last to do so.
func (h heldSet) cost() int {
	n := heldSetCost + len(h.body)
	if h.t != nil {
		n += fieldCost * len(h.t.fields)
	}
	return n
}

// hold keeps a set until its description arrives. The oldest makes room for the newest.
func (d *Decoder) hold(dom *domain, h heldSet, res *Result) {
	if len(h.body) == 0 {
		return
	}
	for len(dom.held) > 0 && d.heldBytes+h.cost() > maxHeldBytes {
		first := dom.held[0]
		dom.held[0] = heldSet{}
		dom.held = dom.held[1:]
		d.drop(dom, first, res)
	}
	if d.heldBytes+h.cost() > maxHeldBytes || d.room.held+h.cost() > maxHeldTogether {
		// Another domain has taken all of it, or another exporter.
		d.without(dom, h, res)
		return
	}
	h.body = append([]byte(nil), h.body...)
	h.since = h.m.received
	d.holding(h.cost())
	dom.held = append(dom.held, h)
	if h.t == nil {
		dom.waits[h.id]++
	}
	res.Held++
}

// drop gives up on a set that is no longer among those held.
func (d *Decoder) drop(dom *domain, h heldSet, res *Result) {
	d.holding(-h.cost())
	if h.t == nil {
		dom.waitsNot(h.id)
	}
	d.without(dom, h, res)
}

func (dom *domain) waitsNot(id uint16) {
	if dom.waits[id]--; dom.waits[id] <= 0 {
		delete(dom.waits, id)
	}
}

// without does without what a set waited for. One that only lacks the sampler is read as it
// is.
func (d *Decoder) without(dom *domain, h heldSet, res *Result) {
	if h.t != nil {
		d.read(dom, h.t, h.body, h.m, true, res)
		return
	}
	res.Expired++
}

func (d *Decoder) expire(dom *domain, now time.Time, res *Result) {
	over := func(h heldSet) bool {
		if h.t != nil {
			return now.Sub(h.since) >= holdSampler
		}
		return now.Sub(h.m.received) >= holdFor
	}
	if !slices.ContainsFunc(dom.held, over) {
		return
	}
	held := dom.held
	dom.held = nil
	for _, h := range held {
		if over(h) {
			d.drop(dom, h, res)
		} else {
			dom.held = append(dom.held, h)
		}
	}
}

// giveUp gives up on everything that waits in a domain.
func (d *Decoder) giveUp(dom *domain, res *Result) {
	held := dom.held
	dom.held = nil
	for _, h := range held {
		d.drop(dom, h, res)
	}
}

// Waiting is how many sets are held.
func (d *Decoder) Waiting() (n int) {
	for dom := range d.all() {
		n += len(dom.held)
	}
	return n
}

// Expire gives up on what has waited too long, for an exporter that has gone quiet.
func (d *Decoder) Expire(now time.Time) Result {
	var res Result
	for dom := range d.all() {
		d.expire(dom, now, &res)
	}
	if now.Sub(d.swept) >= time.Hour {
		d.swept = now
		d.sweep(now)
	}
	return res
}

// GiveUp gives up on everything that waits, for when this server stops.
func (d *Decoder) GiveUp() Result {
	var res Result
	for dom := range d.all() {
		d.giveUp(dom, &res)
	}
	return res
}

// sweep forgets descriptions that nobody repeats or uses any more.
func (d *Decoder) sweep(now time.Time) {
	for dom := range d.all() {
		known := len(dom.templates)+len(dom.samplers)+len(dom.ifRates)+len(dom.held) > 0 || dom.rate != 0
		if quiet := now.Sub(dom.lastSeen); quiet > forgetAfter || quiet > forgetEmpty && !known {
			d.forget(dom)
			continue
		}
		for id, t := range dom.templates {
			if now.Sub(t.used) > forgetAfter {
				d.undefine(dom, id)
			}
		}
	}
}

// release reads the sets that were waiting for what has just been learned.
func (d *Decoder) release(dom *domain, now time.Time, res *Result) {
	// An option set can release others in turn, so this goes round until nothing moves.
	for again := true; again; {
		again = false
		// Mostly it is nothing that anything waited for, and then this has to be quick.
		first := 0
		for first < len(dom.held) && !d.ready(dom, &dom.held[first]) {
			first++
		}
		held := dom.held
		dom.held = held[:first]
		for _, h := range held[first:] {
			if !d.ready(dom, &h) {
				dom.held = append(dom.held, h)
				continue
			}
			cost, done := h.cost(), false
			if h.t == nil {
				dom.waitsNot(h.id)
				if h.t, h.since = dom.templates[h.id], now; h.t.options {
					_, said := d.options(dom, h.t, h.body, h.m.ipfix, res)
					done, again = true, again || said
				}
			}
			if !done && d.sampled(dom, &h) {
				d.read(dom, h.t, h.body, h.m, true, res)
				done = true
			}
			if done {
				d.holding(-cost)
				continue
			}
			if by := h.cost() - cost; by > 0 {
				// It keeps its template now.
				if d.heldBytes+by > maxHeldBytes || d.room.held+by > maxHeldTogether {
					d.holding(-cost)
					d.without(dom, h, res)
					continue
				}
				d.holding(by)
			}
			dom.held = append(dom.held, h)
		}
		clear(held[len(dom.held):])
	}
}

// ready is whether what a set waited for the last time has come.
func (d *Decoder) ready(dom *domain, h *heldSet) bool {
	if h.t == nil {
		return dom.templates[h.id] != nil
	}
	_, ok := dom.samplers[h.sampler]
	return ok || h.at == 0 || d.Override > 0
}

// sampled is whether the sampler of every record in a set is known. It goes on from the
// record that one was missing for the last time: a set can name hundreds of them, and they
// are described one by one.
func (d *Decoder) sampled(dom *domain, h *heldSet) bool {
	for body := h.body[max(h.at-1, 0):]; ; {
		v := values{icmp: -1}
		rest, ok := h.t.next(body, func(f field, b []byte) { v.take(f, b, h.m.ipfix) })
		if !ok {
			return true
		}
		if _, known := d.rateOf(dom, &v); !known {
			h.sampler, h.at = v.sampler.v, len(h.body)-len(body)+1
			return false
		}
		body = rest
	}
}

// learn reads data templates of either version.
func (d *Decoder) learn(dom *domain, b []byte, m message) (learned bool, err error) {
	for len(b) >= 4 {
		id, count := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if count == 0 && m.ipfix {
			// Taking a template back. Over UDP that is not to be obeyed (RFC 7011, 8.4): it
			// could overtake the last data the template is for.
			continue
		}
		if id < 256 {
			return learned, nil // padding
		}
		var fields []field
		if fields, b, err = readFields(b, count, 0, m.ipfix); err != nil {
			d.undefine(dom, id)
			return learned, err
		}
		learned = d.define(dom, id, newTemplate(fields, false), m.received) || learned
	}
	return learned, nil
}

// learnOptions reads IPFIX options templates.
func (d *Decoder) learnOptions(dom *domain, b []byte, m message) (learned bool, err error) {
	for len(b) >= 4 {
		id, count := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if count == 0 {
			continue
		}
		if id < 256 || len(b) < 2 {
			return learned, nil
		}
		scopes := int(binary.BigEndian.Uint16(b))
		var fields []field
		if fields, b, err = readFields(b[2:], count, scopes, true); err != nil {
			d.undefine(dom, id)
			return learned, err
		}
		learned = d.define(dom, id, newTemplate(fields, true), m.received) || learned
	}
	return learned, nil
}

// learnV9Options reads version 9 options templates, which count in bytes.
func (d *Decoder) learnV9Options(dom *domain, b []byte, m message) (learned bool, err error) {
	for len(b) >= 6 {
		id := binary.BigEndian.Uint16(b)
		scopes, options := int(binary.BigEndian.Uint16(b[2:]))/4, int(binary.BigEndian.Uint16(b[4:]))/4
		if id < 256 {
			return learned, nil
		}
		var fields []field
		if fields, b, err = readFields(b[6:], scopes+options, scopes, false); err != nil {
			d.undefine(dom, id)
			return learned, err
		}
		learned = d.define(dom, id, newTemplate(fields, true), m.received) || learned
	}
	return learned, nil
}

func readFields(b []byte, count, scopes int, ipfix bool) ([]field, []byte, error) {
	if count > maxTemplateFields {
		return nil, nil, fmt.Errorf("a template of %d fields", count)
	}
	fields := make([]field, 0, count)
	for i := range count {
		if len(b) < 4 {
			return nil, nil, ErrTruncated
		}
		f := field{id: binary.BigEndian.Uint16(b), length: binary.BigEndian.Uint16(b[2:]), scope: i < scopes}
		b = b[4:]
		if ipfix && f.id&0x8000 != 0 {
			if len(b) < 4 {
				return nil, nil, ErrTruncated
			}
			f.id, f.pen = f.id&0x7fff, binary.BigEndian.Uint32(b)
			b = b[4:]
		}
		fields = append(fields, f)
	}
	return fields, b, nil
}

// define keeps a template. It reports whether data has waited for it. One that cannot
// be kept takes the one before it along: what comes from now on is not to be read by that.
func (d *Decoder) define(dom *domain, id uint16, t *template, now time.Time) bool {
	had := dom.templates[id]
	if t != nil && had != nil && had.options == t.options && slices.Equal(had.fields, t.fields) {
		had.used = now // repeated, as it should be
		return false
	}
	d.undefine(dom, id)
	if t == nil || len(dom.templates) >= maxTemplates || !d.more(len(t.fields)) {
		return false
	}
	t.used = now
	dom.templates[id] = t
	d.changed = true
	return dom.waits[id] > 0
}

func (d *Decoder) undefine(dom *domain, id uint16) {
	if t := dom.templates[id]; t != nil {
		d.keeping(-len(t.fields))
		delete(dom.templates, id)
		d.changed = true
	}
}

// emit concludes from the fields what the flow was. A record about both ways of a
// conversation becomes two.
func (v *values) emit(m message, rate uint32, unscaled bool, res *Result) {
	bytes := firstOf(v.bytes, v.initBytes, v.postBytes, v.totalBytes, v.l2Bytes)
	packets := firstOf(v.packets, v.initPkts, v.postPkts, v.totalPkt)
	backBytes, backPkts := firstOf(v.revBytes, v.respBytes), firstOf(v.revPkts, v.respPkts)
	if !v.src.IsValid() || !v.dst.IsValid() || bytes.v|packets.v|backBytes.v|backPkts.v == 0 {
		// Layer two traffic, and the events a firewall reports when it lets a connection
		// begin or refuses one.
		res.Skipped++
		return
	}
	if v.icmp >= 0 && v.dport == 0 {
		v.dport = uint16(v.icmp)
	}
	r := Record{
		Src: v.src.Unmap(), Dst: v.dst.Unmap(), SrcPort: v.sport, DstPort: v.dport,
		Proto: v.proto, TOS: v.tos, TCPFlags: v.flags,
		InIf: v.in, OutIf: v.out, Direction: v.dir,
		Bytes: scale(bytes.v, rate), Packets: scale(packets.v, rate), Sampling: rate, Unscaled: unscaled,
		SrcAS: v.srcAS, DstAS: v.dstAS,
	}
	if r.InIf == 0 {
		r.InIf = v.physIn
	}
	if r.OutIf == 0 {
		r.OutIf = v.physOut
	}
	age, lasted := v.times(m)
	r.Start, r.End = clock(m.received, age, lasted)
	if r.Bytes|r.Packets != 0 {
		res.Records = append(res.Records, r)
	}
	if backBytes.v|backPkts.v != 0 {
		back := r.reversed(scale(backBytes.v, rate), scale(backPkts.v, rate))
		if v.revFlags.ok {
			back.TCPFlags = uint8(v.revFlags.v)
		}
		if !v.revStart.IsZero() || !v.revEnd.IsZero() {
			v.start, v.end, v.haveLasted = v.revStart, v.revEnd, false
			age, lasted := v.times(m)
			back.Start, back.End = clock(m.received, age, lasted)
		}
		res.Records = append(res.Records, back)
	}
}

// maxCount is twice what the fastest interfaces there are carry in an hour, which is the
// most a record is taken to cover. The database adds these up in 64 bits with a sign. It
// stays at the most there is room for if damaged records fill them all the same.
const maxCount = 1 << 50

func scale(n uint64, rate uint32) uint64 {
	by := uint64(max(rate, 1))
	if n > maxCount/by {
		return maxCount
	}
	return n * by
}
