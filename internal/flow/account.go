package flow

import (
	"cmp"
	"math/bits"
	"net/netip"
	"slices"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// conversation is what gets a row of its own in a minute.
type conversation struct {
	minute       int64
	device       int64
	in, out      uint32
	egress       bool
	folded       bool
	src, dst     netip.Addr
	sport, dport uint16
	proto, tos   uint8
	srcAS, dstAS uint32
	app          uint16
}

type amount struct {
	bytes, packets, flows int64
	rate                  int64
	flags                 uint8
}

// account adds records up by minute and conversation.
type account struct {
	devices map[int64]*ledger
	// limit is how many conversations of one device may have a row for a minute, and how
	// many rows may be several added up. room is how many of the first kind there may be
	// altogether, and apart how many there are.
	limit, room, apart int
}

// ledger is the part of an account that is about one device.
type ledger struct {
	rows          map[conversation]*amount
	apart, folded int
	// spread is how many minutes the records have been spread over that lasted more than one.
	spread int
}

// roomFor is how many devices can have all the conversations they are allowed at once.
// While the database is away there is no other end to what is added up in memory.
const roomFor = 10

func newAccount(limit int) *account {
	return &account{devices: map[int64]*ledger{}, limit: limit, room: limit * roomFor}
}

// spreadFor is how many minutes there may be, for each conversation a device is allowed,
// between two calls of renew. One datagram can have a hundred records that lasted an hour,
// and a few dozen of those in a second would leave no time to read anybody else's. What is
// beyond that still goes into the right minutes, but without its addresses.
const spreadFor = 4

// renew is to be called every so often. See spreadFor.
func (a *account) renew() {
	for _, d := range a.devices {
		d.spread = 0
	}
}

// noAddress stands for the ends of traffic that was added up.
var noAddress = netip.IPv6Unspecified()

// add counts a record in the minutes it took place in. An exporter reports a download of
// half an hour in one record at the end of it. Counted there, it would be a spike of thirty
// times what the link can carry, in the one minute in which nothing happened.
func (a *account) add(device int64, r *Record) {
	c := conversation{
		device: device, in: r.InIf, out: r.OutIf, egress: r.Direction == DirEgress,
		src: r.Src, dst: r.Dst, sport: r.SrcPort, dport: r.DstPort, proto: r.Proto, tos: r.TOS,
		srcAS: r.SrcAS, dstAS: r.DstAS, app: model.AppPort(r.Proto, r.SrcPort, r.DstPort),
	}
	start, end := r.Start.UnixMilli(), r.End.UnixMilli()
	total := uint64(max(end-start, 0))
	first, last := floorMinute(start), floorMinute(end)
	if total == 0 {
		first = last
	}
	if last > first {
		d := a.ledger(device)
		if d.spread >= spreadFor*a.limit {
			c = fold(c)
		}
		d.spread += int(last - first)
	}
	var bytes, packets uint64 // counted so far
	for m := first; m <= last; m++ {
		// What is due up to the end of this minute, less what was counted before. The parts
		// add up to the whole, to the byte.
		b, p := r.Bytes, r.Packets
		if m < last {
			gone := uint64((m+1)*60000 - start)
			b, p = share(r.Bytes, gone, total), share(r.Packets, gone, total)
		}
		n := amount{bytes: int64(b - bytes), packets: int64(p - packets), rate: int64(r.Sampling), flags: r.TCPFlags}
		bytes, packets = b, p
		if m == last {
			n.flows = 1
		} else if n.bytes == 0 && n.packets == 0 {
			continue
		}
		c.minute = m
		a.put(c, n)
	}
}

func floorMinute(ms int64) int64 {
	m := ms / 60000
	if ms < 0 && ms%60000 != 0 {
		m--
	}
	return m
}

// share is n*part/whole, without running over in between.
func share(n, part, whole uint64) uint64 {
	if part >= whole {
		return n
	}
	hi, lo := bits.Mul64(n, part)
	q, _ := bits.Div64(hi, lo, whole)
	return q
}

func (a *account) ledger(device int64) *ledger {
	d := a.devices[device]
	if d == nil {
		d = &ledger{rows: map[conversation]*amount{}}
		a.devices[device] = d
	}
	return d
}

func (a *account) put(c conversation, n amount) {
	d := a.ledger(c.device)
	have := d.rows[c]
	if have == nil {
		switch {
		case !c.folded:
			// The small ones make room, not the late ones. A scan of a hundred thousand
			// addresses must not hide the one transfer that comes after it.
			if d.apart >= a.limit {
				a.thin(d, a.limit/2)
			}
			for a.apart >= a.room && a.limit > 1 {
				a.limit /= 2
				for _, other := range a.devices {
					if other.apart > a.limit {
						a.thin(other, a.limit/2)
					}
				}
			}
			d.apart++
			a.apart++
		case d.folded >= a.limit && c != leastOf(c):
			// No device has this many interfaces. Something is making them up, and must not be
			// able to fill the memory with them.
			a.put(leastOf(c), n)
			return
		default:
			d.folded++
		}
		have = &amount{}
		d.rows[c] = have
	}
	have.bytes = addUp(have.bytes, n.bytes)
	have.packets = addUp(have.packets, n.packets)
	have.flows = addUp(have.flows, n.flows)
	have.rate = max(have.rate, n.rate)
	have.flags |= n.flags
}

// thin leaves the keep largest rows of a device apart and folds the others.
func (a *account) thin(d *ledger, keep int) {
	all := make([]sized, 0, d.apart)
	for c, n := range d.rows {
		if !c.folded {
			all = append(all, sized{c, n.bytes})
		}
	}
	a.foldAway(d, smallest(all, keep))
}

func (a *account) foldAway(d *ledger, away []sized) {
	for _, s := range away {
		n := *d.rows[s.conversation]
		delete(d.rows, s.conversation)
		d.apart--
		a.apart--
		a.put(fold(s.conversation), n)
	}
}

type sized struct {
	conversation
	bytes int64
}

// smallest are all but the keep largest. It sorts numbers and not the conversations, which
// are a hundred bytes each.
func smallest(all []sized, keep int) []sized {
	if len(all) <= keep {
		return nil
	}
	if keep <= 0 {
		return all
	}
	sizes := make([]int64, len(all))
	for i := range all {
		sizes[i] = all[i].bytes
	}
	slices.Sort(sizes)
	least := sizes[len(sizes)-keep]
	var level []sized
	away, larger := all[:0:0], 0
	for _, s := range all {
		switch {
		case s.bytes > least:
			larger++
		case s.bytes == least:
			level = append(level, s)
		default:
			away = append(away, s)
		}
	}
	slices.SortFunc(level, func(x, y sized) int {
		return cmp.Or(x.src.Compare(y.src), x.dst.Compare(y.dst), cmp.Compare(x.sport, y.sport), cmp.Compare(x.dport, y.dport))
	})
	return append(away, level[keep-larger:]...)
}

// addUp stays at the largest number there is.
func addUp(a, b int64) int64 {
	if s := a + b; s >= a {
		return s
	}
	return 1<<63 - 1
}

// fold takes away what tells a conversation from others of the same kind on the same
// interfaces.
func fold(c conversation) conversation {
	app := c.app
	if !model.AppIsNamed(c.proto, app) {
		app = 0
	}
	return conversation{
		minute: c.minute, device: c.device, in: c.in, out: c.out, egress: c.egress, folded: true,
		src: noAddress, dst: noAddress, proto: c.proto, app: app,
	}
}

// leastOf leaves nothing but the device and the minute, of which there are only so many.
func leastOf(c conversation) conversation {
	return conversation{minute: c.minute, device: c.device, egress: c.egress, folded: true, src: noAddress, dst: noAddress}
}

// close returns what has been added up. Of each device, the keep largest conversations of
// each minute stay apart.
func (a *account) close(keep int) []model.FlowRow {
	n := 0
	for _, d := range a.devices {
		minutes := map[int64][]sized{}
		for c, n := range d.rows {
			if !c.folded {
				minutes[c.minute] = append(minutes[c.minute], sized{c, n.bytes})
			}
		}
		for _, all := range minutes {
			a.foldAway(d, smallest(all, keep))
		}
		n += len(d.rows)
	}
	out := make([]model.FlowRow, 0, n)
	for _, d := range a.devices {
		for c, n := range d.rows {
			out = append(out, model.FlowRow{
				Time: time.Unix(c.minute*60, 0).UTC(), DeviceID: c.device, InIf: c.in, OutIf: c.out, Egress: c.egress,
				Folded: c.folded, Src: c.src, Dst: c.dst, SrcPort: c.sport, DstPort: c.dport, Proto: c.proto, TOS: c.tos,
				TCPFlags: n.flags, AppPort: c.app, SrcAS: c.srcAS, DstAS: c.dstAS,
				Bytes: n.bytes, Packets: n.packets, Flows: n.flows, Rate: n.rate,
			})
		}
	}
	return out
}
