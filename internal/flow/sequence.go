package flow

import (
	"slices"
	"time"
)

// maxPorts is how many ports of one process are followed by themselves.
const maxPorts = 16

// sequences finds what is missing from the numbers of one domain.
//
// Which datagrams are numbered together cannot be seen in any of them. Some devices
// describe their records from one port and send them from another, and number both as one;
// some programs send each datagram from a port of its own; and two processes behind one
// address, each with its own port and its own numbers, can look the same in everything
// else. So both are tried, all ports as one sequence and each port as its own, and the one
// that has more often been right about the next number says what is missing. If that turns
// out to be the other one, what has been reported is put right.
type sequences struct {
	whole numbering
	ports map[uint16]*sender

	together, apart guess
	reported        int64 // of the lost of the guesses
	heard           int
}

// guess is how one of the two has done.
type guess struct {
	right int
	lost  int64
}

func (g *guess) add(s step) {
	if g.lost += s.lost; s.right {
		g.right++
	}
}

type sender struct {
	numbering
	lastSeen time.Time
}

// guessesOver is after how many datagrams old evidence begins to count for less, and what
// has been reported is settled.
const guessesOver = 256

// next takes a datagram into account and returns how many more are missing, or fewer.
func (s *sequences) next(port uint16, now time.Time, follow func(*numbering) step) int64 {
	s.together.add(follow(&s.whole))
	s.apart.add(follow(s.of(port, now)))
	lost := s.together.lost
	if s.apart.right > s.together.right || s.apart.right == s.together.right && s.apart.lost < lost {
		lost = s.apart.lost
	}
	more := lost - s.reported
	s.reported = lost
	if s.heard++; s.heard >= guessesOver {
		s.together, s.apart = guess{right: s.together.right / 2}, guess{right: s.apart.right / 2}
		s.reported, s.heard = 0, 0
	}
	return more
}

// unread is for a datagram that cannot say what the next number should be.
func (s *sequences) unread(port uint16, now time.Time) {
	s.whole.synced, s.of(port, now).synced = false, false
}

func (s *sequences) of(port uint16, now time.Time) *numbering {
	p := s.ports[port]
	if p == nil {
		if len(s.ports) >= maxPorts {
			var (
				first uint16
				at    time.Time
			)
			for port, q := range s.ports {
				if at.IsZero() || q.lastSeen.Before(at) {
					first, at = port, q.lastSeen
				}
			}
			delete(s.ports, first)
		}
		if s.ports == nil {
			s.ports = map[uint16]*sender{}
		}
		p = &sender{}
		s.ports[port] = p
	}
	p.lastSeen = now
	return &p.numbering
}

// numbering is one sequence of datagrams.
type numbering struct {
	sequence uint32 // what the next should have
	synced   bool
	behind   int // datagrams in a row with a number from the past
	// missing are the numbers that were counted as lost, the last ones of them. Only one of
	// these can still arrive late: anything else from the past is a copy, or a restart.
	missing []span

	// Version 9 numbers its datagrams. Some exporters number the records in them instead,
	// and would seem to lose nearly everything. records is how many the last datagram had,
	// the counts are how often the number has shown which it is, doubted is what is missing
	// if it is datagrams, and guessed what was reported without knowing. See followV9.
	records                                   int
	lessThanBefore, lessThanThis, justRecords int
	doubted, guessed                          int64
}

// span is the numbers from one up to but without another.
type span struct{ from, to uint32 }

const (
	maxMissing = 16
	// lateBy is how many datagrams can have overtaken another.
	lateBy = 64
)

// step is what a number says: how many are missing, less than none if one of those has
// arrived after all, and whether it was the number to be expected.
type step struct {
	lost  int64
	right bool
}

// follow compares a sequence number with the one that was expected. by is what this
// datagram counts for.
//
// A number far from the expected one, or several in a row from the past, is an exporter
// that has started again. That is not loss.
func (n *numbering) follow(seq uint32, by int) step {
	s, _ := n.compare(seq, by)
	return s
}

// compare is follow, and says whether the sequence went on from this datagram.
func (n *numbering) compare(seq uint32, by int) (s step, on bool) {
	switch gap := int32(seq - n.sequence); {
	case !n.synced:
	case gap == 0:
		s.right = true
	case gap < 0 && gap > -(1<<12):
		if found := n.found(seq, uint32(by)); found > 0 { // it was overtaken by a later one
			// That says that this is the right sequence only if it is a little late. One
			// process that is thousands ahead of another makes room for all it sends.
			return step{lost: -found, right: -int64(gap) <= lateBy*int64(by)}, false
		}
		if n.behind < 3 {
			n.behind++
			return step{}, false
		}
		n.missing = nil // it has started again
	case gap > 0 && gap < 1<<20:
		s.lost = int64(gap)
		if len(n.missing) >= maxMissing {
			n.missing = slices.Delete(n.missing, 0, 1)
		}
		n.missing = append(n.missing, span{n.sequence, seq})
	default:
		n.missing = nil
	}
	n.sequence, n.synced, n.behind = seq+uint32(by), true, 0
	return s, true
}

// found takes numbers off those that are missing, and returns how many of them were.
func (n *numbering) found(seq, by uint32) int64 {
	for i, m := range n.missing {
		if by == 0 || seq-m.from >= m.to-m.from {
			continue
		}
		by = min(by, m.to-seq)
		var left []span
		if seq != m.from {
			left = append(left, span{m.from, seq})
		}
		if seq+by != m.to {
			left = append(left, span{seq + by, m.to})
		}
		if n.missing = slices.Replace(n.missing, i, i+1, left...); len(n.missing) > maxMissing {
			n.missing = slices.Delete(n.missing, 0, 1)
		}
		return int64(by)
	}
	return 0
}

// followV9 is follow for a number that should go up by one with each datagram, and may go
// up by the records in them, or by the conversations, of which one makes up to two records.
// Some of those give the number before the datagram and some the one after it. records is
// how many this one has, and 0 if that cannot be told.
//
// Whatever is lost, such a number goes up by at least half of the records of the datagram
// before, or of this one. If it has gone up by less than either, it counts datagrams.
func (n *numbering) followV9(seq uint32, records int) step {
	before, synced, next := n.records, n.synced, n.sequence
	s, on := n.compare(seq, 1)
	if !on {
		switch {
		case s.lost == 0 || n.countsDatagrams():
			return s
		case n.guessed > 0:
			n.guessed--
			return s
		}
		n.doubted = max(n.doubted+s.lost, 0)
		return step{right: s.right}
	}
	n.records = records
	if !synced || s.lost == 0 && seq != next {
		return step{}
	}
	up, most := int(s.lost)+1, max(before, records)
	s.right = up <= max(most, 1)
	if before > 0 && records > 0 {
		if 2*up < before {
			n.lessThanBefore++
		}
		if 2*up < records {
			n.lessThanThis++
		}
		if up > 2 && (up == before || up == records) {
			n.justRecords++
		}
		if n.lessThanBefore+n.lessThanThis+n.justRecords >= 256 {
			n.lessThanBefore, n.lessThanThis, n.justRecords = (n.lessThanBefore+1)/2, (n.lessThanThis+1)/2, n.justRecords/2
		}
	}
	switch {
	case n.countsDatagrams():
		s.right = up == 1
		s.lost, n.doubted = s.lost+n.doubted, 0
	case before > 0 && records > 0 && most <= 2:
		// Too few to tell, and few enough for it to make little difference.
		s.lost = int64(max(up-most, 0))
		n.guessed += s.lost
	case n.justRecords > 8:
		s.lost, n.doubted = 0, 0
	default:
		s.lost, n.doubted = 0, n.doubted+s.lost
	}
	return s
}

// countsDatagrams is whether that has been shown, and not by accident.
func (n *numbering) countsDatagrams() bool {
	shown := min(n.lessThanBefore, n.lessThanThis)
	return shown > 0 && shown*8 >= n.justRecords
}
