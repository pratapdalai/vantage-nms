package flow

import (
	"encoding/binary"
	"encoding/json"
	"slices"
	"time"
)

// What an exporter has said about its records is kept across a restart of this server. A
// router repeats it every ten minutes, or every thirty, and a busy one sends more in
// between than could be held: without this, every upgrade would leave a gap, or a dip of
// the size of the sampling rate.

// maxDescribed is the most that is kept for one exporter. Most need a few KB, and a chassis
// with a hundred forwarding engines a few hundred.
const maxDescribed = 1 << 20

type describedDomain struct {
	Format    Format              `json:"format"`
	ID        uint64              `json:"id"`
	Rate      uint32              `json:"rate,omitempty"`
	Samplers  map[uint64]uint32   `json:"samplers,omitempty"`
	IfRates   map[uint32]uint32   `json:"if_rates,omitempty"`
	Templates []describedTemplate `json:"templates,omitempty"`
	// Booted is when it had started, by its own uptime. If that has changed, it has started
	// again, and may use the same numbers for others.
	Booted time.Time `json:"booted,omitzero"`
}

type describedTemplate struct {
	ID      uint16 `json:"id"`
	Options bool   `json:"options,omitempty"`
	Fields  []byte `json:"fields"` // nine bytes each
}

// Described returns what this exporter has said about its records, if that has changed since
// the last time this was asked, and nil otherwise. If it is too much, those parts are left
// out that were heard from longest ago. What is returned replaces what was returned before,
// which may have become wrong.
func (d *Decoder) Described() []byte {
	if !d.changed {
		return nil
	}
	d.changed = false
	out, size := []json.RawMessage{}, 2
	newest := slices.SortedFunc(d.all(), func(a, b *domain) int { return b.lastSeen.Compare(a.lastSeen) })
	for _, dom := range newest {
		s := describedDomain{Format: dom.key.format, ID: dom.key.id, Rate: dom.rate, Samplers: dom.samplers, IfRates: dom.ifRates}
		for id, t := range dom.templates {
			fields := make([]byte, 0, 9*len(t.fields))
			for _, f := range t.fields {
				fields = binary.BigEndian.AppendUint16(fields, f.id)
				fields = binary.BigEndian.AppendUint16(fields, f.length)
				fields = binary.BigEndian.AppendUint32(fields, f.pen)
				scope := byte(0)
				if f.scope {
					scope = 1
				}
				fields = append(fields, scope)
			}
			s.Templates = append(s.Templates, describedTemplate{id, t.options, fields})
		}
		if dom.key.format == FormatV9 {
			s.Booted = dom.heard.Add(-time.Duration(dom.uptime) * time.Millisecond)
		}
		if len(s.Templates) == 0 && s.Rate == 0 && len(s.IfRates) == 0 {
			continue
		}
		b, err := json.Marshal(s)
		if err != nil || size+len(b)+1 > maxDescribed {
			continue
		}
		out, size = append(out, b), size+len(b)+1
	}
	b, err := json.Marshal(out)
	if err != nil {
		return []byte("[]")
	}
	return b
}

// Restore takes back what Described returned. It is for a decoder that has read nothing
// yet.
func (d *Decoder) Restore(b []byte, now time.Time) error {
	var in []describedDomain
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	for _, s := range in {
		dom := d.add(domainKey{s.Format, s.ID}, now)
		dom.rate, dom.heard = s.Rate, s.Booted
		if s.Samplers != nil && d.more(len(s.Samplers)) {
			dom.samplers = s.Samplers
		}
		if s.IfRates != nil && d.more(len(s.IfRates)) {
			dom.ifRates = s.IfRates
		}
		for _, t := range s.Templates {
			fields := make([]field, 0, len(t.Fields)/9)
			for f := t.Fields; len(f) >= 9; f = f[9:] {
				fields = append(fields, field{
					id: binary.BigEndian.Uint16(f), length: binary.BigEndian.Uint16(f[2:]),
					pen: binary.BigEndian.Uint32(f[4:]), scope: f[8] == 1,
				})
			}
			d.define(dom, t.ID, newTemplate(fields, t.Options), now)
		}
	}
	d.changed = false
	return nil
}
