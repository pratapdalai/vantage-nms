package flow

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// The packets in testdata were put together from the standards by somebody who had not
// seen the decoder, and what they mean was written down by the same person. A decoder that
// is only tested against an encoder by its own author passes with every misreading the two
// have in common.
func TestTheStandardsOwnPackets(t *testing.T) {
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name      string
		Datagrams []string
		Received  time.Time
		Expect    []struct {
			Src, Dst       string
			Sport, Dport   uint16
			Proto, TOS     uint8
			TCPFlags       uint8  `json:"tcp_flags"`
			InIf           uint32 `json:"in_if"`
			OutIf          uint32 `json:"out_if"`
			Bytes, Packets uint64
			Sampling       uint32
			Direction      string
			SrcAS          uint32 `json:"src_as"`
			DstAS          uint32 `json:"dst_as"`
			Start, End     time.Time
		}
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 20 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			d := NewDecoder()
			var got []Record
			for i, h := range c.Datagrams {
				raw, err := hex.DecodeString(strings.Join(strings.Fields(h), ""))
				if err != nil {
					t.Fatal(err)
				}
				res, err := d.Decode(raw, c.Received)
				if err != nil {
					t.Errorf("datagram %d: %v", i, err)
				}
				if res.Lost != 0 {
					t.Logf("datagram %d: %d missing", i, res.Lost)
				}
				got = append(got, res.Records...)
			}
			if len(got) != len(c.Expect) {
				t.Fatalf("%d records, want %d: %+v", len(got), len(c.Expect), got)
			}
			for i, w := range c.Expect {
				g := got[i]
				if strings.HasPrefix(c.Name, "sflow") {
					// The format does not state it, and its author wrote that down. That it can
					// be told from which interface took the sample is this collector's own
					// conclusion, with a test of its own.
					w.Direction = g.Direction.String()
				}
				if g.Src.String() != w.Src || g.Dst.String() != w.Dst || g.SrcPort != w.Sport || g.DstPort != w.Dport ||
					g.Proto != w.Proto || g.TOS != w.TOS || g.TCPFlags != w.TCPFlags || g.InIf != w.InIf || g.OutIf != w.OutIf ||
					g.Bytes != w.Bytes || g.Packets != w.Packets || g.Sampling != w.Sampling || g.Direction.String() != w.Direction ||
					g.SrcAS != w.SrcAS || g.DstAS != w.DstAS ||
					!g.Start.Truncate(time.Millisecond).Equal(w.Start) || !g.End.Truncate(time.Millisecond).Equal(w.End) {
					t.Errorf("record %d:\n got %+v\nwant %+v", i, g, w)
				}
			}
		})
	}
}
