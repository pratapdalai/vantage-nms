package devconf

import (
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// everyPattern lists every expression the masker uses, and checks itself against the
// source, so that one added later is tested too.
func everyPattern(t *testing.T) []*pattern {
	t.Helper()
	all := []*pattern{
		passwordHeadRe, keyHeadRe, tokenHeadRe, algorithmRe, freeTextRe, hashRe, urlRe, mailLoginRe,
		queryRe, assignRe, bareQueryRe, shortAssignRe, jsonRe, xmlRe, longHexRe, hookRe, flagAuthRe,
		loginArgRe, pemRe, envNameRe, declaredRe, digitRe, numberRe, hexIDRe, addressRe, starsRe,
		blobRe, publicRe, strongRe, lineBreakRe,
		portRe, aboutRe, namedInCapitals, referenceRe, sentenceRe, tunnelContextRe, bufferRe, closerRe,
		namedValueRe, embeddedRe, aliasRe, commentRe, annotateRe, commandRe, loginPairRe,
		keyContextRe, keyChainContextRe, pskContextRe, certContextRe, snmpContextRe,
		fortiCommunityContextRe, fortiPairContextRe, snmpV3ContextRe, macroContextRe, ntpContextRe,
		licenceContextRe, redundancyContextRe, openerRe, namedRe, promptRe, commandIn, askedRe,
		tagRe, pastedPromptRe, promptedRe, editRe, adderRe, quotedSNMPRe, scriptRe, wrapRe, inheritedRe, lostRe, placeholderRe,
		ownWords, mailRe, providerRe, tokenOnlyRe,
	}
	for _, p := range positional {
		all = append(all, p.re)
	}
	inSource := 0
	files, _ := filepath.Glob("redact*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "redact_pattern.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		inSource += strings.Count(string(src), "mustPattern(")
	}
	// Two are in the loop that compiles the blocks, which are added next.
	if len(all) != inSource-2 {
		t.Fatalf("%d expressions listed here and %d in the source", len(all), inSource-2)
	}
	for _, b := range compiledBlocks {
		all = append(all, b.re, b.end)
	}
	return all
}

// A pattern is only tried on a line that contains what any match of it must contain. If
// that is ever worked out wrongly the credential on the line is not looked for, and
// nothing else would notice.
func TestThePrefilterNeverHidesAMatch(t *testing.T) {
	patterns := everyPattern(t)
	lines, _ := corpusLines(t)
	rng := rand.New(rand.NewSource(1))
	tried, skipped := 0, 0
	check := func(ln string) {
		f := fold(ln)
		for _, p := range patterns {
			tried++
			if p.possible(f) {
				continue
			}
			skipped++
			if p.re.MatchString(ln) {
				t.Fatalf("%q matches %s, and was not going to be tried: it needs %q", ln, p.re, p.needs)
			}
		}
	}
	for _, ln := range lines {
		check(ln)
		check(strings.ToUpper(ln))
		for k := 0; k < 3; k++ {
			check(scramble(rng, ln, lines))
		}
	}
	t.Logf("%d questions, %d answered without the expression", tried, skipped)
	if skipped*2 < tried {
		t.Errorf("only %d of %d were answered cheaply; masking a long history would take days", skipped, tried)
	}
}

// Whatever is thrown at it, masking must not panic -- it runs inside a capture and inside
// the plan of a change -- and must change nothing but what it masks.
func TestMaskingChangesOnlyWhatItMasks(t *testing.T) {
	lines, platforms := corpusLines(t)
	rng := rand.New(rand.NewSource(2))
	reds := map[string]*Redactor{}
	for i, ln := range lines {
		if reds[platforms[i]] == nil {
			reds[platforms[i]] = corpusRedactor(t, platforms[i])
		}
		for k := 0; k < 4; k++ {
			text := ln
			if k > 0 {
				text = scramble(rng, ln, lines)
			}
			if strings.Contains(text, maskPrefix) {
				continue
			}
			red := *reds[platforms[i]]
			red.typed = k%2 == 1
			out, found := red.redactIn(text, lineContext{})
			back := out
			for _, s := range found {
				back = strings.Replace(back, s.Token, s.Value, 1)
			}
			if back != text {
				t.Fatalf("masking altered more than the credentials:\n%q\n%q", text, out)
			}
			again, more := red.redactIn(text, lineContext{})
			if again != out || !reflect.DeepEqual(more, found) {
				t.Fatalf("the same line was masked two ways:\n%q\n%q", out, again)
			}
		}
	}
	// And as whole texts, where blocks open and never close.
	for i := 0; i < 300; i++ {
		text := make([]string, 0, 12)
		for k := 0; k < 12; k++ {
			text = append(text, scramble(rng, lines[rng.Intn(len(lines))], lines))
		}
		reds["cisco_ios"].Redact(text)
	}
}

func corpusLines(t *testing.T) (lines, platforms []string) {
	corpus := loadCorpus(t)
	for _, p := range []string{"cisco_ios", "cisco_nxos", "arista_eos", "juniper_junos", "fortinet_fortios"} {
		if len(corpus[p]) == 0 {
			t.Fatalf("no corpus for %s", p)
		}
		for _, e := range corpus[p] {
			for _, ln := range e.Lines {
				lines, platforms = append(lines, ln), append(platforms, p)
			}
		}
	}
	return lines, platforms
}

// scramble makes a line nobody has written: cut short, joined to another, or with a
// character put in or taken out.
func scramble(rng *rand.Rand, ln string, lines []string) string {
	if ln == "" {
		return ln
	}
	at := rng.Intn(len(ln))
	switch rng.Intn(5) {
	case 0:
		return ln[:at]
	case 1:
		return ln[at:]
	case 2:
		return ln[:at] + ln[at+1:]
	case 3:
		const odd = "\"'{};# \t[]:=\\/!\u00a0"
		return ln[:at] + string([]rune(odd)[rng.Intn(len([]rune(odd)))]) + ln[at:]
	}
	other := lines[rng.Intn(len(lines))]
	return ln[:at] + other[rng.Intn(len(other)+1):]
}
