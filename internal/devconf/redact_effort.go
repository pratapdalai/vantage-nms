package devconf

import "github.com/pratapdalai/vantage-nms/internal/model"

// What masking may cost, and what happens when it goes wrong.
//
// The text comes from devices, and in the case of syslog from anybody who can send a
// packet to the listener. So there are two things no line may do: take the process down,
// and keep it busy. A line that would do either is withheld whole. That is the safe
// direction for the credential in it, and there is no honest line it applies to.

// effort is what is left to spend on one line. Reading a line costs its length, and so
// does reading any part of it again, as something quoted or as a command within it.
type effort struct{ left int }

func effortFor(n int) *effort { return &effort{32<<10 + 24*n} }

// spend takes n and reports whether there was enough. Without a limit there always is.
func (e *effort) spend(n int) bool {
	if e == nil {
		return true
	}
	e.left -= n
	return e.left >= 0
}

func (e *effort) spent() bool { return e != nil && e.left < 0 }

// scan is scanLine for text from outside: it always returns, and soon.
func scan(line string, ctx lineContext) (out []span) {
	whole := []span{{0, len(line), model.SecretPassword, false}}
	defer func() {
		if recover() != nil {
			out = whole
		}
	}()
	if ctx.work == nil {
		ctx.work = effortFor(len(line))
	}
	if out = scanLine(line, ctx); ctx.work.spent() {
		return whole
	}
	return out
}
