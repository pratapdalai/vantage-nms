package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Slack, through an incoming webhook.
//
// The URL is the credential. There is no account name, no token field and no second
// factor: whoever holds the URL can post into that room as this product, for ever, and
// nothing in Slack's UI will show them doing it. So it is sealed in the envelope rather
// than kept in the channel's visible configuration, and it is scrubbed out of any
// response body before that body reaches the delivery log -- Slack answers a bad
// request with a short string rather than an echo, but the one time it echoes is the
// time the credential gets published to everyone who can read a delivery log.
//
// The message is built so it is readable without colour. Slack renders an attachment's
// colour as a bar down the left edge, which is the obvious way to show severity and a
// bad way to be the ONLY way: it is invisible to a reader who cannot distinguish the
// hues, and it is the first thing stripped by a notification preview, a screen reader
// and the mobile summary line. So the severity is written as a word in the text as
// well, and the colour is an accent on top of a message that already said it.

type slackSender struct {
	guard   Guard
	timeout time.Duration
}

func (slackSender) Kind() model.ChannelKind { return model.ChannelSlack }

type slackPayload struct {
	Text        string            `json:"text"`
	Channel     string            `json:"channel,omitempty"`
	Username    string            `json:"username,omitempty"`
	IconEmoji   string            `json:"icon_emoji,omitempty"`
	Attachments []slackAttachment `json:"attachments,omitempty"`
}

type slackAttachment struct {
	Color    string       `json:"color,omitempty"`
	Fallback string       `json:"fallback,omitempty"`
	Blocks   []slackBlock `json:"blocks,omitempty"`
}

type slackBlock struct {
	Type string     `json:"type"`
	Text *slackText `json:"text,omitempty"`
	// Fields renders as a two-column grid, which is how the device, site and
	// measurement fit in a glanceable shape rather than a paragraph.
	Fields    []slackText     `json:"fields,omitempty"`
	Elements  []slackText     `json:"elements,omitempty"`
	Accessory *slackAccessory `json:"accessory,omitempty"`
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type slackAccessory struct {
	Type string     `json:"type"`
	Text *slackText `json:"text,omitempty"`
	URL  string     `json:"url,omitempty"`
	// Value is required by Slack on a button even when nothing consumes it.
	Value string `json:"value,omitempty"`
}

func (s slackSender) Validate(ctx context.Context, ch Target) error {
	if strings.TrimSpace(ch.Secret) == "" {
		return errors.New("a Slack channel needs its incoming webhook URL, which is the credential")
	}
	if !strings.HasPrefix(ch.Secret, "https://") {
		return errors.New("a Slack webhook URL starts with https://")
	}
	return s.guard.CheckURL(ctx, ch.Secret)
}

func (s slackSender) Send(ctx context.Context, ch Target, ns []model.Notification) Result {
	if len(ns) == 0 {
		return Result{Outcome: model.DeliveryDropped, Err: errors.New("nothing to send")}
	}
	worst := worstSeverity(ns)

	// Escaped here, not inside batchTitle: that helper is shared with the webhook and
	// mail senders, where mrkdwn escaping would be wrong and would show up as literal
	// &lt; in an inbox.
	//
	// These two fields were the ones that got this wrong first, and they are the worst
	// two to get wrong. text is the lock-screen preview and the screen-reader summary,
	// and Slack renders mrkdwn in it -- so an unescaped <https://…|click here> in a
	// device name arrives as a clickable link in the notification itself, which is
	// where the reader is least able to inspect it. The blocks below were escaped from
	// the start, which is exactly why the gap survived: the message looked right
	// everywhere it was being read during development.
	title := slackEscape(batchTitle(ns))

	p := slackPayload{
		// text is the notification preview and the screen-reader summary: the line a
		// phone shows on the lock screen before anything is rendered. It has to stand
		// alone, which is why the severity is a word here and not only a colour below.
		Text:      title,
		Channel:   ch.Config.SlackChannel,
		Username:  ch.Config.Username,
		IconEmoji: ch.Config.IconEmoji,
	}

	att := slackAttachment{
		Color:    model.SeverityColour(worst),
		Fallback: title,
	}

	if len(ns) == 1 {
		att.Blocks = slackBlocksForOne(ns[0])
	} else {
		att.Blocks = slackBlocksForDigest(ns, worst)
	}
	p.Attachments = []slackAttachment{att}

	buf, err := json.Marshal(p)
	if err != nil {
		return Result{Outcome: model.DeliveryFailed, Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ch.Secret, bytes.NewReader(buf))
	if err != nil {
		return Result{Outcome: model.DeliveryFailed, Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	return doHTTP(ctx, s.guard, s.timeout, req, ch)
}

func slackBlocksForOne(n model.Notification) []slackBlock {
	blocks := []slackBlock{{
		Type: "section",
		Text: &slackText{Type: "mrkdwn", Text: "*" + slackEscape(n.Title) + "*"},
	}}

	var fields []slackText
	add := func(label, value string) {
		if value == "" {
			return
		}
		fields = append(fields, slackText{
			Type: "mrkdwn",
			Text: fmt.Sprintf("*%s*\n%s", label, slackEscape(value)),
		})
	}
	// Severity as a word, beside the colour rather than behind it.
	add("Severity", strings.ToUpper(string(n.Severity)))
	add("Device", n.DeviceHostname)
	add("Site", n.SiteName)
	add("Interface", n.IfName)
	add("Rule", n.RuleName)
	if n.RootCauseHostname != "" && n.RootCauseHostname != n.DeviceHostname {
		add("Probable cause", n.RootCauseHostname)
	}
	if n.AlertCount > 0 {
		add("Alerts collapsed", fmt.Sprintf("%d", n.AlertCount))
	}
	if len(fields) > 0 {
		// Slack renders at most ten fields in a section and silently drops the rest,
		// which would quietly lose the probable cause -- the most useful field here.
		if len(fields) > 10 {
			fields = fields[:10]
		}
		blocks = append(blocks, slackBlock{Type: "section", Fields: fields})
	}

	if n.Body != "" {
		blocks = append(blocks, slackBlock{
			Type: "section",
			Text: &slackText{Type: "mrkdwn", Text: "```" + slackEscape(truncate(n.Body, 2500)) + "```"},
		})
	}
	if n.URL != "" {
		blocks = append(blocks, slackBlock{
			Type: "section",
			Text: &slackText{Type: "mrkdwn", Text: "<" + n.URL + "|Open in Vantage>"},
		})
	}
	blocks = append(blocks, slackBlock{
		Type:     "context",
		Elements: []slackText{{Type: "mrkdwn", Text: n.At.UTC().Format("2006-01-02 15:04:05 MST")}},
	})
	return blocks
}

// slackBlocksForDigest renders a burst as one message.
//
// Every subject is listed rather than summarised to a count. "47 alerts" tells an
// operator that something large happened and nothing about where to start; the list
// tells them whether it is one rack or the whole site, which is the question they are
// actually asking, and it is the difference between the digest being a courtesy and
// being the thing they act on.
func slackBlocksForDigest(ns []model.Notification, worst model.Severity) []slackBlock {
	blocks := []slackBlock{{
		Type: "section",
		Text: &slackText{Type: "mrkdwn", Text: fmt.Sprintf("*%d notifications* · worst severity *%s*",
			len(ns), strings.ToUpper(string(worst)))},
	}}

	var b strings.Builder
	shown := 0
	for _, n := range ns {
		line := fmt.Sprintf("• `%s` %s", strings.ToUpper(string(n.Severity)), slackEscape(n.Title))
		if n.DeviceHostname != "" && !strings.Contains(n.Title, n.DeviceHostname) {
			line += " — " + slackEscape(n.DeviceHostname)
		}
		// Slack rejects a block over 3000 characters, so the list is cut with the
		// remainder counted rather than being allowed to fail the whole delivery.
		if b.Len()+len(line) > 2800 {
			break
		}
		b.WriteString(line)
		b.WriteString("\n")
		shown++
	}
	if shown < len(ns) {
		fmt.Fprintf(&b, "_…and %d more_", len(ns)-shown)
	}
	blocks = append(blocks, slackBlock{
		Type: "section",
		Text: &slackText{Type: "mrkdwn", Text: strings.TrimRight(b.String(), "\n")},
	})
	return blocks
}

// slackEscape neutralises the three characters Slack's mrkdwn treats as markup.
//
// Without it a device named with an ampersand renders wrong, and -- the reason this is
// not cosmetic -- a hostname or rule name containing <https://evil|click here> would be
// rendered by Slack as a link. Device names and rule names are operator-supplied, and
// on a discovered estate the hostname comes from the device itself, which is to say
// from whoever configured the device.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
