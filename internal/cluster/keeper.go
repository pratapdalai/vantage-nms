package cluster

import (
	"context"
	"log/slog"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Announcer tells people about a server.
type Announcer interface {
	AnnounceNode(ctx context.Context, channel string, n store.NodeNotice) error
}

// Keeper looks after what servers that are gone leave behind. One server at a time does it.
type Keeper struct {
	Store    *store.Store
	Options  store.RecoverOptions
	Channel  string
	Announce Announcer
	Every    time.Duration
	// Settle is how long to wait before judging anybody. After the database was away, the
	// first server to come back would otherwise find all the others silent.
	Settle time.Duration
	Log    *slog.Logger
}

// forget is how long a server that is gone stays listed.
const forget = 7 * 24 * time.Hour

// Run does it until ctx is done.
func (k *Keeper) Run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(k.Settle):
	}
	tick := time.NewTicker(k.Every)
	defer tick.Stop()
	for {
		k.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Once does it once.
func (k *Keeper) Once(ctx context.Context) {
	r, err := k.Store.Recover(ctx, k.Options)
	if err != nil && ctx.Err() == nil {
		k.Log.Error("could not take back all the work of servers that are gone", "error", err)
	}
	if r.Any() {
		k.Log.Warn("took back work from a server that is gone", "discoveries", r.Discovery,
			"discoveries_given_up", r.DiscoveryFailed, "backups", r.Backups, "changes", r.Pushes,
			"plans_given_up", r.PlansGivenUp, "notifications", r.Notifications, "reports", r.Reports)
	}

	notices, err := k.Store.NodeNotices(ctx)
	if err != nil && ctx.Err() == nil {
		k.Log.Error("could not look for lost servers", "error", err)
	}
	for _, n := range notices {
		switch {
		case n.Back:
			k.Log.Info("a server is back", "name", n.Name)
		case n.Restarted:
			k.Log.Warn("a server stopped without saying so and has been started again", "name", n.Name)
		default:
			k.Log.Error("a server has been lost", "name", n.Name, "last_seen", n.LastSeen,
				"done_by_nobody", n.Left().Undone, "devices_not_heard", n.Left().Unheard)
		}
		// One that was away for less time than it takes to notice is in the log and no more.
		if k.Channel != "" && k.Announce != nil && (n.Back || !n.Restarted) {
			if err := k.Announce.AnnounceNode(ctx, k.Channel, n); err != nil {
				k.Log.Error("could not announce a server", "name", n.Name, "channel", k.Channel, "error", err)
				if ctx.Err() != nil {
					return
				}
			}
		}
		if err := k.Store.NoticedNode(ctx, n); err != nil && ctx.Err() == nil {
			k.Log.Error("could not record that a server was noticed", "name", n.Name, "error", err)
		}
	}
	if err := k.Store.PruneNodes(ctx, forget); err != nil && ctx.Err() == nil {
		k.Log.Warn("could not forget old servers", "error", err)
	}
}
