package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/devconf"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Reading masked text.
//
// The store will not hand out a rendering made under older masking rules. The re-masker
// works through those by itself, but on a large estate the history takes a while, and a
// person who opens a version from last March should not be told to come back later. So
// whatever is asked for and is behind is brought up to date first, here, and then read.
// Where that cannot be done it stays withheld, and the answer says so.

// searchCatchUp is how long a search spends bringing configurations up to date before it
// searches what it has.
const searchCatchUp = 8 * time.Second

func (s *Server) configText(ctx context.Context, tenantID, id int64) (string, error) {
	if s.d.Masks == nil {
		return s.d.Store.ConfigText(ctx, tenantID, id)
	}
	return s.d.Masks.ConfigText(ctx, tenantID, id)
}

func (s *Server) configTextAndHash(ctx context.Context, tenantID, id int64) (string, string, error) {
	if s.d.Masks == nil {
		return s.d.Store.ConfigTextAndHash(ctx, tenantID, id)
	}
	return s.d.Masks.ConfigTextAndHash(ctx, tenantID, id)
}

// upToDate reads something with read, and if any of it was withheld, brings that up to
// date with remask and reads it again. waiting lists the ids still withheld in a reading.
func upToDate[T any](ctx context.Context, s *Server, tenantID int64, read func() (T, error),
	waiting func(T) []int64, remask func(context.Context, int64, int64) error) (T, error) {

	got, err := read()
	if err != nil || s.d.Masks == nil {
		return got, err
	}
	ids := waiting(got)
	if len(ids) == 0 {
		return got, nil
	}
	for _, id := range ids {
		if err := remask(ctx, tenantID, id); err != nil {
			s.d.Log.Warn("stored text could not be masked again and is withheld", "id", id, "error", err)
		}
	}
	return read()
}

func (s *Server) pushTemplate(ctx context.Context, tenantID, id int64) (model.PushTemplate, error) {
	return upToDate(ctx, s, tenantID,
		func() (model.PushTemplate, error) { return s.d.Store.GetPushTemplate(ctx, tenantID, id) },
		func(t model.PushTemplate) []int64 { return withheldIDs(t.Withheld, t.ID) },
		func(ctx context.Context, t, id int64) error { return s.d.Masks.Template(ctx, t, id) })
}

func (s *Server) pushTemplates(ctx context.Context, tenantID int64) ([]model.PushTemplate, error) {
	return upToDate(ctx, s, tenantID,
		func() ([]model.PushTemplate, error) { return s.d.Store.ListPushTemplates(ctx, tenantID) },
		func(ts []model.PushTemplate) (ids []int64) {
			for _, t := range ts {
				ids = append(ids, withheldIDs(t.Withheld, t.ID)...)
			}
			return ids
		},
		func(ctx context.Context, t, id int64) error { return s.d.Masks.Template(ctx, t, id) })
}

func (s *Server) pushJob(ctx context.Context, tenantID, id int64) (model.PushJob, error) {
	return upToDate(ctx, s, tenantID,
		func() (model.PushJob, error) { return s.d.Store.GetPushJob(ctx, tenantID, id) },
		func(j model.PushJob) []int64 { return withheldIDs(j.Withheld, j.ID) },
		func(ctx context.Context, t, id int64) error { return s.d.Masks.Job(ctx, t, id) })
}

func (s *Server) pushTasks(ctx context.Context, tenantID, jobID int64) ([]model.PushTask, error) {
	return upToDate(ctx, s, tenantID,
		func() ([]model.PushTask, error) { return s.d.Store.ListPushTasks(ctx, tenantID, jobID) },
		func(ts []model.PushTask) (ids []int64) {
			for _, t := range ts {
				ids = append(ids, withheldIDs(t.Withheld, t.ID)...)
			}
			return ids
		},
		func(ctx context.Context, t, id int64) error { return s.d.Masks.Task(ctx, t, id) })
}

func (s *Server) pushTask(ctx context.Context, tenantID, id int64) (model.PushTask, error) {
	return upToDate(ctx, s, tenantID,
		func() (model.PushTask, error) { return s.d.Store.GetPushTask(ctx, tenantID, id) },
		func(t model.PushTask) []int64 { return withheldIDs(t.Withheld, t.ID) },
		func(ctx context.Context, t, id int64) error { return s.d.Masks.Task(ctx, t, id) })
}

func withheldIDs(withheld bool, id int64) []int64 {
	if withheld {
		return []int64{id}
	}
	return nil
}

// POST /api/v1/config/remask
//
// For after an operator has added a masking pattern to a driver file. The product raises
// its own rules' revision when it changes them; it cannot know that somebody else has.
func (s *Server) handleRemaskConfigs(w http.ResponseWriter, r *http.Request) {
	if s.d.Masks == nil {
		writeError(w, http.StatusServiceUnavailable, "this node does not mask stored text")
		return
	}
	tenantID := tenantOf(r)
	b, err := s.d.Masks.Queue(r.Context(), tenantID, &store.AuditEntry{
		TenantID: tenantID, Actor: actorOf(r), Action: model.AuditConfigRemaskAsk,
		ObjectKind: "config", SourceIP: clientIP(r),
	})
	if errors.Is(err, devconf.ErrPatternsOutdated) {
		writeError(w, http.StatusConflict,
			err.Error()+". Restart every collector first, or what they mask will be missing the new patterns.")
		return
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"queued": b,
		"note": "Everything stored is withheld until it has been masked again from its sealed original, " +
			"newest configurations first.",
	})
}
