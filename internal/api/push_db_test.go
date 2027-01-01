package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

func (e *estate) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.st.Pool().Exec(e.ctx, sql, args...); err != nil {
		e.t.Fatalf("%v\n%s", err, sql)
	}
}

func (e *estate) id(sql string, args ...any) (id int64) {
	e.t.Helper()
	if err := e.st.Pool().QueryRow(e.ctx, sql, args...).Scan(&id); err != nil {
		e.t.Fatalf("%v\n%s", err, sql)
	}
	return id
}

// The page shows what the server says will be written to. An inventory is given out a thousand
// devices at a time, and what is beyond that counts as well.
func TestTheScopeOfAChangeIsThatOfTheWholeInventory(t *testing.T) {
	e := newEstate(t)
	s, _ := e.server("a", true, true, nil)
	e.exec(`INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, role)
		SELECT $1, 'sw' || lpad(i::text, 5, '0'), '10.0.0.0'::inet + i,
		       CASE WHEN i > 1190 THEN 'no_such_platform' WHEN i > 1150 THEN 'arista_eos' ELSE 'cisco_iosxe' END,
		       CASE WHEN i > 1100 THEN 'firewall' ELSE 'switch' END
		  FROM generate_series(1, 1200) i`, e.tenant)
	for _, c := range []struct {
		selector string
		devices  float64
		leftOut  float64
		names    string
	}{
		{`{"roles":["firewall"]}`, 90, 10, "[sw01191 sw01192 sw01193 sw01194 sw01195 sw01196 sw01197 sw01198 sw01199 sw01200]"},
		{`{"platforms":["arista_eos"]}`, 40, 0, "[]"},
		{`{"roles":["switch"]}`, 1100, 0, "[]"},
		{`{}`, 1190, 10, ""},
		{`{"roles":["router"]}`, 0, 0, "[]"},
	} {
		code, got := e.ask(s, "POST", "/push/scope", `{"selector":`+c.selector+`}`)
		if code != http.StatusOK || got["devices"] != c.devices || got["left_out"] != c.leftOut || got["max_devices"] != 100.0 {
			t.Errorf("%s: %d %v", c.selector, code, got)
		}
		if names := fmt.Sprint(got["left_out_names"]); c.names != "" && names != c.names {
			t.Errorf("%s: left out are %s", c.selector, names)
		}
		if there := fmt.Sprint(got["roles"], got["platforms"]); there != "[firewall switch] [arista_eos cisco_iosxe no_such_platform]" {
			t.Errorf("%s: to choose from there is %s", c.selector, there)
		}
	}
}

// What nobody can be shown, nobody can have reviewed. One device whose commands are never sent is
// no reason to keep the change from the others.
func TestWhatCanBeApproved(t *testing.T) {
	e := newEstate(t)
	s, _ := e.server("a", false, true, nil)
	_, _ = e.server("b", true, true, map[string]any{"push": map[string]any{"four_eyes": false, "max_devices": 100}})
	devs := []int64{}
	for i := range 3 {
		devs = append(devs, e.id(`INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform) VALUES ($1, $2, '10.0.0.0'::inet + $3::int, 'cisco_iosxe') RETURNING id`,
			e.tenant, fmt.Sprintf("sw%d", i+1), i+1))
	}
	job := func(state, risk string, tasks ...string) string { // each a state, and a risk
		id := e.id(`INSERT INTO config_push_jobs (tenant_id, name, kind, state, requested_by, body_enc, risk, redact_rev, devices_total, finished_at)
			VALUES ($1, 'c', 'snippet', $2, 'carol@example.com', 'x', $3, $4, $5, CASE WHEN $2 = 'failed' THEN now() END) RETURNING id`, e.tenant, state, risk, model.RedactRev, len(tasks))
		for i, what := range tasks {
			f := strings.Fields(what)
			e.exec(`INSERT INTO config_push_tasks (tenant_id, job_id, device_id, hostname, platform, seq, state, plan, redact_rev)
				VALUES ($1, $2, $3, $4, 'cisco_iosxe', $5, $6, jsonb_build_object('risk', $7::text, 'lines', '[{"op":"add","text":"x"}]'::jsonb), $8)`,
				e.tenant, id, devs[i], fmt.Sprintf("sw%d", i+1), i+1, f[0], f[1], model.RedactRev)
		}
		return fmt.Sprintf("/push/jobs/%d", id)
	}

	all := job("failed", "refused", "blocked refused", "blocked refused")
	if code, got := e.ask(s, "POST", all+"/apply", ""); code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(got), "will not send") {
		t.Errorf("every device was refused: %d %v", code, got)
	}

	some := job("planned", "sensitive", "blocked refused", "planned sensitive", "planned safe")
	other := job("planned", "safe", "planned safe", "planned safe")
	_, got := e.ask(s, "GET", some, "")
	if fmt.Sprint(got["overlaps"]) != "[]" {
		t.Errorf("overlaps with one that nobody has approved: %v", got["overlaps"])
	}

	// The masking rules are newer than what is stored, and this server cannot mask it again.
	e.exec(`UPDATE config_push_tasks SET redact_rev = 0 WHERE hostname = 'sw3'`)
	code, got := e.ask(s, "POST", some+"/apply", "")
	if text := fmt.Sprint(got); code != http.StatusConflict || !strings.Contains(text, "1 of the 2 devices") {
		t.Errorf("a plan that cannot be shown: %d %v", code, got)
	}
	e.exec(`UPDATE config_push_tasks SET redact_rev = $1`, model.RedactRev)
	if code, got := e.ask(s, "POST", some+"/apply", ""); code != http.StatusAccepted {
		t.Errorf("it is shown again: %d %v", code, got)
	}
	if n := e.id(`SELECT (detail->>'devices')::int * 10 + (detail->>'in_scope')::int FROM audit_log WHERE action = $1`, model.AuditPushApply); n != 23 {
		t.Errorf("the audit log says %d of %d devices, want 2 of 3", n/10, n%10)
	}
	_, got = e.ask(s, "GET", other, "")
	if text := fmt.Sprint(got["overlaps"]); !strings.Contains(text, "devices:1") {
		t.Errorf("another change is being made to one of the devices: %s", text)
	}
	if code, got := e.ask(s, "POST", some+"/apply", ""); code != http.StatusConflict {
		t.Errorf("approved twice: %d %v", code, got)
	}
}
