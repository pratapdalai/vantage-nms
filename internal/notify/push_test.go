package notify

import (
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

func TestAChangeThatWasNotReadBackIsNoAlarm(t *testing.T) {
	waived := model.PushTask{Hostname: "sw-1", State: model.PushTaskUnverified, Verification: model.PushVerification{Waived: true}}
	lost := model.PushTask{Hostname: "sw-2", State: model.PushTaskUnverified}
	job := model.PushJob{State: model.PushJobApplied, DevicesChanged: 1}
	body := renderPush(job, []model.PushTask{waived}, "", time.Now).Body
	if strings.Contains(body, "attention") || strings.Contains(body, "nobody can say") ||
		!strings.Contains(body, "1 changed, not read back, as asked") || !strings.Contains(body, "1 device(s) accepted the change and were not read back") {
		t.Errorf("a change nobody wanted read back:\n%s", body)
	}
	job = model.PushJob{State: model.PushJobPartial, DevicesChanged: 2, DevicesSkipped: 3, Options: model.PushOptions{Verify: true}}
	body = renderPush(job, []model.PushTask{waived, lost}, "", time.Now).Body
	if !strings.HasPrefix(body, "2 changed, 3 not attempted\n") || !strings.Contains(body, "Needs attention:\n  sw-2") ||
		strings.Contains(body, "sw-1") || !strings.Contains(body, "1 device(s) were sent the change, or part of it, and nobody can say") {
		t.Errorf("a device nobody can say anything about:\n%s", body)
	}
}
