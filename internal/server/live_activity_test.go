package server_test

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/getarcaneapp/apns-relay/internal/push"
	"github.com/getarcaneapp/apns-relay/internal/signing"
	"github.com/getarcaneapp/apns-relay/internal/store"
)

func TestLiveActivityFlow(t *testing.T) {
	var logs bytes.Buffer
	h := newHarness(t, withFCM, func(s *harnessSettings) {
		s.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	})
	m := newManager(t, signing.AlgMLDSA87)
	h.register(m)
	deviceToken := strings.Repeat("ab", 32)
	d := h.enroll(push.PlatformAPNS, deviceToken)
	android := h.enroll(push.PlatformFCM, fcmToken)
	h.pair(m, &d)
	h.pair(m, &android)
	path := "/v1/installations/" + d.id + "/live-activity-tokens"
	register := func(id, token string) {
		t.Helper()
		body := map[string]string{"recipientId": d.recipient, "activityId": id, "pushToken": token}
		if r := h.do("PUT", path, body, d.auth()); r.code != http.StatusNoContent {
			t.Fatalf("register: %d %v", r.code, r.body)
		}
		sealed, err := h.store.ActivityToken(t.Context(), d.recipient, id)
		if err != nil || bytes.Contains(sealed, []byte(strings.ToLower(token))) {
			t.Fatalf("missing or plaintext token: %v", err)
		}
	}
	enqueue := func(eventID, event string, want int) {
		t.Helper()
		activity := map[string]any{"event": event, "contentState": map[string]any{"phase": "Pulling", "progress": 0.5, "state": "running"}}
		body := map[string]any{
			"v": 1, "channelId": m.channelID, "recipientIds": []string{d.recipient, android.recipient},
			"eventId": eventID, "occurredAt": h.now, "type": "live_activity", "liveActivity": activity,
		}
		if event == "start" {
			body["title"], body["body"] = "Deploy", "Starting"
			activity["attributesType"] = "DeployActivityAttributes"
			activity["attributes"] = map[string]string{
				"activityId":      "job-1",
				"channelId":       "wrong-channel",
				"title":           "Deploy",
				"symbolName":      "shippingbox",
				"environmentName": "Production",
			}
		} else {
			activity["activityId"] = "job-1"
			if event == "end" {
				activity["contentState"] = map[string]any{"phase": "Complete", "progress": 1, "state": "success"}
				activity["dismissalDate"] = h.now.Unix() - 1
			}
		}
		raw, headers := m.signed(t, body)
		r := h.do("POST", "/v1/events", raw, headers)
		if r.code != http.StatusAccepted || r.body["queued"] != float64(want) || len(r.body["unknownRecipientIds"].([]any)) != 0 {
			t.Fatalf("enqueue %s: %d %v", event, r.code, r.body)
		}
	}
	drain := func(event, token string) {
		t.Helper()
		before := h.apns.sent.Load()
		if _, err := h.worker.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		if h.apns.sent.Load() != before+1 || h.fcm.sent.Load() != 0 {
			t.Fatal("expected exactly one APNs push and no FCM")
		}
		n := h.apns.last.Load().(push.Notification)
		if n.ActivityEvent != event || n.DeviceToken != token || n.Environment != "sandbox" {
			t.Fatalf("wrong target for %q", event)
		}
		if event == "start" {
			payload := string(n.Payload)
			if !strings.Contains(payload, `"channelId":"`+m.channelID+`"`) || strings.Contains(payload, "wrong-channel") ||
				!strings.Contains(payload, `"activityId":"job-1"`) || !strings.Contains(payload, `"input-push-token":1`) {
				t.Fatalf("unexpected start payload: %s", payload)
			}
		}
		if event == "update" || event == "end" {
			payload := string(n.Payload)
			if n.CollapseID != "" || strings.Contains(payload, "alert") || strings.Contains(payload, "arcane") ||
				!strings.Contains(payload, `"content-state":{"phase":`) || strings.Contains(payload, "dismissal-date") != (event == "end") {
				t.Fatalf("unexpected %s payload: %s", event, payload)
			}
		}
	}

	startToken := strings.Repeat("bc", 50)
	register("", startToken)
	enqueue("start", "start", 1)
	drain("start", startToken)
	enqueue("no-token", "update", 0)
	register("job-1", strings.Repeat("cd", 50))
	enqueue("rotate", "update", 1)
	updateToken := strings.Repeat("de", 50)
	register("job-1", strings.ToUpper(updateToken))
	drain("update", updateToken)
	enqueue("end", "end", 1)
	drain("end", updateToken)
	enqueue("ended", "update", 0)

	register("job-1", updateToken)
	h.apns.status.Store(410)
	enqueue("invalid", "update", 1)
	drain("update", updateToken)
	enqueue("removed", "update", 0)
	h.apns.status.Store(200)
	enqueue("again", "start", 1)
	drain("start", startToken)
	raw, headers := m.signed(t, h.envelope(m, "alert", d.recipient))
	if r := h.do("POST", "/v1/events", raw, headers); r.code != http.StatusAccepted {
		t.Fatalf("alert: %d %v", r.code, r.body)
	}
	drain("", deviceToken)

	register("job-1", updateToken)
	enqueue("pending", "start", 1)
	clearTokens := map[string]any{"recipientId": d.recipient, "all": true}
	if r := h.do("DELETE", path, clearTokens, d.auth()); r.code != http.StatusNoContent {
		t.Fatalf("clear activity tokens: %d %v", r.code, r.body)
	}
	enqueue("disabled", "start", 0)
	enqueue("stopped", "update", 0)
	register("", startToken)
	raw, headers = m.signed(t, h.envelope(m, "normal-alert", d.recipient))
	if r := h.do("POST", "/v1/events", raw, headers); r.code != http.StatusAccepted {
		t.Fatalf("alert after disabling activities: %d %v", r.code, r.body)
	}
	drain("", deviceToken)

	enqueue("unpair", "start", 1)
	if r := h.do("POST", "/v1/unpair", map[string]string{"recipientId": d.recipient}, d.auth()); r.code != http.StatusNoContent {
		t.Fatalf("unpair: %d %v", r.code, r.body)
	}
	before := h.apns.sent.Load()
	if _, err := h.worker.Drain(t.Context()); err != nil || h.apns.sent.Load() != before {
		t.Fatalf("unpaired activity must not send: %v", err)
	}
	h.srv.Close()
	checkActivityTrace(t, logs.String(), d, android, deviceToken, startToken, updateToken)
}

func checkActivityTrace(t *testing.T, trace string, d, android device, tokens ...string) {
	t.Helper()
	ref := d.recipient[len(d.recipient)-8:]
	for _, field := range []string{
		`"activityEvent":"start"`, `"activityEvent":"update"`, `"activityEvent":"end"`,
		`"recipientRef":"` + ref + `"`, `"tokenKind":"push_to_start"`, `"tokenKind":"activity"`,
		`"missingStartTokens":["` + ref + `"]`, `"missingActivityTokens":["` + ref + `"]`,
		`"unsupportedDevices":["` + android.recipient[len(android.recipient)-8:] + `"]`,
	} {
		if !strings.Contains(trace, field) {
			t.Errorf("missing Live Activity log field %s", field)
		}
	}
	for _, value := range append(tokens, d.recipient, d.secret) {
		if strings.Contains(trace, value) {
			t.Fatal("Live Activity logs exposed credentials or a full recipient ID")
		}
	}
}

func TestActivityTokenOwnership(t *testing.T) {
	h := newHarness(t, withFCM)
	m := newManager(t, signing.AlgEd25519)
	h.register(m)
	d := h.enroll(push.PlatformAPNS, strings.Repeat("ab", 32))
	other := h.enroll(push.PlatformAPNS, strings.Repeat("bc", 32))
	android := h.enroll(push.PlatformFCM, fcmToken)
	h.pair(m, &d)
	h.pair(m, &android)
	path := "/v1/installations/" + d.id + "/live-activity-tokens"
	body := map[string]string{"recipientId": d.recipient, "activityId": "job-1", "pushToken": strings.Repeat("ca", 50)}
	for _, tc := range []struct {
		device device
		want   int
	}{
		{device: other, want: http.StatusNotFound},
		{device: android, want: http.StatusBadRequest},
		{device: d, want: http.StatusNoContent},
	} {
		r := h.do("PUT", "/v1/installations/"+tc.device.id+"/live-activity-tokens", body, tc.device.auth())
		if r.code != tc.want {
			t.Fatalf("register: %d %v, want %d", r.code, r.body, tc.want)
		}
	}
	if r := h.do("PUT", path, body, nil); r.code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %d", r.code)
	}
	body["pushToken"] = "not-hex"
	if r := h.do("PUT", path, body, d.auth()); r.code != http.StatusBadRequest {
		t.Fatalf("invalid token: %d", r.code)
	}
	delete(body, "pushToken")
	if r := h.do("DELETE", path, body, d.auth()); r.code != http.StatusNoContent {
		t.Fatalf("delete: %d %v", r.code, r.body)
	}
	if _, err := h.store.ActivityToken(t.Context(), d.recipient, "job-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("token should be gone: %v", err)
	}
}
