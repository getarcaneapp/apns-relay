package envelope

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLiveActivityPayload(t *testing.T) {
	now := time.Unix(1800000000, 0)
	e := valid(now)
	e.Type = "live_activity"
	e.LiveActivity = &LiveActivity{
		Event:          "start",
		ContentState:   map[string]json.RawMessage{"id": json.RawMessage(`9007199254740993`)},
		AttributesType: "DeploymentAttributes",
		Attributes:     map[string]json.RawMessage{},
		StaleDate:      now.Add(time.Minute).Unix(),
		InputPushToken: true,
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(raw, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := BuildAPNSPayload(parsed)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"aps":{"alert":{"title":"Container updated","body":"web was updated to nginx:1.27"},"attributes":{},"attributes-type":"DeploymentAttributes",` +
		`"content-state":{"id":9007199254740993},"event":"start","input-push-token":1,"stale-date":1800000060,"timestamp":1800000000}}`
	if string(payload) != want {
		t.Fatalf("unexpected start payload: %s", payload)
	}
	parsed.LiveActivity.ContentState["large"], _ = json.Marshal(strings.Repeat("x", MaxAPNSPayloadBytes))
	if _, err = BuildAPNSPayload(parsed); !errors.Is(err, ErrPayloadLimit) {
		t.Fatalf("expected payload limit, got %v", err)
	}
}

func TestRejectInvalidLiveActivity(t *testing.T) {
	now := time.Now()
	for name, invalid := range map[string]string{
		"missing":           `null`,
		"event":             `{"event":"pause","activityId":"a","contentState":{}}`,
		"id":                `{"event":"update","contentState":{}}`,
		"state":             `{"event":"end","activityId":"a"}`,
		"state shape":       `{"event":"update","activityId":"a","contentState":[]}`,
		"start attributes":  `{"event":"start","attributesType":"Task","contentState":{}}`,
		"start alert":       `{"event":"start","attributesType":"Task","attributes":{},"contentState":{}}`,
		"update attributes": `{"event":"update","activityId":"a","attributes":{},"contentState":{}}`,
		"dismissal":         `{"event":"update","activityId":"a","contentState":{},"dismissalDate":1}`,
		"token injection":   `{"event":"update","activityId":"a","contentState":{},"pushToken":"abcd"}`,
	} {
		raw, err := json.Marshal(map[string]any{
			"v": 1, "type": "live_activity", "eventId": "evt", "channelId": "ch", "occurredAt": now,
			"recipientIds": []string{"rcp"}, "liveActivity": json.RawMessage(invalid),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = Parse(raw, now, time.Minute); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
