package envelope

import (
	"encoding/json"
	"errors"
	"maps"
	"strconv"
)

// LiveActivity describes an ActivityKit event. The app owns the schemas inside
// attributes and contentState; keep their JSON values (including large integers) intact.
type LiveActivity struct {
	ContentState   map[string]json.RawMessage `json:"contentState"`
	Attributes     map[string]json.RawMessage `json:"attributes,omitzero"`
	Event          string                     `json:"event"`
	ActivityID     string                     `json:"activityId,omitempty"`
	AttributesType string                     `json:"attributesType,omitempty"`
	StaleDate      int64                      `json:"staleDate,omitempty"`
	DismissalDate  int64                      `json:"dismissalDate,omitempty"`
	InputPushToken bool                       `json:"inputPushToken,omitempty"`
}

const deployAttributes = "DeployActivityAttributes"

func (a *LiveActivity) validate() error {
	if a == nil || a.ContentState == nil {
		return errors.New("liveActivity.contentState must be an object")
	}
	if a.StaleDate < 0 || a.DismissalDate < 0 || (a.Event != "end" && a.DismissalDate != 0) || (a.Event == "end" && a.StaleDate != 0) {
		return errors.New("invalid liveActivity staleDate or dismissalDate")
	}
	switch a.Event {
	case "start":
		if a.ActivityID != "" || !IDPattern.MatchString(a.AttributesType) || a.Attributes == nil {
			return errors.New("start requires attributesType and attributes, without activityId")
		}
		if a.AttributesType == deployAttributes {
			var id string
			if err := json.Unmarshal(a.Attributes["activityId"], &id); err != nil || !IDPattern.MatchString(id) {
				return errors.New("DeployActivityAttributes requires a valid attributes.activityId")
			}
		}
	case "update", "end":
		if !IDPattern.MatchString(a.ActivityID) || a.AttributesType != "" || a.Attributes != nil || a.InputPushToken {
			return errors.New("update and end require activityId and cannot include start fields")
		}
	default:
		return errors.New("liveActivity.event must be start, update or end")
	}
	return nil
}

func (e *Envelope) activityPayload() map[string]any {
	a := e.LiveActivity
	aps := map[string]any{
		"timestamp":     e.OccurredAt.Unix(),
		"event":         a.Event,
		"content-state": a.ContentState,
	}
	if a.Event == "start" {
		aps["attributes-type"] = a.AttributesType
		attributes := a.Attributes
		if a.AttributesType == deployAttributes {
			attributes = maps.Clone(attributes)
			attributes["channelId"] = json.RawMessage(strconv.Quote(e.ChannelID))
		}
		aps["attributes"] = attributes
		if a.InputPushToken || a.AttributesType == deployAttributes {
			aps["input-push-token"] = 1
		}
	}
	if e.Title != "" {
		aps["alert"] = APNSAlert{Title: e.Title, Body: e.Body}
	}
	if a.StaleDate != 0 {
		aps["stale-date"] = a.StaleDate
	}
	if a.DismissalDate != 0 {
		aps["dismissal-date"] = a.DismissalDate
	}
	return map[string]any{"aps": aps}
}
