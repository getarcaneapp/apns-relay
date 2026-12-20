// Package envelope defines the signed v1 event envelope and its APNs and FCM projections.
package envelope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	kit "kit.getarcane.app"
)

type (
	// Resource identifies the object an event is about.
	Resource struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
		Name string `json:"name,omitempty"`
	}

	// Route is the typed deep link the app should open on tap.
	Route struct {
		Kind          string `json:"kind"`
		Tab           string `json:"tab,omitempty"`
		EnvironmentID string `json:"environmentId,omitempty"`
		ID            string `json:"id,omitempty"`
	}

	// Envelope is the v1 signed event body sent by the manager.
	Envelope struct {
		OccurredAt      time.Time     `json:"occurredAt"`
		Resource        *Resource     `json:"resource,omitempty"`
		LiveActivity    *LiveActivity `json:"liveActivity,omitempty"`
		Route           Route         `json:"route"`
		EnvironmentName string        `json:"environmentName"`
		Severity        string        `json:"severity"`
		EnvironmentID   string        `json:"environmentId"`
		Type            string        `json:"type"`
		Title           string        `json:"title"`
		Body            string        `json:"body"`
		EventID         string        `json:"eventId"`
		ChannelID       string        `json:"channelId"`
		RecipientIDs    []string      `json:"recipientIds"`
		Version         int           `json:"v"`
	}

	// APNSAlert is the aps.alert dictionary.
	APNSAlert struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}

	// APS is the Apple-defined portion of the payload.
	APS struct {
		Alert             APNSAlert `json:"alert"`
		Sound             string    `json:"sound,omitempty"`
		ThreadID          string    `json:"thread-id,omitempty"`
		InterruptionLevel string    `json:"interruption-level,omitempty"`
		// MutableContent lets the app's notification service extension dedupe
		// and roll up alerts before they are shown.
		MutableContent int `json:"mutable-content,omitempty"`
	}

	// ArcaneData is the custom portion the app uses for routing.
	ArcaneData struct {
		OccurredAt      time.Time `json:"occurredAt"`
		Resource        *Resource `json:"resource,omitempty"`
		Route           Route     `json:"route"`
		EventID         string    `json:"eventId"`
		Type            string    `json:"type"`
		Severity        string    `json:"severity"`
		EnvironmentID   string    `json:"environmentId,omitempty"`
		EnvironmentName string    `json:"environmentName,omitempty"`
		ChannelID       string    `json:"channelId"`
		DedupeKey       string    `json:"dedupeKey"`
		Version         int       `json:"v"`
	}

	// APNSPayload is the full push payload.
	APNSPayload struct {
		Arcane ArcaneData `json:"arcane"`
		APS    APS        `json:"aps"`
	}

	// FCMData is the data map of an FCM message. FCM only allows string values. The
	// keys follow expo-notifications, which presents data-only messages itself: tag
	// replaces an alert already in the tray, threadIdentifier groups alerts, and body
	// is a JSON object string that the app receives as the notification's data.
	FCMData struct {
		Title            string `json:"title"`
		Message          string `json:"message"`
		Tag              string `json:"tag"`
		ThreadIdentifier string `json:"threadIdentifier"`
		ChannelID        string `json:"channelId"`
		Body             string `json:"body"`
	}

	// FCMBody is the object encoded into FCMData.Body. It mirrors the APNs payload,
	// so the app reads the routing data from "arcane" on both platforms.
	FCMBody struct {
		Arcane ArcaneData `json:"arcane"`
	}

	// FCMPayload is the stored FCM payload; the FCM client adds the token and
	// Android delivery options when it sends.
	FCMPayload struct {
		Data FCMData `json:"data"`
	}
)

const (
	// Version is the only envelope version the relay accepts.
	Version = 1

	// MaxAPNSPayloadBytes is Apple's hard limit for alerts and Live Activities.
	MaxAPNSPayloadBytes = 4096

	// MaxFCMPayloadBytes is Google's limit for the data portion of a message.
	MaxFCMPayloadBytes = 4096

	// Field limits enforced on incoming envelopes.
	MaxEventIDLen         = 64 // also used as apns-collapse-id, which Apple caps at 64 bytes
	MaxTitleLen           = 120
	MaxBodyLen            = 500
	MaxEnvironmentNameLen = 100
	MaxResourceNameLen    = 200
	MaxResourceIDLen      = 128
	MaxRecipients         = 500

	// Route kinds understood by the iOS PendingRoute enum.
	RouteTab         = "tab"
	RouteContainer   = "container"
	RouteImage       = "image"
	RouteActivities  = "activities"
	RouteEvents      = "events"
	RouteEnvironment = "environment"

	// AndroidChannelID is the notification channel the Android app creates for
	// Arcane alerts.
	AndroidChannelID = "arcane"
)

var (
	// EventTypes mirrors Arcane's NotificationEventType values (plus "test").
	EventTypes = map[string]bool{
		"image_update":        true,
		"container_update":    true,
		"vulnerability_found": true,
		"prune_report":        true,
		"auto_heal":           true,
		"test":                true,
	}

	// Severities lists the severities the app knows how to render.
	Severities = map[string]bool{
		"info":     true,
		"success":  true,
		"warning":  true,
		"error":    true,
		"critical": true,
	}

	// IDPattern matches opaque relay identifiers (channels, installations, recipients, environments).
	IDPattern      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	eventIDPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	tabPattern     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

	// Errors returned by Parse and BuildAPNSPayload.
	ErrInvalid      = errors.New("invalid envelope")
	ErrPayloadLimit = errors.New("push payload exceeds 4096 bytes")
)

// Parse decodes and validates a raw envelope body.
func Parse(raw []byte, now time.Time, maxAge time.Duration) (*Envelope, error) {
	var env Envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrInvalid)
	}
	if err := env.Validate(now, maxAge); err != nil {
		return nil, err
	}
	return &env, nil
}

func (e *Envelope) validateType() error {
	if e.Type == "live_activity" {
		return e.LiveActivity.validate()
	}
	if !EventTypes[e.Type] {
		return fmt.Errorf("type %q is not supported", e.Type)
	}
	if e.LiveActivity != nil {
		return errors.New("liveActivity requires type live_activity")
	}
	return nil
}

// Validate checks structural limits and freshness.
func (e *Envelope) Validate(now time.Time, maxAge time.Duration) error {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if e.Version != Version {
		add("v must be %d", Version)
	}
	if !eventIDPattern.MatchString(e.EventID) {
		add("eventId must match %s", eventIDPattern)
	}
	if e.OccurredAt.IsZero() {
		add("occurredAt is required")
	} else {
		age := now.Sub(e.OccurredAt)
		if age > maxAge {
			add("occurredAt is older than %s", maxAge)
		}
		if age < -maxAge {
			add("occurredAt is in the future")
		}
	}
	if err := e.validateType(); err != nil {
		add("%v", err)
	}
	if (e.LiveActivity == nil || e.Severity != "") && !Severities[e.Severity] {
		add("severity %q is not supported", e.Severity)
	}
	if !IDPattern.MatchString(e.ChannelID) {
		add("channelId is invalid")
	}
	if e.EnvironmentID != "" && !IDPattern.MatchString(e.EnvironmentID) {
		add("environmentId is invalid")
	}
	if utf8.RuneCountInString(e.EnvironmentName) > MaxEnvironmentNameLen {
		add("environmentName exceeds %d characters", MaxEnvironmentNameLen)
	}
	if e.Resource != nil {
		if e.Resource.Kind == "" || utf8.RuneCountInString(e.Resource.Kind) > 32 {
			add("resource.kind is invalid")
		}
		if e.Resource.ID == "" || utf8.RuneCountInString(e.Resource.ID) > MaxResourceIDLen {
			add("resource.id is invalid")
		}
		if utf8.RuneCountInString(e.Resource.Name) > MaxResourceNameLen {
			add("resource.name exceeds %d characters", MaxResourceNameLen)
		}
	}
	if e.LiveActivity == nil || e.LiveActivity.Event == "start" || e.Title != "" || e.Body != "" {
		if strings.TrimSpace(e.Title) == "" || utf8.RuneCountInString(e.Title) > MaxTitleLen {
			add("title is required and must be at most %d characters", MaxTitleLen)
		}
		if strings.TrimSpace(e.Body) == "" || utf8.RuneCountInString(e.Body) > MaxBodyLen {
			add("body is required and must be at most %d characters", MaxBodyLen)
		}
	}
	if e.LiveActivity == nil || e.Route != (Route{}) {
		if err := e.Route.Validate(); err != nil {
			add("route: %v", err)
		}
	}
	if len(e.RecipientIDs) == 0 {
		add("recipientIds must not be empty")
	}
	if len(e.RecipientIDs) > MaxRecipients {
		add("recipientIds exceeds %d entries", MaxRecipients)
	}
	if slices.ContainsFunc(e.RecipientIDs, func(r string) bool { return !IDPattern.MatchString(r) }) {
		add("recipientIds contains an invalid id")
	} else if len(kit.Unique(e.RecipientIDs)) != len(e.RecipientIDs) {
		add("recipientIds contains duplicates")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalid, strings.Join(problems, "; "))
	}
	return nil
}

// Validate checks that the route is one the app can consume.
func (r Route) Validate() error {
	switch r.Kind {
	case RouteTab:
		if !tabPattern.MatchString(r.Tab) {
			return errors.New("tab is required for kind=tab")
		}
	case RouteContainer, RouteImage:
		if !IDPattern.MatchString(r.EnvironmentID) || !IDPattern.MatchString(r.ID) {
			return fmt.Errorf("environmentId and id are required for kind=%s", r.Kind)
		}
	case RouteEnvironment:
		if !IDPattern.MatchString(r.EnvironmentID) {
			return errors.New("environmentId is required for kind=environment")
		}
	case RouteActivities, RouteEvents:
	default:
		return fmt.Errorf("unknown kind %q", r.Kind)
	}
	return nil
}

// DedupeKey identifies an alert by what it says rather than by its event id,
// which the manager generates fresh for every send. Repeats of the same alert
// share a key, so it doubles as the apns-collapse-id (at most 64 bytes) and
// replaces the copy already on the device instead of stacking a new one.
func DedupeKey(e *Envelope) string {
	if e.LiveActivity != nil {
		return "" // ActivityKit orders state by timestamp, not alert content.
	}
	parts := []string{e.ChannelID, e.Type, e.EnvironmentID, e.Title, e.Body}
	if e.Resource != nil {
		parts = append(parts, e.Resource.Kind, e.Resource.ID)
	}
	return "d-" + kit.SHA256Hex(strings.Join(parts, "\x00") + "\x00")[:40]
}

// ThreadID groups notifications per environment and event type, so image
// updates, vulnerabilities, and restarts stack separately.
func ThreadID(e *Envelope) string {
	if e.EnvironmentID == "" {
		return e.Type
	}
	return e.EnvironmentID + ":" + e.Type
}

// arcaneData is the routing data shared by the APNs and FCM payloads.
// Recipient ids are intentionally omitted: a device must not learn about other recipients.
func arcaneData(e *Envelope) ArcaneData {
	return ArcaneData{
		Version:         Version,
		EventID:         e.EventID,
		OccurredAt:      e.OccurredAt.UTC(),
		Type:            e.Type,
		Severity:        e.Severity,
		EnvironmentID:   e.EnvironmentID,
		EnvironmentName: e.EnvironmentName,
		Resource:        e.Resource,
		Route:           e.Route,
		ChannelID:       e.ChannelID,
		DedupeKey:       DedupeKey(e),
	}
}

// BuildAPNSPayload projects a validated envelope into an alert or ActivityKit payload.
func BuildAPNSPayload(e *Envelope) ([]byte, error) {
	if e.LiveActivity != nil {
		return marshalAPNS(e.activityPayload())
	}
	return marshalAPNS(APNSPayload{
		APS: APS{
			Alert:             APNSAlert{Title: e.Title, Body: e.Body},
			Sound:             "default",
			ThreadID:          ThreadID(e),
			InterruptionLevel: "active",
			MutableContent:    1,
		},
		Arcane: arcaneData(e),
	})
}

func marshalAPNS(p any) ([]byte, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxAPNSPayloadBytes {
		return nil, ErrPayloadLimit
	}
	return b, nil
}

// BuildFCMPayload projects the envelope into a data-only message.
func BuildFCMPayload(e *Envelope) ([]byte, error) {
	body, err := json.Marshal(FCMBody{Arcane: arcaneData(e)})
	if err != nil {
		return nil, err
	}
	p := FCMPayload{Data: FCMData{
		Title:            e.Title,
		Message:          e.Body,
		Tag:              DedupeKey(e),
		ThreadIdentifier: ThreadID(e),
		ChannelID:        AndroidChannelID,
		Body:             string(body),
	}}
	data, err := json.Marshal(p.Data)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFCMPayloadBytes {
		return nil, ErrPayloadLimit
	}
	return json.Marshal(p)
}
