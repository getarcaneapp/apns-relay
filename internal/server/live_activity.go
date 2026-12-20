package server

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/getarcaneapp/apns-relay/internal/envelope"
	"github.com/getarcaneapp/apns-relay/internal/push"
	"github.com/getarcaneapp/apns-relay/internal/secrets"
	"github.com/getarcaneapp/apns-relay/internal/store"
)

type activitySkips struct {
	unsupported, missingStart, missingActivity []string
}

func (s *Server) handleActivityToken(w http.ResponseWriter, r *http.Request) {
	in, ok := s.authInstallation(w, r)
	if !ok {
		return
	}
	if in.Platform != push.PlatformAPNS {
		writeError(w, http.StatusBadRequest, "bad_request", "Live Activities require an APNs installation")
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req struct {
		RecipientID string `json:"recipientId"`
		ActivityID  string `json:"activityId,omitempty"`
		PushToken   string `json:"pushToken,omitempty"`
		All         bool   `json:"all,omitempty"`
	}
	if err := decodeStrict(body, &req); err != nil || !envelope.IDPattern.MatchString(req.RecipientID) || (req.ActivityID != "" && !envelope.IDPattern.MatchString(req.ActivityID)) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid Live Activity token request")
		return
	}
	var err error
	switch {
	case req.All:
		if r.Method != http.MethodDelete || req.ActivityID != "" || req.PushToken != "" {
			writeError(w, http.StatusBadRequest, "bad_request", "all requires DELETE with only recipientId")
			return
		}
		err = s.store.ClearActivityTokens(r.Context(), in.ID, req.RecipientID)
	case r.Method == http.MethodDelete:
		err = s.store.DeleteActivityToken(r.Context(), in.ID, req.RecipientID, req.ActivityID, nil)
	default:
		if !apnsTokenPattern.MatchString(req.PushToken) || len(req.PushToken)%2 != 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "pushToken must be a hex-encoded ActivityKit token")
			return
		}
		sealed, sealErr := s.sealer.Seal([]byte(strings.ToLower(req.PushToken)), secrets.ActivityTokenAAD(req.RecipientID, req.ActivityID))
		if sealErr != nil {
			s.internal(w, r, "seal activity token", sealErr)
			return
		}
		err = s.store.SetActivityToken(r.Context(), in.ID, req.RecipientID, req.ActivityID, sealed)
	}
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "unknown_recipient", "recipient not paired to this installation")
		return
	}
	if err != nil {
		s.internal(w, r, "change activity token", err)
		return
	}
	kind := "push_to_start"
	if req.All {
		kind = "all"
	} else if req.ActivityID != "" {
		kind = "activity"
	}
	s.log.InfoContext(r.Context(), "live activity token", "recipientRef", push.RecipientRef(req.RecipientID), "method", r.Method, "tokenKind", kind)
	w.WriteHeader(http.StatusNoContent)
}

func (a *activitySkips) add(rc store.Recipient, event string) {
	ref := push.RecipientRef(rc.RecipientID)
	switch {
	case rc.Platform != push.PlatformAPNS:
		a.unsupported = append(a.unsupported, ref)
	case event == "start":
		a.missingStart = append(a.missingStart, ref)
	default:
		a.missingActivity = append(a.missingActivity, ref)
	}
}

func (a *activitySkips) logger(log *slog.Logger, event string) *slog.Logger {
	if event == "" {
		return log
	}
	log = log.With("activityEvent", event)
	if len(a.unsupported) > 0 {
		log = log.With("unsupportedDevices", a.unsupported)
	}
	if len(a.missingStart) > 0 {
		log = log.With("missingStartTokens", a.missingStart)
	}
	if len(a.missingActivity) > 0 {
		log = log.With("missingActivityTokens", a.missingActivity)
	}
	return log
}
