package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/getarcaneapp/apns-relay/internal/envelope"
	"github.com/getarcaneapp/apns-relay/internal/push"
	"github.com/getarcaneapp/apns-relay/internal/secrets"
	"github.com/getarcaneapp/apns-relay/internal/store"
)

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
	w.WriteHeader(http.StatusNoContent)
}
