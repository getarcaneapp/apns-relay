// Package push defines the platform-neutral types shared by the APNs and FCM senders.
package push

import (
	"context"
	"net"
	"net/http"
	"time"
)

type (
	// Notification is a single push request.
	Notification struct {
		Expiration  time.Time
		DeviceToken string
		// Environment is the APNs environment (sandbox or production); empty for FCM.
		Environment string
		// ActivityEvent is start, update or end for an ActivityKit push; empty for alerts.
		ActivityEvent string
		CollapseID    string
		Payload       []byte
	}

	// Outcome classifies a push service response for the delivery worker.
	Outcome int

	// Result describes what the push service said.
	Result struct {
		Reason string
		// ID is the service's message id (apns-id or the FCM message name).
		ID         string
		Outcome    Outcome
		StatusCode int
	}

	// Sender is implemented by each platform's live client and log-only client.
	Sender interface {
		Send(ctx context.Context, n Notification) (Result, error)
	}
)

const (
	// OutcomeSent means the push service accepted the notification.
	OutcomeSent Outcome = iota
	// OutcomeRetry means a transient failure; try again later.
	OutcomeRetry
	// OutcomeInvalidToken means the targeted token is no longer usable.
	OutcomeInvalidToken
	// OutcomeFailed means a permanent, non-token failure.
	OutcomeFailed

	// Platforms an installation can register for.
	PlatformAPNS = "apns"
	PlatformFCM  = "fcm"
)

// NewHTTPClient keeps Go's default TLS groups so providers can negotiate hybrid ML-KEM.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       10 * time.Minute,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		},
		Timeout: 30 * time.Second,
	}
}

func RecipientRef(id string) string {
	return id[max(0, len(id)-8):]
}
