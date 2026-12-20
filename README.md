<div align="center">

# apns-relay

Push notification relay for the Arcane mobile app.

<a href="https://github.com/getarcaneapp/apns-relay/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-BSD--3--Clause-blue.svg" alt="License"></a>

</div>

Delivers Arcane notifications to iOS devices over APNs and Android devices over FCM
without learning where your Arcane server lives or who its users are. Arcane signs each
notification, the relay verifies it and forwards it to Apple or Google.

## Documentation

For setup and configuration, visit the **[official documentation site](https://getarcane.app)**.

## Running

```sh
cp relay.example.yaml relay.yaml
./apns-relay -config relay.yaml
```

Or with Docker:

```sh
docker run -p 3554:3554 -v relay-data:/app/data -v ./relay.yaml:/app/config/relay.yaml:ro ghcr.io/getarcaneapp/apns-relay:latest
```

## Post-quantum signatures

Managers can register a channel with `"algorithm": "ml-dsa-87"` and a base64-encoded
ML-DSA-87 public key. Use the matching private key for requests and pairing tokens.
Allow at least 8 KiB per request header at the reverse proxy for `X-Arcane-Signature`.

Set `require_pq_signatures: true` or `RELAY_REQUIRE_PQ_SIGNATURES=true` to require
`ml-dsa-87` for registration, pairing, events and test pushes. Existing Ed25519 keys
can then sign only `DELETE /v1/channels/{id}` to retire their own channel. With this
setting off (the default), the relay also accepts Ed25519 when `algorithm` is omitted.

To rotate a legacy channel in Arcane, disable mobile push, re-enable it to register a
new ML-DSA-87 channel, then pair devices again. **Disabling mobile push revokes the old
channel, removes pairings and discards pending notifications.** Enabling the relay
policy alone does not revoke channels or cancel queued deliveries.

The relay listens on HTTP. Terminate TLS at a trusted proxy with TLS 1.3 and hybrid
ML-KEM enabled, and keep the HTTP hop private. Outbound HTTPS uses Go's default hybrid
key exchange when supported by the peer, with classical fallback. Provider authentication
is still classical: Apple uses ES256, and Google's service-account JWT flow uses RS256.
The signature setting does not make delivery end-to-end post-quantum.

## iOS Live Activities (ActivityKit)

Use the existing APNs credentials and app bundle ID as `apns.topic`. The relay adds
`.push-type.liveactivity` for ActivityKit pushes. The iOS app needs a Live Activity
widget and [ActivityKit push token handling](https://developer.apple.com/documentation/activitykit/starting-and-updating-live-activities-with-activitykit-push-notifications).
An ordinary notification token can't start or update an activity.

### Register tokens from the app

Arcane needs push notifications and Live Activities enabled in the app and iOS.
Turning off Live Activities sends `DELETE` with
`{"recipientId":"rcp_1","all":true}` to remove all ActivityKit tokens for that
pairing without disabling normal alerts.

After pairing, send `PUT /v1/installations/{id}/live-activity-tokens` with
`Authorization: Bearer <installationId>.<installationSecret>` and a JSON body:

```json
{"recipientId":"rcp_1","activityId":"deploy-42","pushToken":"<hex from activity.pushTokenUpdates>"}
```

- For remote starts (iOS 17.2+), **omit `activityId`** and register the hex token
  from `Activity<Attributes>.pushToStartTokenUpdates` for each pairing.
- For each running activity, register its own token using an opaque `activityId`
  shared with the manager. For a remote start, include that ID in the widget's
  `attributes` so the app can recover it. Locally started activities work too.
- Repeat the PUT on token rotation. To unregister, send `DELETE` to the same path
  with the same JSON identifiers but no `pushToken`. Both operations return `204`.
  Tokens are encrypted and scoped to the pairing. An accepted end or invalid token
  removes only that token. Unpairing removes all its tokens.

### Trace a skipped Live Activity

Match the last eight characters of the phone’s recipient ID to `recipientRef`
in the relay’s token and worker logs. In an `event accepted` entry, check
`activityEvent` and the lists of affected recipient references.

- `missingStartTokens` means the pairing lacks a push-to-start token.
- `missingActivityTokens` means an update or end lacks a token for that specific activity.
- `unsupportedDevices` identifies non-APNs recipients.

A successful token PUT confirms storage for that pairing. Check the worker log
for the same `eventId` to see whether APNs accepted a queued delivery.

### Send events from the manager

Sign the exact JSON bytes and send them to `POST /v1/events` with the usual
`X-Arcane-Signature`. Use a fresh `eventId` and current `occurredAt` for each change.
The relay converts `occurredAt` to Unix seconds for ActivityKit ordering.

```json
{
  "v": 1,
  "channelId": "ch_1",
  "recipientIds": ["rcp_1"],
  "eventId": "deploy-42-start",
  "occurredAt": "2026-12-19T12:00:00Z",
  "type": "live_activity",
  "title": "Deploying web",
  "body": "Pulling the new image",
  "liveActivity": {
    "event": "start",
    "attributesType": "DeployActivityAttributes",
    "attributes": {
      "activityId": "deploy-42",
      "title": "Deploying web",
      "symbolName": "shippingbox",
      "environmentName": "Production"
    },
    "contentState": {"phase": "Pulling", "state": "running", "progress": 0}
  }
}
```

For Arcane's `DeployActivityAttributes`, use a unique `attributes.activityId` for
each run. The relay supplies `attributes.channelId` from the signed channel and
requests an update token automatically. Other attributes types can request one on
iOS 18+ with `"inputPushToken": true`. Wait for token registration before sending
updates. Arcane expects `phase` and `state` (`running`, `success` or `failure`),
with optional `progress` (0–1) and `detail`. For `update` and `end`, omit `title`
and `body` unless you want an alert, and replace `liveActivity` with one of:

```json
{"event":"update","activityId":"deploy-42","contentState":{"phase":"Pulling","state":"running","progress":0.5},"staleDate":1797682200}
```

```json
{"event":"end","activityId":"deploy-42","contentState":{"phase":"Complete","state":"success","progress":1},"dismissalDate":1797681900}
```

`contentState` must match the widget's `ContentState`, including the final state on
`end`. Optional dates are Unix seconds. `staleDate` applies to starts and updates;
`dismissalDate` applies to ends. The APNs payload limit is 4096 bytes. Updates use
priority 5; starts and ends use 10. Android and paired devices without the matching
ActivityKit token are skipped, not sent fallback alerts. A `queued` count of zero
still consumes the event ID; use a new ID to send again after registration.

## Android (FCM)

FCM delivery is off by default. To turn it on, create a service account key in the
Firebase console (Project settings → Service accounts) and set:

| YAML (`fcm:`)          | Environment                | Notes                                          |
| ---------------------- | -------------------------- | ---------------------------------------------- |
| `mode`                 | `FCM_MODE`                 | `disabled` (default), `live`, or `log`         |
| `service_account_file` | `FCM_SERVICE_ACCOUNT_FILE` | Path to the service account JSON key           |
| `service_account`      | `FCM_SERVICE_ACCOUNT_JSON` | The JSON key inline, instead of a file         |
| `project_id`           | `FCM_PROJECT_ID`           | Defaults to the key's `project_id`             |
| `token_url`            | `FCM_TOKEN_URL`            | Tests only; defaults to the key's `token_uri`  |
| `base_url`             | `FCM_BASE_URL`             | Defaults to `https://fcm.googleapis.com`       |

The Android app registers with `POST /v1/installations` using `"platform": "fcm"` and
its FCM registration token as `deviceToken` (no `apnsEnvironment`).

The service account must belong to the same Firebase project as the app's
`google-services.json`. If it doesn't, sends fail with `SENDER_ID_MISMATCH` (visible in
`relay_fcm_responses_total`); installations are kept so fixing the key restores delivery.
Only `UNREGISTERED` and malformed tokens remove an installation.

The relay sends high-priority **data-only** messages whose keys follow the
[expo-notifications payload format](https://docs.expo.dev/versions/latest/sdk/notifications/#android-push-notification-payload-specification),
so the app presents them without a custom `FirebaseMessagingService`, even when it isn't
running. Messages carry no `collapse_key` (FCM would keep only four distinct alerts for an
offline device); repeats replace each other through `tag` instead. The `data` map contains:

| Key                | Value                                                                 |
| ------------------ | --------------------------------------------------------------------- |
| `title`            | Notification title                                                    |
| `message`          | Notification body                                                     |
| `tag`              | Stable per alert, so a repeat replaces the alert already in the tray  |
| `threadIdentifier` | `environmentId:type`, used as the notification group                  |
| `channelId`        | `arcane`; the app must create this notification channel               |
| `body`             | JSON **string** `{"arcane":{…}}`; the same `arcane` object as in APNs |

expo-notifications parses `body` into the notification's `data`, so the app reads
`data.arcane` on both platforms.

## License

apns-relay is released under the BSD 3-Clause License.
