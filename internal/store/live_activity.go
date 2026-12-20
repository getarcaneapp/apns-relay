package store

import (
	"context"
	"database/sql"
	"errors"
)

// SetActivityToken registers or rotates a pairing's token. An empty activityID
// selects its push-to-start token, never its installation's alert token.
func (s *Store) SetActivityToken(ctx context.Context, installationID, recipientID, activityID string, sealed []byte) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO activity_tokens(recipient_id, activity_id, token_enc, updated_at)
		SELECT recipient_id, ?, ?, ? FROM bindings WHERE recipient_id = ? AND installation_id = ?
		ON CONFLICT(recipient_id, activity_id) DO UPDATE SET token_enc = excluded.token_enc, updated_at = excluded.updated_at`,
		activityID, sealed, s.now().Unix(), recipientID, installationID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ActivityToken reads the latest token at send time, including on retries.
func (s *Store) ActivityToken(ctx context.Context, recipientID, activityID string) ([]byte, error) {
	var sealed []byte
	err := s.db.QueryRowContext(ctx, `SELECT token_enc FROM activity_tokens WHERE recipient_id = ? AND activity_id = ?`, recipientID, activityID).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sealed, err
}

func (s *Store) ClearActivityTokens(ctx context.Context, installationID, recipientID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, `DELETE FROM activity_tokens WHERE recipient_id IN
		(SELECT recipient_id FROM bindings WHERE installation_id = ? AND recipient_id = ?)`, installationID, recipientID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE deliveries SET status = ?, payload = NULL, last_error = 'activities disabled', updated_at = ?
		WHERE installation_id = ? AND recipient_id = ? AND activity_event != '' AND status = ?`,
		DeliveryDropped, s.now().Unix(), installationID, recipientID, DeliveryPending); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteActivityToken removes an owned token. Workers pass the ciphertext they
// sent with so a late APNs response cannot delete a replacement token.
func (s *Store) DeleteActivityToken(ctx context.Context, installationID, recipientID, activityID string, sent []byte) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM activity_tokens WHERE recipient_id = ? AND activity_id = ?
		AND (? OR token_enc = ?) AND EXISTS (SELECT 1 FROM bindings WHERE recipient_id = ? AND installation_id = ?)`,
		recipientID, activityID, sent == nil, sent, recipientID, installationID)
	return err
}
