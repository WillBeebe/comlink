package authority

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func (a *Authority) initializeReservations() error {
	tx, err := a.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`CREATE TABLE IF NOT EXISTS comlink_reserved_numbers(number TEXT PRIMARY KEY, owner_id TEXT UNIQUE)`); err != nil {
		return err
	}
	if _, err = tx.Exec(`CREATE TABLE IF NOT EXISTS comlink_reserved_authority(id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL CHECK(enabled IN (0,1)))`); err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT OR IGNORE INTO comlink_reserved_authority VALUES(1,0)`); err != nil {
		return err
	}
	var enabled bool
	if err = tx.QueryRow(`SELECT enabled FROM comlink_reserved_authority WHERE id=1`).Scan(&enabled); err != nil {
		return err
	}
	if enabled && !a.cfg.ReservedNumbers {
		return errors.New("reserved authority must retain reserved-numbers configuration")
	}
	if a.cfg.ReservedNumbers {
		if _, err = tx.Exec(`UPDATE comlink_reserved_authority SET enabled=1 WHERE id=1`); err != nil {
			return err
		}
	}
	for _, n := range admission.ReservedNumbers() {
		// Never silently confiscate an identity from an older deployment.
		var owner string
		err = tx.QueryRow(`SELECT owner_id FROM comlink_subscribers WHERE number=?`, n).Scan(&owner)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			var reserved string
			if tx.QueryRow(`SELECT owner_id FROM comlink_reserved_numbers WHERE number=?`, n).Scan(&reserved) != nil || reserved != owner {
				return errors.New("reserved number already allocated without owner reservation")
			}
		}
		if _, err = tx.Exec(`INSERT OR IGNORE INTO comlink_reserved_numbers(number) VALUES(?)`, n); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if a.cfg.ReservedNumbers {
		for _, n := range admission.ReservedNumbers() {
			a.roots[n[:8]] = base64.StdEncoding.EncodeToString(a.issuer.Signing)
		}
	}
	return nil
}

// Reserve binds a protected number irreversibly to an endpoint public key.
// It is deliberately local-only: the authority process lock requires stopping
// the service before this owner maintenance command can open its database.
// Revocation never releases a reservation. There is no public vanity-number API.
func (a *Authority) Reserve(ctx context.Context, number string, owner circuit.Public) error {
	if !a.cfg.ReservedNumbers || !admission.IsReserved(number) || owner.Validate() != nil {
		return admission.ErrDenied
	}
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var previous sql.NullString
	if err = tx.QueryRowContext(ctx, `SELECT owner_id FROM comlink_reserved_numbers WHERE number=?`, number).Scan(&previous); err != nil {
		return err
	}
	if previous.Valid {
		if previous.String == owner.ID() {
			return nil
		}
		return admission.ErrDenied
	}
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM comlink_subscribers WHERE owner_id=? OR number=?`, owner.ID(), number).Scan(&count); err != nil || count != 0 {
		return admission.ErrDenied
	}
	if _, err = tx.ExecContext(ctx, `UPDATE comlink_reserved_numbers SET owner_id=? WHERE number=? AND owner_id IS NULL`, owner.ID(), number); err != nil {
		return admission.ErrDenied
	}
	return tx.Commit()
}

func (a *Authority) allocateNumber(ctx context.Context, tx *sql.Tx, owner string) (string, error) {
	var n string
	err := tx.QueryRowContext(ctx, `SELECT number FROM comlink_reserved_numbers WHERE owner_id=?`, owner).Scan(&n)
	if err == nil {
		return n, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", admission.ErrDenied
	}
	for i := 0; i < 16; i++ {
		n, err = randomNumber(a.cfg.Prefix)
		if err != nil {
			return "", err
		}
		if !admission.IsReserved(n) {
			return n, nil
		}
	}
	return "", admission.ErrDenied
}
