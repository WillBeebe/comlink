package authority

import (
	"context"
	"errors"
	"strconv"
	"time"
)

// PublicStats contains aggregate metadata only. Accepted messages are a lower
// bound: a process can die between switch acceptance and this durable commit.
type PublicStats struct {
	Version           int    `json:"version"`
	NumbersRegistered string `json:"numbers_registered"`
	MessagesAccepted  string `json:"messages_accepted"`
	CountingSince     string `json:"counting_since"`
	UpdatedAt         string `json:"updated_at"`
	Completeness      string `json:"completeness"`
}

func (a *Authority) initializeStats() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var schema int
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
		return err
	}
	if schema != 0 && schema != 1 {
		return errors.New("unsupported admission schema")
	}
	if schema == 0 {
		_, err = tx.ExecContext(ctx, `CREATE TABLE comlink_public_stats (
 id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL CHECK(version=1),
 counting_since TEXT NOT NULL, messages_accepted INTEGER NOT NULL CHECK(typeof(messages_accepted)='integer' AND messages_accepted>=0),
 incomplete INTEGER NOT NULL CHECK(incomplete IN (0,1)))`)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO comlink_public_stats VALUES(1,1,?,0,0)`, time.Now().UTC().Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "PRAGMA user_version=1"); err != nil {
			return err
		}
	}
	var version, incomplete int
	var started string
	var count int64
	if err = tx.QueryRowContext(ctx, `SELECT version,counting_since,messages_accepted,incomplete FROM comlink_public_stats WHERE id=1`).Scan(&version, &started, &count, &incomplete); err != nil {
		return err
	}
	if _, err = time.Parse(time.RFC3339Nano, started); err != nil || version != 1 || count < 0 || (incomplete != 0 && incomplete != 1) {
		return errors.New("invalid public stats state")
	}
	a.statsFailed.Store(incomplete != 0)
	return tx.Commit()
}

// acceptedBatch contains aggregate increments only, never message identifiers or
// content. Closing done publishes err after the one durable commit attempt.
type acceptedBatch struct {
	n    int64
	done chan struct{}
	err  error
}

// CountAcceptedMessage coalesces concurrent increments for up to one millisecond.
// Every caller waits for its batch's durable SQLite FULL commit. There is no
// background flush, retry of an ambiguous commit, or acknowledgement from RAM.
// At most one batch is collecting; detached batches remain owned by their
// waiting callers and are bounded by the gateway's outstanding request limits.
func (a *Authority) CountAcceptedMessage() error {
	a.statsMu.Lock()
	if a.statsFailed.Load() {
		a.statsMu.Unlock()
		return errors.New("public message telemetry unavailable")
	}
	batch := a.statsBatch
	leader := batch == nil
	if leader {
		batch = &acceptedBatch{done: make(chan struct{})}
		a.statsBatch = batch
	}
	batch.n++
	a.statsMu.Unlock()
	if leader {
		time.Sleep(time.Millisecond)
		a.statsMu.Lock()
		a.statsBatch = nil
		n := batch.n
		a.statsMu.Unlock()
		batch.err = a.commitAcceptedMessages(n)
		close(batch.done)
	} else {
		<-batch.done
	}
	return batch.err
}

func (a *Authority) commitAcceptedMessages(count int64) error {
	a.lifecycle.RLock()
	defer a.lifecycle.RUnlock()
	a.mu.RLock()
	closed := a.closed
	a.mu.RUnlock()
	if closed {
		return errors.New("public message telemetry unavailable")
	}
	if a.statsFailed.Load() {
		return errors.New("public message telemetry unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result, err := a.db.ExecContext(ctx, `UPDATE comlink_public_stats SET messages_accepted=messages_accepted+? WHERE id=1 AND messages_accepted<=9223372036854775807-?`, count, count)
	if err == nil {
		var n int64
		n, err = result.RowsAffected()
		if err == nil && n != 1 {
			err = errors.New("stats row missing or exhausted")
		}
	}
	if err != nil {
		a.statsFailed.Store(true)
		mark, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		// Best effort persistent fault flag; an inaccessible database also makes
		// reads fail. A crash before this flag commits is covered by lower_bound.
		_, _ = a.db.ExecContext(mark, `UPDATE comlink_public_stats SET incomplete=1 WHERE id=1`)
		return errors.New("public message telemetry unavailable")
	}
	return nil
}

func (a *Authority) Stats(ctx context.Context) (PublicStats, error) {
	var numbers, messages int64
	var version, incomplete int
	var since string
	err := a.db.QueryRowContext(ctx, `SELECT version,counting_since,messages_accepted,incomplete,(SELECT COUNT(*) FROM comlink_subscribers) FROM comlink_public_stats WHERE id=1`).Scan(&version, &since, &messages, &incomplete, &numbers)
	if err != nil || a.statsFailed.Load() || incomplete != 0 || version != 1 || messages < 0 || numbers < 0 {
		return PublicStats{}, errors.New("public telemetry unavailable")
	}
	return PublicStats{Version: 1, NumbersRegistered: strconv.FormatInt(numbers, 10), MessagesAccepted: strconv.FormatInt(messages, 10), CountingSince: since, UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano), Completeness: "lower_bound"}, nil
}
