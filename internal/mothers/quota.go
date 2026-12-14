// Package mothers runs isolated public endpoints. Only identity metadata and
// aggregate daily reply counters may be durable; speech never enters storage.
package mothers

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

const DailyReplies = 10

var ErrQuota = errors.New("daily reply allowance unavailable")

type Quota struct {
	db     *sql.DB
	lock   *os.File
	mu     sync.Mutex
	failed bool
}

// OpenQuota requires explicit one-time initialization. Normal startup never
// creates lost state and therefore cannot reset the daily allowance by accident.
func OpenQuota(dir string, initialize bool) (*Quota, error) {
	if initialize {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private quota directory required")
	}
	fd, err := unix.Open(filepath.Join(dir, "quota.lock"), unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), "quota.lock")
	ok := false
	defer func() {
		if !ok {
			lock.Close()
		}
	}()
	st, err = lock.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, errors.New("quota already owned or lock invalid")
	}
	path := filepath.Join(dir, "quota.db")
	if initialize {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return nil, e
		}
		if e = f.Close(); e != nil {
			return nil, e
		}
	}
	st, err = os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("existing private quota database required")
	}
	dsn := url.URL{Scheme: "file", Path: path}
	query := dsn.Query()
	for _, p := range []string{"journal_mode(WAL)", "synchronous(FULL)", "busy_timeout(5000)"} {
		query.Add("_pragma", p)
	}
	query.Set("_txlock", "immediate")
	dsn.RawQuery = query.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	q := &Quota{db: db, lock: lock}
	if initialize {
		_, err = db.Exec(`CREATE TABLE replies(number TEXT PRIMARY KEY, day TEXT NOT NULL, used INTEGER NOT NULL CHECK(used>=0 AND used<=10))`)
		if err == nil {
			for _, n := range admission.ReservedNumbers() {
				if _, err = db.Exec(`INSERT INTO replies VALUES(?,'0000-00-00',0)`, n); err != nil {
					break
				}
			}
		}
	}
	if err == nil {
		var count int
		err = db.QueryRow(`SELECT COUNT(*) FROM replies`).Scan(&count)
		if err == nil && count != len(admission.ReservedNumbers()) {
			err = ErrQuota
		}
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	if initialize {
		d, e := os.Open(dir)
		if e != nil {
			db.Close()
			return nil, e
		}
		e = d.Sync()
		d.Close()
		if e != nil {
			db.Close()
			return nil, e
		}
	}
	ok = true
	return q, nil
}
func (q *Quota) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.failed = true
	err := q.db.Close()
	e := q.lock.Close()
	if err != nil {
		return err
	}
	return e
}
func (q *Quota) Available(ctx context.Context, number string, now time.Time) bool {
	return q.use(ctx, number, now, false) == nil
}

// Take durably charges before attempting a reply. Failed/ambiguous deliveries
// are not refunded; restart and concurrent callers cannot buy extra replies.
func (q *Quota) Take(ctx context.Context, number string, now time.Time) error {
	return q.use(ctx, number, now, true)
}
func (q *Quota) use(ctx context.Context, number string, now time.Time, take bool) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.failed || !admission.IsReserved(number) || ctx.Err() != nil {
		return ErrQuota
	}
	failIfStorage := func(err error) error {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			q.failed = true
		}
		return ErrQuota
	}
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return failIfStorage(err)
	}
	defer tx.Rollback()
	var day string
	var used int
	if err = tx.QueryRowContext(ctx, `SELECT day,used FROM replies WHERE number=?`, number).Scan(&day, &used); err != nil {
		return failIfStorage(err)
	}
	today := now.UTC().Format("2006-01-02")
	if today < day || used < 0 || used > DailyReplies {
		return ErrQuota
	}
	if today > day {
		used = 0
	}
	if used >= DailyReplies {
		return ErrQuota
	}
	if !take {
		return nil
	}
	if _, err = tx.ExecContext(ctx, `UPDATE replies SET day=?,used=? WHERE number=?`, today, used+1, number); err != nil {
		return failIfStorage(err)
	}
	if err = tx.Commit(); err != nil {
		return failIfStorage(err)
	}
	return nil
}
