package clientorder

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Reservation states.
const (
	StatePending = "pending"
	StateDone    = "done"
)

// Record is a stored reservation. For a done record, HTTPStatus, ErrorText,
// OrderID, OrderJSON and ResponseBody describe the outcome. ResponseBody is the
// exact HTTP body the first request received, so a replay returns the same
// bytes. A done record with no ResponseBody predates body storage and cannot
// be replayed.
type Record struct {
	Fingerprint  string
	State        string
	OrderID      string
	HTTPStatus   int
	ErrorText    string
	OrderJSON    []byte
	ResponseBody []byte
}

// Outcome is recorded when an attempt that owned the reservation finishes.
type Outcome struct {
	OrderID      string
	HTTPStatus   int
	ErrorText    string
	OrderJSON    []byte
	ResponseBody []byte
}

// Store reserves (account, clientOrderId) before an order is matched.
//
// Reserve is atomic: exactly one caller per key gets claimed=true, and every
// other caller gets the existing record. An error means the reservation state
// is unknown, so the caller must not match the order.
type Store interface {
	Reserve(ctx context.Context, account, clientOrderID, fingerprint string) (claimed bool, existing Record, err error)
	Finalize(ctx context.Context, account, clientOrderID string, out Outcome) error
}

// ErrStoreUnavailable is returned by Unavailable for every reservation. It
// means no durable reservation exists, so protected orders must not match.
var ErrStoreUnavailable = errors.New("clientorder: durable reservation store unavailable")

// Unavailable is the store used when PostgreSQL is missing or its schema
// cannot be set up. It fails closed: no clientOrderId reservation succeeds.
// Requests without a clientOrderId do not use the store at all.
type Unavailable struct {
	Reason error
}

// Reserve implements Store and always fails without claiming.
func (u Unavailable) Reserve(context.Context, string, string, string) (bool, Record, error) {
	return false, Record{}, fmt.Errorf("%w: %v", ErrStoreUnavailable, u.Reason)
}

// Finalize implements Store and always fails.
func (u Unavailable) Finalize(context.Context, string, string, Outcome) error {
	return fmt.Errorf("%w: %v", ErrStoreUnavailable, u.Reason)
}

type memKey struct{ account, cid string }

// MemoryStore keeps reservations in process memory. It is used by tests and
// by deployments without Postgres. It is not durable across restarts.
type MemoryStore struct {
	mu      sync.Mutex
	records map[memKey]Record
}

// NewMemoryStore returns an empty in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{records: make(map[memKey]Record)}
}

// Reserve implements Store.
func (s *MemoryStore) Reserve(_ context.Context, account, cid, fp string) (bool, Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := memKey{account, cid}
	if r, ok := s.records[k]; ok {
		return false, r, nil
	}
	s.records[k] = Record{Fingerprint: fp, State: StatePending}
	return true, Record{}, nil
}

// Len returns the number of reservations held.
func (s *MemoryStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.records)
}

// Finalize implements Store.
func (s *MemoryStore) Finalize(_ context.Context, account, cid string, out Outcome) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := memKey{account, cid}
	r, ok := s.records[k]
	if !ok || r.State != StatePending {
		return ErrNotPending
	}
	r.State = StateDone
	r.OrderID = out.OrderID
	r.HTTPStatus = out.HTTPStatus
	r.ErrorText = out.ErrorText
	r.OrderJSON = out.OrderJSON
	r.ResponseBody = out.ResponseBody
	s.records[k] = r
	return nil
}
