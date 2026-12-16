package settlement

import (
	"sort"
	"strings"
)

// PositionSnapshot is one position at a point in time. Closed is true when the
// position no longer exists; the durable store keeps a tombstone so an older
// snapshot cannot resurrect it. Ver only increases.
type PositionSnapshot struct {
	Key      string
	Position Position
	Closed   bool
	Ver      uint64
}

// touchPosition records that a position changed. The caller holds f.mu.
func (f *FuturesSettlement) touchPosition(key string) {
	if f.posDirty == nil {
		f.posDirty = make(map[string]uint64)
	}
	f.posVer++
	f.posDirty[key] = f.posVer
}

// DrainPositions returns the current state of every position that changed
// since the last drain. Callers that fail to persist the result must return it
// through RequeuePositions.
func (f *FuturesSettlement) DrainPositions() []PositionSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.posDirty) == 0 {
		return nil
	}
	out := make([]PositionSnapshot, 0, len(f.posDirty))
	for key, ver := range f.posDirty {
		snap := PositionSnapshot{Key: key, Ver: ver}
		if pos, ok := f.positions[key]; ok {
			snap.Position = *pos
		} else {
			snap.Closed = true
			if i := strings.LastIndex(key, ":"); i > 0 {
				snap.Position.AccountID, snap.Position.Symbol = key[:i], key[i+1:]
			}
		}
		out = append(out, snap)
	}
	f.posDirty = nil
	sort.Slice(out, func(i, j int) bool { return out[i].Ver < out[j].Ver })
	return out
}

// RequeuePositions marks positions as changed again after a failed persist.
func (f *FuturesSettlement) RequeuePositions(snaps []PositionSnapshot) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range snaps {
		if f.posDirty == nil {
			f.posDirty = make(map[string]uint64)
		}
		if cur, ok := f.posDirty[s.Key]; !ok || cur < s.Ver {
			f.posDirty[s.Key] = s.Ver
		}
	}
}

// RestorePositions installs positions loaded from durable state at startup.
// It does not mark them changed: they are already durable.
func (f *FuturesSettlement) RestorePositions(snaps []PositionSnapshot) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range snaps {
		if s.Closed {
			continue
		}
		cp := s.Position
		f.positions[s.Key] = &cp
		if s.Ver > f.posVer {
			f.posVer = s.Ver
		}
	}
}
