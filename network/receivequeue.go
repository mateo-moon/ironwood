package network

import (
	"sync/atomic"
	"time"
)

// The PacketConn actor is the only writer. Snapshots can be read from
// management goroutines without waiting for a blocked ReadFrom.
type receiveCounters struct {
	current, peak, drops, discarded, enqueued, popped, totalNS, maxNS atomic.Uint64
}

type ReceiveQueueStats struct {
	Limit     uint64 `json:"limit"`
	Bytes     uint64 `json:"bytes"`
	Peak      uint64 `json:"peak"`
	Drops     uint64 `json:"drops"`
	DropBytes uint64 `json:"drop_bytes"`
	Enqueued  uint64 `json:"enqueued"`
	Popped    uint64 `json:"popped"`
	WaitNS    uint64 `json:"wait_ns"`
	MaxNS     uint64 `json:"max_ns"`
}

func (pc *PacketConn) ReceiveQueue() *ReceiveQueueStats {
	s := pc.rxStats
	if s == nil {
		return nil
	}
	return &ReceiveQueueStats{Limit: pc.core.config.receiveLimit(), Bytes: s.current.Load(), Peak: s.peak.Load(),
		Drops: s.drops.Load(), DropBytes: s.discarded.Load(), Enqueued: s.enqueued.Load(),
		Popped: s.popped.Load(), WaitNS: s.totalNS.Load(), MaxNS: s.maxNS.Load()}
}

func (s *receiveCounters) served(left uint64, started time.Time) {
	d := uint64(time.Since(started))
	s.current.Store(left)
	s.popped.Add(1)
	s.totalNS.Add(d)
	if d > s.maxNS.Load() {
		s.maxNS.Store(d)
	}
}

// Keep the existing oldest-packet eviction policy. Count only retained
// bytes for peak occupancy. Sizes here include Ironwood framing.
func (pc *PacketConn) enqueueReceive(tr *traffic) {
	q := &pc.recvq
	q.push(tr)
	limit := pc.core.config.receiveLimit()
	s := pc.rxStats
	for q.size > limit {
		before := q.size
		q.drop()
		if s != nil {
			s.drops.Add(1)
			s.discarded.Add(before - q.size)
		}
	}
	if s != nil {
		s.enqueued.Add(1)
		if q.size > s.peak.Load() {
			s.peak.Store(q.size)
		}
		s.current.Store(q.size)
	}
}
