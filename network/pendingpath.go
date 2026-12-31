package network

import (
	"sync/atomic"
	"time"
)

const pendingPathPackets = 512

// The router actor owns the queue. The lookup timer identifies the rumor
// that owns the pending burst, even when keys share a bloom transform.
type pendingPathQueue struct {
	lookup                   *time.Timer
	first                    time.Time
	packets                  []*traffic
	bytes                    uint64
	queued, flushed, dropped atomic.Uint64
}

// PendingPathStats reports cumulative admissions, handoffs to the router,
// and drops (overflow, expiry or teardown) for the opt-in queue only.
func (pc *PacketConn) PendingPathStats() (queued, flushed, dropped uint64) {
	q := &pc.core.router.pathfinder.pending
	return q.queued.Load(), q.flushed.Load(), q.dropped.Load()
}

func (q *pendingPathQueue) push(c *core, lookup *time.Timer, tr *traffic) {
	// Throttled retries can extend a rumor's lifetime. Do not retain a
	// stale first burst across successive lookup windows.
	if q.lookup != nil && (q.lookup != lookup || time.Since(q.first) >= c.config.pathTimeout) {
		q.discard()
	}
	size := uint64(len(tr.payload))
	if c.pconn.IsClosed() || len(q.packets) >= pendingPathPackets || size > c.config.pendingPathBytes-q.bytes {
		q.dropped.Add(1)
		freeTraffic(tr)
		return
	}
	if q.lookup == nil {
		q.lookup, q.first = lookup, time.Now()
	}
	// A pooled buffer may have been used for a much larger packet.
	if cap(tr.payload) > len(tr.payload) {
		old := tr.payload
		tr.payload = make([]byte, len(old))
		copy(tr.payload, old)
		freeBytes(old)
	}
	tr.path, tr.from = nil, nil
	q.packets = append(q.packets, tr)
	q.bytes += size
	q.queued.Add(1)
}

func (q *pendingPathQueue) take() []*traffic {
	packets := q.packets
	q.packets, q.lookup, q.bytes = nil, nil, 0
	return packets
}

func (q *pendingPathQueue) discard() {
	packets := q.take()
	for _, tr := range packets {
		freeTraffic(tr)
	}
	q.dropped.Add(uint64(len(packets)))
}

func (q *pendingPathQueue) flush(pf *pathfinder) {
	if pf.router.core.pconn.IsClosed() || time.Since(q.first) >= pf.router.core.config.pathTimeout {
		q.discard()
		return
	}
	packets := q.take()
	for _, tr := range packets {
		pf._handleTraffic(tr)
	}
	q.flushed.Add(uint64(len(packets)))
}
