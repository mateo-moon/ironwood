package encrypted

import (
	"crypto/ed25519"
	"sync/atomic"
	"time"

	"github.com/Arceliar/phony"
)

// Bound metadata and the size of a flush even for tiny or empty datagrams.
const maxPendingPackets = 512

// A dedicated lane has just one opted-in peer and at most one pending open
// for that peer. The sessionManager actor owns all state except the counters,
// which the transport can sample without waiting for the actor.
type pendingSessionQueue struct {
	key                      edPub
	limit, bytes             uint64
	packets                  [][]byte
	expiry                   *time.Timer
	queued, flushed, dropped atomic.Uint64
}

// EnablePendingQueue opts one peer into ordered buffering during session opens
// and reopens. Call once before I/O. Invalid keys, a zero limit and repeated
// calls are ignored. The newest packet is discarded if it would exceed limit
// payload bytes or maxPendingPackets. Each burst expires one session timeout
// after its first admission. Other peers retain single-packet buffering.
func (pc *PacketConn) EnablePendingQueue(key ed25519.PublicKey, limit uint64) {
	if len(key) != edPubSize || limit == 0 {
		return
	}
	peer := edPub(key)
	phony.Block(&pc.sessions, func() {
		q := &pc.sessions.pending
		if q.limit == 0 && pc.sessions.buffers[peer] == nil && !pc.IsClosed() {
			q.key, q.limit = peer, limit
		}
	})
}

// PendingSessionStats returns cumulative packet counts for the opted-in peer.
// Queued counts admissions, flushed counts handoffs to ordinary session sending
// (not confirmed delivery), and dropped includes overflow, expiry and close.
func (pc *PacketConn) PendingSessionStats() (queued, flushed, dropped uint64) {
	q := &pc.sessions.pending
	return q.queued.Load(), q.flushed.Load(), q.dropped.Load()
}

func (q *pendingSessionQueue) enqueue(mgr *sessionManager, msg []byte) {
	if len(q.packets) >= maxPendingPackets || uint64(len(msg)) > q.limit-q.bytes {
		q.dropped.Add(1)
		freeBytes(msg)
		return
	}
	// A small packet can arrive in a large pooled buffer. Retain only the
	// payload's capacity against the byte budget while waiting for the peer.
	if cap(msg) > len(msg) {
		p := make([]byte, len(msg))
		copy(p, msg)
		freeBytes(msg)
		msg = p
	}
	q.packets = append(q.packets, msg)
	q.bytes += uint64(len(msg))
	q.queued.Add(1)
	if q.expiry == nil {
		// New writes refresh the ordinary open timer. Bound payload lifetime
		// separately so an unreachable peer never accumulates a stale burst.
		var expiry *time.Timer
		expiry = time.AfterFunc(sessionTimeout, func() {
			mgr.Act(nil, func() {
				if q.expiry == expiry {
					q.drain(mgr, nil)
				}
			})
		})
		q.expiry = expiry
	}
}

func (q *pendingSessionQueue) drain(mgr *sessionManager, info *sessionInfo) {
	if q.expiry != nil {
		q.expiry.Stop()
		q.expiry = nil
	}
	for _, msg := range q.packets {
		if info != nil {
			info.doSend(mgr, msg)
		} else {
			freeBytes(msg)
		}
	}
	if info != nil {
		q.flushed.Add(uint64(len(q.packets)))
	} else {
		q.dropped.Add(uint64(len(q.packets)))
	}
	q.packets = nil
	q.bytes = 0
}

func (mgr *sessionManager) _discardBuffer(key edPub, buf *sessionBuffer) {
	buf.timer.Stop()
	delete(mgr.buffers, key)
	mgr._drainBuffer(key, buf, nil)
}

// The open has been removed from buffers. Hand each payload off once in order,
// or return it to the pool if the open expired or the connection closed.
func (mgr *sessionManager) _drainBuffer(key edPub, buf *sessionBuffer, info *sessionInfo) {
	if q := &mgr.pending; q.limit != 0 && q.key == key {
		q.drain(mgr, info)
	} else if buf.data != nil {
		if info != nil {
			info.doSend(mgr, buf.data)
		} else {
			freeBytes(buf.data)
		}
		buf.data = nil
	}
}
