package network

import "time"

// Only an opted-in transport with outstanding data may request probes.
type recoveryConn interface {
	RecoveryEnabled() bool
	RecoveryProbe(first bool) bool
}

const (
	probeAfter = 100 * time.Millisecond
	probeGap   = 35 * time.Millisecond
	probeLimit = 3
)

// All state belongs to the writer actor. Keep one wakeup per peer at most,
// even if a new packet arrives before every timer fires.
type tailProbes struct {
	conn    recoveryConn
	traffic bool
	pending bool
	left    int
	due     time.Time
}

func (s *tailProbes) writing(kind wirePacketType) {
	s.left = 0
	s.traffic = kind == wireTraffic
}

func (w *peerWriter) _flush() {
	if err := w.wbuf.Flush(); err != nil {
		return
	}
	if s := w.probes; s != nil && s.traffic {
		s.traffic = false
		s.left = probeLimit
		s.due = time.Now().Add(probeAfter)
		if !s.pending {
			s.pending = true
			time.AfterFunc(probeAfter, w.probeWake)
		}
	}
}

func (w *peerWriter) probeWake() {
	w.Act(nil, w._probe)
}

func (w *peerWriter) _probe() {
	s := w.probes
	s.pending = false
	select {
	case <-w.peer.done:
		return
	default:
	}
	if s.left == 0 || w.wbuf.Buffered() != 0 {
		return
	}
	if delay := time.Until(s.due); delay > 0 {
		s.pending = true
		time.AfterFunc(delay, w.probeWake)
		return
	}
	if !s.conn.RecoveryProbe(s.left == probeLimit) {
		return
	}
	// A separately flushed keepalive gives TCP a later sequence number to
	// SACK if the last segment was lost. It requires no reply, changes no
	// monitor timers and must never pop another queued packet.
	if _, err := w.wbuf.Write([]byte{0x01, byte(wireKeepAlive)}); err != nil || w.wbuf.Flush() != nil {
		return
	}
	s.left--
	if s.left > 0 {
		s.pending = true
		s.due = time.Now().Add(probeGap)
		time.AfterFunc(probeGap, w.probeWake)
	}
}
