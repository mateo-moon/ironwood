package encrypted

import (
	"bytes"
	"testing"
	"time"

	"github.com/Arceliar/ironwood/types"
	"github.com/Arceliar/phony"
)

func checkPendingStats(t *testing.T, pc *PacketConn, queued, flushed, dropped uint64) {
	t.Helper()
	q, f, d := pc.PendingSessionStats()
	if q != queued || f != flushed || d != dropped {
		t.Fatalf("queued/flushed/dropped = %d/%d/%d, want %d/%d/%d", q, f, d, queued, flushed, dropped)
	}
}

// Both peers write before either starts reading. One drains on init, the
// other on ack. Subsequent exchanges also catch duplicated initial packets.
func TestPendingQueueDelivery(t *testing.T) {
	testSimultaneousOpenDelivery(t, 4)
}

func TestPendingQueueBoundsAndClose(t *testing.T) {
	pc, peer := pairedOpens(t)
	key := bytes.Clone(peer.secretEd.pub().asKey())
	pc.EnablePendingQueue(key, 5)
	key[0] ^= 1 // The caller's key slice is not retained.
	for _, s := range []string{"abc", "def", "gh", "i"} {
		if _, err := pc.WriteTo([]byte(s), peer.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	checkPendingStats(t, pc, 2, 0, 2)
	phony.Block(&pc.sessions, func() {
		q := &pc.sessions.pending
		if q.bytes != 5 || len(q.packets) != 2 || string(q.packets[0]) != "abc" || string(q.packets[1]) != "gh" {
			t.Errorf("pending = %q, bytes = %d", q.packets, q.bytes)
		}
	})
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo([]byte("late"), peer.LocalAddr()); err != types.ErrClosed {
		t.Fatalf("write after close: %v", err)
	}
	checkPendingStats(t, pc, 2, 0, 4)
	phony.Block(&pc.sessions, func() {
		q := &pc.sessions.pending
		if q.packets != nil || q.bytes != 0 || q.expiry != nil || len(pc.sessions.buffers) != 0 {
			t.Error("close retained a pending payload or open")
		}
	})
}

func TestPendingQueueCountLimit(t *testing.T) {
	q := pendingSessionQueue{limit: 1}
	mgr := new(sessionManager)
	defer q.drain(mgr, nil)
	for i := 0; i <= maxPendingPackets; i++ {
		q.enqueue(mgr, nil)
	}
	if len(q.packets) != maxPendingPackets || q.queued.Load() != maxPendingPackets || q.dropped.Load() != 1 {
		t.Fatalf("packets/queued/dropped = %d/%d/%d", len(q.packets), q.queued.Load(), q.dropped.Load())
	}
}

func TestPendingQueuePeerScope(t *testing.T) {
	pc, peer := pairedOpens(t)
	other, _ := pairedOpens(t)
	pc.EnablePendingQueue(other.secretEd.pub().asKey(), 128)
	for _, pair := range [][2]*PacketConn{{pc, peer}, {peer, pc}} {
		from, to := pair[0], pair[1] // Unselected peer, then default settings.
		for _, s := range []string{"first", "last"} {
			if _, err := from.WriteTo([]byte(s), to.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		if got := string(pendingOpen(t, from, to).data); got != "last" {
			t.Fatalf("legacy buffer = %q", got)
		}
		checkPendingStats(t, from, 0, 0, 0)
	}
}

func TestPendingQueueExpiryAndReopen(t *testing.T) {
	pc, peer := pairedOpens(t)
	pc.EnablePendingQueue(peer.secretEd.pub().asKey(), 2)
	write := func() {
		if _, err := pc.WriteTo([]byte{1}, peer.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	waitDropped := func(want uint64) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			_, _, d := pc.PendingSessionStats()
			if d == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("dropped = %d, want %d", d, want)
			}
			time.Sleep(time.Millisecond)
		}
	}
	write()
	first := pendingOpen(t, pc, peer)
	var expiry *time.Timer
	phony.Block(&pc.sessions, func() { expiry = pc.sessions.pending.expiry })
	write()
	checkPendingStats(t, pc, 2, 0, 0)
	// Advance just the payload deadline, leaving the open alive.
	phony.Block(&pc.sessions, func() {
		if pc.sessions.pending.expiry != expiry || !expiry.Reset(0) {
			t.Error("second write replaced the first payload deadline")
		}
	})
	waitDropped(2)
	if pendingOpen(t, pc, peer) != first {
		t.Fatal("payload expiry changed session lifetime")
	}
	write()
	checkPendingStats(t, pc, 3, 0, 2)
	// Now force the ordinary inactivity timeout before payload expiry.
	phony.Block(&pc.sessions, func() { first.timer.Reset(0) })
	waitDropped(3)
	write()
	if pendingOpen(t, pc, peer) == first {
		t.Fatal("open survived inactivity timeout")
	}
	checkPendingStats(t, pc, 4, 0, 3)
}
