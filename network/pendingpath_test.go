package network

import (
	"crypto/ed25519"
	"net"
	"testing"
	"time"

	"github.com/Arceliar/ironwood/types"
	"github.com/Arceliar/phony"
)

// Keep a lookup reply in flight for the entire ten-packet burst.
type delayedPathReturn struct{ net.Conn }

func (c delayedPathReturn) Write(p []byte) (int, error) {
	time.Sleep(45 * time.Millisecond)
	return c.Conn.Write(p)
}

func TestPendingPathBurst(t *testing.T) {
	for _, tt := range []struct {
		name        string
		limit       uint64
		first, last int
	}{
		{"default", 0, 10, 10},
		{"enabled", 10 * 1500, 1, 10},
		{"overflow", 4 * 1500, 1, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			keyA, skA, _ := ed25519.GenerateKey(nil)
			keyB, skB, _ := ed25519.GenerateKey(nil)
			options := []Option{
				WithPeerSendQueueBytes(2 << 20), WithReceiveQueueBytes(2 << 20),
				WithPathTimeout(800 * time.Millisecond), WithPathThrottle(80 * time.Millisecond),
			}
			a, err := NewPacketConn(skA, append(options, WithPendingPathQueue(keyB, tt.limit))...)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			b, err := NewPacketConn(skB, options...)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			ca, cb := newDummyConn(keyA, keyB)
			go a.HandleConn(keyB, ca, 0)
			go b.HandleConn(keyA, delayedPathReturn{cb}, 0)
			waitForRoot([]*PacketConn{a, b}, 12*time.Second)
			waitPath := func(want int) {
				t.Helper()
				end := time.Now().Add(6 * time.Second)
				for len(a.Debug.GetPaths()) != want {
					if time.Now().After(end) {
						t.Fatalf("expected %d path(s)", want)
					}
					if want > 0 {
						a.SendLookup(keyB)
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
			burst := func(tag, first, last int) {
				t.Helper()
				for i := 1; i <= 10; i++ {
					p := make([]byte, 1500)
					p[0], p[1] = byte(tag), byte(i)
					if n, err := a.WriteTo(p, b.LocalAddr()); err != nil || n != len(p) {
						t.Fatal(n, err)
					}
				}
				b.SetReadDeadline(time.Now().Add(3 * time.Second))
				var buf [1500]byte
				for i := first; i <= last; i++ {
					n, _, err := b.ReadFrom(buf[:])
					if err != nil || n != len(buf) || buf[0] != byte(tag) || buf[1] != byte(i) {
						t.Fatalf("want burst %d packet %d, got %v, n=%d err=%v", tag, i, buf[:2], n, err)
					}
				}
			}
			waitPath(1)
			burst(1, 1, 10)
			waitPath(0)
			burst(2, tt.first, tt.last)
			// Exercise an actual, newer notification for the same path,
			// without relying on the lookup throttle or a wall-clock tick.
			waitPath(1)
			phony.Block(&a.core.router, func() {
				pf := &a.core.router.pathfinder
				info := pf.paths[b.core.crypto.publicKey]
				refresh := pathNotify{
					source: b.core.crypto.publicKey, dest: a.core.crypto.publicKey,
					info: pathNotifyInfo{seq: info.seq + 1, path: info.path},
				}
				refresh.info.sign(b.core.crypto.privateKey)
				pf._handleNotify(refresh.source, &refresh)
				if len(pf.pending.packets) != 0 || pf.paths[refresh.source].seq != refresh.info.seq {
					t.Error("queue retained or refresh not applied")
				}
			})
			// Any replay of burst 2 will arrive before burst 3.
			burst(3, 1, 10)
			queued, flushed, dropped := a.PendingPathStats()
			if tt.limit == 0 {
				if queued+flushed+dropped != 0 {
					t.Fatal("default used the queue")
				}
			} else if queued != uint64(tt.last) || flushed != queued || dropped != 10-queued {
				t.Fatal(queued, flushed, dropped)
			}
		})
	}
}

func TestPendingPathExpiryAndClose(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	_, priv, _ := ed25519.GenerateKey(nil)
	key := append(ed25519.PublicKey(nil), pub...)
	opt := WithPendingPathQueue(key, 2048)
	key[0] ^= 1 // Options capture a copy of the exact destination.
	pc, err := NewPacketConn(priv, opt, WithPathTimeout(150*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	send := func(key ed25519.PublicKey, n int) {
		t.Helper()
		if _, err := pc.WriteTo(make([]byte, n), types.Addr(key)); err != nil {
			t.Fatal(err)
		}
	}
	// No connected peer will answer. Only one destination is opted in.
	send(key, 100)
	send(pub, 2049)
	for range pendingPathPackets + 1 {
		send(pub, 1)
	}
	phony.Block(&pc.core.router, func() {})
	if q, f, d := pc.PendingPathStats(); q != pendingPathPackets || f != 0 || d != 2 {
		t.Fatal(q, f, d)
	}
	end := time.Now().Add(2 * time.Second)
	for {
		if q, f, d := pc.PendingPathStats(); d == q+2 && f == 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("pending burst did not expire")
		}
		time.Sleep(10 * time.Millisecond)
	}
	send(pub, 2048)
	// WriteTo submits to the router asynchronously. Wait until it owns
	// the packet before testing shutdown of a nonempty queue.
	phony.Block(&pc.core.router, func() {})
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	if q, f, d := pc.PendingPathStats(); q != pendingPathPackets+1 || f != 0 || d != q+2 {
		t.Fatal(q, f, d)
	}
}
