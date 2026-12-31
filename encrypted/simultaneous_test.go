package encrypted

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/Arceliar/ironwood/types"
	"github.com/Arceliar/phony"
)

func pairedOpens(t *testing.T) (low, high *PacketConn) {
	t.Helper()
	makePeer := func() *PacketConn {
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		pc, err := NewPacketConnWithPassword(priv, "simultaneous test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		return pc
	}
	low, high = makePeer(), makePeer()
	if bytes.Compare(low.LocalAddr().(types.Addr), high.LocalAddr().(types.Addr)) > 0 {
		low, high = high, low
	}
	return
}

func pendingOpen(t *testing.T, pc, peer *PacketConn) *sessionBuffer {
	t.Helper()
	var buf *sessionBuffer
	phony.Block(&pc.sessions, func() {
		buf = pc.sessions.buffers[*peer.secretEd.pub()]
	})
	if buf == nil {
		t.Fatal("missing pending open")
	}
	return buf
}

func activeOpen(t *testing.T, pc, peer *PacketConn) *sessionInfo {
	t.Helper()
	var s *sessionInfo
	phony.Block(&pc.sessions, func() {
		s = pc.sessions.sessions[*peer.secretEd.pub()]
	})
	if s == nil {
		t.Fatal("missing established session")
	}
	return s
}

// Exercise both arrival orders through the normal packet authentication path.
// Neither side has read a reply when it sends its own first packet.
func TestSimultaneousOpenRoles(t *testing.T) {
	for _, first := range []bool{false, true} {
		t.Run(fmt.Sprintf("lowerFirst=%v", first), func(t *testing.T) {
			low, high := pairedOpens(t)
			send := func(from, to *PacketConn) *sessionBuffer {
				if _, err := from.WriteTo([]byte("pending"), to.LocalAddr()); err != nil {
					t.Fatal(err)
				}
				return pendingOpen(t, from, to)
			}
			l, h := send(low, high), send(high, low)
			deliver := func(from, to *PacketConn, init sessionInit) {
				data, err := init.encrypt(&from.secretEd, to.secretEd.pub(), from.groupAuth)
				if err != nil {
					t.Fatal(err)
				}
				to.sessions.handleData(nil, from.secretEd.pub(), data)
			}
			if first {
				deliver(high, low, h.init)
				deliver(low, high, l.init)
			} else {
				deliver(low, high, l.init)
				deliver(high, low, h.init)
			}
			if pendingOpen(t, low, high) != l {
				t.Fatal("initiator lost its original buffer")
			}
			s := activeOpen(t, high, low)
			// A duplicate crossed request must leave the initiator's buffer intact.
			deliver(high, low, h.init)
			if pendingOpen(t, low, high) != l {
				t.Fatal("duplicate consumed pending open")
			}
			var ack sessionAck
			phony.Block(s, func() {
				ack.sessionInit = newSessionInit(&s.sendPub, &s.nextPub, s.localKeySeq)
			})
			data, err := ack.encrypt(&high.secretEd, low.secretEd.pub(), high.groupAuth)
			if err != nil {
				t.Fatal(err)
			}
			low.sessions.handleData(nil, high.secretEd.pub(), data)
			a := activeOpen(t, low, high)
			for _, session := range []*sessionInfo{a, s} {
				var sent uint64
				phony.Block(session, func() { sent = session.tx })
				if sent != uint64(len("pending")) {
					t.Fatalf("pending data sent %d bytes", sent)
				}
			}
		})
	}
}

// Exercise real, ordered packets. Hold off starting both encrypted readers
// until both initial writes are pending, then cross several rotation boundaries.
func TestSimultaneousOpenDelivery(t *testing.T) {
	testSimultaneousOpenDelivery(t, 1)
}

func testSimultaneousOpenDelivery(t *testing.T, burst int) {
	t.Helper()
	a, b := pairedOpens(t)
	if burst > 1 {
		a.EnablePendingQueue(b.secretEd.pub().asKey(), uint64(burst))
		b.EnablePendingQueue(a.secretEd.pub().asKey(), uint64(burst))
	}
	x, y := net.Pipe()
	defer x.Close()
	defer y.Close()
	go a.HandleConn(b.secretEd.pub().asKey(), x, 0)
	go b.HandleConn(a.secretEd.pub().asKey(), y, 0)
	until := time.Now().Add(10 * time.Second)
	for len(a.PacketConn.Debug.GetPaths()) == 0 || len(b.PacketConn.Debug.GetPaths()) == 0 {
		if time.Now().After(until) {
			t.Fatal("no paths")
		}
		for _, pair := range [][2]*PacketConn{{a, b}, {b, a}} {
			if len(pair[0].PacketConn.Debug.GetPaths()) == 0 {
				// Prime the routing layer with sessionTypeDummy only.
				if _, err := pair[0].PacketConn.WriteTo([]byte{sessionTypeDummy}, pair[1].LocalAddr()); err != nil {
					t.Fatal(err)
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	send := func(from, to *PacketConn, value byte) {
		if _, err := from.WriteTo([]byte{value}, to.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	// Drain in parallel with writes. Ironwood applies backpressure to a
	// sender when the application stops reading the opposite direction.
	type result struct {
		value byte
		n     int
		src   net.Addr
		err   error
	}
	read := func(pc *PacketConn) <-chan result {
		ch := make(chan result, 64)
		go func() {
			for i := 0; i < burst+4*(12+2); i++ {
				var p [8]byte
				n, src, err := pc.ReadFrom(p[:])
				ch <- result{p[0], n, src, err}
				if err != nil {
					return
				}
			}
		}()
		return ch
	}
	received := make(map[*PacketConn]<-chan result)
	receive := func(to, from *PacketConn, value byte) {
		t.Helper()
		select {
		case r := <-received[to]:
			if r.err != nil || r.n != 1 || r.value != value || !bytes.Equal(r.src.(types.Addr), from.LocalAddr().(types.Addr)) {
				t.Fatalf("packet %d: size %d value %d err %v", value, r.n, r.value, r.err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("missing packet %d", value)
		}
	}
	for i := 0; i < burst; i++ {
		send(a, b, byte(1+2*i))
		send(b, a, byte(2+2*i))
	}
	pendingOpen(t, a, b)
	pendingOpen(t, b, a)
	received[a], received[b] = read(a), read(b)
	for i := 0; i < burst; i++ {
		receive(b, a, byte(1+2*i))
		receive(a, b, byte(2+2*i))
	}
	if burst > 1 {
		checkPendingStats(t, a, uint64(burst), uint64(burst), 0)
		checkPendingStats(t, b, uint64(burst), uint64(burst), 0)
	}
	sessions := []*sessionInfo{activeOpen(t, a, b), activeOpen(t, b, a)}
	for cycle := 0; cycle < 4; cycle++ {
		var previous [2]uint64
		for i, s := range sessions {
			phony.Block(s, func() {
				previous[i] = s.localKeySeq
				// Advance only the test's elapsed time. Production uses a real minute.
				s.rotated = time.Now().Add(-time.Minute - time.Second)
			})
		}
		for j := 0; j < 12; j++ {
			send(a, b, byte(10+j))
			send(b, a, byte(50+j))
		}
		for j := 0; j < 12; j++ {
			receive(b, a, byte(10+j))
			receive(a, b, byte(50+j))
		}
		// Confirm both directions saw the peer advance even when both
		// bursts had already gone out before a single reply arrived.
		for j := 0; j < 2; j++ {
			send(a, b, 80)
			receive(b, a, 80)
			send(b, a, 90)
			receive(a, b, 90)
		}
		for i, s := range sessions {
			var current uint64
			phony.Block(s, func() { current = s.localKeySeq })
			if current != previous[i]+1 {
				t.Fatalf("cycle %d peer %d: got %d local advances, want one", cycle, i, current-previous[i])
			}
		}
	}
}
