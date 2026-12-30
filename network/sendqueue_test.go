package network

import (
	"net"
	"testing"
	"time"
)

type observation struct {
	net.Conn
	limit, queued, drops uint64
}

type testController struct{ limit uint64 }

func (c *testController) QueueLimit(_ uint64, oldest time.Time) uint64 {
	if oldest.IsZero() {
		panic("missing head timestamp")
	}
	return c.limit
}

func (*testController) Pace(int, <-chan struct{}) {}

func TestAdaptivePeerQueue(t *testing.T) {
	c := &core{}
	configDefaults()(&c.config)
	WithPeerSendQueueBytes(2048)(&c.config)
	ctrl := &testController{limit: 4096}
	WithBulkController(ctrl)(&c.config)
	obs := &observation{}
	p := &peer{peers: &peers{core: c}, conn: obs}
	for i := range 3 {
		tr := allocTraffic()
		tr.payload = make([]byte, 1500)
		p._push(tr)
		if obs.queued > ctrl.limit || obs.limit != ctrl.limit || obs.drops != uint64(max(0, i-1)) {
			t.Fatalf("unexpected trim at %d: %#v", i, obs)
		}
	}
	for p.queue.drop() {
	}
}

func (o *observation) ReportPeerQueue(limit, queued, drops uint64) {
	o.limit = limit
	o.queued = queued
	o.drops += drops
}
func TestPeerSendQueueBytes(t *testing.T) {
	for _, limit := range []uint64{0, 16384} {
		c := &core{}
		configDefaults()(&c.config)
		WithPeerMaxMessageSize(131070)(&c.config)
		WithPeerSendQueueBytes(limit)(&c.config)
		obs := &observation{}
		p := &peer{peers: &peers{core: c}, conn: obs}
		want := limit
		if want == 0 {
			want = 131070
		}
		for i := range 80 {
			tr := allocTraffic()
			tr.payload = make([]byte, 1500)
			tr.payload[0] = byte(i)
			p._push(tr)
			if obs.queued > want || obs.queued != p.queue.size || obs.limit != want {
				t.Fatalf("limit %d queue %d", obs.limit, obs.queued)
			}
		}
		if (limit > 0) != (obs.drops > 0) || c.config.peerMaxMessageSize != 131070 {
			t.Fatal("wrong bound or message size")
		}
		var received uint64
		for {
			info, ok := p.queue.pop()
			if !ok {
				break
			}
			tr := info.packet.(*traffic)
			if int(tr.payload[0]) != int(obs.drops+received) {
				t.Fatal("unexpected retained packet order")
			}
			freeTraffic(tr)
			received++
		}
		if obs.drops+received != 80 {
			t.Fatal("missing packet")
		}
	}
}
