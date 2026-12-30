package network

import (
	"github.com/Arceliar/phony"
	"testing"
	"time"
)

func TestReceiveBursts(t *testing.T) {
	for _, test := range []struct{ payload, count, retained int }{{32768, 32, 3}, {8192, 64, 15}, {32768, 96, 3}} {
		for _, budget := range []uint64{0, 2 << 20} {
			c := new(core)
			configDefaults()(&c.config)
			WithPeerMaxMessageSize(131070)(&c.config)
			WithPeerSendQueueBytes(2 << 20)(&c.config)
			WithReceiveQueueBytes(budget)(&c.config)
			WithReceiveQueueStats()(&c.config)
			pc := &c.pconn
			pc.init(c)
			for i := range test.count {
				p := allocTraffic()
				p.payload = make([]byte, test.payload+54)
				p.payload[0] = byte(i)
				pc.handleTraffic(nil, p)
			}
			phony.Block(&pc.actor, func() {})
			s := pc.ReceiveQueue()
			n := test.retained
			if budget != 0 {
				n = min(63*32768/test.payload, test.count)
			}
			t.Logf("packet %d burst %d limit %d retained %d dropped %d", test.payload, test.count, s.Limit, s.Enqueued-s.Drops, s.Drops)
			if int(s.Drops) != test.count-n || int(s.Enqueued) != test.count || s.Peak != s.Bytes || s.Bytes > s.Limit || s.Popped != 0 || c.config.peerMaxMessageSize != 131070 || c.config.sendQueueLimit() != 2<<20 {
				t.Fatal(s)
			}
			buf := make([]byte, 65536)
			pc.SetReadDeadline(time.Now().Add(time.Second))
			for i := range n {
				got, _, err := pc.ReadFrom(buf)
				if err != nil || got != test.payload+54 || int(buf[0]) != test.count-n+i {
					t.Fatal(got, i, buf[0], err)
				}
			}
			end := pc.ReceiveQueue()
			if end.Bytes != 0 || int(end.Popped) != n || end.MaxNS == 0 || end.WaitNS < end.MaxNS {
				t.Fatal(end)
			}
		}
	}
}
func TestReceiveQueueDefault(t *testing.T) {
	c := new(core)
	configDefaults()(&c.config)
	c.pconn.init(c)
	if c.pconn.ReceiveQueue() != nil || c.config.receiveLimit() != c.config.peerMaxMessageSize {
		t.Fatal("default changed")
	}
}
