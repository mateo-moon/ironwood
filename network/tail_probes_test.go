package network

import (
	"bufio"
	"bytes"
	"testing"
	"testing/synctest"
	"time"
)

type probeRecorder struct {
	allow  int
	checks []time.Time
	frames [][]byte
}

func (*probeRecorder) RecoveryEnabled() bool { return true }
func (c *probeRecorder) RecoveryProbe(first bool) bool {
	if first != (len(c.checks) == 0) {
		panic("incorrect probe sequence")
	}
	c.checks = append(c.checks, time.Now())
	return len(c.checks) <= c.allow
}
func (c *probeRecorder) Write(b []byte) (int, error) {
	c.frames = append(c.frames, bytes.Clone(b))
	return len(b), nil
}

func newProbeWriter(allow int) (*peerWriter, *probeRecorder) {
	c := &probeRecorder{allow: allow}
	p := &peer{done: make(chan struct{})}
	w := &p.writer
	w.peer, w.wbuf, w.probes = p, bufio.NewWriter(c), &tailProbes{conn: c}
	return w, c
}

func (w *peerWriter) simulateFlush(kind wirePacketType) {
	w.Act(nil, func() {
		w.probes.writing(kind)
		w.wbuf.Write([]byte{1, byte(kind)})
		w._flush()
	})
	synctest.Wait()
}

func TestRecoveryProbeLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newProbeWriter(10)
		start := time.Now()
		w.simulateFlush(wireTraffic)
		time.Sleep(time.Second)
		synctest.Wait()
		if len(c.checks) != 3 || len(c.frames) != 4 || w.probes.pending || w.seq != 0 || w.peer.ready {
			t.Fatal("wrong probe count or writer pop")
		}
		for i, at := range c.checks {
			if at.Sub(start) != probeAfter+time.Duration(i)*probeGap || !bytes.Equal(c.frames[i+1], []byte{1, byte(wireKeepAlive)}) {
				t.Fatalf("probe %d at %v, frames %x", i, at.Sub(start), c.frames)
			}
		}
	})
}

func TestRecoveryProbeCancellation(t *testing.T) {
	for _, mode := range []string{"ack", "close", "control", "traffic"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				allow := 1
				if mode == "ack" {
					allow = 0
				}
				w, c := newProbeWriter(allow)
				w.simulateFlush(wireTraffic)
				time.Sleep(probeAfter / 2)
				last := time.Now()
				wantFrames, wantChecks := 1, 0
				switch mode {
				case "ack":
					wantChecks = 1
				case "close":
					close(w.peer.done)
				case "control":
					w.simulateFlush(wireKeepAlive)
					wantFrames++
				case "traffic":
					w.simulateFlush(wireTraffic)
					wantFrames, wantChecks = 3, 2
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if len(c.frames) != wantFrames || len(c.checks) != wantChecks || w.probes.pending {
					t.Fatalf("frames %x checks %v", c.frames, c.checks)
				}
				if mode == "traffic" && c.checks[0].Sub(last) != probeAfter {
					t.Fatal("old burst still armed")
				}
			})
		})
	}
}
