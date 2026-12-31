package network

import (
	"crypto/ed25519"
	"time"
)

const defaultMaxMessageSize = 1048576 // 1 megabyte

type config struct {
	routerRefresh      time.Duration
	routerTimeout      time.Duration
	peerKeepAliveDelay time.Duration
	peerTimeout        time.Duration
	peerMaxMessageSize uint64
	peerSendQueueBytes uint64
	receiveBytes       uint64
	traceReceive       bool
	bulkController     BulkController
	bloomTransform     func(ed25519.PublicKey) ed25519.PublicKey
	pathNotify         func(ed25519.PublicKey)
	pathTimeout        time.Duration
	pathThrottle       time.Duration
	pendingPathKey     publicKey
	pendingPathBytes   uint64
}

type Option func(*config)

func configDefaults() Option {
	return func(c *config) {
		c.routerRefresh = 4 * time.Minute
		c.routerTimeout = 5 * time.Minute
		c.peerKeepAliveDelay = time.Second
		c.peerTimeout = 3 * time.Second
		c.peerMaxMessageSize = defaultMaxMessageSize
		c.bloomTransform = func(key ed25519.PublicKey) ed25519.PublicKey { return key }
		c.pathNotify = func(key ed25519.PublicKey) {}
		c.pathTimeout = time.Minute
		c.pathThrottle = time.Second
	}
}

func WithRouterRefresh(duration time.Duration) Option {
	return func(c *config) {
		c.routerRefresh = duration
	}
}

func WithRouterTimeout(duration time.Duration) Option {
	return func(c *config) {
		c.routerTimeout = duration
	}
}

func WithPeerKeepAliveDelay(duration time.Duration) Option {
	return func(c *config) {
		c.peerKeepAliveDelay = duration
	}
}

func WithPeerTimeout(duration time.Duration) Option {
	return func(c *config) {
		c.peerTimeout = duration
	}
}

func WithPeerMaxMessageSize(size uint64) Option {
	return func(c *config) {
		c.peerMaxMessageSize = size
	}
}

// WithPeerSendQueueBytes caps the waiting packets of each peer separately
// from its maximum message and receive sizes. Zero preserves the default.
func WithPeerSendQueueBytes(bytes uint64) Option {
	return func(c *config) { c.peerSendQueueBytes = bytes }
}

// WithReceiveQueueBytes sets the local delivery budget per PacketConn.
// Zero retains the old one-message budget. This never changes the wire MTU.
func WithReceiveQueueBytes(bytes uint64) Option {
	return func(c *config) { c.receiveBytes = bytes }
}

// WithReceiveQueueStats enables aggregate receive diagnostics.
func WithReceiveQueueStats() Option {
	return func(c *config) { c.traceReceive = true }
}

func (c *config) receiveLimit() uint64 {
	if c.receiveBytes != 0 {
		return c.receiveBytes
	}
	return c.peerMaxMessageSize
}

// BulkController manages one dedicated outbound peer. QueueLimit runs on
// the queue actor before trimming and must return promptly. Pace may wait on
// the separate writer actor and should stop waiting when done is closed.
type BulkController interface {
	QueueLimit(queued uint64, oldest time.Time) uint64
	Pace(size int, done <-chan struct{})
}

// WithBulkController enables feedback on a dedicated, single-peer PacketConn.
func WithBulkController(controller BulkController) Option {
	return func(c *config) { c.bulkController = controller }
}

func (c *config) sendQueueLimit() uint64 {
	if c.peerSendQueueBytes != 0 {
		return c.peerSendQueueBytes
	}
	return c.peerMaxMessageSize
}

func WithBloomTransform(xform func(key ed25519.PublicKey) ed25519.PublicKey) Option {
	return func(c *config) {
		c.bloomTransform = xform
	}
}

func WithPathNotify(notify func(key ed25519.PublicKey)) Option {
	return func(c *config) {
		c.pathNotify = notify
	}
}

func WithPathTimeout(duration time.Duration) Option {
	return func(c *config) {
		c.pathTimeout = duration
	}
}

func WithPathThrottle(duration time.Duration) Option {
	return func(c *config) {
		c.pathThrottle = duration
	}
}

// WithPendingPathQueue retains an ordered burst for one known direct peer
// during route discovery. The first 512 packets fitting within limit payload
// bytes are kept. A zero limit or invalid key preserves the single slot.
func WithPendingPathQueue(key ed25519.PublicKey, limit uint64) Option {
	var dest publicKey
	if len(key) == len(dest) {
		copy(dest[:], key)
	} else {
		limit = 0
	}
	return func(c *config) {
		c.pendingPathKey, c.pendingPathBytes = dest, limit
	}
}
