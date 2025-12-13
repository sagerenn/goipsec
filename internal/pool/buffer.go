// Package pool provides buffer pooling for efficient memory reuse.
package pool

import (
	"sync"
)

// BufferPool manages a pool of byte buffers for reuse.
type BufferPool struct {
	pool sync.Pool
	size int
}

// NewBufferPool creates a new buffer pool with buffers of the given size.
func NewBufferPool(size int) *BufferPool {
	return &BufferPool{
		size: size,
		pool: sync.Pool{
			New: func() interface{} {
				b := make([]byte, size)
				return &b
			},
		},
	}
}

// Get retrieves a buffer from the pool.
func (p *BufferPool) Get() *[]byte {
	return p.pool.Get().(*[]byte)
}

// Put returns a buffer to the pool.
func (p *BufferPool) Put(b *[]byte) {
	if b == nil {
		return
	}
	// Reset length but keep capacity
	*b = (*b)[:p.size]
	p.pool.Put(b)
}

// Size returns the buffer size.
func (p *BufferPool) Size() int {
	return p.size
}

// Global buffer pools for common sizes
var (
	// SmallBufferPool for small packets (up to 512 bytes)
	SmallBufferPool = NewBufferPool(512)

	// MediumBufferPool for medium packets (up to 2048 bytes)
	MediumBufferPool = NewBufferPool(2048)

	// LargeBufferPool for large packets (up to 65536 bytes - max IP packet)
	LargeBufferPool = NewBufferPool(65536)

	// IKEBufferPool for IKE messages (typically up to 3000 bytes)
	IKEBufferPool = NewBufferPool(4096)

	// ESPBufferPool for ESP packets (up to MTU + overhead)
	ESPBufferPool = NewBufferPool(1600)
)

// Packet represents a pooled packet buffer with tracking.
type Packet struct {
	Data   []byte
	pool   *BufferPool
	offset int // Start offset within Data
	length int // Actual data length
}

// PacketPool manages packet buffers.
type PacketPool struct {
	bufPool *BufferPool
	pktPool sync.Pool
}

// NewPacketPool creates a new packet pool.
func NewPacketPool(bufSize int) *PacketPool {
	pp := &PacketPool{
		bufPool: NewBufferPool(bufSize),
	}
	pp.pktPool = sync.Pool{
		New: func() interface{} {
			return &Packet{}
		},
	}
	return pp
}

// Get retrieves a packet from the pool.
func (pp *PacketPool) Get() *Packet {
	pkt := pp.pktPool.Get().(*Packet)
	buf := pp.bufPool.Get()
	pkt.Data = *buf
	pkt.pool = pp.bufPool
	pkt.offset = 0
	pkt.length = 0
	return pkt
}

// Put returns a packet to the pool.
func (pp *PacketPool) Put(pkt *Packet) {
	if pkt == nil {
		return
	}
	if pkt.pool != nil {
		pkt.pool.Put(&pkt.Data)
	}
	pkt.Data = nil
	pkt.pool = nil
	pp.pktPool.Put(pkt)
}

// SetData sets the packet data range.
func (p *Packet) SetData(offset, length int) {
	p.offset = offset
	p.length = length
}

// Payload returns the actual packet payload.
func (p *Packet) Payload() []byte {
	return p.Data[p.offset : p.offset+p.length]
}

// Len returns the payload length.
func (p *Packet) Len() int {
	return p.length
}

// Cap returns the buffer capacity.
func (p *Packet) Cap() int {
	return len(p.Data)
}

// Reset resets the packet for reuse.
func (p *Packet) Reset() {
	p.offset = 0
	p.length = 0
}

// Global packet pools
var (
	// IPPacketPool for IP packets
	IPPacketPool = NewPacketPool(65536)

	// ESPPacketPool for ESP packets
	ESPPacketPool = NewPacketPool(1600)
)

// ByteSlicePool is a simple pool for byte slices of variable size.
type ByteSlicePool struct {
	pools []*BufferPool
	sizes []int
}

// NewByteSlicePool creates a pool with multiple size classes.
func NewByteSlicePool(sizes []int) *ByteSlicePool {
	pools := make([]*BufferPool, len(sizes))
	for i, size := range sizes {
		pools[i] = NewBufferPool(size)
	}
	return &ByteSlicePool{
		pools: pools,
		sizes: sizes,
	}
}

// Get returns a buffer of at least the requested size.
func (p *ByteSlicePool) Get(size int) []byte {
	for i, s := range p.sizes {
		if size <= s {
			buf := p.pools[i].Get()
			return (*buf)[:size]
		}
	}
	// Size exceeds all pools, allocate directly
	return make([]byte, size)
}

// Put returns a buffer to the appropriate pool.
func (p *ByteSlicePool) Put(b []byte) {
	cap := cap(b)
	for i, s := range p.sizes {
		if cap == s {
			buf := b[:s]
			p.pools[i].Put(&buf)
			return
		}
	}
	// Buffer doesn't match any pool size, let GC handle it
}

// DefaultByteSlicePool with common sizes
var DefaultByteSlicePool = NewByteSlicePool([]int{64, 256, 1024, 4096, 16384, 65536})
