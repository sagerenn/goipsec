// Package encoding provides binary encoding utilities for IKE/ESP packets.
package encoding

import (
	"encoding/binary"
	"io"
)

// Reader provides big-endian binary reading utilities.
type Reader struct {
	data []byte
	pos  int
}

// NewReader creates a new Reader from a byte slice.
func NewReader(data []byte) *Reader {
	return &Reader{data: data, pos: 0}
}

// Remaining returns the number of unread bytes.
func (r *Reader) Remaining() int {
	return len(r.data) - r.pos
}

// Bytes returns the remaining unread bytes without advancing position.
func (r *Reader) Bytes() []byte {
	return r.data[r.pos:]
}

// Skip advances the position by n bytes.
func (r *Reader) Skip(n int) error {
	if r.pos+n > len(r.data) {
		return io.ErrUnexpectedEOF
	}
	r.pos += n
	return nil
}

// ReadByte reads a single byte.
func (r *Reader) ReadByte() (byte, error) {
	if r.pos >= len(r.data) {
		return 0, io.ErrUnexpectedEOF
	}
	b := r.data[r.pos]
	r.pos++
	return b, nil
}

// ReadUint8 reads an 8-bit unsigned integer.
func (r *Reader) ReadUint8() (uint8, error) {
	return r.ReadByte()
}

// ReadUint16 reads a 16-bit unsigned integer in big-endian order.
func (r *Reader) ReadUint16() (uint16, error) {
	if r.pos+2 > len(r.data) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint16(r.data[r.pos:])
	r.pos += 2
	return v, nil
}

// ReadUint32 reads a 32-bit unsigned integer in big-endian order.
func (r *Reader) ReadUint32() (uint32, error) {
	if r.pos+4 > len(r.data) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint32(r.data[r.pos:])
	r.pos += 4
	return v, nil
}

// ReadUint64 reads a 64-bit unsigned integer in big-endian order.
func (r *Reader) ReadUint64() (uint64, error) {
	if r.pos+8 > len(r.data) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint64(r.data[r.pos:])
	r.pos += 8
	return v, nil
}

// ReadBytes reads n bytes and returns a copy.
func (r *Reader) ReadBytes(n int) ([]byte, error) {
	if r.pos+n > len(r.data) {
		return nil, io.ErrUnexpectedEOF
	}
	b := make([]byte, n)
	copy(b, r.data[r.pos:r.pos+n])
	r.pos += n
	return b, nil
}

// ReadBytesRef reads n bytes and returns a reference (no copy).
func (r *Reader) ReadBytesRef(n int) ([]byte, error) {
	if r.pos+n > len(r.data) {
		return nil, io.ErrUnexpectedEOF
	}
	b := r.data[r.pos : r.pos+n]
	r.pos += n
	return b, nil
}

// ReadSPI reads an 8-byte SPI (Security Parameters Index).
func (r *Reader) ReadSPI() ([8]byte, error) {
	var spi [8]byte
	if r.pos+8 > len(r.data) {
		return spi, io.ErrUnexpectedEOF
	}
	copy(spi[:], r.data[r.pos:r.pos+8])
	r.pos += 8
	return spi, nil
}

// ReadSPI4 reads a 4-byte SPI (for ESP).
func (r *Reader) ReadSPI4() ([4]byte, error) {
	var spi [4]byte
	if r.pos+4 > len(r.data) {
		return spi, io.ErrUnexpectedEOF
	}
	copy(spi[:], r.data[r.pos:r.pos+4])
	r.pos += 4
	return spi, nil
}

// Writer provides big-endian binary writing utilities.
type Writer struct {
	buf []byte
}

// NewWriter creates a new Writer with the given initial capacity.
func NewWriter(capacity int) *Writer {
	return &Writer{buf: make([]byte, 0, capacity)}
}

// NewWriterFromSlice creates a Writer wrapping an existing slice.
func NewWriterFromSlice(buf []byte) *Writer {
	return &Writer{buf: buf}
}

// Len returns the current length of the written data.
func (w *Writer) Len() int {
	return len(w.buf)
}

// Bytes returns the written data.
func (w *Writer) Bytes() []byte {
	return w.buf
}

// Reset clears the writer buffer.
func (w *Writer) Reset() {
	w.buf = w.buf[:0]
}

// WriteByte writes a single byte (implements io.ByteWriter).
func (w *Writer) WriteByte(b byte) error {
	w.buf = append(w.buf, b)
	return nil
}

// WriteUint8 writes an 8-bit unsigned integer.
func (w *Writer) WriteUint8(v uint8) {
	w.buf = append(w.buf, v)
}

// WriteUint16 writes a 16-bit unsigned integer in big-endian order.
func (w *Writer) WriteUint16(v uint16) {
	w.buf = binary.BigEndian.AppendUint16(w.buf, v)
}

// WriteUint32 writes a 32-bit unsigned integer in big-endian order.
func (w *Writer) WriteUint32(v uint32) {
	w.buf = binary.BigEndian.AppendUint32(w.buf, v)
}

// WriteUint64 writes a 64-bit unsigned integer in big-endian order.
func (w *Writer) WriteUint64(v uint64) {
	w.buf = binary.BigEndian.AppendUint64(w.buf, v)
}

// WriteBytes writes a byte slice.
func (w *Writer) WriteBytes(b []byte) {
	w.buf = append(w.buf, b...)
}

// WriteSPI writes an 8-byte SPI.
func (w *Writer) WriteSPI(spi [8]byte) {
	w.buf = append(w.buf, spi[:]...)
}

// WriteSPI4 writes a 4-byte SPI.
func (w *Writer) WriteSPI4(spi [4]byte) {
	w.buf = append(w.buf, spi[:]...)
}

// WriteZeros writes n zero bytes.
func (w *Writer) WriteZeros(n int) {
	for i := 0; i < n; i++ {
		w.buf = append(w.buf, 0)
	}
}

// WriteAt writes data at a specific offset (for backpatching).
func (w *Writer) WriteAt(offset int, data []byte) {
	copy(w.buf[offset:], data)
}

// WriteUint16At writes a uint16 at a specific offset.
func (w *Writer) WriteUint16At(offset int, v uint16) {
	binary.BigEndian.PutUint16(w.buf[offset:], v)
}

// WriteUint32At writes a uint32 at a specific offset.
func (w *Writer) WriteUint32At(offset int, v uint32) {
	binary.BigEndian.PutUint32(w.buf[offset:], v)
}

// PutUint16 writes a uint16 to a byte slice at the given offset.
func PutUint16(b []byte, offset int, v uint16) {
	binary.BigEndian.PutUint16(b[offset:], v)
}

// PutUint32 writes a uint32 to a byte slice at the given offset.
func PutUint32(b []byte, offset int, v uint32) {
	binary.BigEndian.PutUint32(b[offset:], v)
}

// PutUint64 writes a uint64 to a byte slice at the given offset.
func PutUint64(b []byte, offset int, v uint64) {
	binary.BigEndian.PutUint64(b[offset:], v)
}

// GetUint16 reads a uint16 from a byte slice at the given offset.
func GetUint16(b []byte, offset int) uint16 {
	return binary.BigEndian.Uint16(b[offset:])
}

// GetUint32 reads a uint32 from a byte slice at the given offset.
func GetUint32(b []byte, offset int) uint32 {
	return binary.BigEndian.Uint32(b[offset:])
}

// GetUint64 reads a uint64 from a byte slice at the given offset.
func GetUint64(b []byte, offset int) uint64 {
	return binary.BigEndian.Uint64(b[offset:])
}
