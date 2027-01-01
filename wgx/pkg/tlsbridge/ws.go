package tlsbridge

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	wsGUID            = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxFramePayload = 65536

	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

// ComputeAcceptKey computes the RFC 6455 Sec-WebSocket-Accept header value.
func ComputeAcceptKey(secKey string) string {
	h := sha1.New()
	_, _ = h.Write([]byte(secKey + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// GenerateWebSocketKey generates a random 16-byte base64 Sec-WebSocket-Key.
func GenerateWebSocketKey() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw[:]), nil
}

// WSConn implements a lightweight, RFC 6455 compliant binary WebSocket connection over net.Conn.
type WSConn struct {
	raw      net.Conn
	br       *bufio.Reader
	isClient bool
	writeMu  sync.Mutex
}

// NewWSConn wraps an already-upgraded net.Conn and optional buffered reader.
func NewWSConn(raw net.Conn, br *bufio.Reader, isClient bool) *WSConn {
	if br == nil {
		br = bufio.NewReaderSize(raw, 32*1024)
	}
	return &WSConn{
		raw:      raw,
		br:       br,
		isClient: isClient,
	}
}

// SetReadDeadline sets the read deadline on the underlying connection.
func (c *WSConn) SetReadDeadline(t time.Time) error {
	return c.raw.SetReadDeadline(t)
}

// WriteBinary writes payload as a single RFC 6455 binary frame.
func (c *WSConn) WriteBinary(payload []byte) error {
	return c.writeFrame(opBinary, payload)
}

// WritePing writes an RFC 6455 Ping control frame.
func (c *WSConn) WritePing(payload []byte) error {
	if len(payload) > 125 {
		payload = payload[:125]
	}
	return c.writeFrame(opPing, payload)
}

// WritePong writes an RFC 6455 Pong control frame.
func (c *WSConn) WritePong(payload []byte) error {
	if len(payload) > 125 {
		payload = payload[:125]
	}
	return c.writeFrame(opPong, payload)
}

// WriteClose sends an RFC 6455 Close control frame.
func (c *WSConn) WriteClose() error {
	return c.writeFrame(opClose, nil)
}

// Close closes the underlying network connection.
func (c *WSConn) Close() error {
	return c.raw.Close()
}

func (c *WSConn) writeFrame(opcode byte, payload []byte) error {
	if len(payload) > wsMaxFramePayload {
		return fmt.Errorf("websocket frame too large (%d > %d)", len(payload), wsMaxFramePayload)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	header := make([]byte, 0, 14)
	header = append(header, 0x80|opcode)

	maskBit := byte(0)
	if c.isClient {
		maskBit = 0x80
	}

	n := len(payload)
	switch {
	case n <= 125:
		header = append(header, maskBit|byte(n))
	case n <= 65535:
		header = append(header, maskBit|126, byte(n>>8), byte(n))
	default:
		header = append(header, maskBit|127)
		var b8 [8]byte
		binary.BigEndian.PutUint64(b8[:], uint64(n))
		header = append(header, b8[:]...)
	}

	var frame []byte
	if c.isClient {
		var maskKey [4]byte
		if _, err := rand.Read(maskKey[:]); err != nil {
			return err
		}
		header = append(header, maskKey[:]...)
		frame = make([]byte, len(header)+n)
		copy(frame, header)
		dst := frame[len(header):]
		for i := 0; i < n; i++ {
			dst[i] = payload[i] ^ maskKey[i&3]
		}
	} else {
		frame = make([]byte, len(header)+n)
		copy(frame, header)
		copy(frame[len(header):], payload)
	}

	_ = c.raw.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_, err := c.raw.Write(frame)
	return err
}

// ReadBinary reads the next binary WebSocket message, transparently handling Ping/Pong/Close
// control frames and RFC 6455 message fragmentation. If readTimeout > 0, the underlying read
// deadline is refreshed before every frame (including Ping/Pong) so idle keepalives never expire.
func (c *WSConn) ReadBinaryWithTimeout(readTimeout time.Duration) ([]byte, error) {
	var assembled []byte
	inFrag := false

	for {
		if readTimeout > 0 {
			_ = c.raw.SetReadDeadline(time.Now().Add(readTimeout))
		}
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		length := uint64(hdr[1] & 0x7F)

		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}

		if length > wsMaxFramePayload {
			return nil, fmt.Errorf("websocket frame length %d exceeds limit %d", length, wsMaxFramePayload)
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return nil, err
			}
		}

		payload := make([]byte, int(length))
		if length > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return nil, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= maskKey[i&3]
				}
			}
		}

		switch opcode {
		case opPing:
			_ = c.WritePong(payload)
			continue
		case opPong:
			continue
		case opClose:
			_ = c.WriteClose()
			return nil, io.EOF
		case opBinary:
			if inFrag {
				return nil, errors.New("unexpected binary frame during fragmented message")
			}
			if fin {
				return payload, nil
			}
			inFrag = true
			assembled = append(assembled[:0], payload...)
		case opContinuation:
			if !inFrag {
				return nil, errors.New("unexpected continuation frame")
			}
			if len(assembled)+len(payload) > wsMaxFramePayload {
				return nil, errors.New("fragmented websocket message exceeds limit")
			}
			assembled = append(assembled, payload...)
			if fin {
				return assembled, nil
			}
		case opText:
			// Ignore text frames on binary tunnel channel.
			continue
		default:
			return nil, fmt.Errorf("unsupported websocket opcode 0x%x", opcode)
		}
	}
}

// ReadBinary reads the next binary WebSocket message without modifying the connection deadline.
func (c *WSConn) ReadBinary() ([]byte, error) {
	return c.ReadBinaryWithTimeout(0)
}
