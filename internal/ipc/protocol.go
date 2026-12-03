package ipc

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// Request is a JSON-RPC request.
type Request struct {
	ID     uint64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Response is a JSON-RPC response.
type Response struct {
	ID     uint64      `json:"id"`
	Result interface{} `json:"result,omitempty"`
	Error  string      `json:"error,omitempty"`
}

// Event is an asynchronous server push event.
type Event struct {
	Type string      `json:"type"`
	Data interface{} `json:"data"`
}

const maxMessageSize = 16 * 1024 * 1024 // 16 MB max payload

// WriteMsg writes a length-prefixed JSON message.
func WriteMsg(w io.Writer, v interface{}) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal message: %w", err)
	}
	if len(data) > maxMessageSize {
		return fmt.Errorf("message too large: %d > %d", len(data), maxMessageSize)
	}

	// WHY one write: a named pipe is a byte stream, but sending the header
	// and body separately made the peer issue two reads and exposed partial
	// writes between them. One buffer is one WriteFile and one completion.
	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(data)))
	copy(buf[4:], data)
	n, err := w.Write(buf)
	if err == nil && n != len(buf) {
		return io.ErrShortWrite
	}
	return err
}

// ReadMsg reads a length-prefixed JSON message.
func ReadMsg(r io.Reader, v interface{}) error {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n > maxMessageSize {
		return fmt.Errorf("message too large: %d > %d", n, maxMessageSize)
	}

	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, v)
}
