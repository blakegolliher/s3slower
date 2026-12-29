package ebpf

import (
	"encoding/binary"
	"fmt"
	"unsafe"
)

// rawEventWireSize is the number of meaningful bytes in a perf sample:
// struct event_t up to the end of data (the C struct's tail padding is not
// needed).
var rawEventWireSize = int(unsafe.Offsetof(RawEvent{}.Data)) + len(RawEvent{}.Data)

// parseRawEvent decodes a perf sample into a RawEvent, whose fields are at the
// offsets the C struct has them at (TestRawEventMatchesBPFLayout). It copies
// them one by one. binary.Read looks at every element of the arrays by
// reflection; on the goroutine that empties the ring that was too slow, and
// from about 13,000 requests a second on it overflowed.
func parseRawEvent(data []byte) (*RawEvent, error) {
	if len(data) < rawEventWireSize {
		return nil, fmt.Errorf("a sample of %d bytes, not %d", len(data), rawEventWireSize)
	}

	var e RawEvent
	le := binary.LittleEndian
	e.TimestampUs = le.Uint64(data[unsafe.Offsetof(e.TimestampUs):])
	e.LatencyUs = le.Uint64(data[unsafe.Offsetof(e.LatencyUs):])
	e.ReqLength = le.Uint64(data[unsafe.Offsetof(e.ReqLength):])
	e.RespLength = le.Uint64(data[unsafe.Offsetof(e.RespLength):])
	e.PID = le.Uint32(data[unsafe.Offsetof(e.PID):])
	e.TID = le.Uint32(data[unsafe.Offsetof(e.TID):])
	e.FD = le.Uint32(data[unsafe.Offsetof(e.FD):])
	copy(e.Comm[:], data[unsafe.Offsetof(e.Comm):])
	e.ReqSize = le.Uint32(data[unsafe.Offsetof(e.ReqSize):])
	e.RespSize = le.Uint32(data[unsafe.Offsetof(e.RespSize):])
	e.ActualRespBytes = le.Uint32(data[unsafe.Offsetof(e.ActualRespBytes):])
	e.RespHeadSize = le.Uint32(data[unsafe.Offsetof(e.RespHeadSize):])
	e.IsPartial = data[unsafe.Offsetof(e.IsPartial)]
	e.ClientType = data[unsafe.Offsetof(e.ClientType)]
	e.HasReqLength = data[unsafe.Offsetof(e.HasReqLength)]
	e.HasRespLength = data[unsafe.Offsetof(e.HasRespLength)]
	e.AfterUnanswered = data[unsafe.Offsetof(e.AfterUnanswered)]
	copy(e.RespData[:], data[unsafe.Offsetof(e.RespData):])
	copy(e.Data[:], data[unsafe.Offsetof(e.Data):])
	return &e, nil
}

// commToString converts a null-terminated comm buffer to a string.
func commToString(comm []byte) string {
	for i, b := range comm {
		if b == 0 {
			return string(comm[:i])
		}
	}
	return string(comm)
}
