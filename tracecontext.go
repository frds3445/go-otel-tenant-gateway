package gateway

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
)

// W3C Trace Context version "00" enforces fixed-width lowercase hex identifiers
// and rejects reserved version "ff" or all-zero trace/parent IDs per specification.
const (
	traceparentLength     = 55
	traceVersionSupported = "00"
	defaultRingCapacity   = 128
)

var (
	// ErrInvalidTraceparent indicates a malformed or disallowed W3C traceparent header.
	ErrInvalidTraceparent = errors.New("gateway: invalid w3c traceparent header")
	// ErrMissingParentContext indicates a child span cannot derive from an empty context.
	ErrMissingParentContext = errors.New("gateway: parent span context is required")
	traceDashPositions      = [3]int{2, 35, 52}
)

// SpanContext holds validated W3C Trace Context identifiers across process boundaries.
type SpanContext struct {
	Version      string
	TraceID      string
	ParentSpanID string
	TraceFlags   string
	Sampled      bool
}

// SpanRecord captures one bounded HTTP gateway invocation for in-memory telemetry export.
type SpanRecord struct {
	TraceID      string
	SpanID       string
	ParentSpanID string
	Operation    string
	TenantUUID   string
	StatusCode   int
	DurationNano int64
}

// ChildSpanRequest specifies parent context and operation name without wide string args.
type ChildSpanRequest struct {
	Parent    SpanContext
	Operation string
}

type hexSegmentSpec struct {
	raw     []byte
	wantLen int
}

// RingSpanExporter stores the latest spans inside a mutex-guarded fixed-capacity ring buffer
// so telemetry emission stays non-blocking without unbounded heap growth.
type RingSpanExporter struct {
	mu       sync.Mutex
	capacity int
	spans    []SpanRecord
}

func isLowerHexByte(c byte) bool {
	if c >= '0' && c <= '9' {
		return true
	}
	return c >= 'a' && c <= 'f'
}

func isLowerHexBytes(raw []byte) bool {
	for _, b := range raw {
		if !isLowerHexByte(b) {
			return false
		}
	}
	return true
}

func isAllZeroBytes(raw []byte) bool {
	for _, b := range raw {
		if b != '0' {
			return false
		}
	}
	return true
}

func isValidHexSegment(spec hexSegmentSpec) bool {
	if len(spec.raw) != spec.wantLen {
		return false
	}
	if !isLowerHexBytes(spec.raw) {
		return false
	}
	return !isAllZeroBytes(spec.raw)
}

func hasTraceparentDashes(raw []byte) bool {
	if len(raw) != traceparentLength {
		return false
	}
	for _, pos := range traceDashPositions {
		if raw[pos] != '-' {
			return false
		}
	}
	return true
}

func parseTraceFlagsBytes(flags []byte) (bool, error) {
	if len(flags) != 2 || !isLowerHexBytes(flags) {
		return false, ErrInvalidTraceparent
	}
	val, err := strconv.ParseUint(string(flags), 16, 8)
	if err != nil {
		return false, ErrInvalidTraceparent
	}
	return (val & 1) == 1, nil
}

// ParseTraceparent validates and decodes a W3C traceparent HTTP header value.
func ParseTraceparent(header string) (SpanContext, error) {
	raw := []byte(header)
	if !hasTraceparentDashes(raw) {
		return SpanContext{}, ErrInvalidTraceparent
	}
	version := string(raw[0:2])
	if version != traceVersionSupported {
		return SpanContext{}, ErrInvalidTraceparent
	}
	traceBytes := raw[3:35]
	parentBytes := raw[36:52]
	if !isValidHexSegment(hexSegmentSpec{raw: traceBytes, wantLen: 32}) {
		return SpanContext{}, ErrInvalidTraceparent
	}
	if !isValidHexSegment(hexSegmentSpec{raw: parentBytes, wantLen: 16}) {
		return SpanContext{}, ErrInvalidTraceparent
	}
	flagsBytes := raw[53:55]
	sampled, err := parseTraceFlagsBytes(flagsBytes)
	if err != nil {
		return SpanContext{}, err
	}
	return SpanContext{
		Version:      version,
		TraceID:      string(traceBytes),
		ParentSpanID: string(parentBytes),
		TraceFlags:   string(flagsBytes),
		Sampled:      sampled,
	}, nil
}

func randomNonZeroHex(byteLen int) (string, error) {
	buf := make([]byte, byteLen)
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("gateway: entropy read failed: %w", err)
		}
		encoded := hex.EncodeToString(buf)
		if !isAllZeroBytes([]byte(encoded)) {
			return encoded, nil
		}
	}
	return "", errors.New("gateway: entropy generator produced all-zero trace identifier")
}

// NewRootSpanContext creates a fresh sampled W3C SpanContext when an inbound request has none.
func NewRootSpanContext() (SpanContext, error) {
	traceID, err := randomNonZeroHex(16)
	if err != nil {
		return SpanContext{}, err
	}
	parentID, err := randomNonZeroHex(8)
	if err != nil {
		return SpanContext{}, err
	}
	return SpanContext{
		Version:      traceVersionSupported,
		TraceID:      traceID,
		ParentSpanID: parentID,
		TraceFlags:   "01",
		Sampled:      true,
	}, nil
}

// NewChildSpan derives a uniquely identified child span beneath an active parent context.
func NewChildSpan(req ChildSpanRequest) (SpanRecord, error) {
	if req.Parent.TraceID == "" || req.Parent.ParentSpanID == "" {
		return SpanRecord{}, ErrMissingParentContext
	}
	childID, err := randomNonZeroHex(8)
	if err != nil {
		return SpanRecord{}, err
	}
	return SpanRecord{
		TraceID:      req.Parent.TraceID,
		SpanID:       childID,
		ParentSpanID: req.Parent.ParentSpanID,
		Operation:    req.Operation,
	}, nil
}

// FormatTraceparent formats a validated SpanContext into the canonical 55-byte header.
func FormatTraceparent(ctx SpanContext) string {
	ver := ctx.Version
	if ver == "" {
		ver = traceVersionSupported
	}
	flags := ctx.TraceFlags
	if flags == "" {
		flags = "01"
	}
	return fmt.Sprintf("%s-%s-%s-%s", ver, ctx.TraceID, ctx.ParentSpanID, flags)
}

// NewRingSpanExporter initializes a bounded thread-safe telemetry ring buffer.
func NewRingSpanExporter(capacity int) *RingSpanExporter {
	if capacity <= 0 {
		capacity = defaultRingCapacity
	}
	return &RingSpanExporter{
		capacity: capacity,
		spans:    make([]SpanRecord, 0, capacity),
	}
}

// Record appends a completed span while evicting the oldest entry at capacity.
func (e *RingSpanExporter) Record(span SpanRecord) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.spans) >= e.capacity {
		copy(e.spans, e.spans[1:])
		e.spans[len(e.spans)-1] = span
		return
	}
	e.spans = append(e.spans, span)
}

// Snapshot returns a point-in-time copy of buffered spans safe for concurrent inspection.
func (e *RingSpanExporter) Snapshot() []SpanRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]SpanRecord, len(e.spans))
	copy(out, e.spans)
	return out
}
