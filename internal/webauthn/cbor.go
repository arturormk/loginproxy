package webauthn

import (
	"encoding/binary"
	"errors"
	"math"
	"unicode/utf8"
)

// A strict decoder for the subset of CBOR (RFC 8949) that WebAuthn uses:
// unsigned and negative integers, byte and text strings, arrays, maps,
// false, true and null. Definite lengths only; no tags, no floats, no
// duplicate map keys. Every input it accepts decodes to one value.

// cborMap is a decoded map, in encoding order. Keys are int64 or string.
type cborMap []cborPair

type cborPair struct {
	key   any
	value any
}

// get returns the value for a key (an int64 or a string).
func (m cborMap) get(key any) (any, bool) {
	for _, p := range m {
		if p.key == key {
			return p.value, true
		}
	}
	return nil, false
}

const (
	cborMaxDepth = 8
	// cborMaxItems bounds the items of one array or map: WebAuthn's
	// structures have a handful, and the bound keeps a length field from
	// driving allocation.
	cborMaxItems = 64
)

var errCBOR = errors.New("malformed CBOR")

type cborDecoder struct {
	b []byte
}

// decodeCBOR decodes one item at the start of data and returns it with the
// bytes that follow it.
func decodeCBOR(data []byte) (any, []byte, error) {
	d := &cborDecoder{b: data}
	v, err := d.item(0)
	if err != nil {
		return nil, nil, err
	}
	return v, d.b, nil
}

// decodeCBORAll decodes data that must hold exactly one item.
func decodeCBORAll(data []byte) (any, error) {
	v, rest, err := decodeCBOR(data)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errCBOR
	}
	return v, nil
}

func (d *cborDecoder) take(n uint64) ([]byte, error) {
	if n > uint64(len(d.b)) {
		return nil, errCBOR
	}
	v := d.b[:n]
	d.b = d.b[n:]
	return v, nil
}

// head reads an item's major type and argument. Longer-than-needed
// encodings are accepted: nothing decoded here is re-encoded and compared,
// and not every authenticator is canonical.
func (d *cborDecoder) head() (major byte, arg uint64, err error) {
	h, err := d.take(1)
	if err != nil {
		return 0, 0, err
	}
	major, info := h[0]>>5, h[0]&0x1f
	if info < 24 {
		return major, uint64(info), nil
	}
	if info > 27 {
		// 28-30 are reserved, 31 is indefinite length.
		return 0, 0, errCBOR
	}
	b, err := d.take(1 << (info - 24))
	if err != nil {
		return 0, 0, err
	}
	for _, c := range b {
		arg = arg<<8 | uint64(c)
	}
	return major, arg, nil
}

func (d *cborDecoder) item(depth int) (any, error) {
	if depth > cborMaxDepth {
		return nil, errCBOR
	}
	major, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		if arg > math.MaxInt64 {
			return nil, errCBOR
		}
		return int64(arg), nil
	case 1:
		if arg > math.MaxInt64 {
			return nil, errCBOR
		}
		return -1 - int64(arg), nil
	case 2:
		b, err := d.take(arg)
		if err != nil {
			return nil, err
		}
		return append([]byte(nil), b...), nil
	case 3:
		b, err := d.take(arg)
		if err != nil || !utf8.Valid(b) {
			return nil, errCBOR
		}
		return string(b), nil
	case 4:
		if arg > cborMaxItems {
			return nil, errCBOR
		}
		out := make([]any, 0, arg)
		for range arg {
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		if arg > cborMaxItems {
			return nil, errCBOR
		}
		out := make(cborMap, 0, arg)
		for range arg {
			k, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, errCBOR
			}
			if _, dup := out.get(k); dup {
				return nil, errCBOR
			}
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, cborPair{k, v})
		}
		return out, nil
	case 7:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
	}
	// Tags (6), floats and other simple values are not used by WebAuthn.
	return nil, errCBOR
}

// cborEncoder writes the same subset, for tests and for storing COSE keys
// canonically.
type cborEncoder struct{ b []byte }

func (e *cborEncoder) head(major byte, arg uint64) {
	switch {
	case arg < 24:
		e.b = append(e.b, major<<5|byte(arg))
	case arg <= math.MaxUint8:
		e.b = append(e.b, major<<5|24, byte(arg))
	case arg <= math.MaxUint16:
		e.b = append(e.b, major<<5|25)
		e.b = binary.BigEndian.AppendUint16(e.b, uint16(arg))
	case arg <= math.MaxUint32:
		e.b = append(e.b, major<<5|26)
		e.b = binary.BigEndian.AppendUint32(e.b, uint32(arg))
	default:
		e.b = append(e.b, major<<5|27)
		e.b = binary.BigEndian.AppendUint64(e.b, arg)
	}
}

func (e *cborEncoder) value(v any) {
	switch v := v.(type) {
	case int64:
		if v >= 0 {
			e.head(0, uint64(v))
		} else {
			e.head(1, uint64(-1-v))
		}
	case int:
		e.value(int64(v))
	case []byte:
		e.head(2, uint64(len(v)))
		e.b = append(e.b, v...)
	case string:
		e.head(3, uint64(len(v)))
		e.b = append(e.b, v...)
	case []any:
		e.head(4, uint64(len(v)))
		for _, x := range v {
			e.value(x)
		}
	case cborMap:
		e.head(5, uint64(len(v)))
		for _, p := range v {
			e.value(p.key)
			e.value(p.value)
		}
	case bool:
		if v {
			e.b = append(e.b, 0xf5)
		} else {
			e.b = append(e.b, 0xf4)
		}
	case nil:
		e.b = append(e.b, 0xf6)
	default:
		panic("cbor: unsupported type")
	}
}

func encodeCBOR(v any) []byte {
	var e cborEncoder
	e.value(v)
	return e.b
}
