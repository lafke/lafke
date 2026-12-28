package advisory

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// skim reads a JSON document from a stream, keeping only what is asked for. Some of
// Red Hat's documents are hundreds of megabytes, of which a release needs a few
// kilobytes, so nothing else is held or parsed.
type skim struct{ r *bufio.Reader }

var errNotJSON = errors.New("malformed document")

const (
	maxText  = 64 << 10
	maxDepth = 128
)

// next is the first byte that is not white space, left unread.
func (s skim) next() (byte, error) {
	for {
		c, err := s.r.ReadByte()
		if err != nil {
			return 0, cut(err)
		}
		if c != ' ' && c != '\n' && c != '\t' && c != '\r' {
			return c, s.r.UnreadByte()
		}
	}
}

// A document that ends inside a value is cut off, never complete.
func cut(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (s skim) expect(want byte) error {
	c, err := s.next()
	if err != nil {
		return err
	}
	if c != want {
		return errNotJSON
	}
	_, err = s.r.ReadByte()
	return err
}

// members reads the rest of an object or array, calling each for every member.
func (s skim) members(open, close byte, each func() error) error {
	if err := s.expect(open); err != nil {
		return err
	}
	for first := true; ; first = false {
		c, err := s.next()
		if err != nil {
			return err
		}
		if c == close {
			_, err = s.r.ReadByte()
			return err
		}
		if !first {
			if err := s.expect(','); err != nil {
				return err
			}
		}
		if err := each(); err != nil {
			return err
		}
	}
}

// object calls field for every member name; field reads the value.
func (s skim) object(field func(name string) error) error {
	return s.members('{', '}', func() error {
		name, err := s.text()
		if err != nil {
			return err
		}
		if err := s.expect(':'); err != nil {
			return err
		}
		return field(name)
	})
}

func (s skim) array(element func() error) error { return s.members('[', ']', element) }

// text reads a string. One longer than any this reader needs is cut short.
func (s skim) text() (string, error) {
	if err := s.expect('"'); err != nil {
		return "", err
	}
	raw := []byte{'"'}
	escaped := false
	for {
		c, err := s.r.ReadByte()
		if err != nil {
			return "", cut(err)
		}
		if c == '"' {
			break
		}
		if c == '\\' {
			escaped = true
			d, err := s.r.ReadByte()
			if err != nil {
				return "", cut(err)
			}
			if len(raw) < maxText {
				raw = append(raw, c, d)
			}
			continue
		}
		if len(raw) < maxText {
			raw = append(raw, c)
		}
	}
	if !escaped {
		return string(raw[1:]), nil
	}
	var out string
	// A cut escape sequence only occurs in a string nothing here reads.
	if json.Unmarshal(append(raw, '"'), &out) != nil && len(raw) < maxText {
		return "", errNotJSON
	}
	return out, nil
}

// scalar reads a number, true, false or null.
func (s skim) scalar() (string, error) {
	if _, err := s.next(); err != nil {
		return "", err
	}
	var out []byte
	for {
		c, err := s.r.ReadByte()
		if errors.Is(err, io.EOF) && len(out) > 0 {
			return string(out), nil
		}
		if err != nil {
			return "", cut(err)
		}
		if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\n' || c == '\t' || c == '\r' {
			return string(out), s.r.UnreadByte()
		}
		if len(out) < 64 {
			out = append(out, c)
		}
	}
}

// buffered returns what can be read without blocking, reading more if nothing is.
func (s skim) buffered() ([]byte, error) {
	if s.r.Buffered() == 0 {
		if _, err := s.r.Peek(1); err != nil {
			return nil, cut(err)
		}
	}
	return s.r.Peek(s.r.Buffered())
}

// pass discards the rest of a string whose opening quote was read.
func (s skim) pass() error {
	for {
		data, err := s.buffered()
		if err != nil {
			return err
		}
		quote := bytes.IndexByte(data, '"')
		end := quote
		if end < 0 {
			end = len(data)
		}
		if slash := bytes.IndexByte(data[:end], '\\'); slash >= 0 {
			// The escaped byte may be in the next part of the stream.
			if _, err := s.r.Discard(slash + 1); err != nil {
				return cut(err)
			}
			if _, err := s.r.ReadByte(); err != nil {
				return cut(err)
			}
			continue
		}
		if quote >= 0 {
			_, err = s.r.Discard(quote + 1)
			return err
		}
		if _, err := s.r.Discard(len(data)); err != nil {
			return cut(err)
		}
	}
}

// skip discards one value.
func (s skim) skip() error {
	c, err := s.next()
	if err != nil {
		return err
	}
	switch c {
	case '"':
		s.r.ReadByte()
		return s.pass()
	case '{', '[':
	default:
		_, err := s.scalar()
		return err
	}
	depth := 0
	for {
		data, err := s.buffered()
		if err != nil {
			return err
		}
		i, quoted := 0, false
		for ; i < len(data) && !quoted; i++ {
			switch data[i] {
			case '"':
				quoted = true
			case '{', '[':
				if depth++; depth > maxDepth {
					return errNotJSON
				}
			case '}', ']':
				if depth--; depth == 0 {
					_, err = s.r.Discard(i + 1)
					return err
				}
			}
		}
		if _, err := s.r.Discard(i); err != nil {
			return cut(err)
		}
		if quoted {
			if err := s.pass(); err != nil {
				return err
			}
		}
	}
}
