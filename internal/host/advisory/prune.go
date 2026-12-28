package advisory

import "bytes"

// prune empties the named arrays of a JSON document. A distribution's export lists
// every version and binary package an advisory touches, which is most of its bytes and
// is not used where ranges are; skipping them this way is far cheaper than parsing
// them. A document it cannot follow is returned as it is, for the parser to judge.
func prune(raw []byte, keys ...string) []byte {
	out := raw[:0:0]
	done := 0
	for i := 0; i < len(raw); {
		open := bytes.IndexByte(raw[i:], '"')
		if open < 0 {
			break
		}
		open += i
		end := stringEnd(raw, open)
		if end < 0 {
			return raw
		}
		i = end
		name := raw[open+1 : end-1]
		wanted := false
		for _, k := range keys {
			wanted = wanted || string(name) == k
		}
		if !wanted {
			continue
		}
		// A string that is followed by a colon is a member name.
		j := space(raw, end)
		if j >= len(raw) || raw[j] != ':' {
			continue
		}
		j = space(raw, j+1)
		if j >= len(raw) || raw[j] != '[' {
			continue
		}
		last := arrayEnd(raw, j)
		if last < 0 {
			return raw
		}
		out = append(append(out, raw[done:j]...), '[', ']')
		done, i = last, last
	}
	if done == 0 {
		return raw
	}
	return append(out, raw[done:]...)
}

func space(raw []byte, i int) int {
	for i < len(raw) && (raw[i] == ' ' || raw[i] == '\n' || raw[i] == '\t' || raw[i] == '\r') {
		i++
	}
	return i
}

// stringEnd is the position after the string that starts at i, or -1.
func stringEnd(raw []byte, i int) int {
	for i++; ; {
		q := bytes.IndexByte(raw[i:], '"')
		if q < 0 {
			return -1
		}
		i += q + 1
		// An odd number of backslashes before a quote makes it part of the string.
		slashes := 0
		for k := i - 2; raw[k] == '\\'; k-- {
			slashes++
		}
		if slashes%2 == 0 {
			return i
		}
	}
}

// arrayEnd is the position after the array that starts at i, or -1.
func arrayEnd(raw []byte, i int) int {
	depth := 0
	for i < len(raw) {
		switch raw[i] {
		case '"':
			if i = stringEnd(raw, i); i < 0 {
				return -1
			}
			continue
		case '[':
			depth++
		case ']':
			if depth--; depth == 0 {
				return i + 1
			}
		}
		i++
	}
	return -1
}
