package domains

import "slices"

type Delta struct {
	Before  int      `json:"before"`
	After   int      `json:"after"`
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
	Domains []string `json:"domains"`
}

func Preview(current, incoming []string, merge bool) (Delta, error) {
	if merge {
		incoming = append(slices.Clone(current), incoming...)
	}
	next, err := NormalizeSuffixes(incoming)
	if err != nil {
		return Delta{}, err
	}
	return Delta{len(current), len(next), difference(next, current), difference(current, next), next}, nil
}

func difference(a, b []string) []string {
	known := make(map[string]bool, len(b))
	for _, v := range b {
		known[v] = true
	}
	out := []string{}
	for _, v := range a {
		if !known[v] {
			out = append(out, v)
		}
	}
	return out
}
