package route

import (
	"fmt"
	"strings"
)

// DomainMatcher matches domain names against exact ("api.example.com"), subdomain wildcard
// ("*.example.com"), and suffix (".example.com", matching root + subdomains) rules.
type DomainMatcher struct {
	exact     map[string]struct{}
	subdomains map[string]struct{}
	suffixes  map[string]struct{}
}

// NewDomainMatcher parses rule lines, ignoring empty lines and # comments.
func NewDomainMatcher(lines []string) (*DomainMatcher, error) {
	m := &DomainMatcher{
		exact:      make(map[string]struct{}),
		subdomains: make(map[string]struct{}),
		suffixes:   make(map[string]struct{}),
	}

	for _, line := range lines {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
		})
		for _, token := range fields {
			norm := normalizeHost(token)
			if norm == "" {
				continue
			}
			switch {
			case strings.HasPrefix(norm, "*."):
				base := strings.TrimPrefix(norm, "*.")
				if base == "" || strings.Contains(base, "*") {
					return nil, fmt.Errorf("invalid domain wildcard %q", token)
				}
				m.subdomains[base] = struct{}{}
			case strings.HasPrefix(norm, "."):
				base := strings.TrimPrefix(norm, ".")
				if base == "" || strings.Contains(base, "*") {
					return nil, fmt.Errorf("invalid domain suffix %q", token)
				}
				m.suffixes[base] = struct{}{}
			default:
				if strings.Contains(norm, "*") {
					return nil, fmt.Errorf("unsupported wildcard pattern %q", token)
				}
				m.exact[norm] = struct{}{}
			}
		}
	}

	return m, nil
}

// Match reports whether host matches any configured rule.
func (m *DomainMatcher) Match(host string) bool {
	if m == nil {
		return false
	}
	norm := normalizeHost(host)
	if norm == "" {
		return false
	}

	if _, ok := m.exact[norm]; ok {
		return true
	}
	if _, ok := m.suffixes[norm]; ok {
		return true
	}

	// Walk parent labels from left to right.
	rest := norm
	for {
		dot := strings.IndexByte(rest, '.')
		if dot < 0 || dot+1 >= len(rest) {
			break
		}
		parent := rest[dot+1:]
		if _, ok := m.subdomains[parent]; ok {
			return true
		}
		if _, ok := m.suffixes[parent]; ok {
			return true
		}
		rest = parent
	}
	return false
}

func normalizeHost(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimSuffix(s, ".")
	return s
}
