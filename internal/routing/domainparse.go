// Inline domain rules follow Xray JSON router conventions.
package routing

import (
	"fmt"
	"strings"

	"github.com/ip75/whitenoise/internal/geodata"
	"github.com/ip75/whitenoise/internal/strmatcher"
)

func addInlineDomain(g *strmatcher.MphMatcherGroup, domain string) error {
	switch {
	case strings.HasPrefix(domain, "regexp:"):
		_, err := g.AddPattern(domain[7:], strmatcher.Regex)
		return err
	case strings.HasPrefix(domain, "domain:"):
		_, err := g.AddPattern(domain[7:], strmatcher.Domain)
		return err
	case strings.HasPrefix(domain, "full:"):
		_, err := g.AddPattern(domain[5:], strmatcher.Full)
		return err
	case strings.HasPrefix(domain, "keyword:"):
		_, err := g.AddPattern(domain[8:], strmatcher.Substr)
		return err
	case strings.HasPrefix(domain, "dotless:"):
		substr := domain[8:]
		var re string
		switch {
		case substr == "":
			re = "^[^.]*$"
		case !strings.Contains(substr, "."):
			re = "^[^.]*" + substr + "[^.]*$"
		default:
			return fmt.Errorf("dotless substr must not contain a dot: %q", substr)
		}
		_, err := g.AddPattern(re, strmatcher.Regex)
		return err
	default:
		_, err := g.AddPattern(domain, strmatcher.Substr)
		return err
	}
}

func attrsMatch(d *geodata.SiteDomain, want []string) bool {
	if len(want) == 0 {
		return true
	}
	for _, a := range want {
		key := strings.ToLower(strings.TrimSpace(a))
		if key == "" {
			continue
		}
		found := false
		for _, at := range d.GetAttribute() {
			if strings.ToLower(at.GetKey()) == key {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func filterSiteDomains(domains []*geodata.SiteDomain, attrParts []string) []*geodata.SiteDomain {
	if len(attrParts) == 0 {
		return domains
	}
	var out []*geodata.SiteDomain
	for _, d := range domains {
		if attrsMatch(d, attrParts) {
			out = append(out, d)
		}
	}
	return out
}
