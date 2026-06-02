package routing

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/ip75/whitenoise/internal/geodata"
	"github.com/ip75/whitenoise/internal/strmatcher"
)

// Outbound mirrors simplified Xray outbound tags for this app.
type Outbound string

const (
	Proxy  Outbound = "proxy"
	Direct Outbound = "direct"
	Block  Outbound = "block"
)

// Config is the JSON "routing" object.
type Config struct {
	// GeoIPFile is the path to `geoip.dat` (v2ray/xray geodata format).
	// Can be a filename (resolved relative to the working directory) or an absolute path.
	GeoIPFile string `json:"geoipFile"`
	// GeoSiteFile is the path to `geosite.dat` (v2ray/xray geodata format).
	// Can be a filename (resolved relative to the working directory) or an absolute path.
	GeoSiteFile    string `json:"geositeFile"`
	DomainStrategy string `json:"domainStrategy"` // AsIs (default), IpIfNonMatch, IpOnDemand
	Rules          []Rule `json:"rules"`
	Final          string `json:"final"` // default outbound when no rule matches
}

// Rule is one routing row (Xray-like; all conditions in a rule are AND, domain/IP lists are OR inside each dimension).
type Rule struct {
	Domain   []string `json:"domain"`
	IP       []string `json:"ip"`
	Network  []string `json:"network"`  // "tcp", "udp"; empty = both
	Protocol []string `json:"protocol"` // currently: ["bittorrent"] (TCP sniffing on client)
	Outbound string   `json:"outbound"`
}

// Engine evaluates routes for a SOCKS target.
type Engine struct {
	geoipFile      string
	geositeFile    string
	strategy       domainStrategy
	rules          []compiledRule
	final          Outbound
	geositeCache   map[string]strmatcher.IndexMatcher
	geoipPredCache map[string]func(netip.Addr) bool
}

type domainStrategy int

const (
	strategyAsIs domainStrategy = iota
	strategyIpIfNonMatch
	strategyIpOnDemand
)

type compiledRule struct {
	hasDomain   bool
	domainOr    []strmatcher.IndexMatcher
	hasIP       bool
	ipPreds     []func(netip.Addr) bool
	hasProtocol bool
	protocolAny map[string]struct{}
	allowTCP    bool
	allowUDP    bool
	out         Outbound
}

func parseOutbound(s string) (Outbound, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "proxy":
		return Proxy, nil
	case "direct":
		return Direct, nil
	case "block":
		return Block, nil
	default:
		return "", fmt.Errorf("unknown outbound %q (want proxy, direct, block)", s)
	}
}

func parseStrategy(s string) domainStrategy {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ipifnonmatch":
		return strategyIpIfNonMatch
	case "ipondemand":
		return strategyIpOnDemand
	default:
		return strategyAsIs
	}
}

// NewEngine builds matchers. Returns (nil, nil) when cfg is nil or routing is a no-op (default-only proxy).
func NewEngine(cfg *Config) (*Engine, error) {
	if cfg == nil {
		return nil, nil
	}

	final, err := parseOutbound(cfg.Final)
	if err != nil {
		return nil, err
	}
	if cfg.Final == "" {
		final = Proxy
	}

	if len(cfg.Rules) == 0 && final == Proxy {
		return nil, nil
	}

	e := &Engine{
		geoipFile:      strings.TrimSpace(cfg.GeoIPFile),
		geositeFile:    strings.TrimSpace(cfg.GeoSiteFile),
		strategy:       parseStrategy(cfg.DomainStrategy),
		final:          final,
		geositeCache:   make(map[string]strmatcher.IndexMatcher),
		geoipPredCache: make(map[string]func(netip.Addr) bool),
	}

	for i := range cfg.Rules {
		cr, err := e.compileRule(&cfg.Rules[i])
		if err != nil {
			return nil, fmt.Errorf("routing.rules[%d]: %w", i, err)
		}
		e.rules = append(e.rules, cr)
	}
	return e, nil
}

func (e *Engine) compileRule(r *Rule) (compiledRule, error) {
	if strings.TrimSpace(r.Outbound) == "" {
		return compiledRule{}, fmt.Errorf("outbound is required for each rule")
	}
	out, err := parseOutbound(r.Outbound)
	if err != nil {
		return compiledRule{}, err
	}

	cr := compiledRule{
		out:      out,
		allowTCP: true,
		allowUDP: true,
	}
	if len(r.Network) > 0 {
		cr.allowTCP, cr.allowUDP = false, false
		for _, n := range r.Network {
			switch strings.ToLower(strings.TrimSpace(n)) {
			case "tcp":
				cr.allowTCP = true
			case "udp":
				cr.allowUDP = true
			default:
				return compiledRule{}, fmt.Errorf("unknown network %q", n)
			}
		}
	}

	if len(r.Domain) > 0 {
		if err := e.compileDomainList(r.Domain, &cr); err != nil {
			return compiledRule{}, err
		}
	}
	if len(r.IP) > 0 {
		if err := e.compileIPList(r.IP, &cr); err != nil {
			return compiledRule{}, err
		}
	}
	if len(r.Protocol) > 0 {
		if err := compileProtocolList(r.Protocol, &cr); err != nil {
			return compiledRule{}, err
		}
	}

	return cr, nil
}

func compileProtocolList(specs []string, cr *compiledRule) error {
	m := make(map[string]struct{})
	for _, raw := range specs {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		switch s {
		case "bittorrent":
			m[s] = struct{}{}
		default:
			return fmt.Errorf("unknown protocol %q (supported: bittorrent)", raw)
		}
	}
	if len(m) > 0 {
		cr.hasProtocol = true
		cr.protocolAny = m
	}
	return nil
}

func (e *Engine) compileDomainList(specs []string, cr *compiledRule) error {
	inline := strmatcher.NewMphMatcherGroup()
	hasInline := false

	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}

		if strings.HasPrefix(s, "geosite:") {
			mg, err := e.matcherForGeositeSpec(s[len("geosite:"):], e.geositeFile)
			if err != nil {
				return err
			}
			cr.domainOr = append(cr.domainOr, mg)
			cr.hasDomain = true
			continue
		}

		if file, tag, ok := parseExtGeosite(s); ok {
			mg, err := e.matcherForGeositeSpec(tag, file)
			if err != nil {
				return err
			}
			cr.domainOr = append(cr.domainOr, mg)
			cr.hasDomain = true
			continue
		}

		hasInline = true
		if err := addInlineDomain(inline, s); err != nil {
			return err
		}
	}

	if hasInline {
		inline.Build()
		cr.domainOr = append(cr.domainOr, inline)
		cr.hasDomain = true
	}

	return nil
}

func parseExtGeosite(s string) (file, tagSpec string, ok bool) {
	const p1 = "ext:"
	const p2 = "ext-domain:"
	var rest string
	switch {
	case strings.HasPrefix(s, p1):
		rest = strings.TrimPrefix(s, p1)
	case strings.HasPrefix(s, p2):
		rest = strings.TrimPrefix(s, p2)
	default:
		return "", "", false
	}
	kv := strings.SplitN(rest, ":", 2)
	if len(kv) != 2 {
		return "", "", false
	}
	return kv[0], kv[1], true
}

func splitGeositeTag(spec string) (tag string, attrs []string) {
	parts := strings.Split(spec, "@")
	tag = strings.ToUpper(strings.TrimSpace(parts[0]))
	if len(parts) > 1 {
		for _, a := range parts[1:] {
			a = strings.TrimSpace(a)
			if a != "" {
				attrs = append(attrs, a)
			}
		}
	}
	return tag, attrs
}

func (e *Engine) matcherForGeositeSpec(spec, datPath string) (strmatcher.IndexMatcher, error) {
	if datPath == "" {
		return nil, fmt.Errorf("geosite file path is empty (set routing.geositeFile or use ext:path:tag)")
	}
	tag, attrs := splitGeositeTag(spec)
	key := datPath + "|" + spec
	if m, ok := e.geositeCache[key]; ok {
		return m, nil
	}

	site, err := geodata.LoadGeoSite(datPath, tag)
	if err != nil {
		return nil, err
	}
	doms := filterSiteDomains(site.GetDomain(), attrs)
	g := strmatcher.NewMphMatcherGroup()
	for _, d := range doms {
		mt, ok := map[geodata.SiteDomain_Type]strmatcher.Type{
			geodata.SiteDomain_Type_Plain:      strmatcher.Substr,
			geodata.SiteDomain_Type_Regex:      strmatcher.Regex,
			geodata.SiteDomain_Type_RootDomain: strmatcher.Domain,
			geodata.SiteDomain_Type_Full:       strmatcher.Full,
		}[d.GetType()]
		if !ok {
			continue
		}
		if _, err := g.AddPattern(d.GetValue(), mt); err != nil {
			return nil, err
		}
	}
	g.Build()
	e.geositeCache[key] = g
	return g, nil
}

func (e *Engine) compileIPList(specs []string, cr *compiledRule) error {
	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		pred, err := e.ipPredicate(s)
		if err != nil {
			return err
		}
		cr.ipPreds = append(cr.ipPreds, pred)
		cr.hasIP = true
	}
	return nil
}

func (e *Engine) ipPredicate(spec string) (func(netip.Addr) bool, error) {
	reverse := false
	s := spec
	if strings.HasPrefix(s, "geoip:!") {
		reverse = true
		s = strings.TrimPrefix(s, "geoip:!")
	} else if strings.HasPrefix(s, "geoip:") {
		s = strings.TrimPrefix(s, "geoip:")
	} else if strings.HasPrefix(s, "ext-ip:") {
		rest := strings.TrimPrefix(s, "ext-ip:")
		kv := strings.SplitN(rest, ":", 2)
		if len(kv) != 2 {
			return nil, fmt.Errorf("invalid ext-ip rule %q", spec)
		}
		file, code := kv[0], kv[1]
		if strings.HasPrefix(code, "!") {
			reverse = true
			code = code[1:]
		}
		return e.cachedGeoIPPred(file, strings.ToUpper(strings.TrimSpace(code)), reverse)
	} else {
		pfx, err := geodata.ParseIPCIDR(s)
		if err != nil {
			return nil, err
		}
		set, err := geodata.IPSetFromPrefix(pfx)
		if err != nil {
			return nil, err
		}
		return func(a netip.Addr) bool { return set.Contains(a) }, nil
	}

	code := strings.ToUpper(strings.TrimSpace(s))
	if code == "" {
		return nil, fmt.Errorf("empty geoip code in %q", spec)
	}
	return e.cachedGeoIPPred(e.geoipFile, code, reverse)
}

func (e *Engine) cachedGeoIPPred(file, code string, reverse bool) (func(netip.Addr) bool, error) {
	if file == "" {
		return nil, fmt.Errorf("geoip file path is empty (set routing.geoipFile or use ext-ip:file:tag)")
	}
	key := file + "|" + code + "|" + fmt.Sprint(reverse)
	if p, ok := e.geoipPredCache[key]; ok {
		return p, nil
	}
	g, err := geodata.LoadGeoIP(file, code)
	if err != nil {
		return nil, err
	}
	set, err := geodata.IPSetFromGeoIP(g)
	if err != nil {
		return nil, err
	}
	p := func(a netip.Addr) bool {
		in := set.Contains(a)
		if reverse {
			return !in
		}
		return in
	}
	e.geoipPredCache[key] = p
	return p, nil
}

func (cr *compiledRule) matchesNetwork(net string) bool {
	switch strings.ToLower(net) {
	case "tcp":
		return cr.allowTCP
	case "udp":
		return cr.allowUDP
	default:
		return false
	}
}

func (cr *compiledRule) domainMatches(host string) bool {
	if !cr.hasDomain {
		return true
	}
	for _, m := range cr.domainOr {
		if len(m.Match(host)) > 0 {
			return true
		}
	}
	return false
}

func (cr *compiledRule) ipMatchesAny(addrs []netip.Addr) bool {
	if !cr.hasIP {
		return true
	}
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		for _, pred := range cr.ipPreds {
			if pred(a) {
				return true
			}
		}
	}
	return false
}

func (cr *compiledRule) protocolMatches(proto string) bool {
	if !cr.hasProtocol {
		return true
	}
	if proto == "" {
		return false
	}
	_, ok := cr.protocolAny[strings.ToLower(proto)]
	return ok
}

func resolveAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip := net.ParseIP(host); ip != nil {
		a, ok := geodata.StdIPToAddr(ip)
		if !ok {
			return nil, fmt.Errorf("invalid IP %q", host)
		}
		return []netip.Addr{a}, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, ipa := range ips {
		a, ok := geodata.StdIPToAddr(ipa.IP)
		if ok {
			out = append(out, a)
		}
	}
	return out, nil
}

// Match picks an outbound for a SOCKS target host (hostname or IP string) and network ("tcp"|"udp").
func (e *Engine) Match(ctx context.Context, host, network string) (Outbound, error) {
	return e.MatchProtocol(ctx, host, network, "")
}

// MatchProtocol is like Match, but can additionally match rules with "protocol" conditions.
func (e *Engine) MatchProtocol(ctx context.Context, host, network, protocol string) (Outbound, error) {
	if e == nil {
		return Proxy, nil
	}
	if len(e.rules) == 0 {
		return e.final, nil
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return e.final, nil
	}
	hostLower := strings.ToLower(host)

	tryRule := func(r compiledRule, ips []netip.Addr, domOnly, ipPhase bool) bool {
		if !r.matchesNetwork(network) {
			return false
		}
		if !r.protocolMatches(protocol) {
			return false
		}
		if domOnly && !r.hasDomain {
			return false
		}
		if ipPhase && r.hasDomain {
			return false
		}
		if !r.domainMatches(hostLower) {
			return false
		}
		if r.hasIP {
			return r.ipMatchesAny(ips)
		}
		return true
	}

	switch e.strategy {
	case strategyIpIfNonMatch:
		for _, r := range e.rules {
			if !r.hasDomain {
				continue
			}
			var ips []netip.Addr
			if r.hasIP {
				var err error
				ips, err = resolveAddrs(ctx, host)
				if err != nil {
					return Proxy, err
				}
			}
			if tryRule(r, ips, true, false) {
				return r.out, nil
			}
		}
		ips, err := resolveAddrs(ctx, host)
		if err != nil {
			return e.final, err
		}
		for _, r := range e.rules {
			if r.hasDomain {
				continue
			}
			if tryRule(r, ips, false, true) {
				return r.out, nil
			}
		}
		return e.final, nil

	case strategyIpOnDemand:
		// IpOnDemand: always resolve to IP, even if no IP rules exist.
		ips, err := resolveAddrs(ctx, host)
		if err != nil {
			return Proxy, err
		}
		for _, r := range e.rules {
			if tryRule(r, ips, false, false) {
				return r.out, nil
			}
		}
		return e.final, nil

	default: // AsIs
		var ips []netip.Addr
		needIP := false
		for _, r := range e.rules {
			if r.hasIP {
				needIP = true
				break
			}
		}
		if needIP {
			var err error
			ips, err = resolveAddrs(ctx, host)
			if err != nil {
				return Proxy, err
			}
		}
		for _, r := range e.rules {
			if tryRule(r, ips, false, false) {
				return r.out, nil
			}
		}
		return e.final, nil
	}
}
