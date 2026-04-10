package geodata

import (
	"fmt"
	"os"
	"runtime"

	"google.golang.org/protobuf/proto"
)

// LoadGeoIP unmarshals one geoip.dat entry for country/tag code (e.g. "RU", "PRIVATE").
func LoadGeoIP(datPath, code string) (*GeoIP, error) {
	f, err := os.Open(datPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	raw, err := FindEntry(f, []byte(code))
	if err != nil {
		return nil, fmt.Errorf("geoip %q in %s: %w", code, datPath, err)
	}
	if raw == nil {
		return nil, fmt.Errorf("geoip code %q not found in %s", code, datPath)
	}

	var g GeoIP
	if err := proto.Unmarshal(raw, &g); err != nil {
		return nil, fmt.Errorf("geoip %q unmarshal: %w", code, err)
	}
	runtime.GC()
	return &g, nil
}

// LoadGeoSite unmarshals one geosite.dat entry for tag (e.g. "CN", "GOOGLE").
func LoadGeoSite(datPath, code string) (*GeoSite, error) {
	f, err := os.Open(datPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	raw, err := FindEntry(f, []byte(code))
	if err != nil {
		return nil, fmt.Errorf("geosite %q in %s: %w", code, datPath, err)
	}
	if raw == nil {
		return nil, fmt.Errorf("geosite code %q not found in %s", code, datPath)
	}

	var s GeoSite
	if err := proto.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("geosite %q unmarshal: %w", code, err)
	}
	runtime.GC()
	return &s, nil
}
