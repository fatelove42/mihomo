package geodata

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"

	"google.golang.org/protobuf/encoding/protowire"
)

type GeoSiteCatalogItem struct {
	Code   string `json:"code"`
	Loaded bool   `json:"loaded"`
}

type GeoSiteInspectResult struct {
	Code       string   `json:"code"`
	Count      int      `json:"count"`
	Attributes []string `json:"attributes"`
	Samples    []string `json:"samples"`
	Loaded     bool     `json:"loaded"`
}

var (
	geoSiteCatalogMu    sync.RWMutex
	geoSiteCatalogPath  string
	geoSiteCatalogMod   time.Time
	geoSiteCatalogSize  int64
	geoSiteCatalogCodes []string
)

func scanGeoSiteCodesFromFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	reader := bufio.NewReaderSize(f, 16*1024)
	var lengthBytes []byte
	readLength := func() (uint64, error) {
		lengthBytes = lengthBytes[:0]
		for {
			b, err := reader.ReadByte()
			if err != nil {
				return 0, err
			}
			lengthBytes = append(lengthBytes, b)
			if b < 128 {
				n, size := protowire.ConsumeVarint(lengthBytes)
				if size < 0 {
					return 0, fmt.Errorf("invalid varint length in geosite.dat")
				}
				return n, nil
			}
		}
	}

	codes := make([]string, 0, 512)
	for {
		b, err := reader.ReadByte()
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		if b != 10 {
			return nil, fmt.Errorf("invalid geosite.dat wire tag: %d", b)
		}
		entryLen, err := readLength()
		if err != nil {
			return nil, err
		}
		b, err = reader.ReadByte()
		if err != nil {
			return nil, err
		}
		if b != 10 {
			return nil, fmt.Errorf("invalid geosite.dat entry tag: %d", b)
		}
		codeLen, err := readLength()
		if err != nil {
			return nil, err
		}
		nameBytes := make([]byte, codeLen)
		if _, err := io.ReadFull(reader, nameBytes); err != nil {
			return nil, err
		}
		codes = append(codes, strings.ToLower(string(nameBytes)))

		prefixLen := 1 + uint64(len(lengthBytes)) + codeLen
		if entryLen > prefixLen {
			if _, err := io.CopyN(io.Discard, reader, int64(entryLen-prefixLen)); err != nil {
				return nil, err
			}
		}
	}

	sort.Strings(codes)
	return codes, nil
}

func fuzzyMatchScore(code, q string) int {
	if q == "" {
		return 0
	}
	if code == q {
		return 0
	}
	if strings.HasPrefix(code, q) {
		return 1
	}
	if strings.Contains(code, q) {
		return 2
	}
	// Subsequence fuzzy match (e.g. "ytb" -> "youtube", "msft" -> "microsoft")
	qi := 0
	for i := 0; i < len(code) && qi < len(q); i++ {
		if code[i] == q[qi] {
			qi++
		}
	}
	if qi == len(q) {
		return 3
	}
	return -1
}

// ListGeoSiteCodes returns all GeoSite category codes present in local GeoSite.dat or MRS catalog.
func ListGeoSiteCodes(query string, limit int) ([]GeoSiteCatalogItem, int, error) {
	var codes []string
	path := C.Path.GeoSite()
	if stat, err := os.Stat(path); err == nil {
		geoSiteCatalogMu.RLock()
		cached := geoSiteCatalogPath == path &&
			geoSiteCatalogMod.Equal(stat.ModTime()) &&
			geoSiteCatalogSize == stat.Size() &&
			len(geoSiteCatalogCodes) > 0
		codes = geoSiteCatalogCodes
		geoSiteCatalogMu.RUnlock()

		if !cached {
			if scanned, scanErr := scanGeoSiteCodesFromFile(path); scanErr == nil {
				geoSiteCatalogMu.Lock()
				geoSiteCatalogPath = path
				geoSiteCatalogMod = stat.ModTime()
				geoSiteCatalogSize = stat.Size()
				geoSiteCatalogCodes = scanned
				codes = scanned
				geoSiteCatalogMu.Unlock()
			}
		}
	}

	if MrsMode() || len(codes) == 0 {
		mrsCodes := listLocalMrsGeoSiteCodes()
		if len(codes) == 0 {
			codes = mrsCodes
		} else {
			seen := make(map[string]struct{}, len(codes)+len(mrsCodes))
			merged := make([]string, 0, len(codes)+len(mrsCodes))
			for _, c := range codes {
				seen[c] = struct{}{}
				merged = append(merged, c)
			}
			for _, c := range mrsCodes {
				if _, ok := seen[c]; !ok {
					seen[c] = struct{}{}
					merged = append(merged, c)
				}
			}
			sort.Strings(merged)
			codes = merged
		}
	}

	q := strings.ToLower(strings.TrimSpace(query))
	type scoredItem struct {
		item  GeoSiteCatalogItem
		score int
	}
	initCap := len(codes)
	if initCap > 128 {
		initCap = 128
	}
	scored := make([]scoredItem, 0, initCap)
	totalMatched := 0

	for _, code := range codes {
		score := fuzzyMatchScore(code, q)
		if score < 0 {
			continue
		}
		totalMatched++
		scored = append(scored, scoredItem{
			item: GeoSiteCatalogItem{
				Code:   code,
				Loaded: IsGeoSiteCodeLoaded(code),
			},
			score: score,
		})
	}

	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score < scored[j].score
		}
		if scored[i].item.Loaded != scored[j].item.Loaded {
			return scored[i].item.Loaded
		}
		if q != "" && len(scored[i].item.Code) != len(scored[j].item.Code) {
			return len(scored[i].item.Code) < len(scored[j].item.Code)
		}
		return scored[i].item.Code < scored[j].item.Code
	})

	if limit > 0 && len(scored) > limit {
		scored = scored[:limit]
	}
	items := make([]GeoSiteCatalogItem, len(scored))
	for i, s := range scored {
		items[i] = s.item
	}
	return items, totalMatched, nil
}

func formatRouterDomain(d *router.Domain) string {
	switch d.Type {
	case router.Domain_Full:
		return "full:" + d.Value
	case router.Domain_Domain:
		return d.Value
	case router.Domain_Plain:
		return "keyword:" + d.Value
	case router.Domain_Regex:
		return "regexp:" + d.Value
	default:
		return d.Value
	}
}

// InspectGeoSiteCode returns record count, available @attributes, and sample domains for a GeoSite category.
func InspectGeoSiteCode(code string, query string, limit int) (*GeoSiteInspectResult, error) {
	code = strings.ToLower(strings.TrimSpace(code))
	if code == "" {
		return nil, fmt.Errorf("geosite code cannot be empty")
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	if MrsMode() {
		clean := strings.TrimPrefix(code, "!")
		buf, err := loadOrFetchMrsBytes("geosite", clean)
		if err != nil {
			return nil, err
		}
		matcher, err := parseMrsDomainMatcher(buf)
		if err != nil {
			return nil, err
		}
		q := strings.ToLower(strings.TrimSpace(query))
		samples := make([]string, 0, limit)
		matcher.Dump(func(key string) bool {
			if len(samples) >= limit {
				return false
			}
			if q == "" || strings.Contains(strings.ToLower(key), q) {
				samples = append(samples, key)
			}
			return true
		})
		return &GeoSiteInspectResult{
			Code:       clean,
			Count:      matcher.Count(),
			Attributes: []string{},
			Samples:    samples,
			Loaded:     IsGeoSiteCodeLoaded(clean),
		}, nil
	}

	geoLoader, err := GetGeoDataLoader(geoLoaderName)
	if err != nil {
		return nil, err
	}
	domains, err := geoLoader.LoadGeoSite(code)
	if err != nil {
		return nil, err
	}

	attrSet := map[string]struct{}{}
	q := strings.ToLower(strings.TrimSpace(query))
	sampleCap := len(domains)
	if sampleCap > limit {
		sampleCap = limit
	}
	samples := make([]string, 0, sampleCap)

	for _, d := range domains {
		for _, attr := range d.Attribute {
			if attr.Key != "" {
				attrSet[strings.ToLower(attr.Key)] = struct{}{}
			}
		}
		if len(samples) < limit {
			formatted := formatRouterDomain(d)
			if q == "" || strings.Contains(strings.ToLower(formatted), q) {
				samples = append(samples, formatted)
			}
		}
	}

	attrs := make([]string, 0, len(attrSet))
	for k := range attrSet {
		attrs = append(attrs, k)
	}
	sort.Strings(attrs)

	return &GeoSiteInspectResult{
		Code:       code,
		Count:      len(domains),
		Attributes: attrs,
		Samples:    samples,
		Loaded:     IsGeoSiteCodeLoaded(code),
	}, nil
}
