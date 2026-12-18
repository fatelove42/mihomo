package geodata

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/cidr"
	"github.com/metacubex/mihomo/component/geodata/router"
	mihomoHttp "github.com/metacubex/mihomo/component/http"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	"github.com/klauspost/compress/zstd"
	"github.com/metacubex/http"
)

const (
	DefaultMrsGeoSiteURL = "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/{name}.mrs"
	DefaultMrsGeoIPURL   = "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/{name}.mrs"
	DefaultMrsDir        = "./ruleset/mrs"
)

var (
	mrsMode       atomic.Bool
	mrsGeoSiteURL = DefaultMrsGeoSiteURL
	mrsGeoIPURL   = DefaultMrsGeoIPURL
	mrsDir        = DefaultMrsDir

	mrsMagicBytes = [4]byte{'M', 'R', 'S', 1}
)

func MrsMode() bool {
	return mrsMode.Load()
}

func SetMrsMode(enabled bool) {
	mrsMode.Store(enabled)
}

func MrsGeoSiteURL() string {
	return mrsGeoSiteURL
}

func SetMrsGeoSiteURL(url string) {
	if strings.TrimSpace(url) != "" {
		mrsGeoSiteURL = strings.TrimSpace(url)
	}
}

func MrsGeoIPURL() string {
	return mrsGeoIPURL
}

func SetMrsGeoIPURL(url string) {
	if strings.TrimSpace(url) != "" {
		mrsGeoIPURL = strings.TrimSpace(url)
	}
}

func MrsDir() string {
	return mrsDir
}

func SetMrsDir(dir string) {
	if strings.TrimSpace(dir) != "" {
		mrsDir = strings.TrimSpace(dir)
	}
}

// mrsDomainMatcher implements router.DomainMatcher backed by trie.DomainSet.
type mrsDomainMatcher struct {
	domainSet *trie.DomainSet
	count     int
}

func (m *mrsDomainMatcher) ApplyDomain(domain string) bool {
	return m.domainSet != nil && m.domainSet.Has(domain)
}

func (m *mrsDomainMatcher) Count() int {
	return m.count
}

func (m *mrsDomainMatcher) Dump(f func(string) bool) {
	if m.domainSet != nil {
		m.domainSet.Foreach(f)
	}
}

// mrsIPMatcher implements router.IPMatcher backed by cidr.IpCidrSet.
type mrsIPMatcher struct {
	cidrSet *cidr.IpCidrSet
	count   int
	not     bool
}

func (m *mrsIPMatcher) Match(ip netip.Addr) bool {
	matched := m.cidrSet != nil && m.cidrSet.IsContain(ip)
	if m.not {
		return !matched
	}
	return matched
}

func (m *mrsIPMatcher) Count() int {
	return m.count
}

func sanitizeMrsCode(code string) (string, error) {
	code = strings.ToLower(strings.TrimSpace(code))
	if code == "" {
		return "", errors.New("mrs code cannot be empty")
	}
	if strings.ContainsAny(code, "/\\") || strings.Contains(code, "..") {
		return "", fmt.Errorf("invalid mrs code: %q", code)
	}
	return code, nil
}

func mrsLocalFilePath(kind, code string) string {
	base := C.Path.Resolve(mrsDir)
	return filepath.Join(base, kind, code+".mrs")
}

func downloadMrsBytes(url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := mihomoHttp.HttpRequest(ctx, url, http.MethodGet, nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}

func loadOrFetchMrsBytes(kind, code string) ([]byte, error) {
	cleanCode, err := sanitizeMrsCode(code)
	if err != nil {
		return nil, err
	}

	localPath := mrsLocalFilePath(kind, cleanCode)
	if data, err := os.ReadFile(localPath); err == nil && len(data) > 0 {
		return data, nil
	}

	urlTemplate := mrsGeoSiteURL
	if kind == "geoip" {
		urlTemplate = mrsGeoIPURL
	}
	if urlTemplate == "" {
		return nil, fmt.Errorf("local mrs file %s not found and mrs-url.%s is empty", localPath, kind)
	}

	url := strings.ReplaceAll(urlTemplate, "{name}", cleanCode)
	log.Infoln("Downloading MRS %s[%s] from %s", kind, cleanCode, url)
	data, err := downloadMrsBytes(url)
	if err != nil {
		return nil, fmt.Errorf("download mrs %s[%s]: %w", kind, cleanCode, err)
	}

	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err == nil {
		tmp := localPath + ".tmp"
		if writeErr := os.WriteFile(tmp, data, 0o644); writeErr == nil {
			_ = os.Rename(tmp, localPath)
		}
	}
	return data, nil
}

func parseMrsDomainMatcher(buf []byte) (*mrsDomainMatcher, error) {
	reader, err := zstd.NewReader(bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	if header != mrsMagicBytes {
		return nil, errors.New("invalid MrsMagic bytes")
	}

	var bh [1]byte
	if _, err := io.ReadFull(reader, bh[:]); err != nil {
		return nil, err
	}
	if bh[0] != P.Domain.Byte() {
		return nil, fmt.Errorf("expected domain mrs behavior, got %d", bh[0])
	}

	var count int64
	if err := binary.Read(reader, binary.BigEndian, &count); err != nil {
		return nil, err
	}

	var extraLen int64
	if err := binary.Read(reader, binary.BigEndian, &extraLen); err != nil {
		return nil, err
	}
	if extraLen < 0 {
		return nil, errors.New("invalid mrs extra length")
	}
	if extraLen > 0 {
		if _, err := io.CopyN(io.Discard, reader, extraLen); err != nil {
			return nil, err
		}
	}

	if count == 0 {
		var b trie.DomainSetBuilder
		return &mrsDomainMatcher{domainSet: b.Build(), count: 0}, nil
	}

	ds, err := trie.ReadDomainSetBin(reader)
	if err != nil {
		return nil, err
	}
	return &mrsDomainMatcher{domainSet: ds, count: int(count)}, nil
}

func parseMrsIPMatcher(buf []byte) (*mrsIPMatcher, error) {
	reader, err := zstd.NewReader(bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	if header != mrsMagicBytes {
		return nil, errors.New("invalid MrsMagic bytes")
	}

	var bh [1]byte
	if _, err := io.ReadFull(reader, bh[:]); err != nil {
		return nil, err
	}
	if bh[0] != P.IPCIDR.Byte() {
		return nil, fmt.Errorf("expected ipcidr mrs behavior, got %d", bh[0])
	}

	var count int64
	if err := binary.Read(reader, binary.BigEndian, &count); err != nil {
		return nil, err
	}

	var extraLen int64
	if err := binary.Read(reader, binary.BigEndian, &extraLen); err != nil {
		return nil, err
	}
	if extraLen < 0 {
		return nil, errors.New("invalid mrs extra length")
	}
	if extraLen > 0 {
		if _, err := io.CopyN(io.Discard, reader, extraLen); err != nil {
			return nil, err
		}
	}

	if count == 0 {
		return &mrsIPMatcher{cidrSet: cidr.NewIpCidrSet(), count: 0}, nil
	}

	cs, err := cidr.ReadIpCidrSet(reader)
	if err != nil {
		return nil, err
	}
	return &mrsIPMatcher{cidrSet: cs, count: int(count)}, nil
}

func loadMrsGeoSiteMatcher(code string) (router.DomainMatcher, error) {
	buf, err := loadOrFetchMrsBytes("geosite", code)
	if err != nil {
		return nil, err
	}
	return parseMrsDomainMatcher(buf)
}

func loadMrsGeoIPMatcher(code string, not bool) (router.IPMatcher, error) {
	buf, err := loadOrFetchMrsBytes("geoip", code)
	if err != nil {
		return nil, err
	}
	m, err := parseMrsIPMatcher(buf)
	if err != nil {
		return nil, err
	}
	m.not = not
	return m, nil
}

var popularMrsGeoSiteCodes = []string{
	"cn", "private", "gfw", "geolocation-!cn", "geolocation-cn",
	"google", "google@cn", "google-cn", "youtube", "telegram",
	"microsoft", "microsoft@cn", "win-update", "apple", "apple@cn",
	"openai", "anthropic", "category-ai-!cn", "cursor", "perplexity", "xai", "deepseek", "huggingface",
	"github", "gitlab", "docker", "npm", "pypi", "vercel", "cloudflare", "oracle", "amazon",
	"netflix", "spotify", "disney", "hbo", "hulu", "twitch", "tiktok",
	"twitter", "facebook", "instagram", "reddit", "discord", "whatsapp", "signal", "wikipedia",
	"steam", "steam@cn", "epicgames", "ubisoft", "ea", "playstation", "nintendo", "xbox",
	"bilibili", "bahamut", "pixiv", "ehentai", "wechat", "douyin",
	"alibaba", "tencent", "bytedance", "baidu", "zhihu", "weibo", "jd", "xiaomi", "huawei",
	"paypal", "stripe", "zoom", "slack", "notion", "figma",
	"category-ads-all", "category-games", "category-games@cn",
	"category-scholar-!cn", "category-dev", "category-communication",
	"category-entertainment", "category-social-media-!cn",
}

func listLocalMrsGeoSiteCodes() []string {
	seen := map[string]struct{}{}
	for _, c := range popularMrsGeoSiteCodes {
		seen[c] = struct{}{}
	}
	indexPath := filepath.Join(C.Path.Resolve(mrsDir), "geosite-index.txt")
	if raw, err := os.ReadFile(indexPath); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			code := strings.ToLower(strings.TrimSpace(line))
			if code != "" && !strings.HasPrefix(code, "#") {
				seen[code] = struct{}{}
			}
		}
	}
	dir := filepath.Join(C.Path.Resolve(mrsDir), "geosite")
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".mrs") {
				code := strings.TrimSuffix(strings.ToLower(e.Name()), ".mrs")
				if code != "" {
					seen[code] = struct{}{}
				}
			}
		}
	}
	loadedGeoSiteMu.RLock()
	for code := range loadedGeoSiteMap {
		seen[code] = struct{}{}
	}
	loadedGeoSiteMu.RUnlock()

	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MatchAllMrsGeoSites scans all locally cached .mrs files in mrsDir/geosite and returns sorted codes that match the domain.
func MatchAllMrsGeoSites(domain string) []string {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return []string{}
	}

	matchedSet := map[string]struct{}{}
	for _, code := range MatchLoadedGeoSites(domain) {
		matchedSet[code] = struct{}{}
	}

	dir := filepath.Join(C.Path.Resolve(mrsDir), "geosite")
	entries, err := os.ReadDir(dir)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".mrs") {
				continue
			}
			code := strings.TrimSuffix(strings.ToLower(e.Name()), ".mrs")
			if code == "" {
				continue
			}
			if _, already := matchedSet[code]; already {
				continue
			}
			if IsGeoSiteCodeLoaded(code) {
				continue
			}
			buf, readErr := os.ReadFile(filepath.Join(dir, e.Name()))
			if readErr != nil || len(buf) == 0 {
				continue
			}
			if m, parseErr := parseMrsDomainMatcher(buf); parseErr == nil && m.ApplyDomain(domain) {
				matchedSet[code] = struct{}{}
			}
		}
	}

	out := make([]string, 0, len(matchedSet))
	for k := range matchedSet {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
