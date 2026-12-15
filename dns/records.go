package dns

import (
	"context"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	D "github.com/miekg/dns"
)

const (
	defaultMaxDNSRecords = 500
	dnsSubBufferSize     = 128
)

type DNSRecord struct {
	ID        uint64    `json:"id"`
	Time      time.Time `json:"time"`
	Domain    string    `json:"domain"`
	QType     string    `json:"qType"`
	Source    string    `json:"source"`  // "inbound" | "internal"
	DNSType   string    `json:"dnsType"` // "host" | "fakeip" | "cache" | "raw"
	RCode     string    `json:"rcode"`
	Answers   []string  `json:"answers"`
	ElapsedMs float64   `json:"elapsedMs"`
	Error     string    `json:"error,omitempty"`
}

type dnsRecordHub struct {
	mu      sync.RWMutex
	nextID  uint64
	records []DNSRecord
	maxSize int
	subs    map[chan DNSRecord]struct{}
}

var defaultDNSRecordHub = &dnsRecordHub{
	records: make([]DNSRecord, 0, defaultMaxDNSRecords),
	maxSize: defaultMaxDNSRecords,
	subs:    make(map[chan DNSRecord]struct{}),
}

type dnsObserveKey struct{}

type dnsObserveState struct {
	cacheHit atomic.Bool
}

func withDNSObserved(ctx context.Context) (context.Context, *dnsObserveState) {
	st := &dnsObserveState{}
	return context.WithValue(ctx, dnsObserveKey{}, st), st
}

func getDNSObserveState(ctx context.Context) *dnsObserveState {
	if ctx == nil {
		return nil
	}
	st, _ := ctx.Value(dnsObserveKey{}).(*dnsObserveState)
	return st
}

func extractAnswers(resp *D.Msg) []string {
	if resp == nil || len(resp.Answer) == 0 {
		return []string{}
	}
	answers := make([]string, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		switch r := rr.(type) {
		case *D.A:
			answers = append(answers, r.A.String())
		case *D.AAAA:
			answers = append(answers, r.AAAA.String())
		case *D.CNAME:
			answers = append(answers, "CNAME "+strings.TrimSuffix(r.Target, "."))
		case *D.TXT:
			answers = append(answers, strings.Join(r.Txt, " "))
		case *D.MX:
			answers = append(answers, strings.TrimSuffix(r.Mx, "."))
		case *D.PTR:
			answers = append(answers, strings.TrimSuffix(r.Ptr, "."))
		case *D.HTTPS:
			target := strings.TrimSuffix(r.Target, ".")
			if target == "" {
				target = "."
			}
			answers = append(answers, "HTTPS "+target)
		default:
			hdrLen := len(rr.Header().String())
			full := rr.String()
			if len(full) > hdrLen {
				answers = append(answers, strings.TrimSpace(full[hdrLen:]))
			}
		}
	}
	return answers
}

func recordDNSQuery(source, dnsType string, req *D.Msg, resp *D.Msg, err error, elapsed time.Duration) {
	if req == nil || len(req.Question) == 0 {
		return
	}
	q := req.Question[0]
	domain := strings.TrimSuffix(q.Name, ".")
	if domain == "" {
		return
	}

	qType := D.TypeToString[q.Qtype]
	if qType == "" {
		qType = "UNKNOWN"
	}

	rcode := ""
	if resp != nil {
		rcode = D.RcodeToString[resp.Rcode]
	} else if err != nil {
		rcode = "ERROR"
	}

	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}

	if dnsType == "" {
		dnsType = "raw"
	}

	elapsedMs := math.Round(float64(elapsed.Microseconds())/10.0) / 100.0

	rec := DNSRecord{
		Time:      time.Now(),
		Domain:    domain,
		QType:     qType,
		Source:    source,
		DNSType:   dnsType,
		RCode:     rcode,
		Answers:   extractAnswers(resp),
		ElapsedMs: elapsedMs,
		Error:     errMsg,
	}

	defaultDNSRecordHub.publish(rec)
}

func (h *dnsRecordHub) publish(rec DNSRecord) {
	h.mu.Lock()
	h.nextID++
	rec.ID = h.nextID
	if len(h.records) >= h.maxSize {
		// Drop oldest entry to maintain bounded ring-like slice
		copy(h.records, h.records[1:])
		h.records[len(h.records)-1] = rec
	} else {
		h.records = append(h.records, rec)
	}
	for ch := range h.subs {
		select {
		case ch <- rec:
		default:
		}
	}
	h.mu.Unlock()
}

// RecentDNSRecords returns up to limit most recent DNS records, newest first.
func RecentDNSRecords(limit int) []DNSRecord {
	defaultDNSRecordHub.mu.RLock()
	defer defaultDNSRecordHub.mu.RUnlock()

	total := len(defaultDNSRecordHub.records)
	if limit <= 0 || limit > total {
		limit = total
	}
	out := make([]DNSRecord, 0, limit)
	for i := total - 1; i >= total-limit; i-- {
		out = append(out, defaultDNSRecordHub.records[i])
	}
	return out
}

// SubscribeDNSRecords subscribes to real-time DNS query records.
func SubscribeDNSRecords() chan DNSRecord {
	ch := make(chan DNSRecord, dnsSubBufferSize)
	defaultDNSRecordHub.mu.Lock()
	defaultDNSRecordHub.subs[ch] = struct{}{}
	defaultDNSRecordHub.mu.Unlock()
	return ch
}

// UnsubscribeDNSRecords unsubscribes a DNS record channel.
func UnsubscribeDNSRecords(ch chan DNSRecord) {
	defaultDNSRecordHub.mu.Lock()
	if _, ok := defaultDNSRecordHub.subs[ch]; ok {
		delete(defaultDNSRecordHub.subs, ch)
		close(ch)
	}
	defaultDNSRecordHub.mu.Unlock()
}

// ClearDNSRecords clears the in-memory DNS query history buffer.
func ClearDNSRecords() {
	defaultDNSRecordHub.mu.Lock()
	defaultDNSRecordHub.records = defaultDNSRecordHub.records[:0]
	defaultDNSRecordHub.mu.Unlock()
}
