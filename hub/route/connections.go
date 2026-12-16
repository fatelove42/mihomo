package route

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

func connectionRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getConnections)
	r.Post("/probe", probeConnectionTarget)
	r.Delete("/", closeAllConnections)
	r.Delete("/{id}", closeConnection)
	return r
}

func getConnections(w http.ResponseWriter, r *http.Request) {
	if !(r.Header.Get("Upgrade") == "websocket") {
		snapshot := statistic.DefaultManager.Snapshot()
		render.JSON(w, r, snapshot)
		return
	}

	conn, _, err := wsUpgrade(r, w)
	if err != nil {
		return
	}

	intervalStr := r.URL.Query().Get("interval")
	interval := 1000
	if intervalStr != "" {
		t, err := strconv.Atoi(intervalStr)
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}

		interval = t
	}

	buf := &bytes.Buffer{}
	sendSnapshot := func() error {
		buf.Reset()
		snapshot := statistic.DefaultManager.Snapshot()
		if err := json.NewEncoder(buf).Encode(snapshot); err != nil {
			return err
		}

		return wsWriteServerText(conn, buf.Bytes())
	}

	if err := sendSnapshot(); err != nil {
		return
	}

	tick := time.NewTicker(time.Millisecond * time.Duration(interval))
	defer tick.Stop()
	for range tick.C {
		if err := sendSnapshot(); err != nil {
			break
		}
	}
}

func closeConnection(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if c := statistic.DefaultManager.Get(id); c != nil {
		_ = c.Close()
	}
	render.NoContent(w, r)
}

func closeAllConnections(w http.ResponseWriter, r *http.Request) {
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		_ = c.Close()
		return true
	})
	render.NoContent(w, r)
}

type connectionProbeResult struct {
	Proxy   string `json:"proxy"`
	OK      bool   `json:"ok"`
	DelayMs int64  `json:"delayMs"`
	Error   string `json:"error,omitempty"`
}

func probeConnectionTarget(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host    string   `json:"host"`
		IP      string   `json:"ip"`
		Port    uint16   `json:"port"`
		Proxies []string `json:"proxies"`
		Timeout int      `json:"timeout"`
	}
	if err := render.DecodeJSON(io.LimitReader(r.Body, 64*1024), &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	host := strings.TrimSpace(req.Host)
	ipStr := strings.TrimSpace(req.IP)
	if host == "" && ipStr == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("host or ip is required"))
		return
	}
	port := req.Port
	if port == 0 {
		port = 443
	}

	timeoutMs := req.Timeout
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}
	if timeoutMs < 500 {
		timeoutMs = 500
	}
	if timeoutMs > 10000 {
		timeoutMs = 10000
	}

	proxyNames := req.Proxies
	if len(proxyNames) == 0 {
		proxyNames = []string{"DIRECT"}
	}
	if len(proxyNames) > 8 {
		proxyNames = proxyNames[:8]
	}

	var dstIP netip.Addr
	if ipStr != "" {
		if parsed, err := netip.ParseAddr(ipStr); err == nil {
			dstIP = parsed.Unmap()
		}
	}
	if host != "" {
		if parsed, err := netip.ParseAddr(host); err == nil {
			dstIP = parsed.Unmap()
			host = ""
		}
	}

	allProxies := tunnel.Proxies()
	results := make([]connectionProbeResult, len(proxyNames))
	var wg sync.WaitGroup

	for i, name := range proxyNames {
		wg.Add(1)
		go func(idx int, proxyName string) {
			defer wg.Done()
			p, ok := allProxies[proxyName]
			if !ok {
				results[idx] = connectionProbeResult{
					Proxy: proxyName,
					OK:    false,
					Error: "proxy not found",
				}
				return
			}

			meta := &C.Metadata{
				NetWork: C.TCP,
				Host:    host,
				DstIP:   dstIP,
				DstPort: port,
			}

			ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutMs)*time.Millisecond)
			defer cancel()

			start := time.Now()
			conn, err := p.DialContext(ctx, meta)
			elapsed := time.Since(start).Milliseconds()
			if elapsed <= 0 {
				elapsed = 1
			}
			if err != nil {
				results[idx] = connectionProbeResult{
					Proxy:   proxyName,
					OK:      false,
					DelayMs: elapsed,
					Error:   err.Error(),
				}
				return
			}
			_ = conn.Close()
			results[idx] = connectionProbeResult{
				Proxy:   proxyName,
				OK:      true,
				DelayMs: elapsed,
			}
		}(i, name)
	}
	wg.Wait()

	target := host
	if target == "" {
		target = ipStr
	}
	render.JSON(w, r, render.M{
		"target":  target + ":" + strconv.Itoa(int(port)),
		"results": results,
	})
}
