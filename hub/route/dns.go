package route

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/component/resolver"
	mihomoDNS "github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/hub/executor"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/miekg/dns"
	"github.com/samber/lo"
)

func dnsRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/query", queryDNS)
	r.Get("/records", getDNSRecords)
	r.Get("/stream", streamDNSRecords)
	r.Get("/policies", getDNSPolicies)
	if !embedMode {
		r.Delete("/records", clearDNSRecords)
		r.Put("/policies", updateDNSPolicies)
		r.Post("/policies/quick", quickAddDNSPolicy)
	}
	return r
}

func queryDNS(w http.ResponseWriter, r *http.Request) {
	if resolver.DefaultResolver == nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, newError("DNS section is disabled"))
		return
	}

	name := r.URL.Query().Get("name")
	qTypeStr, _ := lo.Coalesce(r.URL.Query().Get("type"), "A")

	qType, exist := dns.StringToType[qTypeStr]
	if !exist {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("invalid query type"))
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), resolver.DefaultDNSTimeout)
	defer cancel()

	msg := dns.Msg{}
	msg.SetQuestion(dns.Fqdn(name), qType)
	resp, err := resolver.DefaultResolver.ExchangeContext(ctx, &msg)
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, newError(err.Error()))
		return
	}

	responseData := render.M{
		"Status":   resp.Rcode,
		"Question": resp.Question,
		"TC":       resp.Truncated,
		"RD":       resp.RecursionDesired,
		"RA":       resp.RecursionAvailable,
		"AD":       resp.AuthenticatedData,
		"CD":       resp.CheckingDisabled,
	}

	rr2Json := func(rr dns.RR, _ int) render.M {
		header := rr.Header()
		return render.M{
			"name": header.Name,
			"type": header.Rrtype,
			"TTL":  header.Ttl,
			"data": lo.Substring(rr.String(), len(header.String()), math.MaxUint),
		}
	}

	if len(resp.Answer) > 0 {
		responseData["Answer"] = lo.Map(resp.Answer, rr2Json)
	}
	if len(resp.Ns) > 0 {
		responseData["Authority"] = lo.Map(resp.Ns, rr2Json)
	}
	if len(resp.Extra) > 0 {
		responseData["Additional"] = lo.Map(resp.Extra, rr2Json)
	}

	render.JSON(w, r, responseData)
}

func getDNSRecords(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		if parsed, err := strconv.Atoi(rawLimit); err == nil && parsed > 0 {
			limit = parsed
		}
	}

	qFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	typeFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))

	records := mihomoDNS.RecentDNSRecords(limit)
	if qFilter != "" || typeFilter != "" {
		filtered := make([]mihomoDNS.DNSRecord, 0, len(records))
		for _, rec := range records {
			if typeFilter != "" && strings.ToLower(rec.DNSType) != typeFilter {
				continue
			}
			if qFilter != "" {
				matched := strings.Contains(strings.ToLower(rec.Domain), qFilter) ||
					strings.Contains(strings.ToLower(rec.QType), qFilter) ||
					strings.Contains(strings.ToLower(rec.RCode), qFilter)
				if !matched {
					for _, ans := range rec.Answers {
						if strings.Contains(strings.ToLower(ans), qFilter) {
							matched = true
							break
						}
					}
				}
				if !matched {
					continue
				}
			}
			filtered = append(filtered, rec)
		}
		records = filtered
	}

	render.JSON(w, r, render.M{
		"records": records,
	})
}

func clearDNSRecords(w http.ResponseWriter, r *http.Request) {
	mihomoDNS.ClearDNSRecords()
	render.NoContent(w, r)
}

func streamDNSRecords(w http.ResponseWriter, r *http.Request) {
	var wsConn net.Conn
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		var err error
		wsConn, _, err = wsUpgrade(r, w)
		if err != nil {
			return
		}
		defer wsConn.Close()
	} else {
		w.Header().Set("Content-Type", "application/json")
		render.Status(r, http.StatusOK)
	}

	sub := mihomoDNS.SubscribeDNSRecords()
	defer mihomoDNS.UnsubscribeDNSRecords(sub)

	done := make(chan struct{})
	if wsConn != nil {
		go func() {
			defer close(done)
			tmp := make([]byte, 512)
			for {
				if _, err := wsConn.Read(tmp); err != nil {
					return
				}
			}
		}()
	}

	buf := &bytes.Buffer{}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-done:
			return
		case rec, ok := <-sub:
			if !ok {
				return
			}
			buf.Reset()
			if err := json.NewEncoder(buf).Encode(rec); err != nil {
				return
			}
			var err error
			if wsConn == nil {
				_, err = w.Write(buf.Bytes())
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			} else {
				err = wsWriteServerText(wsConn, buf.Bytes())
			}
			if err != nil {
				return
			}
		}
	}
}

func getDNSPolicies(w http.ResponseWriter, r *http.Request) {
	state, err := executor.GetDNSPolicies()
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	if embedMode {
		state.Editable = false
		state.Persistable = false
		state.Reason = "editing DNS policies is disabled in embed mode"
	}
	render.JSON(w, r, state)
}

func updateDNSPolicies(w http.ResponseWriter, r *http.Request) {
	var req executor.UpdateDNSPoliciesRequest
	if err := render.DecodeJSON(io.LimitReader(r.Body, maxRuleEditBodyBytes), &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	state, err := executor.UpdateDNSPolicies(req)
	if err != nil {
		writeExecutorEditError(w, r, err)
		return
	}
	render.JSON(w, r, state)
}

func quickAddDNSPolicy(w http.ResponseWriter, r *http.Request) {
	var req executor.QuickDNSPolicyRequest
	if err := render.DecodeJSON(io.LimitReader(r.Body, maxRuleEditBodyBytes), &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	state, err := executor.QuickAddDNSPolicy(req)
	if err != nil {
		writeExecutorEditError(w, r, err)
		return
	}
	render.JSON(w, r, state)
}
