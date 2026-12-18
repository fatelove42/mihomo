package route

import (
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/component/geodata"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

func geodataRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/geosite", listGeoSiteCodes)
	r.Get("/geosite/match", matchGeoSiteDomain)
	r.Get("/geosite/{code}", inspectGeoSiteCode)
	return r
}

func listGeoSiteCodes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	limit := 200
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		if parsed, err := strconv.Atoi(rawLimit); err == nil && parsed > 0 {
			limit = parsed
		}
	}

	items, total, err := geodata.ListGeoSiteCodes(q, limit)
	if err != nil {
		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, newError(err.Error()))
		return
	}

	render.JSON(w, r, render.M{
		"items": items,
		"total": total,
	})
}

func matchGeoSiteDomain(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("domain query parameter is required"))
		return
	}

	all := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("all")), "true") ||
		strings.TrimSpace(r.URL.Query().Get("all")) == "1"

	var matched []string
	if all && geodata.MrsMode() {
		matched = geodata.MatchAllMrsGeoSites(domain)
	} else {
		matched = geodata.MatchLoadedGeoSites(domain)
	}
	render.JSON(w, r, render.M{
		"domain":  domain,
		"matched": matched,
		"scope":   map[bool]string{true: "all", false: "loaded"}[all && geodata.MrsMode()],
	})
}

func inspectGeoSiteCode(w http.ResponseWriter, r *http.Request) {
	code := getEscapeParam(r, "code")
	q := r.URL.Query().Get("q")
	limit := 50
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		if parsed, err := strconv.Atoi(rawLimit); err == nil && parsed > 0 {
			limit = parsed
		}
	}

	res, err := geodata.InspectGeoSiteCode(code, q, limit)
	if err != nil {
		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	render.JSON(w, r, res)
}
