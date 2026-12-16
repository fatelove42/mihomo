package route

import (
	"context"
	"errors"
	"io"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/hub/executor"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/samber/lo"
)

func proxyProviderRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getProviders)

	r.Route("/{providerName}", func(r chi.Router) {
		r.Use(parseProviderName, findProviderByName)
		r.Get("/", getProvider)
		r.Put("/", updateProvider)
		r.Get("/healthcheck", healthCheckProvider)
		r.Mount("/", proxyProviderProxyRouter())
	})
	return r
}

func proxyProviderProxyRouter() http.Handler {
	r := chi.NewRouter()
	r.Route("/{name}", func(r chi.Router) {
		r.Use(parseProxyName, findProviderProxyByName)
		r.Get("/", getProxy)
		r.Get("/healthcheck", getProxyDelay)
	})
	return r
}

func getProviders(w http.ResponseWriter, r *http.Request) {
	providers := tunnel.Providers()
	render.JSON(w, r, render.M{
		"providers": providers,
	})
}

func getProvider(w http.ResponseWriter, r *http.Request) {
	provider := r.Context().Value(CtxKeyProvider).(P.ProxyProvider)
	render.JSON(w, r, provider)
}

func updateProvider(w http.ResponseWriter, r *http.Request) {
	provider := r.Context().Value(CtxKeyProvider).(P.ProxyProvider)
	if err := provider.Update(); err != nil {
		render.Status(r, http.StatusServiceUnavailable)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	render.NoContent(w, r)
}

func healthCheckProvider(w http.ResponseWriter, r *http.Request) {
	provider := r.Context().Value(CtxKeyProvider).(P.ProxyProvider)
	provider.HealthCheck()
	render.NoContent(w, r)
}

func parseProviderName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := getEscapeParam(r, "providerName")
		ctx := context.WithValue(r.Context(), CtxKeyProviderName, name)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func findProviderByName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.Context().Value(CtxKeyProviderName).(string)
		providers := tunnel.Providers()
		provider, exist := providers[name]
		if !exist {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, ErrNotFound)
			return
		}

		ctx := context.WithValue(r.Context(), CtxKeyProvider, provider)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func findProviderProxyByName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var (
			name = r.Context().Value(CtxKeyProxyName).(string)
			pd   = r.Context().Value(CtxKeyProvider).(P.ProxyProvider)
		)
		proxy, exist := lo.Find(pd.Proxies(), func(proxy C.Proxy) bool {
			return proxy.Name() == name
		})

		if !exist {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, ErrNotFound)
			return
		}

		ctx := context.WithValue(r.Context(), CtxKeyProxy, proxy)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func ruleProviderRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getRuleProviders)
	r.Get("/raw", getRawRuleProviders)
	if !embedMode {
		r.Post("/", createLiveRuleProvider)
	}
	r.Route("/{name}", func(r chi.Router) {
		r.Use(parseRuleProviderName, findRuleProviderByName)
		r.Put("/", updateRuleProvider)
		r.Get("/content", getRuleProviderContent)
		if !embedMode {
			r.Put("/content", updateRuleProviderContent)
			r.Post("/items", appendRuleProviderItems)
			r.Delete("/", deleteLiveRuleProvider)
		}
	})
	return r
}

func getRuleProviders(w http.ResponseWriter, r *http.Request) {
	ruleProviders := tunnel.RuleProviders()
	render.JSON(w, r, render.M{
		"providers": ruleProviders,
	})
}

func updateRuleProvider(w http.ResponseWriter, r *http.Request) {
	provider := r.Context().Value(CtxKeyProvider).(P.RuleProvider)
	if err := provider.Update(); err != nil {
		render.Status(r, http.StatusServiceUnavailable)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	render.NoContent(w, r)
}

func writeProviderEditError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, RP.ErrProviderConflict):
		render.Status(r, http.StatusConflict)
	case errors.Is(err, RP.ErrProviderNotEditable):
		render.Status(r, http.StatusBadRequest)
	default:
		render.Status(r, http.StatusBadRequest)
	}
	render.JSON(w, r, newError(err.Error()))
}

func getRuleProviderContent(w http.ResponseWriter, r *http.Request) {
	provider := r.Context().Value(CtxKeyProvider).(P.RuleProvider)
	editable, ok := provider.(RP.EditableRuleProvider)
	if !ok || !editable.Editable() {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(RP.ErrProviderNotEditable.Error()))
		return
	}
	content, err := editable.GetContent()
	if err != nil {
		writeProviderEditError(w, r, err)
		return
	}
	if embedMode {
		content.Editable = false
	}
	render.JSON(w, r, content)
}

func updateRuleProviderContent(w http.ResponseWriter, r *http.Request) {
	provider := r.Context().Value(CtxKeyProvider).(P.RuleProvider)
	editable, ok := provider.(RP.EditableRuleProvider)
	if !ok || !editable.Editable() {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(RP.ErrProviderNotEditable.Error()))
		return
	}

	var req struct {
		Content *string  `json:"content"`
		Items   []string `json:"items"`
		Hash    string   `json:"hash"`
	}
	if err := render.DecodeJSON(io.LimitReader(r.Body, maxRuleEditBodyBytes), &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	var (
		res *RP.RuleProviderContent
		err error
	)
	if req.Content != nil {
		res, err = editable.UpdateRawContent(*req.Content, req.Hash)
	} else {
		res, err = editable.UpdateItems(req.Items, req.Hash)
	}
	if err != nil {
		writeProviderEditError(w, r, err)
		return
	}

	render.JSON(w, r, res)
}

func appendRuleProviderItems(w http.ResponseWriter, r *http.Request) {
	provider := r.Context().Value(CtxKeyProvider).(P.RuleProvider)
	editable, ok := provider.(RP.EditableRuleProvider)
	if !ok || !editable.Editable() {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(RP.ErrProviderNotEditable.Error()))
		return
	}

	var req struct {
		Items       []string `json:"items"`
		Deduplicate *bool    `json:"deduplicate"`
	}
	if err := render.DecodeJSON(io.LimitReader(r.Body, maxRuleEditBodyBytes), &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	dedup := true
	if req.Deduplicate != nil {
		dedup = *req.Deduplicate
	}

	added, res, err := editable.AppendItems(req.Items, dedup)
	if err != nil {
		writeProviderEditError(w, r, err)
		return
	}

	render.JSON(w, r, render.M{
		"added":    added,
		"provider": res,
	})
}

func getRawRuleProviders(w http.ResponseWriter, r *http.Request) {
	state, err := executor.GetRawRuleProviders()
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	if embedMode {
		state.Editable = false
		state.Persistable = false
		state.Reason = "editing rule providers is disabled in embed mode"
	}
	render.JSON(w, r, state)
}

func createLiveRuleProvider(w http.ResponseWriter, r *http.Request) {
	var req executor.CreateRuleProviderRequest
	if err := render.DecodeJSON(io.LimitReader(r.Body, maxRuleEditBodyBytes), &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	state, err := executor.CreateLiveRuleProvider(req)
	if err != nil {
		writeExecutorEditError(w, r, err)
		return
	}
	render.JSON(w, r, state)
}

func deleteLiveRuleProvider(w http.ResponseWriter, r *http.Request) {
	name := r.Context().Value(CtxKeyProviderName).(string)
	persist := r.URL.Query().Get("persist") != "false"
	state, err := executor.DeleteLiveRuleProvider(name, persist)
	if err != nil {
		writeExecutorEditError(w, r, err)
		return
	}
	render.JSON(w, r, state)
}

func parseRuleProviderName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := getEscapeParam(r, "name")
		ctx := context.WithValue(r.Context(), CtxKeyProviderName, name)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func findRuleProviderByName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.Context().Value(CtxKeyProviderName).(string)
		providers := tunnel.RuleProviders()
		provider, exist := providers[name]
		if !exist {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, ErrNotFound)
			return
		}

		ctx := context.WithValue(r.Context(), CtxKeyProvider, provider)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
