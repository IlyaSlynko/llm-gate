package main

import (
	"net/http"
	"net/url"
	"strings"
)

type routeSpec struct {
	multipart    bool
	noBackground bool
	ws           bool
	maxBody      int64   // multipart limit override; 0 = maxMultipartBody
	obj          objKind // files/batches: ownership-checked, see objects.go
	id           string  // object id from the path
}

type provider struct {
	name     string
	upstream *url.URL
	route    func(method, p string) (routeSpec, bool)
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func defaultProviders() map[string]*provider {
	return map[string]*provider{
		"openai":     {name: "openai", upstream: mustURL("https://api.openai.com"), route: openaiRoute},
		"openrouter": {name: "openrouter", upstream: mustURL("https://openrouter.ai"), route: openrouterRoute},
	}
}

// splitProvider maps /<provider>/<rest> to the provider name and the upstream path.
func splitProvider(p string) (string, string, bool) {
	name, rest, ok := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if !ok || name == "" || rest == "" {
		return "", "", false
	}
	return name, "/" + rest, true
}

func openaiRoute(method, p string) (routeSpec, bool) {
	switch method {
	case http.MethodPost:
		switch p {
		case "/v1/responses":
			return routeSpec{noBackground: true}, true
		case "/v1/chat/completions", "/v1/responses/input_tokens", "/v1/embeddings",
			"/v1/audio/speech", "/v1/images/generations", "/v1/moderations":
			return routeSpec{}, true
		case "/v1/audio/transcriptions", "/v1/audio/translations", "/v1/images/edits", "/v1/images/variations":
			return routeSpec{multipart: true}, true
		case "/v1/files":
			return routeSpec{multipart: true, maxBody: maxFileUploadBody, obj: objFileUpload}, true
		case "/v1/batches":
			return routeSpec{obj: objBatchCreate}, true
		}
		if id, ok := objectPath(p, "/v1/batches/", "/cancel"); ok {
			return routeSpec{obj: objBatchCancel, id: id}, true
		}
	case http.MethodGet:
		if p == "/v1/models" {
			return routeSpec{}, true
		}
		if rest, ok := strings.CutPrefix(p, "/v1/models/"); ok && rest != "" && !strings.Contains(rest, "/") {
			return routeSpec{}, true
		}
		if p == "/v1/realtime" {
			return routeSpec{ws: true}, true
		}
		switch p {
		case "/v1/files":
			return routeSpec{obj: objFilesList}, true
		case "/v1/batches":
			return routeSpec{obj: objBatchesList}, true
		}
		if id, ok := objectPath(p, "/v1/files/", "/content"); ok {
			return routeSpec{obj: objFileContent, id: id}, true
		}
		if id, ok := objectPath(p, "/v1/files/", ""); ok {
			return routeSpec{obj: objFileGet, id: id}, true
		}
		if id, ok := objectPath(p, "/v1/batches/", ""); ok {
			return routeSpec{obj: objBatchGet, id: id}, true
		}
	case http.MethodDelete:
		if id, ok := objectPath(p, "/v1/files/", ""); ok {
			return routeSpec{obj: objFileDelete, id: id}, true
		}
	}
	return routeSpec{}, false
}

// OpenRouter: inference, decision-model endpoints, model catalog and the caller's own key info.
// Key management, credits, activity and generation lookups are account-wide and stay closed.
func openrouterRoute(method, p string) (routeSpec, bool) {
	switch method {
	case http.MethodPost:
		switch p {
		case "/api/v1/responses":
			return routeSpec{noBackground: true}, true
		case "/api/v1/chat/completions", "/api/v1/completions", "/api/v1/embeddings",
			"/api/alpha/decisions", "/api/v1/systemone":
			return routeSpec{}, true
		}
	case http.MethodGet:
		if p == "/api/v1/key" || p == "/api/v1/models" {
			return routeSpec{}, true
		}
		if rest, ok := strings.CutPrefix(p, "/api/v1/models/"); ok && rest != "" && strings.Count(rest, "/") <= 2 {
			return routeSpec{}, true
		}
	}
	return routeSpec{}, false
}
