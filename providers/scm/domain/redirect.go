package scm_domain

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// CheckSameOriginRedirect keeps authenticated SCM requests on their original
// origin and preserves the HTTP client's default redirect limit.
func CheckSameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	origin := via[0].URL
	if req.URL.Scheme != origin.Scheme ||
		!strings.EqualFold(req.URL.Hostname(), origin.Hostname()) ||
		originPort(req.URL) != originPort(origin) {
		return errors.New("cross-origin SCM redirect blocked")
	}
	return nil
}

func originPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch u.Scheme {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}
