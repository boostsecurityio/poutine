package scm_domain

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckSameOriginRedirect(t *testing.T) {
	original, err := http.NewRequest(http.MethodGet, "https://scm.example.com/repo", nil)
	require.NoError(t, err)

	tests := []struct {
		name    string
		target  string
		allowed bool
	}{
		{"same origin", "https://scm.example.com/new-repo", true},
		{"explicit default port", "https://SCM.example.com:443/new-repo", true},
		{"different host", "https://other.example.com/repo", false},
		{"subdomain", "https://sub.scm.example.com/repo", false},
		{"different port", "https://scm.example.com:8443/repo", false},
		{"different scheme", "http://scm.example.com/repo", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, tc.target, nil)
			require.NoError(t, err)
			err = CheckSameOriginRedirect(request, []*http.Request{original})
			if tc.allowed {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "cross-origin")
			}
		})
	}

	chain := make([]*http.Request, 10)
	require.ErrorContains(t, CheckSameOriginRedirect(original, chain), "stopped after 10 redirects")
}
