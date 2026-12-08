package cmd

import (
	"context"
	"testing"

	"github.com/boostsecurityio/poutine/models"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/require"
)

func TestMCPSCMConfig(t *testing.T) {
	t.Setenv("GH_TOKEN", "github-test-token")
	t.Setenv("GL_TOKEN", "")

	github, err := newMCPSCMConfig("github", "", "")
	require.NoError(t, err)
	require.Equal(t, "github.com", github.baseURL)
	require.Equal(t, "github-test-token", github.token)

	gitlab, err := newMCPSCMConfig("gitlab", "", "")
	require.NoError(t, err)
	require.Equal(t, "gitlab.com", gitlab.baseURL)
	require.Empty(t, gitlab.token, "GitLab must use its own credential")

	t.Setenv("GL_TOKEN", "gitlab-test-token")
	gitlab, err = newMCPSCMConfig("gitlab", "", "")
	require.NoError(t, err)
	require.Equal(t, "gitlab-test-token", gitlab.token)

	gitlab, err = newMCPSCMConfig("gitlab", "gitlab.example.com:8443", "explicit-test-token")
	require.NoError(t, err)
	require.Equal(t, "gitlab.example.com:8443", gitlab.baseURL)
	require.Equal(t, "explicit-test-token", gitlab.token)
}

func TestMCPRemoteToolsRejectDestinationOverrides(t *testing.T) {
	tools := []struct {
		name    string
		handler func(context.Context, mcp.CallToolRequest, *models.Config, mcpSCMConfig) (*mcp.CallToolResult, error)
	}{
		{"analyze_repo", handleAnalyzeRepo},
		{"analyze_org", handleAnalyzeOrg},
		{"analyze_repo_stale_branches", handleAnalyzeStaleBranches},
	}

	for _, tool := range tools {
		t.Run(tool.name, func(t *testing.T) {
			scmConfig, err := newMCPSCMConfig("github", "", "test-token")
			require.NoError(t, err)

			tests := []struct {
				name  string
				field string
				value any
			}{
				{"different provider", "scm_provider", "gitlab"},
				{"different host", "scm_base_url", "https://other.example.com"},
				{"different port", "scm_base_url", "https://github.com:8443"},
				{"invalid type", "scm_base_url", true},
			}
			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					request := NewCallToolRequest(tool.name, map[string]any{
						"repo":   "org/repo",
						"org":    "org",
						tc.field: tc.value,
					})
					result, err := tool.handler(context.Background(), request, models.DefaultConfig(), scmConfig)
					require.NoError(t, err)
					require.True(t, result.IsError)
					require.Contains(t, extractTextFromContent(t, result.Content[0]), tc.field+" must match")
				})
			}
		})
	}
}

func TestMCPAnalyzerUsesStartupDestination(t *testing.T) {
	scmConfig, err := newMCPSCMConfig("gitlab", "gitlab.example.com:8443", "test-token")
	require.NoError(t, err)

	for _, args := range []map[string]any{
		nil,
		{"scm_provider": "", "scm_base_url": ""},
		{"scm_provider": "gitlab", "scm_base_url": "https://gitlab.example.com:8443/"},
	} {
		request := NewCallToolRequest("analyze_repo", args)
		analyzer, err := scmConfig.newAnalyzer(context.Background(), request, "analyze_repo", models.DefaultConfig())
		require.NoError(t, err)
		require.Equal(t, "gitlab", analyzer.ScmClient.GetProviderName())
		require.Equal(t, "gitlab.example.com:8443", analyzer.ScmClient.GetProviderBaseURL())
		require.Equal(t, "test-token", analyzer.ScmClient.GetToken())
	}
}
