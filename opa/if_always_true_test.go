package opa

import (
	"context"
	"testing"

	"github.com/boostsecurityio/poutine/models"
	"github.com/boostsecurityio/poutine/results"
	"github.com/stretchr/testify/require"
)

// The runner ends an expression at the first `}}` outside a quoted string.
// Anything after it turns the condition into a non-empty string, which is
// always true.
func TestIfAlwaysTrue(t *testing.T) {
	ctx := context.Background()
	o, err := NewOpa(ctx, models.DefaultConfig())
	require.NoError(t, err)

	cases := []struct {
		name     string
		ifCond   string
		jobLevel bool
		findings int
	}{
		{"plain expression", "${{ a }}", false, 0},
		{"trailing literal after expression", "${{ a }}}}", false, 1},
		{"trailing literal with space", "${{ a }} }}", false, 1},
		{"trailing literal without space", "${{ success() }}x}}", false, 1},
		{"multiple expressions", "${{ a }} ${{ b }}", false, 1},
		{"no expression", "always()", false, 0},
		{"closing braces in a string", `${{ fromJSON('{"a":{"b":true}}').a.b }}`, false, 0},
		{"expression syntax in a string", `${{ contains(github.event.comment.body, '${{ x }}') }}`, false, 0},
		{"trailing literal after a string", "${{ a == '}}' }}}}", false, 1},
		{"trailing literal job level", "${{ a }}}}", true, 1},
	}

	for _, tc := range cases {
		name := "step"
		if tc.jobLevel {
			name = "job"
		}
		t.Run(name+"/"+tc.name, func(t *testing.T) {
			ifCond := tc.ifCond
			var steps []interface{}
			if tc.jobLevel {
				steps = []interface{}{map[string]interface{}{
					"uses": "actions/checkout@v4",
				}}
			} else {
				steps = []interface{}{map[string]interface{}{
					"if":    ifCond,
					"lines": map[string]interface{}{"if": 10},
				}}
			}
			job := map[string]interface{}{
				"id":    "build",
				"steps": steps,
			}
			if tc.jobLevel {
				job["if"] = ifCond
				job["lines"] = map[string]interface{}{"if": 3}
			}
			pkg := map[string]interface{}{
				"purl":              "pkg:github/example/project",
				"package_namespace": "example",
				"source_git_repo":   "https://github.com/example/project",
				"source_git_ref":    "main",
			}
			pkg["github_actions_workflows"] = []interface{}{map[string]interface{}{
				"path":   ".github/workflows/ci.yml",
				"events": []interface{}{map[string]interface{}{"name": "push"}},
				"jobs":   []interface{}{job},
			}}
			input := map[string]interface{}{"packages": []interface{}{pkg}}
			var findings []results.Finding
			err := o.Eval(ctx, "data.rules.if_always_true.results", input, &findings)
			require.NoError(t, err)
			require.Len(t, findings, tc.findings)
			if tc.findings > 0 {
				require.Equal(t, "if_always_true", findings[0].RuleId)
				require.Equal(t, "build", findings[0].Meta.Job)
			}
		})
	}
}
