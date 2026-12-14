package opa

import (
	"testing"

	"github.com/boostsecurityio/poutine/models"
	"github.com/boostsecurityio/poutine/results"
	"github.com/stretchr/testify/require"
)

func TestStockQueryPreservesRuleData(t *testing.T) {
	engine, err := NewOpa(t.Context(), &models.Config{})
	require.NoError(t, err)
	var report results.FindingsResult
	err = engine.Eval(t.Context(), `data.poutine.queries.findings.result with data.rules as {
		"example": {
			"rule": {"id": "example", "level": "warning"},
			"results": [{"rule_id": "example", "purl": "pkg:github/example/repo",
				"meta": {"path": "workflow.yml", "data": {"id": 9007199254740993}}}]
		}
	}`, nil, &report)
	require.NoError(t, err)
	require.Len(t, report.Findings, 1)
	require.JSONEq(t, `{"id":9007199254740993}`, string(report.Findings[0].Meta.Data))
	require.Contains(t, string(report.Findings[0].Meta.Data), "9007199254740993")
}
