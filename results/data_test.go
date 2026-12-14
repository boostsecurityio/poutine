package results

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFindingMetadataPreservesOpaqueData(t *testing.T) {
	const payload = `{"id":9007199254740993,"enabled":true,"missing":null,"items":[]}`
	input := FindingMeta{Path: "workflow.yml", Data: json.RawMessage(payload)}
	encoded, err := json.Marshal(input)
	require.NoError(t, err)
	var decoded FindingMeta
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	require.Equal(t, input, decoded)
	require.Contains(t, string(decoded.Data), "9007199254740993")
}

func TestFindingMetadataOmitsUnsetData(t *testing.T) {
	encoded, err := json.Marshal(FindingMeta{Path: "workflow.yml"})
	require.NoError(t, err)
	require.JSONEq(t, `{"path":"workflow.yml"}`, string(encoded))
}
