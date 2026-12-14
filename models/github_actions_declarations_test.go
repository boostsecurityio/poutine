package models

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestDefaultShellsRemainExplicitDeclarations(t *testing.T) {
	var workflow GithubActionsWorkflow
	require.NoError(t, yaml.Unmarshal([]byte(`on: push
defaults:
  run:
    shell: bash
jobs:
  configured:
    defaults:
      run:
        shell: pwsh
  inherited:
    runs-on: windows-latest
`), &workflow))
	require.Equal(t, "bash", *workflow.Defaults.Run.Shell)
	require.Equal(t, "pwsh", *workflow.Jobs[0].Defaults.Run.Shell)
	require.Nil(t, workflow.Jobs[1].Defaults)

	workflow = GithubActionsWorkflow{}
	require.NoError(t, yaml.Unmarshal([]byte("on: push\njobs: {build: {runs-on: windows-latest}}"), &workflow))
	require.Nil(t, workflow.Defaults)
	require.Nil(t, workflow.Jobs[0].Defaults)
}
