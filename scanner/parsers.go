package scanner

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/boostsecurityio/poutine/models"
	"github.com/rs/zerolog/log"
	"gopkg.in/yaml.v3"
)

// Parser path patterns are stateless and safe for concurrent use, so they are
// compiled once at package init rather than per-parser-construction (which used
// to recompile all five on every repo scan).
var (
	yamlErrorLinePattern         = regexp.MustCompile(`line (\d+)`)
	githubActionsMetadataPattern = regexp.MustCompile(`(^|/)action\.ya?ml$`)
	githubWorkflowPattern        = regexp.MustCompile(`^\.github/workflows/[^/]+\.ya?ml$`)
	azurePipelinesPattern        = regexp.MustCompile(`\.?azure-pipelines(-.+)?\.ya?ml$`)
	gitlabCiPattern              = regexp.MustCompile(`\.?gitlab-ci(-.+)?\.ya?ml$`)
	tektonPattern                = regexp.MustCompile(`^\.tekton/[^/]+\.ya?ml$`)
)

type GithubActionsMetadataParser struct {
	pattern *regexp.Regexp
}

func NewGithubActionsMetadataParser() *GithubActionsMetadataParser {
	return &GithubActionsMetadataParser{
		pattern: githubActionsMetadataPattern,
	}
}

func (p *GithubActionsMetadataParser) MatchPattern() *regexp.Regexp {
	return p.pattern
}

func (p *GithubActionsMetadataParser) Parse(filePath string, scanningPath string, pkgInsights *models.PackageInsights) error {
	relPath, err := relativeSlashPath(scanningPath, filePath)
	if err != nil {
		return err
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}

	return p.ParseFromMemory(data, relPath, pkgInsights)
}

func (p *GithubActionsMetadataParser) ParseFromMemory(data []byte, filePath string, pkgInsights *models.PackageInsights) error {
	var meta models.GithubActionsMetadata
	err := yaml.Unmarshal(data, &meta)
	if err != nil {
		log.Debug().Err(err).Str("file", filePath).Msg("failed to unmarshal YAML file")
		line := 1
		if match := yamlErrorLinePattern.FindStringSubmatch(err.Error()); len(match) > 1 {
			line, _ = strconv.Atoi(match[1])
		}
		pkgInsights.WorkflowParseErrors = append(pkgInsights.WorkflowParseErrors, models.WorkflowParseError{Path: filePath, Reason: "yaml_decode_error", Message: err.Error(), Line: line})
		return nil
	}

	if meta.IsValid() {
		meta.Path = filePath
		pkgInsights.GithubActionsMetadata = append(pkgInsights.GithubActionsMetadata, meta)
	} else {
		log.Debug().Str("file", filePath).Msg("invalid GitHub Actions metadata")
		pkgInsights.WorkflowParseErrors = append(pkgInsights.WorkflowParseErrors, models.WorkflowParseError{Path: filePath, Name: meta.Name, Reason: "missing_action_runtime", Message: "Poutine could not find action runtime", Line: 1})
	}

	return nil
}

type GithubActionWorkflowParser struct {
	pattern *regexp.Regexp
}

func NewGithubActionWorkflowParser() *GithubActionWorkflowParser {
	return &GithubActionWorkflowParser{
		pattern: githubWorkflowPattern,
	}
}

func (p *GithubActionWorkflowParser) MatchPattern() *regexp.Regexp {
	return p.pattern
}

func (p *GithubActionWorkflowParser) Parse(filePath string, scanningPath string, pkgInsights *models.PackageInsights) error {
	relPath, err := relativeSlashPath(scanningPath, filePath)
	if err != nil {
		return err
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}

	return p.ParseFromMemory(data, relPath, pkgInsights)
}

func (p *GithubActionWorkflowParser) ParseFromMemory(data []byte, filePath string, pkgInsights *models.PackageInsights) error {
	workflow := models.GithubActionsWorkflow{Path: filePath}
	var reason, message string
	line := 1
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		log.Debug().Err(err).Str("file", filePath).Msg("failed to unmarshal yaml file")
		reason = "yaml_decode_error"
		message = err.Error()
		if match := yamlErrorLinePattern.FindStringSubmatch(message); len(match) > 1 {
			line, _ = strconv.Atoi(match[1])
		}
	} else if workflow.IsValid() {
		pkgInsights.GithubActionsWorkflows = append(pkgInsights.GithubActionsWorkflows, workflow)
	} else {
		log.Debug().Str("file", filePath).Msg("failed to parse github actions workflow")
		reason = "missing_jobs_or_events"
		message = "Poutine could not find workflow jobs or events"
	}
	if reason != "" {
		pkgInsights.WorkflowParseErrors = append(pkgInsights.WorkflowParseErrors, models.WorkflowParseError{
			Path: filePath, Name: workflow.Name, Reason: reason, Message: message, Line: line,
		})
	}

	return nil
}

type AzurePipelinesParser struct {
	pattern *regexp.Regexp
}

func NewAzurePipelinesParser() *AzurePipelinesParser {
	return &AzurePipelinesParser{
		pattern: azurePipelinesPattern,
	}
}

func (p *AzurePipelinesParser) MatchPattern() *regexp.Regexp {
	return p.pattern
}

func (p *AzurePipelinesParser) Parse(filePath string, scanningPath string, pkgInsights *models.PackageInsights) error {
	relPath, err := relativeSlashPath(scanningPath, filePath)
	if err != nil {
		return err
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	return p.ParseFromMemory(data, relPath, pkgInsights)
}

func (p *AzurePipelinesParser) ParseFromMemory(data []byte, filePath string, pkgInsights *models.PackageInsights) error {
	pipeline := models.AzurePipeline{}
	err := yaml.Unmarshal(data, &pipeline)
	if err != nil {
		log.Debug().Err(err).Str("file", filePath).Msg("failed to unmarshal yaml file")
		return nil
	}

	if pipeline.IsValid() {
		pipeline.Path = filePath
		pkgInsights.AzurePipelines = append(pkgInsights.AzurePipelines, pipeline)
	} else {
		log.Debug().Str("file", filePath).Msg("failed to parse azure pipeline")
	}
	return nil
}

const MAX_DEPTH = 150

type GitlabCiParser struct {
	pattern *regexp.Regexp
}

func NewGitlabCiParser() *GitlabCiParser {
	return &GitlabCiParser{
		pattern: gitlabCiPattern,
	}
}

func (p *GitlabCiParser) MatchPattern() *regexp.Regexp {
	return p.pattern
}

func (p *GitlabCiParser) Parse(filePath string, scanningPath string, pkgInsights *models.PackageInsights) error {
	files := map[string]bool{}
	queue := []string{"/.gitlab-ci.yml"}
	configs := []models.GitlabciConfig{}

	for len(queue) > 0 && len(configs) < MAX_DEPTH {
		repoPath := filepath.Join("/", queue[0])
		configPath := filepath.Join(scanningPath, repoPath)
		queue = queue[1:]

		if files[repoPath] {
			continue
		}

		files[repoPath] = true

		if strings.Contains(repoPath, "*") || strings.Contains(repoPath, "$") {
			continue
		}

		data, err := os.ReadFile(configPath)
		if err != nil {
			// skip missing files
			continue
		}

		config, err := models.ParseGitlabciConfig(data)
		if err != nil {
			log.Debug().Err(err).Str("file", repoPath).Msg("failed to parse gitlabci config")
			continue
		}

		config.Path = repoPath[1:]
		for _, include := range config.Include {
			if include.Local == "" {
				continue
			}
			queue = append(queue, include.Local)
		}

		configs = append(configs, *config)
	}

	pkgInsights.GitlabciConfigs = append(pkgInsights.GitlabciConfigs, configs...)

	return nil
}

func (p *GitlabCiParser) ParseFromMemory(data []byte, filePath string, pkgInsights *models.PackageInsights) error {
	config, err := models.ParseGitlabciConfig(data)
	if err != nil {
		log.Debug().Err(err).Str("file", filePath).Msg("failed to parse gitlabci config")
		return nil
	}
	config.Path = filePath

	pkgInsights.GitlabciConfigs = append(pkgInsights.GitlabciConfigs, *config)
	return nil
}

type PipelineAsCodeTektonParser struct {
	pattern *regexp.Regexp
}

func NewPipelineAsCodeTektonParser() *PipelineAsCodeTektonParser {
	return &PipelineAsCodeTektonParser{
		pattern: tektonPattern,
	}
}

func (p *PipelineAsCodeTektonParser) MatchPattern() *regexp.Regexp {
	return p.pattern
}

func (p *PipelineAsCodeTektonParser) Parse(filePath string, scanningPath string, pkgInsights *models.PackageInsights) error {
	relPath, err := relativeSlashPath(scanningPath, filePath)
	if err != nil {
		return err
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}

	return p.ParseFromMemory(data, relPath, pkgInsights)
}

func (p *PipelineAsCodeTektonParser) ParseFromMemory(data []byte, filePath string, pkgInsights *models.PackageInsights) error {
	pipelineAsCode := models.PipelineAsCodeTekton{}
	err := yaml.Unmarshal(data, &pipelineAsCode)
	if err != nil {
		log.Debug().Err(err).Str("file", filePath).Msg("failed to unmarshal pipeline as code yaml file")
		return nil
	}

	pipelineAsCode.Path = filePath
	pkgInsights.PipelineAsCodeTekton = append(pkgInsights.PipelineAsCodeTekton, pipelineAsCode)
	return nil
}
