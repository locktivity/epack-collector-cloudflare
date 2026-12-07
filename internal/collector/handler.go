package collector

import (
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-cloudflare/docs/schema"
	"github.com/locktivity/epack-collector-cloudflare/internal/cloudflare"
)

const (
	// artifactPath is where the collector's detailed artifact sits in the
	// pack, the path componentsdk.ArtifactPath gives a file with no schema ID.
	artifactPath = "artifacts/cloudflare.details.json"

	// tokenEnv is the variable the API token arrives in, which epack.yaml
	// lists under secrets.
	tokenEnv = "CLOUDFLARE_API_TOKEN"
)

func Spec(version, commit string) componentsdk.CollectorSpec {
	return componentsdk.CollectorSpec{
		Name:         "cloudflare",
		Version:      version,
		Commit:       commit,
		Description:  "Collects who can sign in to a Cloudflare account and how, its account API tokens, and its Zero Trust organization, applications, policies, seats and tunnels.",
		Timeout:      5 * time.Minute,
		Schemas:      map[string][]byte{artifactPath: schema.Artifact},
		Methods:      schema.Methods(),
		Writes:       []string{accessSchema},
		TraceMap:     schema.TraceMap,
		ConfigSchema: schema.Config,
		Levels:       schema.Levels,
	}
}

// Run is the collector's handler. It fails only for invalid configuration or
// a failed sign-in.
func Run(ctx componentsdk.CollectorContext) error {
	cfg, err := ParseConfig(ctx.Config())
	if err != nil {
		return componentsdk.NewConfigError("%w", err)
	}
	token := ctx.Secret(tokenEnv)
	if token == "" {
		return componentsdk.NewConfigError("%s is required", tokenEnv)
	}

	httpClient := componentsdk.NewHTTPClient(ctx, componentsdk.HTTPOptions{
		CredentialHosts:  []string{cloudflare.Host},
		ClassifyResponse: cloudflare.Classify,
		ClassifySuccess:  true,
		VendorCode:       cloudflare.VendorCode,
	})
	output, posture, err := collect(ctx, cloudflare.NewClient(httpClient, cfg.AccountID, token), cfg)
	if err != nil {
		return err
	}

	artifacts := []componentsdk.CollectedArtifact{
		componentsdk.JSONArtifact(artifactPath, output, componentsdk.ArtifactMeta{
			DisplayName: "Cloudflare account",
			Description: "A Cloudflare account's members, tokens and sign-in rules, and its Zero Trust organization.",
		}),
	}
	if posture != nil {
		artifacts = append(artifacts, componentsdk.JSONArtifact(accessPath, posture, componentsdk.ArtifactMeta{
			Schema:      accessSchema,
			DisplayName: "Cloudflare access posture",
			Description: "Members, admins, sign-in rules and account API tokens of the Cloudflare dashboard.",
		}))
	}
	return ctx.Emit(artifacts)
}
