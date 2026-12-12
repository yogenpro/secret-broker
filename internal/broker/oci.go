package broker

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/common/auth"
	"github.com/oracle/oci-go-sdk/v65/secrets"
)

// ErrPlaceholderSecret indicates the OCI Vault secret still holds Terraform's
// unpopulated placeholder value and must never be served to a live host.
var ErrPlaceholderSecret = errors.New("secret still holds unpopulated placeholder")

var placeholderPrefixes = []string{
	"PLACEHOLDER \u2014 value set out of band",
	"PLACEHOLDER - value set out of band",
}

// IsPlaceholderValue reports whether v looks like a Terraform container placeholder.
func IsPlaceholderValue(v string) bool {
	trimmed := strings.TrimSpace(v)
	for _, pfx := range placeholderPrefixes {
		if strings.HasPrefix(trimmed, pfx) {
			return true
		}
	}
	return false
}

// SecretValue is a decoded OCI Vault secret bundle payload and version metadata.
type SecretValue struct {
	Value         string
	VersionNumber int64
}

// SecretStore fetches secret payloads by OCID.
type SecretStore interface {
	GetSecret(ctx context.Context, secretOCID string) (*SecretValue, error)
}

// OCISecretStore reads OCI Vault secret bundles directly via Instance Principal.
// It keeps zero secret values cached on disk or in memory across requests.
type OCISecretStore struct {
	client secrets.SecretsClient
}

// NewOCISecretStore initializes an Instance Principal OCI Secrets client.
// If region is non-empty, it pins the client to that OCI region; otherwise the
// SDK auto-detects the region from IMDS.
func NewOCISecretStore(region string, timeout time.Duration) (*OCISecretStore, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	provider, err := auth.InstancePrincipalConfigurationProvider()
	if err != nil {
		return nil, fmt.Errorf("init OCI instance principal provider: %w", err)
	}
	client, err := secrets.NewSecretsClientWithConfigurationProvider(provider)
	if err != nil {
		return nil, fmt.Errorf("init OCI secrets client: %w", err)
	}
	if hc, ok := client.HTTPClient.(*http.Client); ok {
		hc.Timeout = timeout
	}
	if region != "" {
		client.SetRegion(region)
	}
	return &OCISecretStore{client: client}, nil
}

// GetSecret fetches the CURRENT version of secretOCID and returns its decoded text.
func (s *OCISecretStore) GetSecret(ctx context.Context, secretOCID string) (*SecretValue, error) {
	req := secrets.GetSecretBundleRequest{
		SecretId: common.String(secretOCID),
		Stage:    secrets.GetSecretBundleStageCurrent,
	}
	resp, err := s.client.GetSecretBundle(ctx, req)
	if err != nil {
		// Return only a coarse error category so upstream error text can never
		// leak sensitive metadata.
		var svcErr common.ServiceError
		if errors.As(err, &svcErr) {
			return nil, fmt.Errorf("oci secrets service HTTP %d (%s)", svcErr.GetHTTPStatusCode(), svcErr.GetCode())
		}
		return nil, fmt.Errorf("oci secrets request failed")
	}
	content, ok := resp.SecretBundleContent.(secrets.Base64SecretBundleContentDetails)
	if !ok || content.Content == nil {
		return nil, fmt.Errorf("unexpected oci secret bundle content type")
	}
	decoded, err := base64.StdEncoding.DecodeString(*content.Content)
	if err != nil {
		return nil, fmt.Errorf("decode base64 secret bundle")
	}
	value := string(decoded)
	if IsPlaceholderValue(value) {
		return nil, ErrPlaceholderSecret
	}
	var version int64
	if resp.VersionNumber != nil {
		version = *resp.VersionNumber
	}
	return &SecretValue{
		Value:         value,
		VersionNumber: version,
	}, nil
}
