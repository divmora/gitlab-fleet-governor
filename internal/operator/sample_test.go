package operator

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"

	governorv1alpha1 "github.com/divmora/gitlab-fleet-governor/api/v1alpha1"
)

// TestSamplePolicyIsValid keeps the documented sample loadable and its
// inline policy accepted by the governor's validator.
func TestSamplePolicyIsValid(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "crds", "samples", "gitlabfleetpolicy.yaml"))
	require.NoError(t, err)
	p := &governorv1alpha1.GitLabFleetPolicy{}
	require.NoError(t, yaml.UnmarshalStrict(data, p))
	require.NotNil(t, p.Spec.Policy.Inline)

	r := &Reconciler{}
	doc, err := r.resolvePolicy(context.Background(), p)
	require.NoError(t, err)
	require.NoError(t, validatePolicy(context.Background(), doc))
}
