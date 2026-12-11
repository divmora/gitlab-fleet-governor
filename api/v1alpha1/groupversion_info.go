// Package v1alpha1 contains the GitLabFleetPolicy API (governor.divmora.com/v1alpha1).
//
// +kubebuilder:object:generate=true
// +groupName=governor.divmora.com
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion is the group and version used to register these objects.
	GroupVersion = schema.GroupVersion{Group: "governor.divmora.com", Version: "v1alpha1"}

	// SchemeBuilder adds the types in this package to a scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the types in this group-version to the given scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &GitLabFleetPolicy{}, &GitLabFleetPolicyList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}
