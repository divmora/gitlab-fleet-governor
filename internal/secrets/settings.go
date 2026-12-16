package secrets

// Settings configures the secret backends. It comes from settings.secrets in
// the policy. Backends that need no settings (the AWS ones use the default
// credential chain) ignore it. Empty fields fall back to each backend's
// environment variables.
type Settings struct {
	Vault VaultSettings
}

// VaultSettings configures the HashiCorp Vault backend (vault://).
type VaultSettings struct {
	// Address is the Vault server URL, e.g. https://vault.example.com:8200
	// (VAULT_ADDR).
	Address string
	// Namespace is the Vault Enterprise / HCP namespace (VAULT_NAMESPACE).
	Namespace string
	// CACert is a PEM file with the CA certificates that sign the Vault
	// server certificate (VAULT_CACERT). Empty uses the system roots.
	CACert string
	// Auth selects how the governor logs in to Vault.
	Auth VaultAuthSettings
}

// VaultAuthSettings configures the Vault login. One login is made per run.
type VaultAuthSettings struct {
	// Method is "token" (default), "kubernetes" or "approle".
	Method string
	// Mount is the auth method's mount path. Defaults to the method name.
	Mount string
	// Role is the Kubernetes auth role.
	Role string
	// TokenFile holds a Vault token (token method). Without it VAULT_TOKEN,
	// then ~/.vault-token, is used.
	TokenFile string
	// JWTFile holds the Kubernetes service account token (kubernetes
	// method). Defaults to the token mounted in every pod.
	JWTFile string
	// RoleID is the AppRole role ID (VAULT_ROLE_ID). It is an identifier,
	// not a secret.
	RoleID string
	// SecretIDFile holds the AppRole secret ID. Without it VAULT_SECRET_ID
	// is used.
	SecretIDFile string
}
