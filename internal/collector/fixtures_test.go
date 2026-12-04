package collector

const (
	// kitAccountID stands for the account in the kit's runs and in
	// testdata/conformance.json, and replaces the sandbox account's ID in a
	// recording. It has the form of a Cloudflare account ID, 32 hex digits.
	kitAccountID = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	kitToken     = "kit-api-token-0123456789"
)

func kitConfig() map[string]any {
	return map[string]any{"account_id": kitAccountID, "level": "internal"}
}

func kitSecrets() map[string]string {
	return map[string]string{tokenEnv: kitToken}
}
