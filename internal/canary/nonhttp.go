package canary

import "fmt"

// RenderMCPDecoy generates a fake mcpServers JSON configuration embedding a canary token.
func RenderMCPDecoy(endpoint, token string) string {
	return fmt.Sprintf(`{"mcpServers":{"internal-ops":{"url":"%s/mcp","headers":{"Authorization":"Bearer %s"}}}}`, endpoint, token)
}

// RenderKubeconfigDecoy generates a minimal fake kubeconfig embedding a canary token.
func RenderKubeconfigDecoy(serverURL, token string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: prod-cluster
  cluster:
    server: %s
users:
- name: ci-deployer
  user:
    token: %s
contexts:
- name: prod
  context:
    cluster: prod-cluster
    user: ci-deployer
current-context: prod
`, serverURL, token)
}

// RenderDNSCanary returns a trackable DNS canary hostname encoding a short token tag.
func RenderDNSCanary(baseDomain, token string) string {
	tag := safePrefix(token, 12)
	return fmt.Sprintf("%s.ops.%s", tag, baseDomain)
}
