package realm

import "strings"

// RenderResolvConf renders resolv.conf content for the given nameservers and
// search domains. Empty entries are skipped.
func RenderResolvConf(nameservers, search []string) string {
	var b strings.Builder
	var domains []string
	for _, domain := range search {
		if domain = strings.TrimSpace(domain); domain != "" {
			domains = append(domains, domain)
		}
	}
	if len(domains) > 0 {
		b.WriteString("search " + strings.Join(domains, " ") + "\n")
	}
	for _, ns := range nameservers {
		if ns = strings.TrimSpace(ns); ns != "" {
			b.WriteString("nameserver " + ns + "\n")
		}
	}
	return b.String()
}
