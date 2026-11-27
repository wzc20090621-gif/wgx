package proto

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultPageTemplate is an innocuous-looking landing page template whose structure is
// identical for GET, unauthenticated POST, and authenticated POST responses.
const DefaultPageTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Node status</title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
         font: 15px/1.6 -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
         background: #f5f6f8; color: #1f2328; }
  .card { background: #fff; border: 1px solid #e3e6ea; border-radius: 12px; padding: 28px 32px;
          max-width: 520px; box-shadow: 0 1px 2px rgba(0,0,0,.04); }
  h3 { margin: 0 0 8px; font-size: 17px; font-weight: 600; }
  p { margin: 0; color: #57606a; }
  footer { margin-top: 18px; font-size: 12px; color: #8c959f; }
</style>
</head>
<body>
<div class="card" id="node" data-node="{{PORT}}" data-epoch="{{EPOCH}}" data-retry="{{RETRY}}">
  <h3>Status</h3>
  <p>Service available.</p>
  <footer>Updated periodically.</footer>
</div>
</body>
</html>
`

var (
	portPattern  = regexp.MustCompile(`data-node="([0-9]*)"`)
	epochPattern = regexp.MustCompile(`data-epoch="([0-9]*)"`)
	retryPattern = regexp.MustCompile(`data-retry="([0-9]*)"`)
)

// RenderPage fills the rendezvous HTML placeholders. Passing port == 0 renders data-node="".
func RenderPage(tmpl string, port uint16, epoch int64, retrySeconds int) string {
	if tmpl == "" {
		tmpl = DefaultPageTemplate
	}
	portText := ""
	if port > 0 {
		portText = strconv.FormatUint(uint64(port), 10)
	}
	if retrySeconds < 0 {
		retrySeconds = 0
	}
	replacer := strings.NewReplacer(
		"{{PORT}}", portText,
		"{{EPOCH}}", strconv.FormatInt(epoch, 10),
		"{{RETRY}}", strconv.Itoa(retrySeconds),
	)
	return replacer.Replace(tmpl)
}

// ParsePage extracts port, epoch, and retry delay from a rendezvous HTML response.
func ParsePage(html string) (port uint16, epoch int64, retry time.Duration) {
	if m := portPattern.FindStringSubmatch(html); len(m) == 2 && m[1] != "" {
		if v, err := strconv.ParseUint(m[1], 10, 16); err == nil && v > 0 {
			port = uint16(v)
		}
	}
	if m := epochPattern.FindStringSubmatch(html); len(m) == 2 && m[1] != "" {
		if v, err := strconv.ParseInt(m[1], 10, 64); err == nil && v >= 0 {
			epoch = v
		}
	}
	if m := retryPattern.FindStringSubmatch(html); len(m) == 2 && m[1] != "" {
		if v, err := strconv.ParseUint(m[1], 10, 32); err == nil {
			retry = time.Duration(v) * time.Second
		}
	}
	return port, epoch, retry
}
