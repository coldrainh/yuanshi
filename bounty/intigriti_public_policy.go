package bounty

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/html"
)

const (
	intigritiAppHost           = "app.intigriti.com"
	intigritiMaxProgramHTML    = 4 << 20
	MaxIntigritiExclusionsSize = 128 << 10
)

var (
	intigritiProgramPath = regexp.MustCompile(`^/programs/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/detail/?$`)
	intigritiPublicHTTP  = &http.Client{
		Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	errIntigritiPublicPolicy = errors.New("the public Intigriti page did not provide its out-of-scope policy")
)

// IntigritiPublicProgramURL extracts the program route from the detail link in
// Researcher API responses. The anonymous request uses the official app origin.
func IntigritiPublicProgramURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != intigritiAppHost || u.User != nil {
		return ""
	}
	path := u.Path
	if path == "/auth/dashboard" {
		redirect, err := url.Parse(u.Query().Get("redirect"))
		if err != nil || redirect.IsAbs() || redirect.Host != "" || redirect.User != nil {
			return ""
		}
		path = redirect.Path
	}
	if !intigritiProgramPath.MatchString(path) {
		return ""
	}
	return "https://" + intigritiAppHost + strings.TrimSuffix(path, "/")
}

// FetchIntigritiPublicExclusions reads the policy card from public page HTML.
func FetchIntigritiPublicExclusions(ctx context.Context, rawURL string) (string, error) {
	return readIntigritiPublicExclusions(ctx, intigritiPublicHTTP, rawURL)
}

func readIntigritiPublicExclusions(ctx context.Context, client HTTPDoer, rawURL string) (string, error) {
	source := IntigritiPublicProgramURL(rawURL)
	if source == "" {
		return "", errIntigritiPublicPolicy
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Language", "en")
	req.Header.Set("User-Agent", "YuanShi public program policy reader")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	contentType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || contentType != "text/html" {
		return "", errIntigritiPublicPolicy
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, intigritiMaxProgramHTML+1))
	if err != nil {
		return "", err
	}
	if len(body) > intigritiMaxProgramHTML {
		return "", errIntigritiPublicPolicy
	}
	return extractIntigritiPublicExclusions(bytes.NewReader(body))
}

func extractIntigritiPublicExclusions(r io.Reader) (string, error) {
	doc, err := html.Parse(r)
	if err != nil {
		return "", err
	}
	var article *html.Node
	for box := range doc.Descendants() {
		if box.Type != html.ElementNode || box.Data != "lib-researcher-program-detail-box" {
			continue
		}
		heading := intigritiHTMLClass(box, "detail-header")
		if heading == nil || !strings.EqualFold(intigritiPolicyText(heading), "Out of scope") {
			continue
		}
		content := intigritiHTMLClass(box, "detail-content")
		if content == nil || article != nil {
			return "", errIntigritiPublicPolicy
		}
		article = intigritiHTMLClass(content, "marked")
		if article == nil {
			return "", errIntigritiPublicPolicy
		}
	}
	if article == nil {
		return "", errIntigritiPublicPolicy
	}
	text := intigritiPolicyText(article)
	if text == "" || len(text) > MaxIntigritiExclusionsSize {
		return "", errIntigritiPublicPolicy
	}
	return text, nil
}

func intigritiHTMLClass(root *html.Node, name string) *html.Node {
	for node := range root.Descendants() {
		if node.Type != html.ElementNode {
			continue
		}
		for _, attr := range node.Attr {
			if attr.Key != "class" {
				continue
			}
			for class := range strings.FieldsSeq(attr.Val) {
				if class == name {
					return node
				}
			}
		}
	}
	return nil
}

func intigritiPolicyText(root *html.Node) string {
	var text strings.Builder
	writeIntigritiPolicyText(&text, root)
	var lines []string
	for line := range strings.SplitSeq(text.String(), "\n") {
		if line = strings.Join(strings.Fields(line), " "); line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

func writeIntigritiPolicyText(text *strings.Builder, node *html.Node) {
	if node.Type == html.TextNode {
		text.WriteString(node.Data)
		return
	}
	if node.Type != html.ElementNode {
		return
	}
	switch node.Data {
	case "script", "style", "template", "noscript", "svg", "button":
		return
	case "br":
		text.WriteByte('\n')
		return
	case "p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote", "tr", "ul", "ol":
		text.WriteByte('\n')
	case "li":
		text.WriteString("\n• ")
	case "td", "th":
		text.WriteByte(' ')
	}
	for child := range node.ChildNodes() {
		writeIntigritiPolicyText(text, child)
	}
	switch node.Data {
	case "p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote", "tr", "ul", "ol", "li":
		text.WriteByte('\n')
	case "a", "img":
		for _, attr := range node.Attr {
			if node.Data == "img" && attr.Key == "alt" {
				text.WriteString(attr.Val)
			}
			if node.Data == "a" && attr.Key == "href" && attr.Val != "" && attr.Val != intigritiPolicyTextOfChildren(node) {
				text.WriteString(" (" + attr.Val + ")")
			}
		}
	}
}

func intigritiPolicyTextOfChildren(node *html.Node) string {
	var text strings.Builder
	for child := range node.Descendants() {
		if child.Type == html.TextNode {
			text.WriteString(child.Data)
		}
	}
	return strings.TrimSpace(text.String())
}
