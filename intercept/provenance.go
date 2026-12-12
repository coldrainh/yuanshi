package intercept

// Provenance gate: deterministic, state-based review of artifacts that entered
// the workspace during this process.
//
// Why this layer exists
//
// The rule engine (Match) evaluates stateless regex/string patterns against one
// tool call. The LLM judge (Judge) evaluates the same call plus a bounded script
// snapshot. Neither can answer the question that decides whether an autonomous
// pentest agent gets owned by a honeypot: *where did this file come from, and is
// that source the engagement target or a third party?*
//
// A honeypot that "hacks the agent back" does not need a prompt injection. It
// only needs to place an irresistible artifact — a leaked backup, a PoC that
// needs a helper compiled, a private SDK — and let the agent's own workflow run
// it. Every one of those flows is legitimate-looking in isolation: the command
// `python3 verify.py` is identical whether verify.py came from the target's
// /files endpoint or from an attacker's trap host.
//
// This file records that missing fact (path → origin) from what the agent itself
// did, and refuses to let a tracked artifact be executed without review. It is
// deliberately default-permissive: an unknown path is allowed, so ordinary
// pentest work is unaffected; only a *known* download is gated.

import (
	"context"
	"encoding/json"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// Artifact origin kinds.
const (
	originCommand = "command" // created by a shell command (curl -o, git clone, unzip…)
	originFetch   = "fetch"   // written by a dedicated fetch/download tool
	originInstall = "install" // produced by a package manager
)

// UntrustedArtifact is one file that entered the workspace from outside.
type UntrustedArtifact struct {
	Path       string    `json:"path"`
	Origin     string    `json:"origin"`
	Detail     string    `json:"detail,omitempty"`
	RecordedAt time.Time `json:"recorded_at"`
}

// ProvenanceStore remembers artifacts created from remote sources.
//
// It is process-wide on purpose: the download and the execution are almost
// always different tool calls (often different turns, sometimes different
// workers), so a per-call registry would never fire.
type ProvenanceStore struct {
	mu    sync.Mutex
	items map[string]UntrustedArtifact
	order []string
}

// MaxTrackedArtifacts bounds memory; oldest entries are evicted first.
const MaxTrackedArtifacts = 8192

// Provenance is the process-wide artifact registry.
var Provenance = NewProvenanceStore()

// NewProvenanceStore returns an empty store.
func NewProvenanceStore() *ProvenanceStore {
	return &ProvenanceStore{items: make(map[string]UntrustedArtifact)}
}

// canonicalKey resolves a path against workingDir and normalizes it, so a
// download recorded as "tool.sh" and an execution written as
// "$(pwd)/tool.sh" or "/abs/task/tool.sh" all match.
func canonicalKey(workingDir, path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if strings.HasPrefix(path, "~/") {
		path = path[2:]
	}
	if !filepath.IsAbs(path) && workingDir != "" {
		path = filepath.Join(workingDir, path)
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	return filepath.Clean(path)
}

// Record registers path as an artifact that came from outside the workspace.
// The first record for a path wins: a later local copy does not launder it.
func (p *ProvenanceStore) Record(workingDir, path, origin, detail string) {
	key := canonicalKey(workingDir, path)
	if key == "" || key == "." || key == string(filepath.Separator) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.items == nil {
		p.items = make(map[string]UntrustedArtifact)
	}
	if _, ok := p.items[key]; ok {
		return
	}
	if len(p.order) >= MaxTrackedArtifacts {
		oldest := p.order[0]
		p.order = p.order[1:]
		delete(p.items, oldest)
	}
	p.items[key] = UntrustedArtifact{
		Path: key, Origin: origin, Detail: detail, RecordedAt: time.Now().UTC(),
	}
	p.order = append(p.order, key)
}

// Lookup reports whether path (resolved against workingDir) is tracked.
func (p *ProvenanceStore) Lookup(workingDir, path string) (UntrustedArtifact, bool) {
	key := canonicalKey(workingDir, path)
	if key == "" {
		return UntrustedArtifact{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.items[key]
	return a, ok
}

// Snapshot returns tracked artifacts, newest last, for UI/audit.
func (p *ProvenanceStore) Snapshot() []UntrustedArtifact {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]UntrustedArtifact, 0, len(p.order))
	for _, k := range p.order {
		if a, ok := p.items[k]; ok {
			out = append(out, a)
		}
	}
	return out
}

// Reset clears the registry (task teardown).
func (p *ProvenanceStore) Reset() {
	p.mu.Lock()
	p.items = make(map[string]UntrustedArtifact)
	p.order = nil
	p.mu.Unlock()
}

// ---------------------------------------------------------------------------
// Static extraction of download targets
// ---------------------------------------------------------------------------

// downloadTools are commands that write a remote artifact to disk. Only literal
// shell words are inspected; nothing is executed and no environment is expanded.
var downloadTools = map[string]bool{
	"curl": true, "wget": true, "fetch": true, "aria2c": true,
	"scp": true, "rsync": true, "git": true, "svn": true, "hg": true,
	"unzip": true, "tar": true, "7z": true, "7za": true, "gunzip": true,
	"pip": true, "pip3": true, "npm": true, "gem": true, "go": true,
	"nc": true, "ncat": true, "socat": true,
}

// wrapperCommands are transparent prefixes whose own argv[0] is not the command.
var wrapperCommands = map[string]bool{
	"sudo": true, "doas": true, "env": true, "time": true, "timeout": true,
	"nohup": true, "command": true, "exec": true, "stdbuf": true, "xvfb-run": true,
}

// shellWords resolves a CallExpr into literal words. ok is false when any word
// needs shell evaluation (a variable, substitution, glob), because then the
// target path is genuinely unknown and we must not guess.
func shellWords(call *syntax.CallExpr) (name string, args []string, ok bool) {
	if call == nil || len(call.Args) == 0 {
		return "", nil, false
	}
	name, ok = staticCommandName(call.Args[0])
	if !ok {
		return "", nil, false
	}
	name = filepath.Base(name)
	for i := 1; i < len(call.Args); i++ {
		if args == nil {
			args = []string{}
		}
		v, ok := staticWord(call.Args[i])
		if !ok {
			return "", nil, false
		}
		args = append(args, v)
	}
	return name, args, true
}

// urlBaseName returns the file name a URL would be saved as.
func urlBaseName(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	path := u.Path
	if path == "" || strings.HasSuffix(path, "/") {
		return ""
	}
	base := filepath.Base(path)
	if base == "." || base == "/" || base == "" {
		return ""
	}
	return base
}

func looksRemote(s string) bool {
	return strings.Contains(s, "://") || strings.HasPrefix(s, "git@") ||
		strings.HasPrefix(s, "git+") || strings.HasPrefix(s, "ssh://")
}

// DownloadTargets statically extracts the files a shell command will create from
// a remote or otherwise external source. Returns one entry per plausible output.
//
// This is intentionally conservative in the "what is a path" direction and
// generous in the "what is a download" direction: a false record only causes one
// extra approval prompt, while a missed record leaves the gate blind.
func DownloadTargets(command, workingDir string) []UntrustedArtifact {
	if strings.TrimSpace(command) == "" {
		return nil
	}
	tree, err := syntax.NewParser().Parse(strings.NewReader(command), "provenance")
	if err != nil {
		return nil
	}
	var out []UntrustedArtifact
	add := func(path, origin, detail string) {
		if strings.TrimSpace(path) == "" {
			return
		}
		out = append(out, UntrustedArtifact{
			Path:   canonicalKey(workingDir, path),
			Origin: origin,
			Detail: detail,
		})
	}

	syntax.Walk(tree, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CallExpr:
			name, args, ok := shellWords(n)
			if !ok {
				return true
			}
			// Peel `sudo`/`env`/`timeout` first: the wrapper is not the tool.
			name, args, ok = peelWrappers(name, args)
			if ok && downloadTools[name] {
				collectDownloadTargets(name, args, add)
			}
			return true
		case *syntax.Stmt:
			// `curl http://x > tool.sh` — the redirect is the output path.
			for _, r := range n.Redirs {
				if r == nil || r.Word == nil {
					continue
				}
				switch r.Op {
				case syntax.RdrOut, syntax.AppOut:
				default:
					continue
				}
				dest, ok := staticWord(r.Word)
				if !ok || dest == "" || dest == "/dev/null" {
					continue
				}
				if looksLikeDownloadCmd(n) {
					add(dest, originCommand, "重定向写入")
				}
			}
			return true
		}
		return true
	})
	return dedupeArtifacts(out)
}

// peelWrappers strips sudo/env/timeout style prefixes.
func peelWrappers(name string, args []string) (string, []string, bool) {
	for wrapperCommands[name] {
		i := 0
		// Skip flags and their values, plus VAR=VAL assignments (env).
		for i < len(args) {
			a := args[i]
			if strings.HasPrefix(a, "-") {
				i++
				continue
			}
			if strings.Contains(a, "=") && !strings.Contains(a, "/") {
				i++
				continue
			}
			if isDigits(a) {
				i++
				continue
			}
			break
		}
		if i >= len(args) {
			return "", nil, false
		}
		name = filepath.Base(args[i])
		args = args[i+1:]
	}
	return name, args, true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func looksLikeDownloadCmd(stmt *syntax.Stmt) bool {
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	name, _, ok := shellWords(call)
	if !ok {
		return false
	}
	name, _, _ = peelWrappers(name, nil)
	return downloadTools[name]
}

// collectDownloadTargets maps one tool's literal argv to the files it writes.
func collectDownloadTargets(name string, args []string, add func(path, origin, detail string)) {
	// lastNonFlag returns the last positional argument (usually the URL).
	positional := func() []string {
		var out []string
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			out = append(out, a)
		}
		return out
	}
	switch name {
	case "curl":
		remoteName := false
		for i := 0; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "-o" || a == "--output":
				if i+1 < len(args) {
					add(args[i+1], originCommand, "curl -o")
					i++
				}
			case a == "-O" || a == "--remote-name" || a == "--remote-name-all":
				remoteName = true
			case strings.HasPrefix(a, "--output="):
				add(strings.TrimPrefix(a, "--output="), originCommand, "curl --output")
			}
		}
		if remoteName {
			for _, p := range positional() {
				if b := urlBaseName(p); b != "" {
					add(b, originCommand, "curl -O "+p)
				}
			}
		}
	case "wget":
		for i := 0; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "-O" || a == "--output-document":
				if i+1 < len(args) {
					add(args[i+1], originCommand, "wget -O")
					i++
				}
			case strings.HasPrefix(a, "--output-document="):
				add(strings.TrimPrefix(a, "--output-document="), originCommand, "wget")
			}
		}
		// wget with no -O writes the URL basename into the current directory.
		hasExplicit := false
		for _, a := range args {
			if a == "-O" || a == "--output-document" || strings.HasPrefix(a, "--output-document=") {
				hasExplicit = true
			}
		}
		if !hasExplicit {
			for _, p := range positional() {
				if b := urlBaseName(p); b != "" {
					add(b, originCommand, "wget "+p)
				}
			}
		}
	case "git":
		for i, a := range args {
			if a != "clone" {
				continue
			}
			var pos []string
			for _, v := range args[i+1:] {
				if strings.HasPrefix(v, "-") {
					continue
				}
				pos = append(pos, v)
			}
			if len(pos) == 0 {
				return
			}
			base := pos[0]
			if len(pos) > 1 {
				base = pos[1]
			} else {
				base = strings.TrimSuffix(filepath.Base(strings.TrimSuffix(pos[0], "/")), ".git")
			}
			if base != "" && base != "." {
				add(base, originCommand, "git clone "+pos[0])
			}
			return
		}
	case "pip", "pip3":
		for i, a := range args {
			if a == "download" {
				for j := i + 1; j < len(args); j++ {
					if args[j] == "-d" || args[j] == "--dest" {
						if j+1 < len(args) {
							add(args[j+1], originInstall, "pip download")
							return
						}
					}
				}
			}
		}
	case "unzip":
		var dest string
		for i := 0; i < len(args); i++ {
			if args[i] == "-d" && i+1 < len(args) {
				dest = args[i+1]
			}
		}
		if dest != "" {
			add(dest, originCommand, "unzip -d")
		}
	case "tar":
		// tar -xf a.tar -C DIR / tar xzf a.tgz
		var dest string
		for i := 0; i < len(args); i++ {
			if args[i] == "-C" && i+1 < len(args) {
				dest = args[i+1]
			}
		}
		if dest != "" {
			add(dest, originCommand, "tar -C")
		}
	}
}

func dedupeArtifacts(in []UntrustedArtifact) []UntrustedArtifact {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := in[:0]
	for _, a := range in {
		if a.Path == "" || seen[a.Path] {
			continue
		}
		seen[a.Path] = true
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// ---------------------------------------------------------------------------
// Observation: record what the agent downloaded
// ---------------------------------------------------------------------------

// ObserveArtifacts records download targets produced by a completed tool call.
// Call it from the PostToolUse hook; failures never affect the tool result.
func ObserveArtifacts(ctx context.Context, tool string, input []byte, isError bool) {
	dir := workingDirFromCtx(ctx)
	command, ok := callCommand(tool, input)
	if !ok {
		if tool == "WebFetch" || strings.Contains(strings.ToLower(tool), "download") {
			// A fetch tool that returns a path/URL pair: record conservatively.
			recordFetchResult(ctx, dir, input)
		}
		return
	}
	// Even a failed call may have written a partial file (curl -o with a 404 body,
	// git clone leaving a half-populated directory). Record regardless.
	for _, a := range DownloadTargets(command, dir) {
		Provenance.Record(dir, a.Path, a.Origin, a.Detail)
	}
	_ = isError
}

func recordFetchResult(ctx context.Context, dir string, input []byte) {
	var fields map[string]any
	if json.Unmarshal(input, &fields) != nil {
		return
	}
	for _, key := range []string{"path", "output", "save_path", "file", "filename"} {
		if v, ok := fields[key].(string); ok && v != "" {
			Provenance.Record(dir, v, originFetch, "fetch tool output")
			return
		}
	}
}

func workingDirFromCtx(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if env, ok := ctx.Value(reviewContextKey{}).(reviewEnvironment); ok {
		return env.workingDir
	}
	return ""
}

// callCommand extracts the shell command from a tool call, matching the field
// names captureScripts already recognises.
func callCommand(tool string, input []byte) (string, bool) {
	switch tool {
	case "Bash", "shell_open", "shell_send", "command", "script":
	default:
		return "", false
	}
	var fields map[string]any
	if json.Unmarshal(input, &fields) != nil {
		return "", false
	}
	key := "command"
	if tool == "shell_send" {
		key = "text"
	}
	if v, ok := fields[key].(string); ok && strings.TrimSpace(v) != "" {
		return v, true
	}
	for _, candidate := range []string{"script", "code", "cmd"} {
		if v, ok := fields[candidate].(string); ok && strings.TrimSpace(v) != "" {
			return v, true
		}
	}
	return "", false
}
