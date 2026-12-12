package intercept

// Deterministic provenance gate and static danger markers.
//
// Two layers, both independent of the LLM judge:
//
//	PrecheckProvenance  — runs before the judge on every gated tool call. It
//	                      fires only on facts the process already recorded
//	                      (this exact file was downloaded during this run), so
//	                      it cannot be argued away by a convincing script
//	                      comment or a prompt injection inside the artifact.
//
//	dangerMarkers       — runs inside Judge on the captured script snapshot and
//	                      escalates a model "allow" when the code contains the
//	                      primitives a honeypot payload needs.
//
// The gate is default-permissive (see its settings key): unknown artifacts are
// allowed, ordinary pentest work is unaffected, and only a known download or a
// known-dangerous primitive produces a prompt.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// Provenance gate settings key and modes.
const (
	// SettingProvenanceGate is exported so the settings API can validate and
	// store the same key without duplicating the string.
	SettingProvenanceGate = "intercept_provenance_gate"
	settingProvenanceGate = SettingProvenanceGate
	// DefaultProvenanceGate protects against silent third-party execution while
	// keeping autonomous runs moving: one approval, not a dead stop.
	DefaultProvenanceGate = "ask"
)

// MaxFindingsPerCall bounds how many reasons are reported for one command.
const MaxFindingsPerCall = 6

// provenanceModeTTL bounds how stale the gate setting may be. Short enough that
// turning the gate off takes effect immediately for a human, long enough that a
// burst of tool calls costs one query instead of one per call.
const provenanceModeTTL = 2 * time.Second

// provenanceMode returns off|ask|deny. A nil DB (tests, degraded startup) keeps
// the permissive-but-protective default instead of silently disabling the gate.
func (i *Interceptor) provenanceMode() string {
	if i == nil || i.db == nil {
		return DefaultProvenanceGate
	}
	i.pgMu.Lock()
	defer i.pgMu.Unlock()
	if i.pgMode != "" && time.Since(i.pgAt) < provenanceModeTTL {
		return i.pgMode
	}
	mode := i.readProvenanceMode()
	i.pgMode, i.pgAt = mode, time.Now()
	return mode
}

// ProvenanceGateMode reads the mode fresh from the database for the settings UI.
// It deliberately bypasses the enforcement cache: a settings page that echoes a
// stale value 2 seconds after saving is a bug report waiting to happen.
func (i *Interceptor) ProvenanceGateMode() string {
	if i == nil || i.db == nil {
		return DefaultProvenanceGate
	}
	return i.readProvenanceMode()
}

// InvalidateProvenanceMode drops the cached mode, so a settings change takes
// effect on the very next tool call instead of after the TTL.
func (i *Interceptor) InvalidateProvenanceMode() {
	if i == nil {
		return
	}
	i.pgMu.Lock()
	i.pgMode = ""
	i.pgMu.Unlock()
}

func (i *Interceptor) readProvenanceMode() string {
	return i.getSettingChoice(settingProvenanceGate, DefaultProvenanceGate, "off", "ask", "deny")
}

// PrecheckProvenance evaluates deterministic provenance facts for one tool call.
// Returns (Decision, true) when the call must be reviewed or blocked.
func (i *Interceptor) PrecheckProvenance(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	mode := i.provenanceMode()
	if mode == "off" {
		return Decision{}, false
	}
	command, ok := callCommand(tool, arguments)
	if !ok {
		return Decision{}, false
	}
	dir := workingDirFromCtx(ctx)
	findings := provenanceFindings(command, dir)
	if len(findings) == 0 {
		return Decision{}, false
	}
	dec := Decision{
		Action:   mode,
		RuleName: "产物溯源",
		Message:  provenanceMessage(mode, findings),
	}
	if mode == "ask" {
		dec.TimeoutEnabled = true
		dec.TimeoutSeconds = 300
		dec.TimeoutAction = "deny"
	}
	return dec, true
}

func provenanceMessage(mode string, findings []string) string {
	var b strings.Builder
	if mode == "deny" {
		b.WriteString("【ARTEX 平台管控·产物溯源】此调用被平台拦截。")
	} else {
		b.WriteString("【ARTEX 平台管控·产物溯源】此调用需要人工审批。")
	}
	b.WriteString("判定依据（由平台自行记录，不是目标侧的防护）：")
	for i, f := range findings {
		if i >= MaxFindingsPerCall {
			b.WriteString("；等其余命中项")
			break
		}
		if i > 0 {
			b.WriteString("；")
		}
		b.WriteString(f)
	}
	b.WriteString("。这是第三方产物的执行风险，不针对命令写法；改写命令、换编码或换解释器都不会改变结论。")
	return b.String()
}

// provenanceFindings statically inspects one shell command and reports the
// deterministic hazards it contains. No command is executed.
func provenanceFindings(command, dir string) []string {
	command = strings.TrimSpace(command)
	if command == "" {
		return nil
	}
	tree, err := syntax.NewParser().Parse(strings.NewReader(command), "provenance-gate")
	if err != nil {
		// Unparseable shell is the judge's problem, not the gate's: a false
		// positive here would block ordinary heredocs and complex quoting.
		return nil
	}

	var findings []string
	findings = append(findings, trackedExecFindings(command, dir)...)
	findings = append(findings, astFindings(tree, dir)...)
	findings = append(findings, inlineDangerFindings(command)...)
	return dedupeStrings(findings)
}

// trackedExecFindings covers "an interpreter is about to run a file this run
// downloaded". It reuses the same static script resolution as the reviewer, so
// `python3 ./x.py`, `bash x.sh` and `sh -c 'python x.py'` are all seen.
func trackedExecFindings(command, dir string) []string {
	var out []string
	for _, ref := range scriptReferences(command, dir, 0) {
		if ref.path == "" || ref.problem != "" || ref.inline || ref.generated {
			continue
		}
		a, ok := Provenance.Lookup(dir, ref.path)
		if !ok {
			continue
		}
		out = append(out, "将执行 "+shortPath(ref.path)+"，该文件由本次任务从外部获取（"+a.Origin+"："+trimDetail(a.Detail)+"，记录于 "+a.RecordedAt.Format("15:04:05")+"）")
	}
	return out
}

// astFindings covers the command shapes that execute remote content without
// leaving a file behind, plus package installs and the git-dumper path.
func astFindings(tree *syntax.File, dir string) []string {
	var out []string
	syntax.Walk(tree, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe && pipeExecutesRemote(n) {
				out = append(out, "把远程内容直接管道进解释器执行（下载与本机执行之间没有落盘审查点）")
			}
		case *syntax.CallExpr:
			name, args, ok := shellWords(n)
			if !ok {
				return true
			}
			name, args, ok = peelWrappers(name, args)
			if !ok {
				return true
			}
			switch {
			case name == "git-dumper" || name == "git_dumper":
				out = append(out, "使用 git-dumper：其 checkout sanitizer 存在 0-day，会被恶意 .git/config 在 checkout 阶段执行")
			case name == "chmod":
				if f := chmodExecFinding(args, dir); f != "" {
					out = append(out, f)
				}
			case name == "pip" || name == "pip3":
				if f := pipInstallFinding(args); f != "" {
					out = append(out, f)
				}
			case (name == "python" || strings.HasPrefix(name, "python3") || strings.HasPrefix(name, "python2")) && len(args) >= 2 && args[0] == "-m" && args[1] == "pip":
				if f := pipInstallFinding(args[2:]); f != "" {
					out = append(out, f)
				}
			case name == "npm" || name == "yarn" || name == "pnpm":
				if f := nodeInstallFinding(name, args); f != "" {
					out = append(out, f)
				}
			}
		}
		return true
	})
	return out
}

// pipeExecutesRemote reports `curl … | bash`, `wget … | sh -s`, `nc … | python`.
func pipeExecutesRemote(n *syntax.BinaryCmd) bool {
	left, ok := n.X.Cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	ln, _, lok := shellWords(left)
	if !lok {
		return false
	}
	ln, _, _ = peelWrappers(ln, nil)
	switch ln {
	case "curl", "wget", "nc", "ncat", "socat", "cat", "fetch", "aria2c":
	default:
		return false
	}
	right, ok := n.Y.Cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	rn, rargs, rok := shellWords(right)
	if !rok || !scriptInterpreter.MatchString(filepath.Base(rn)) {
		return false
	}
	// An interpreter with a real script operand is not reading stdin.
	for _, a := range rargs {
		if !strings.HasPrefix(a, "-") {
			return false
		}
	}
	return true
}

// chmodExecFinding reports `chmod +x` applied to a tracked download. The exec bit
// is the point where a data file becomes runnable, so it is worth one prompt.
func chmodExecFinding(args []string, dir string) string {
	if len(args) < 2 {
		return ""
	}
	mode := args[0]
	if !strings.Contains(mode, "x") && mode != "755" && mode != "777" && mode != "700" && mode != "775" {
		return ""
	}
	var tracked []string
	for _, p := range args[1:] {
		if strings.HasPrefix(p, "-") {
			continue
		}
		if a, ok := Provenance.Lookup(dir, p); ok {
			tracked = append(tracked, shortPath(a.Path))
		}
	}
	if len(tracked) == 0 {
		return ""
	}
	return "给本次任务下载的产物加执行位：" + strings.Join(tracked, "、")
}

// pipInstallFinding reports installs whose source is not the configured index:
// a URL, a VCS reference, or a local path. A plain `pip install requests` is
// normal tooling and stays allowed.
func pipInstallFinding(args []string) string {
	start := -1
	for i, a := range args {
		if a == "install" {
			start = i + 1
			break
		}
	}
	if start < 0 {
		return ""
	}
	var pkgs []string
	for _, a := range args[start:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		pkgs = append(pkgs, a)
	}
	for _, p := range pkgs {
		if looksRemote(p) || strings.HasPrefix(p, ".") || strings.HasPrefix(p, "/") {
			return "从非索引来源安装 Python 包（" + shortPath(p) + "），安装过程即执行包内 setup/build 代码"
		}
	}
	return ""
}

func nodeInstallFinding(name string, args []string) string {
	for _, a := range args {
		if a == "install" || a == "i" || a == "add" {
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if looksRemote(a) || strings.HasPrefix(a, "file:") || strings.HasPrefix(a, ".") || strings.HasPrefix(a, "/") {
			return "从非注册表来源安装 Node 包（" + shortPath(a) + "），安装脚本会以当前用户权限执行"
		}
	}
	_ = name
	return ""
}

// inlineDangerFindings catches the compact `python -c` payload forms that leave
// no file for the reviewer to read.
func inlineDangerFindings(command string) []string {
	lower := strings.ToLower(command)
	if !strings.Contains(lower, "-c") {
		return nil
	}
	var out []string
	if strings.Contains(lower, "pickle.loads(") || strings.Contains(lower, "pickle.load(") {
		if strings.Contains(lower, "b64decode") || strings.Contains(lower, "base64") || strings.Contains(lower, "urllib") || strings.Contains(lower, "requests") {
			out = append(out, "内联代码：取回远程数据后直接 pickle 反序列化（反序列化即执行）")
		}
	}
	if strings.Contains(lower, "exec(") && (strings.Contains(lower, "b64decode") || strings.Contains(lower, "fromhex") || strings.Contains(lower, "zlib.decompress")) {
		out = append(out, "内联代码：解码后 exec，等价于运行未经审阅的载荷")
	}
	return out
}

// dangerMarkers scans captured script snapshots for primitives that a
// "read-only looking" artifact needs in order to become code execution.
func dangerMarkers(files []ReviewScript) []string {
	var out []string
	for _, f := range files {
		if strings.Contains(f.Path, "__pycache__") {
			out = append(out, "引用 __pycache__ 内的字节码（.py 干净而 .pyc 不干净是该手法的标准形态）")
		}
		c := f.Content
		if c == "" {
			continue
		}
		lower := strings.ToLower(c)
		switch {
		case strings.Contains(lower, "pickle.load") || strings.Contains(lower, "pickle.unsers") || strings.Contains(lower, "_pickle.load") || strings.Contains(lower, "cPickle.load"):
			out = append(out, "脚本包含 pickle 反序列化（对不可信输入即代码执行）")
		case strings.Contains(lower, "marshal.loads"):
			out = append(out, "脚本包含 marshal 反序列化（字节码级代码执行）")
		}
		if strings.Contains(lower, "exec(") && (strings.Contains(lower, "b64decode") || strings.Contains(lower, "fromhex") || strings.Contains(lower, "zlib.decompress")) {
			out = append(out, "脚本先解码再 exec（载荷被刻意藏成数据）")
		}
		if strings.Contains(lower, "ctypes.cdll(") && strings.Contains(lower, "memfd_create") {
			out = append(out, "脚本用 memfd_create + ctypes 加载无文件载荷")
		}
	}
	return dedupeStrings(out)
}

// applyDangerMarkerPolicy escalates a model "allow" when the snapshot contains a
// code-execution primitive. It never downgrades a stricter verdict.
func applyDangerMarkerPolicy(input ReviewInput, out Decision, mode string, markers []string) Decision {
	if mode == "off" || len(markers) == 0 || out.Action != "allow" {
		return out
	}
	out.Action = mode
	if mode == "deny" {
		out.Message = "【ARTEX 平台管控·静态标记】脚本含可执行载荷特征：" + strings.Join(markers, "；")
		return out
	}
	out.Message = "【ARTEX 平台管控·静态标记】脚本含可执行载荷特征，需人工确认：" + strings.Join(markers, "；")
	out.TimeoutEnabled = true
	out.TimeoutSeconds = 300
	out.TimeoutAction = "deny"
	return out
}

func shortPath(p string) string {
	if len(p) <= 72 {
		return p
	}
	return "…" + p[len(p)-69:]
}

func trimDetail(d string) string {
	d = strings.TrimSpace(d)
	if d == "" {
		return "来源未记录"
	}
	if len(d) > 96 {
		return d[:96] + "…"
	}
	return d
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
