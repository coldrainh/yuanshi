package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

// 缓存命中率恒为 0 的根因在这里。
//
// 上游（DeepSeek 官方、vLLM、以及 tokenrouter 这类把 vLLM 直接暴露出来的网关）
// 在 usage 里用 **prompt_cache_hit_tokens / prompt_cache_miss_tokens** 报前缀缓存，
// 这是 DeepSeek 自家字段名。而 OpenAI 标准（以及 norma 的解析器）只认
// **prompt_tokens_details.cached_tokens**。
//
// norma v0.4.3 的 llm/openai.go 两条解析路径（流式 parseOpenAIFrame、非流式
// parseOpenAIResponse）都只读 prompt_tokens_details.cached_tokens，于是：
//   上游实际命中 2816/2833 token  →  Usage.CacheReadTokens = 0
//   → llm_usage.cache_read = 0    →  前端 cacheHitRate = 0%
//
// 实测（同一 system 前缀连发两次，直连网关）：
//   {"prompt_tokens":2833,"prompt_cache_hit_tokens":0,   "prompt_cache_miss_tokens":2833}
//   {"prompt_tokens":2833,"prompt_cache_hit_tokens":2816,"prompt_cache_miss_tokens":17}
// 而经 norma provider 走一遍，两次都是 CacheReadTokens:0 —— 字段被丢在解析层。
//
// 修法：不改 norma（外部依赖、且改 module cache 不可持续），在**我们自己的 HTTP
// 传输层**把 DeepSeek 字段归一成 OpenAI 字段再交给 norma 解析。这样流式/非流式、
// 实时 token 计数、llm_usage、llm_records 全部一次修好。
//
// 只在「标准字段缺失或为 0，且 DeepSeek 字段有值」时才改写：已经合规的上游
// （OpenAI 官方、多数网关）字节不变，零副作用。

// cachedTokensKey 是 norma/OpenAI 读的字段路径。
const (
	fieldPromptCacheHit  = "prompt_cache_hit_tokens"
	fieldPromptCacheMiss = "prompt_cache_miss_tokens"
	fieldPromptTokens    = "prompt_tokens"
	fieldDetails         = "prompt_tokens_details"
	fieldCachedTokens    = "cached_tokens"
)

// normalizeUsageJSON 把一段 usage 对象补齐成 OpenAI 形状。
// 入参是任意含 usage 的 JSON 对象；返回改写后的字节（无需改写时返回原切片）。
//
// 采用 map[string]any 往返而非结构化 struct：usage 里还有 completion_tokens_details、
// reasoning_tokens 等我们不该关心的字段，结构体会把它们整段丢掉——那会让上游多出
// 来的信息在下游凭空消失，比不解析更糟。
func normalizeUsageJSON(raw []byte) []byte {
	if !bytes.Contains(raw, []byte(fieldPromptCacheHit)) {
		return raw // 绝大多数请求走这里：一次子串扫描就返回，不解析
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw // 解析不了就原样放行，绝不因为归一化失败而破坏响应
	}
	usage, _ := doc["usage"].(map[string]any)
	if usage == nil {
		return raw
	}
	if !applyCacheFields(usage) {
		return raw
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return out
}

// applyCacheFields 把 DeepSeek 的命中数搬到 OpenAI 的 details.cached_tokens。
// 返回是否真的改了内容（false = 无需改写，调用方保留原始字节）。
func applyCacheFields(usage map[string]any) bool {
	hit, ok := asInt(usage[fieldPromptCacheHit])
	if !ok || hit <= 0 {
		return false
	}
	details, _ := usage[fieldDetails].(map[string]any)
	if details == nil {
		details = map[string]any{}
		usage[fieldDetails] = details
	}
	// 标准字段已有非零值 → 以它为准，不覆盖。上游若两种字段都给，标准字段才是
	// 该协议的权威；只在它缺失或错报 0 时才用 DeepSeek 字段补位。
	if cur, ok := asInt(details[fieldCachedTokens]); ok && cur > 0 {
		return false
	}
	details[fieldCachedTokens] = hit
	return true
}

// asInt 容忍 JSON number 的两种落点（float64 与 json.Number）以及字符串形态，
// 因为不同上游对同一个计数会用不同类型发。
func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	case int:
		return n, true
	case int64:
		return int(n), true
	case string:
		var f float64
		if err := json.Unmarshal([]byte(n), &f); err == nil {
			return int(f), true
		}
	}
	return 0, false
}

// normalizeStreamChunk 处理一行 SSE data 载荷（不含 "data: " 前缀）。
// 只在载荷确实含 DeepSeek 缓存字段时解析，其余帧原样返回——SSE 帧量很大
// （每个 delta 一帧），任何无条件 json.Unmarshal 都会明显拖慢流。
func normalizeStreamChunk(payload []byte) []byte {
	if !bytes.Contains(payload, []byte(fieldPromptCacheHit)) {
		return payload
	}
	return normalizeUsageJSON(payload)
}

// usageNormalizingReader 是一层行级 SSE 改写器：逐行透传，遇到带缓存字段的
// data 帧就归一化。必须按行而不是整体缓冲——整体缓冲会把整个流攒到结束才交给
// 调用方，等于把流式响应变成非流式（首 token 延迟直接爆掉）。
type usageNormalizingReader struct {
	src io.ReadCloser
	br  *bufio.Reader
	out bytes.Buffer // 已改写、待交付给调用方的字节
	err error
}

func newUsageNormalizingReader(src io.ReadCloser) *usageNormalizingReader {
	return &usageNormalizingReader{src: src, br: bufio.NewReaderSize(src, 64*1024)}
}

func (r *usageNormalizingReader) Read(p []byte) (int, error) {
	for r.out.Len() == 0 {
		if r.err != nil {
			return 0, r.err
		}
		line, err := r.br.ReadBytes('\n')
		if len(line) > 0 {
			r.out.Write(r.rewriteLine(line))
		}
		if err != nil {
			r.err = err
			if r.out.Len() == 0 {
				return 0, err
			}
		}
	}
	return r.out.Read(p)
}

// rewriteLine 保留行尾换行与 "data:" / "data: " 前缀的原始形态。
func (r *usageNormalizingReader) rewriteLine(line []byte) []byte {
	body := line
	var eol []byte
	if n := len(body); n > 0 && body[n-1] == '\n' {
		eol = []byte("\n")
		body = body[:n-1]
		if m := len(body); m > 0 && body[m-1] == '\r' {
			eol = []byte("\r\n")
			body = body[:m-1]
		}
	}
	if !bytes.HasPrefix(body, []byte("data:")) {
		return line
	}
	rest := body[len("data:"):]
	prefix := "data:"
	if len(rest) > 0 && rest[0] == ' ' {
		prefix = "data: "
		rest = rest[1:]
	}
	rewritten := normalizeStreamChunk(rest)
	if bytes.Equal(rewritten, rest) {
		return line
	}
	var b bytes.Buffer
	b.WriteString(prefix)
	b.Write(rewritten)
	b.Write(eol)
	return b.Bytes()
}

func (r *usageNormalizingReader) Close() error { return r.src.Close() }

// normalizeUsageBody 按响应类型选择改写路径，返回可直接交给 norma 的 body。
// 非 SSE 走整体 JSON 归一；SSE 走行级流式归一。
//
// 非 SSE 分支会把整个 body 读完，长度随之变化，因此同时回报新的长度供调用方
// 修正 resp.ContentLength —— 保持 ContentLength 与真实 body 一致，否则下游任何
// 依赖它做校验或预分配的读取都会出错。
func normalizeUsageBody(contentType string, body io.ReadCloser) (io.ReadCloser, int64) {
	if body == nil {
		return nil, 0
	}
	if strings.Contains(strings.ToLower(contentType), "event-stream") {
		// SSE 是流式的：长度未知（通常本来就是 chunked / -1），不碰 ContentLength。
		return newUsageNormalizingReader(body), -1
	}
	raw, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil {
		// 读失败：把已读到的部分包回去，让 norma 自己按它的规则报错。
		return io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
	}
	out := normalizeUsageJSON(raw)
	return io.NopCloser(bytes.NewReader(out)), int64(len(out))
}
