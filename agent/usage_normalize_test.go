package agent

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// 上游实测帧（tokenrouter 暴露的 vLLM，DeepSeek 字段名）。这是本组测试的
// 唯一事实来源：缓存命中数只出现在 prompt_cache_hit_tokens 里，标准字段缺席。
const deepseekStreamFrame = `data: {"choices":[],"created":1796293395,"id":"chatcmpl-1","model":"deepseek-v4.1-flash","object":"chat.completion.chunk","usage":{"completion_tokens":8,"completion_tokens_details":{"reasoning_tokens":8},"prompt_cache_hit_tokens":2816,"prompt_cache_miss_tokens":17,"prompt_tokens":2833,"total_tokens":2841}}`

// 非流式同形状。
const deepseekJSONBody = `{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"completion_tokens":8,"prompt_cache_hit_tokens":2816,"prompt_cache_miss_tokens":17,"prompt_tokens":2833}}`

// 归一化的唯一目标：让 norma 的解析器能看见命中数。
func TestNormalizeAddsCachedTokensForDeepSeekFields(t *testing.T) {
	out := normalizeUsageJSON([]byte(deepseekJSONBody))
	if !bytes.Contains(out, []byte(`"cached_tokens":2816`)) {
		t.Fatalf("cached_tokens 未补齐，norma 仍会读到 0：%s", out)
	}
	// 上游自有字段必须原样保留：排查时要能看到网关真正回了什么。
	for _, keep := range []string{`"prompt_cache_hit_tokens":2816`, `"prompt_cache_miss_tokens":17`, `"completion_tokens":8`} {
		if !bytes.Contains(out, []byte(keep)) {
			t.Fatalf("归一化丢了上游字段 %s：%s", keep, out)
		}
	}
}

// 已经合规的上游（OpenAI 官方、多数网关）必须逐字节不变：修复不能有副作用。
func TestNormalizeLeavesCompliantPayloadUntouched(t *testing.T) {
	for _, in := range []string{
		`{"usage":{"prompt_tokens":10,"prompt_tokens_details":{"cached_tokens":4}}}`,
		`{"usage":{"prompt_tokens":10}}`,
		`{"choices":[{"message":{"content":"hi"}}]}`,
		`data: {"usage":{"prompt_tokens":10,"prompt_tokens_details":{"cached_tokens":4}}}`,
	} {
		got := normalizeUsageJSON([]byte(in))
		if string(got) != in {
			t.Fatalf("合规载荷被改写：\n in=%q\nout=%q", in, got)
		}
	}
}

// 两种字段都在且一致 → 不动；都在但标准字段是 0（网关错报）→ 以命中数为准。
func TestNormalizeFieldPrecedence(t *testing.T) {
	same := `{"usage":{"prompt_tokens":100,"prompt_cache_hit_tokens":40,"prompt_tokens_details":{"cached_tokens":40}}}`
	if got := normalizeUsageJSON([]byte(same)); string(got) != same {
		t.Fatalf("一致时应原样返回：%s", got)
	}
	zeroed := `{"usage":{"prompt_tokens":100,"prompt_cache_hit_tokens":40,"prompt_tokens_details":{"cached_tokens":0}}}`
	out := normalizeUsageJSON([]byte(zeroed))
	if !bytes.Contains(out, []byte(`"cached_tokens":40`)) {
		t.Fatalf("标准字段错报 0 时应以命中数为准：%s", out)
	}
	// 命中数为 0 时不该凭空造字段（否则会把「没命中」伪装成「有命中信息」）。
	miss := `{"usage":{"prompt_tokens":100,"prompt_cache_hit_tokens":0}}`
	if got := normalizeUsageJSON([]byte(miss)); string(got) != miss {
		t.Fatalf("hit=0 不应改写：%s", got)
	}
}

// 端到端：经过真实 transport 后，norma 的 Usage 必须带上命中数。
// 这条是回归的主体——缓存命中率显示的就是它。
func TestTransportDeliversCacheReadToNorma(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":null}]}\n\n")
		_, _ = io.WriteString(w, deepseekStreamFrame+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	client, err := quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	prov, err := llm.NewProvider(llm.Config{
		Format:     llm.FormatOpenAI,
		BaseURL:    srv.URL,
		Model:      "deepseek-v4.1-flash",
		HTTPClient: client,
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}

	var got llm.Usage
	for ev, err := range prov.Stream(t.Context(), llm.CompletionRequest{
		Messages:  []llm.Message{llm.UserText("hi")},
		MaxTokens: 8,
	}) {
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
		if ev.Usage.InputTokens > 0 {
			got = ev.Usage
		}
	}
	if got.CacheReadTokens != 2816 {
		t.Fatalf("CacheReadTokens=%d，应为 2816（否则前端缓存命中率仍为 0）", got.CacheReadTokens)
	}
	if got.InputTokens != 2833 {
		t.Fatalf("InputTokens=%d，应为 2833", got.InputTokens)
	}
}

// 流式改写必须逐行透传，不能把整条流缓冲到结束（否则首 token 延迟爆炸）。
func TestStreamNormalizerIsIncremental(t *testing.T) {
	pr, pw := io.Pipe()
	r := newUsageNormalizingReader(pr)

	done := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		n, _ := r.Read(buf)
		done <- string(buf[:n])
	}()

	// 只写第一帧、不关闭管道：若实现是整体缓冲，这次 Read 会一直阻塞。
	if _, err := io.WriteString(pw, "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case got := <-done:
		if !strings.Contains(got, `"content":"a"`) {
			t.Fatalf("首帧内容丢失：%q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("首帧未被增量交付：流式被整体缓冲了")
	}
	_ = pw.Close()
}

// 非 SSE 响应（连接测试、非流式对话）走整体归一。
func TestNormalizeUsageBodyNonStream(t *testing.T) {
	body := io.NopCloser(strings.NewReader(deepseekJSONBody))
	rc, n := normalizeUsageBody("application/json", body)
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Contains(got, []byte(`"cached_tokens":2816`)) {
		t.Fatalf("非流式未补齐：%s", got)
	}
	// 改写后长度必须与实际 body 一致：否则依赖 ContentLength 的读取会截断或挂住。
	if n != int64(len(got)) {
		t.Fatalf("回报长度 %d 与实际 %d 不符", n, len(got))
	}
}

// 非 200 响应不能被归一化路径吞掉：错误体必须原样交给 norma 分类。
func TestTransportLeavesErrorBodyAlone(t *testing.T) {
	const body = `{"error":{"message":"insufficient_quota"}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	client, err := quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	resp, err := client.Post(srv.URL, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if string(got) != body {
		t.Fatalf("错误体被改写：%q", got)
	}
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("配额改写应保留：status=%d", resp.StatusCode)
	}
}
