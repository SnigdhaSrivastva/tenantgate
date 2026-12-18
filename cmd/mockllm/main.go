// Command mockllm is a tiny OpenAI-compatible model server for local demos and
// tests. It returns canned completions with realistic usage numbers, can stream,
// and can be told to fail a fraction of requests to exercise failover.
//
//	MOCK_FAIL_RATE=0.5 MOCK_NAME=primary mockllm
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	name := getenv("MOCK_NAME", "mock")
	failRate, _ := strconv.ParseFloat(getenv("MOCK_FAIL_RATE", "0"), 64)
	addr := getenv("MOCK_LISTEN", ":8000")

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		if rand.Float64() < failRate { // #nosec G404 -- simulated fault injection, not security-sensitive
			http.Error(w, `{"error":"simulated outage"}`, http.StatusServiceUnavailable)
			return
		}
		var req struct {
			Model    string `json:"model"`
			Stream   bool   `json:"stream"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
			return
		}
		prompt := 0
		for _, m := range req.Messages {
			prompt += len(strings.Fields(m.Content)) * 4 / 3
		}
		reply := fmt.Sprintf("Hello from %s serving %s.", name, req.Model)
		usage := map[string]int{"prompt_tokens": prompt + 8, "completion_tokens": 12, "total_tokens": prompt + 20}
		time.Sleep(time.Duration(20+rand.IntN(60)) * time.Millisecond) // #nosec G404 -- simulated latency

		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			f, _ := w.(http.Flusher)
			for _, word := range strings.Fields(reply) {
				b, _ := json.Marshal(map[string]any{"object": "chat.completion.chunk", "model": req.Model,
					"choices": []any{map[string]any{"index": 0, "delta": map[string]string{"content": word + " "}}}})
				fmt.Fprintf(w, "data: %s\n\n", b)
				if f != nil {
					f.Flush()
				}
			}
			b, _ := json.Marshal(map[string]any{"object": "chat.completion.chunk", "model": req.Model, "choices": []any{}, "usage": usage})
			fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", b)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-mock", "object": "chat.completion", "model": req.Model,
			"choices": []any{map[string]any{"index": 0, "finish_reason": "stop",
				"message": map[string]string{"role": "assistant", "content": reply}}},
			"usage": usage,
		})
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second}
	log.Printf("mockllm %s listening on %s (fail rate %.2f)", name, addr, failRate)
	log.Fatal(srv.ListenAndServe())
}

func getenv(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
