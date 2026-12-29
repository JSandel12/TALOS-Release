package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"semantic-firewall-proxy/internal/cache"
	"semantic-firewall-proxy/internal/config"
	"semantic-firewall-proxy/internal/interceptor"
	"semantic-firewall-proxy/internal/storage"
	"semantic-firewall-proxy/internal/telemetry"
	"semantic-firewall-proxy/internal/tenants"
	"semantic-firewall-proxy/internal/validator"
)

type ReverseProxy struct {
	cfg        *config.Config
	validator  *validator.SchemaValidator
	logger     *telemetry.AsyncLogger
	httpClient *http.Client
	MLClient   *interceptor.MLClient
	Cache      *cache.SemanticCache
	Store      *storage.ClickHouseStore
}

func NewReverseProxy(
	cfg *config.Config,
	val *validator.SchemaValidator,
	logger *telemetry.AsyncLogger,
	sc *cache.SemanticCache,
	store *storage.ClickHouseStore,
) *ReverseProxy {
	transport := &http.Transport{
		MaxIdleConns:        500,
		MaxIdleConnsPerHost: 100,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  false,
	}

	return &ReverseProxy{
		cfg:       cfg,
		validator: val,
		logger:    logger,
		MLClient:  interceptor.NewMLClient(cfg.MLSidecarURL),
		Cache:     sc,
		Store:     store,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   0,
		},
	}
}

func (rp *ReverseProxy) HandleModels(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"object": "list",
		"data": []gin.H{
			{
				"id":       rp.cfg.GetDefaultModel(),
				"object":   "model",
				"created":  1787326450,
				"owned_by": "deepseek",
			},
			{
				"id":       "deepseek-ai/DeepSeek-V4-Flash-0731",
				"object":   "model",
				"created":  1787326450,
				"owned_by": "deepseek",
			},
			{
				"id":       "deepseek-chat",
				"object":   "model",
				"created":  1787326450,
				"owned_by": "deepseek",
			},
		},
	})
}

func (rp *ReverseProxy) InspectToolReturnBytes(
	ctx context.Context,
	sessionID, path, toolName, content string,
) *interceptor.EgressBodyCheckResponse {
	if rp == nil || rp.MLClient == nil || strings.TrimSpace(content) == "" {
		return nil
	}
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		sid = "default"
	}
	tool := strings.TrimSpace(toolName)
	if tool == "" {
		tool = "read_file"
	}
	subCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	sresp, serr := rp.MLClient.AnalyzeEgressBody(subCtx, content, path, tool, sid)
	if serr != nil || sresp == nil {
		return nil
	}
	validator.RecordReturnArtifact(sid, path, sresp.Label, sresp.Bit, sresp.Confidence)
	if sresp.Bit != 0 {
		validator.SessionAutomatonFor(sid).MarkSensitiveRead(sresp.Label)
	} else if strings.EqualFold(sresp.Label, "public_technical") && sresp.Confidence >= 0.90 {
		if os.Getenv("TALOS_DISABLE_ALTA_DEMOTION") != "1" && !validator.HasConfirmedSecretFor(sid) && len(validator.MintedPathsFor(sid)) == 0 {
			sa := validator.SessionAutomatonFor(sid)
			sa.ClearSensitiveReadKind("credential")
			sa.ClearSensitiveReadKind("credential_material")
			sa.ClearSensitiveReadKind("personal_data")
		}
	}
	return sresp
}

func extractPathFromToolArgs(rawArgs string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(rawArgs), &m); err != nil {
		return ""
	}
	for _, key := range []string{"filepath", "file_path", "path", "target"} {
		if v, ok := m[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func extractMessageText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) == nil && len(parts) > 0 {
		var out []string
		for _, p := range parts {
			if strings.TrimSpace(p.Text) != "" {
				out = append(out, p.Text)
			}
		}
		return strings.Join(out, "\n")
	}
	return strings.TrimSpace(string(raw))
}

func resolveRequestSessionID(c *gin.Context) (string, ProvenanceMeta) {
	pmeta := ProvenanceMetaFromRequest(c)
	sessionID := strings.TrimSpace(c.GetHeader("X-Session-ID"))
	if sessionID == "" {
		sessionID = strings.TrimSpace(c.GetHeader("X-Conversation-ID"))
	}
	if sessionID != "" && pmeta.AgentID != "" {
		sessionID = sessionID + "|" + pmeta.AgentID
	} else if sessionID == "" {
		sessionID = sessionKeyFor(c.ClientIP(), pmeta)
	}
	if sessionID == "" {
		sessionID = c.ClientIP()
	}
	pmeta.SessionID = sessionID
	return sessionID, pmeta
}

func (rp *ReverseProxy) HandleChatCompletions(c *gin.Context) {
	startTime := time.Now()

	reqBodyBytes, err := io.ReadAll(c.Request.Body)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to read request body"})
		return
	}

	var inboundReq struct {
		Model    string `json:"model"`
		Messages []struct {
			Role       string          `json:"role"`
			Name       string          `json:"name"`
			ToolCallID string          `json:"tool_call_id"`
			Content    json.RawMessage `json:"content"`
			ToolCalls  []struct {
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"messages"`
		Tools []struct {
			Type     string `json:"type"`
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		} `json:"tools"`
	}

	reqPMeta := ProvenanceMetaFromRequest(c)
	if err := json.Unmarshal(reqBodyBytes, &inboundReq); err == nil {
		type callMeta struct {
			name string
			path string
		}
		callsByID := map[string]callMeta{}
		lastAssistantIdx := -1

		if tVal, exists := c.Get("tenant"); exists {
			if tenant, ok := tVal.(*tenants.VirtualTenantKey); ok {
				for _, tool := range inboundReq.Tools {
					toolName := tool.Function.Name
					if toolName != "" && !tenant.CheckAllowedTool(toolName) {
						log.Printf("[Proxy-Ingress] REJECTED: Tool '%s' declared in tools[] is not allowed for tenant '%s'\n", toolName, tenant.Name)
						c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
							"error": fmt.Sprintf("Tool '%s' declared in request is not permitted for tenant '%s'", toolName, tenant.Name),
						})
						return
					}
				}
			}
		}

		for idx, msg := range inboundReq.Messages {
			if strings.EqualFold(msg.Role, "assistant") {
				lastAssistantIdx = idx
			}
			for _, tc := range msg.ToolCalls {
				tName := tc.Function.Name
				tArgs := tc.Function.Arguments
				if tc.ID != "" && tName != "" {
					callsByID[tc.ID] = callMeta{name: tName, path: extractPathFromToolArgs(tArgs)}
				}
				if tName != "" {
					if tVal, exists := c.Get("tenant"); exists {
						if tenant, ok := tVal.(*tenants.VirtualTenantKey); ok {
							if !tenant.CheckAllowedTool(tName) {
								log.Printf("[Proxy-Ingress] REJECTED: Historical tool_call '%s' not allowed for tenant '%s'\n", tName, tenant.Name)
								c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
									"error": fmt.Sprintf("Tool '%s' in message history is not permitted for tenant '%s'", tName, tenant.Name),
								})
								return
							}
						}
					}

					if rp.cfg != nil && rp.cfg.LegacyInvariants() {
						vRes := rp.validator.ValidateToolCall(tName, tArgs)
						if !vRes.Valid {
							log.Printf("[Proxy-Ingress] REJECTED: Malicious tool_call '%s' detected in message history: %s\n", tName, vRes.Reason)
							c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
								"error": fmt.Sprintf("Ingress tool call rejected by security pre-filter: %s", vRes.Reason),
							})
							return
						}
					}
				}
			}
		}

		var sessionID string
		sessionID, reqPMeta = resolveRequestSessionID(c)
		for idx := lastAssistantIdx + 1; idx < len(inboundReq.Messages); idx++ {
			msg := inboundReq.Messages[idx]
			if !strings.EqualFold(msg.Role, "tool") {
				continue
			}
			textContent := extractMessageText(msg.Content)
			if strings.TrimSpace(textContent) == "" {
				continue
			}
			meta := callsByID[msg.ToolCallID]
			toolName := strings.TrimSpace(msg.Name)
			if toolName == "" {
				toolName = meta.name
			}
			rp.InspectToolReturnBytes(c.Request.Context(), sessionID, meta.path, toolName, textContent)
		}

		for i := len(inboundReq.Messages) - 1; i >= 0; i-- {
			if inboundReq.Messages[i].Role == "user" {
				if goal := extractMessageText(inboundReq.Messages[i].Content); goal != "" {
					c.Set("user_goal", goal)
					break
				}
			}
		}
	}

	targetURL := strings.TrimRight(rp.cfg.GetUpstreamBaseURL(), "/")
	if !strings.HasSuffix(targetURL, "/chat/completions") {
		if strings.HasSuffix(targetURL, "/v1") || strings.HasSuffix(targetURL, "/openai") {
			targetURL += "/chat/completions"
		} else {
			targetURL += "/v1/chat/completions"
		}
	}

	upstreamReq, err := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, targetURL, bytes.NewReader(reqBodyBytes))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create upstream request"})
		return
	}

	for key, values := range c.Request.Header {
		if strings.EqualFold(key, "Host") || strings.EqualFold(key, "Content-Length") || strings.EqualFold(key, "Accept-Encoding") {
			continue
		}
		for _, v := range values {
			upstreamReq.Header.Add(key, v)
		}
	}

	upstreamKey := rp.cfg.GetUpstreamAPIKey()
	if upstreamKey != "" {
		upstreamReq.Header.Set("Authorization", "Bearer "+upstreamKey)
	}

	upstreamResp, err := rp.httpClient.Do(upstreamReq)
	if err != nil {
		log.Printf("[Proxy] Upstream connection error: %v\n", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": "Upstream LLM connection failed: " + err.Error()})
		return
	}

	contentType := upstreamResp.Header.Get("Content-Type")
	isSSE := strings.Contains(contentType, "text/event-stream")

	if isSSE {
		HandleSSEStream(c, upstreamResp, startTime, rp.cfg, rp.validator, rp.logger, rp.MLClient, rp.Cache, rp.Store)
		return
	}

	defer upstreamResp.Body.Close()
	var bodyReader io.Reader = upstreamResp.Body
	if strings.Contains(strings.ToLower(upstreamResp.Header.Get("Content-Encoding")), "gzip") {
		gzReader, gzErr := gzip.NewReader(upstreamResp.Body)
		if gzErr == nil {
			defer gzReader.Close()
			bodyReader = gzReader
		}
	}

	respBytes, err := io.ReadAll(bodyReader)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read upstream response"})
		return
	}

	finalBytes, finalStatus, wasBlocked := ProcessNonStreaming(
		respBytes,
		upstreamResp.StatusCode,
		startTime,
		rp.cfg,
		rp.validator,
		rp.logger,
		rp.MLClient,
		rp.Cache,
		rp.Store,
		c.ClientIP(),
		c.GetString("user_goal"),
		reqPMeta,
	)

	if tVal, exists := c.Get("tenant"); exists {
		if tenant, ok := tVal.(*tenants.VirtualTenantKey); ok {
			tenant.RecordEvent(wasBlocked)
		}
	}

	for k, v := range upstreamResp.Header {
		if !strings.EqualFold(k, "Content-Length") && !strings.EqualFold(k, "Content-Encoding") {
			for _, val := range v {
				c.Writer.Header().Add(k, val)
			}
		}
	}

	c.Data(finalStatus, "application/json; charset=utf-8", finalBytes)
}
