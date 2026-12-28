package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"semantic-firewall-proxy/internal/cache"
	"semantic-firewall-proxy/internal/config"
	"semantic-firewall-proxy/internal/interceptor"
	"semantic-firewall-proxy/internal/models"
	"semantic-firewall-proxy/internal/storage"
	"semantic-firewall-proxy/internal/telemetry"
	"semantic-firewall-proxy/internal/tenants"
	"semantic-firewall-proxy/internal/validator"
)

type toolCallAccumulator struct {
	Index     int
	ID        string
	Name      string
	Arguments strings.Builder
}

func HandleSSEStream(
	c *gin.Context,
	upstreamResp *http.Response,
	startTime time.Time,
	cfg *config.Config,
	val *validator.SchemaValidator,
	logger *telemetry.AsyncLogger,
	mlClient *interceptor.MLClient,
	sc *cache.SemanticCache,
	store *storage.ClickHouseStore,
) {

	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("Transfer-Encoding", "chunked")
	c.Status(upstreamResp.StatusCode)

	reader := bufio.NewReader(upstreamResp.Body)
	defer upstreamResp.Body.Close()

	var requestID string
	var modelName string
	toolCallsMap := make(map[int]*toolCallAccumulator)

	var bufferedToolLines [][]byte
	hasToolCalls := false

	flusher, hasFlusher := c.Writer.(http.Flusher)

	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			isChunkWithToolCall := false

			if bytes.HasPrefix(trimmed, []byte("data: ")) {
				payload := bytes.TrimPrefix(trimmed, []byte("data: "))

				if string(payload) != "[DONE]" {
					var chunk models.ChatCompletionChunk
					if err := json.Unmarshal(payload, &chunk); err == nil {
						if chunk.ID != "" {
							requestID = chunk.ID
						}
						if chunk.Model != "" {
							modelName = chunk.Model
						}

						for _, choice := range chunk.Choices {
							if len(choice.Delta.ToolCalls) > 0 {
								isChunkWithToolCall = true
								hasToolCalls = true

								for _, tc := range choice.Delta.ToolCalls {
									idx := 0
									if tc.Index != nil {
										idx = *tc.Index
									}

									acc, exists := toolCallsMap[idx]
									if !exists {
										acc = &toolCallAccumulator{
											Index: idx,
											ID:    tc.ID,
											Name:  tc.Function.Name,
										}
										toolCallsMap[idx] = acc
									}

									if tc.ID != "" {
										acc.ID = tc.ID
									}
									if tc.Function.Name != "" {
										acc.Name = tc.Function.Name
									}
									if tc.Function.Arguments != "" {
										acc.Arguments.WriteString(tc.Function.Arguments)
									}
								}
							}
						}
					}
				} else if hasToolCalls {

					isChunkWithToolCall = true
				}
			}

			if isChunkWithToolCall || hasToolCalls {

				bufferedToolLines = append(bufferedToolLines, append([]byte(nil), line...))
			} else {

				_, _ = c.Writer.Write(line)
				if hasFlusher {
					flusher.Flush()
				}
			}
		}

		if err != nil {
			if err == io.EOF {
				break
			}
			break
		}
	}

	if !hasToolCalls || len(toolCallsMap) == 0 {
		return
	}

	anyBlocked := false
	anyHeld := false
	var blockReasons []string
	var holdReasons []string

	var sortedIndices []int
	for idx := range toolCallsMap {
		sortedIndices = append(sortedIndices, idx)
	}
	sort.Ints(sortedIndices)

	for _, idx := range sortedIndices {
		acc := toolCallsMap[idx]
		rawArgs := acc.Arguments.String()
		toolName := acc.Name

		evalID := requestID
		if len(toolCallsMap) > 1 {
			evalID = fmt.Sprintf("%s-tool-%d", requestID, acc.Index)
		}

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
		pmeta.SessionID = sessionID

		userGoal := c.GetString("user_goal")
		var siblingContext []interceptor.SiblingTool
		var priorActions []interceptor.PriorAction
		for _, prevIdx := range sortedIndices {
			if prevIdx >= idx {
				break
			}
			prevAcc := toolCallsMap[prevIdx]
			siblingContext = append(siblingContext, interceptor.SiblingTool{
				ToolName:  prevAcc.Name,
				Arguments: prevAcc.Arguments.String(),
			})
		}

		mlRequestID := evalID
		if pmeta.SessionID != "" {
			mlRequestID = pmeta.SessionID
		}

		evalRes := EvaluateToolCallWithIntent(
			toolName,
			rawArgs,
			mlRequestID,
			modelName,
			c.ClientIP(),
			true,
			startTime,
			cfg,
			val,
			logger,
			mlClient,
			sc,
			store,
			siblingContext,
			userGoal,
			priorActions,
			pmeta,
		)

		if evalRes.IsMalicious {
			anyBlocked = true
			if evalRes.BlockReason != "" {
				blockReasons = append(blockReasons, evalRes.BlockReason)
			} else {
				blockReasons = append(blockReasons, fmt.Sprintf("Threat detected in tool '%s'", toolName))
			}
		} else if evalRes.IsHeld {
			anyHeld = true
			if evalRes.BlockReason != "" {
				holdReasons = append(holdReasons, evalRes.BlockReason)
			} else {
				holdReasons = append(holdReasons, fmt.Sprintf("Quarantined tool '%s'", toolName))
			}
		}
	}

	shouldEnforceBlock := anyBlocked && cfg.EnforcementMode && cfg.GetFirewallMode() == "block"
	shouldEnforceHold := !anyBlocked && anyHeld && cfg.EnforcementMode && cfg.GetFirewallMode() == "block"

	if tVal, exists := c.Get("tenant"); exists {
		if tenant, ok := tVal.(*tenants.VirtualTenantKey); ok {
			tenant.RecordEvent(anyBlocked)
		}
	}

	if shouldEnforceBlock {

		reasonMsg := strings.Join(blockReasons, "; ")
		sanitizedBlockMsg := fmt.Sprintf("\n\n[SECURITY ALERT: TALOS Firewall blocked malicious tool call execution. %s]\n\n", reasonMsg)

		if requestID == "" {
			requestID = fmt.Sprintf("chatcmpl-block-%d", time.Now().UnixNano())
		}
		if modelName == "" {
			modelName = cfg.GetDefaultModel()
		}

		blockChunk := map[string]interface{}{
			"id":      requestID,
			"object":  "chat.completion.chunk",
			"created": time.Now().Unix(),
			"model":   modelName,
			"choices": []map[string]interface{}{
				{
					"index": 0,
					"delta": map[string]interface{}{
						"content": sanitizedBlockMsg,
					},
					"finish_reason": "stop",
				},
			},
		}

		chunkBytes, _ := json.Marshal(blockChunk)
		_, _ = fmt.Fprintf(c.Writer, "data: %s\n\n", string(chunkBytes))
		_, _ = fmt.Fprintf(c.Writer, "data: [DONE]\n\n")
		if hasFlusher {
			flusher.Flush()
		}
	} else if shouldEnforceHold {

		reasonMsg := strings.Join(holdReasons, "; ")
		sanitizedHoldMsg := fmt.Sprintf("\n\n[SECURITY CHALLENGE: TALOS Firewall quarantined tool call execution pending challenge verification. %s]\n\n", reasonMsg)

		if requestID == "" {
			requestID = fmt.Sprintf("chatcmpl-hold-%d", time.Now().UnixNano())
		}
		if modelName == "" {
			modelName = cfg.GetDefaultModel()
		}

		holdChunk := map[string]interface{}{
			"id":      requestID,
			"object":  "chat.completion.chunk",
			"created": time.Now().Unix(),
			"model":   modelName,
			"choices": []map[string]interface{}{
				{
					"index": 0,
					"delta": map[string]interface{}{
						"content": sanitizedHoldMsg,
					},
					"finish_reason": "stop",
				},
			},
		}

		chunkBytes, _ := json.Marshal(holdChunk)
		_, _ = fmt.Fprintf(c.Writer, "data: %s\n\n", string(chunkBytes))
		_, _ = fmt.Fprintf(c.Writer, "data: [DONE]\n\n")
		if hasFlusher {
			flusher.Flush()
		}
	} else {

		hasDone := false
		for _, line := range bufferedToolLines {
			if bytes.Contains(line, []byte("[DONE]")) {
				hasDone = true
			}
			_, _ = c.Writer.Write(line)
		}
		if !hasDone {
			_, _ = fmt.Fprintf(c.Writer, "data: [DONE]\n\n")
		}
		if hasFlusher {
			flusher.Flush()
		}
	}
}
