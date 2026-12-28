package dashboard

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"semantic-firewall-proxy/internal/config"
)

func isAllowedOrigin(origin string) bool {
	if origin == "" || origin == "null" || strings.HasPrefix(origin, "file://") || strings.HasPrefix(origin, "app://") || strings.HasPrefix(origin, "vscode-webview://") {
		return true
	}

	if strings.HasPrefix(origin, "http://localhost:") || strings.HasPrefix(origin, "http://127.0.0.1:") || strings.HasPrefix(origin, "http://[::1]:") ||
		strings.HasPrefix(origin, "https://localhost:") || strings.HasPrefix(origin, "https://127.0.0.1:") ||
		origin == "http://localhost" || origin == "http://127.0.0.1" {
		return true
	}
	return false
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		return isAllowedOrigin(origin)
	},
}

type EventMessage struct {
	Type      string      `json:"type"`
	Timestamp string      `json:"timestamp"`
	Payload   interface{} `json:"payload"`
}

type ToolEvaluationEvent struct {
	ID             string                   `json:"id"`
	Timestamp      string                   `json:"timestamp"`
	ToolName       string                   `json:"tool_name"`
	Arguments      string                   `json:"arguments"`
	Decision       string                   `json:"decision"`
	Probability    float64                  `json:"probability"`
	ResolvedTier   string                   `json:"resolved_tier"`
	TotalLatencyMs float64                  `json:"total_latency_ms"`
	Deobfuscated   bool                     `json:"deobfuscated"`
	Trace          []map[string]interface{} `json:"trace"`
	FirewallMode   string                   `json:"firewall_mode"`
}

type TelemetryHub struct {
	clients    map[*websocket.Conn]bool
	broadcast  chan EventMessage
	register   chan *websocket.Conn
	unregister chan *websocket.Conn
	cfg        *config.Config
	mu         sync.RWMutex

	TotalRequests int
	TotalBlocked  int
	TotalHeld     int
	TotalAllowed  int
	RecentEvents  []ToolEvaluationEvent
}

var HubInstance *TelemetryHub

func InitTelemetryHub(cfg *config.Config) *TelemetryHub {
	HubInstance = &TelemetryHub{
		clients:      make(map[*websocket.Conn]bool),
		broadcast:    make(chan EventMessage, 500),
		register:     make(chan *websocket.Conn),
		unregister:   make(chan *websocket.Conn),
		cfg:          cfg,
		RecentEvents: make([]ToolEvaluationEvent, 0, 50),
	}

	go HubInstance.run()
	return HubInstance
}

func (h *TelemetryHub) LoadInitialEvents(events []ToolEvaluationEvent, totalReq, totalBlk, totalAlw int) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.TotalRequests = totalReq
	h.TotalBlocked = totalBlk
	h.TotalAllowed = totalAlw
	h.RecentEvents = make([]ToolEvaluationEvent, 0, len(events))
	h.RecentEvents = append(h.RecentEvents, events...)
}

func (h *TelemetryHub) run() {
	for {
		select {
		case client := <-h.register:
			h.mu.Lock()
			h.clients[client] = true

			eventsCopy := make([]ToolEvaluationEvent, len(h.RecentEvents))
			copy(eventsCopy, h.RecentEvents)
			totReq := h.TotalRequests
			totBlk := h.TotalBlocked
			totHld := h.TotalHeld
			totAlw := h.TotalAllowed
			h.mu.Unlock()

			statusMsg := EventMessage{
				Type:      "INIT_STATE",
				Timestamp: time.Now().UTC().Format(time.RFC3339),
				Payload: gin.H{
					"firewall_mode":  h.cfg.GetFirewallMode(),
					"total_requests": totReq,
					"total_blocked":  totBlk,
					"total_held":     totHld,
					"total_allowed":  totAlw,
					"recent_events":  eventsCopy,
				},
			}
			msgBytes, _ := json.Marshal(statusMsg)
			_ = client.WriteMessage(websocket.TextMessage, msgBytes)

		case client := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				_ = client.Close()
			}
			h.mu.Unlock()

		case message := <-h.broadcast:
			msgBytes, err := json.Marshal(message)
			if err != nil {
				continue
			}

			var failedClients []*websocket.Conn
			h.mu.RLock()
			for client := range h.clients {
				_ = client.SetWriteDeadline(time.Now().Add(2 * time.Second))
				err := client.WriteMessage(websocket.TextMessage, msgBytes)
				if err != nil {
					log.Printf("[Hub] WebSocket send error: %v\n", err)
					failedClients = append(failedClients, client)
				}
			}
			h.mu.RUnlock()

			if len(failedClients) > 0 {
				h.mu.Lock()
				for _, client := range failedClients {
					delete(h.clients, client)
					_ = client.Close()
				}
				h.mu.Unlock()
			}
		}
	}
}

func (h *TelemetryHub) BroadcastEvaluation(event ToolEvaluationEvent) {
	h.mu.Lock()

	h.TotalRequests++
	if event.Decision == "BLOCK" {
		h.TotalBlocked++
	} else if event.Decision == "HOLD" {
		h.TotalHeld++
	} else {
		h.TotalAllowed++
	}

	if len(h.RecentEvents) >= 50 {
		h.RecentEvents = h.RecentEvents[1:]
	}
	h.RecentEvents = append(h.RecentEvents, event)
	h.mu.Unlock()

	select {
	case h.broadcast <- EventMessage{
		Type:      "TOOL_EVALUATION",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Payload:   event,
	}:
	default:
		log.Println("[Hub] Warning: WebSocket broadcast buffer full, dropped telemetry event frame")
	}
}

func (h *TelemetryHub) HandleWebSocket(c *gin.Context) {
	token := c.Query("token")
	authHeader := c.GetHeader("Authorization")
	if token == "" && strings.HasPrefix(authHeader, "Bearer ") {
		token = strings.TrimPrefix(authHeader, "Bearer ")
	}
	adminKey := h.cfg.GetAdminAPIKey()
	if adminKey != "" && subtle.ConstantTimeCompare([]byte(token), []byte(adminKey)) != 1 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized: Invalid or missing WebSocket admin token (?token=...)"})
		return
	}

	responseHeader := http.Header{}
	if wsProto := c.GetHeader("Sec-WebSocket-Protocol"); wsProto != "" {
		responseHeader.Set("Sec-WebSocket-Protocol", strings.TrimSpace(strings.Split(wsProto, ",")[0]))
	}

	conn, err := upgrader.Upgrade(c.Writer, c.Request, responseHeader)
	if err != nil {
		log.Printf("[Hub] WebSocket upgrade failed: %v\n", err)
		return
	}
	h.register <- conn

	go func() {
		defer func() {
			h.unregister <- conn
		}()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				break
			}
		}
	}()
}

func (h *TelemetryHub) HandleSetMode(c *gin.Context) {
	var body struct {
		Mode string `json:"mode"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return
	}

	mode := body.Mode
	if mode != "block" && mode != "monitor" && mode != "quarantine" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Mode must be 'block', 'monitor', or 'quarantine'"})
		return
	}

	h.cfg.SetFirewallMode(mode)
	h.cfg.SetEnforcementMode(mode == "block")

	select {
	case h.broadcast <- EventMessage{
		Type:      "MODE_CHANGED",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Payload:   gin.H{"mode": mode},
	}:
	default:
	}

	c.JSON(http.StatusOK, gin.H{"status": "success", "mode": mode})
}
