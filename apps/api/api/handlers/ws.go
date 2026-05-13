package handlers

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	fiberws "github.com/gofiber/contrib/websocket"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/phantommesh/api/repositories"
)

// WSClient represents a single connected WebSocket client (browser tab).
type WSClient struct {
	conn *fiberws.Conn
	send chan []byte
	id   string
}

// WSHub manages all active WebSocket connections and broadcasts Redis pub/sub
// messages to every connected browser in real-time.
type WSHub struct {
	log     *zap.Logger
	redis   *redis.Client
	mu      sync.RWMutex
	clients map[string]*WSClient
}

// NewWSHandler constructs the WebSocket hub and starts the Redis subscriber goroutine.
func NewWSHandler(log *zap.Logger, redisClient *redis.Client) *WSHandler {
	hub := &WSHub{
		log:     log,
		redis:   redisClient,
		clients: make(map[string]*WSClient),
	}
	return &WSHandler{hub: hub, log: log}
}

// WSHandler wraps the hub and exposes the Fiber WebSocket handler function.
type WSHandler struct {
	hub  *WSHub
	log  *zap.Logger
}

// StartSubscriber begins listening on all Redis pub/sub channels and broadcasts
// incoming messages to all connected WebSocket clients.
// Must be called in a goroutine at server startup.
func (h *WSHandler) StartSubscriber(ctx context.Context) {
	channels := []string{
		repositories.KeyChannelTelemetry,
		repositories.KeyChannelSessions,
		repositories.KeyChannelAlerts,
	}

	pubsub := h.hub.redis.Subscribe(ctx, channels...)
	defer pubsub.Close()

	h.log.Info("WebSocket hub: Redis subscriber started", zap.Strings("channels", channels))

	for {
		select {
		case <-ctx.Done():
			h.log.Info("WebSocket hub: subscriber shutting down")
			return
		case msg, ok := <-pubsub.Channel():
			if !ok {
				return
			}
			h.hub.broadcast([]byte(msg.Payload))
		}
	}
}

// Handle is the Fiber WebSocket handler — called for each new connection.
func (h *WSHandler) Handle(conn *fiberws.Conn) {
	clientID := conn.RemoteAddr().String() + ":" + time.Now().String()
	client := &WSClient{
		conn: conn,
		send: make(chan []byte, 256),
		id:   clientID,
	}

	h.hub.register(client)
	defer h.hub.unregister(clientID)

	h.log.Info("WebSocket client connected", zap.String("addr", conn.RemoteAddr().String()))

	// Send welcome message.
	welcome, _ := json.Marshal(map[string]interface{}{
		"type":    "connected",
		"message": "PhantomMesh live feed connected",
		"ts":      time.Now().Unix(),
	})
	_ = conn.WriteMessage(fiberws.TextMessage, welcome)

	// Writer goroutine — drains the client's send channel.
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case msg, ok := <-client.send:
				if !ok {
					return
				}
				if err := conn.WriteMessage(fiberws.TextMessage, msg); err != nil {
					h.log.Debug("WebSocket write error", zap.Error(err))
					return
				}
			case <-ticker.C:
				// Ping to keep connection alive.
				ping, _ := json.Marshal(map[string]interface{}{"type": "ping", "ts": time.Now().Unix()})
				if err := conn.WriteMessage(fiberws.TextMessage, ping); err != nil {
					return
				}
			}
		}
	}()

	// Reader loop — blocks until client disconnects.
	for {
		_, _, err := conn.ReadMessage()
		if err != nil {
			h.log.Info("WebSocket client disconnected", zap.String("addr", conn.RemoteAddr().String()))
			break
		}
	}
}

func (h *WSHub) register(client *WSClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clients[client.id] = client
	h.log.Info("WebSocket client registered", zap.Int("total_clients", len(h.clients)))
}

func (h *WSHub) unregister(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if client, ok := h.clients[id]; ok {
		close(client.send)
		delete(h.clients, id)
	}
	h.log.Info("WebSocket client unregistered", zap.Int("total_clients", len(h.clients)))
}

// broadcast sends a message to all connected WebSocket clients.
// Non-blocking — drops the message if a client's buffer is full.
func (h *WSHub) broadcast(msg []byte) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	for _, client := range h.clients {
		select {
		case client.send <- msg:
		default:
			// Client too slow — skip this message rather than blocking.
		}
	}
}
