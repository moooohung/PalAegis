package notifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"palaegis/internal/config"
)

type DiscordPayload struct {
	Content string         `json:"content,omitempty"`
	Embeds  []DiscordEmbed `json:"embeds,omitempty"`
}

type DiscordEmbed struct {
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Color       int            `json:"color"`
	Timestamp   string         `json:"timestamp,omitempty"`
	Fields      []DiscordField `json:"fields,omitempty"`
}

type DiscordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

type DiscordNotifier struct {
	cfg        *config.DiscordConfig
	mu         sync.RWMutex
	msgChan    chan DiscordPayload
	httpClient *http.Client
	running    bool
}

func NewDiscordNotifier(cfg *config.DiscordConfig) *DiscordNotifier {
	n := &DiscordNotifier{
		cfg:        cfg,
		msgChan:    make(chan DiscordPayload, 50),
		httpClient: &http.Client{Timeout: 5 * time.Second},
		running:    true,
	}

	go n.worker()
	return n
}

func (n *DiscordNotifier) Stop() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.running {
		return
	}
	n.running = false
	close(n.msgChan)
}

func (n *DiscordNotifier) enqueue(payload DiscordPayload, label string) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if !n.running {
		return
	}
	select {
	case n.msgChan <- payload:
	default:
		log.Printf("[Discord] Webhook channel full, dropped message: %s", label)
	}
}

func (n *DiscordNotifier) SendViolation(eventType, severity, player, details string) {
	if n.cfg.WebhookURL == "" {
		return
	}
	if severity == "warning" && !n.cfg.NotifyOnWarning {
		return
	}
	if severity == "ban" && !n.cfg.NotifyOnBan {
		return
	}

	color := 0x3498DB // Blue (Info)
	if severity == "warning" {
		color = 0xF1C40F // Yellow
	} else if severity == "critical" || severity == "ban" {
		color = 0xE74C3C // Red
	}

	payload := DiscordPayload{
		Embeds: []DiscordEmbed{
			{
				Title:       fmt.Sprintf("🛡️ PalAegis 보안 알림: %s", eventType),
				Description: details,
				Color:       color,
				Timestamp:   time.Now().UTC().Format(time.RFC3339),
				Fields: []DiscordField{
					{Name: "플레이어", Value: player, Inline: true},
					{Name: "심각도", Value: severity, Inline: true},
					{Name: "시간", Value: time.Now().Format("2006-01-02 15:04:05"), Inline: true},
				},
			},
		},
	}

	n.enqueue(payload, eventType)
}

func (n *DiscordNotifier) SendBroadcast(title, message string, color int) {
	if n.cfg.WebhookURL == "" {
		return
	}
	payload := DiscordPayload{
		Embeds: []DiscordEmbed{
			{
				Title:       title,
				Description: message,
				Color:       color,
				Timestamp:   time.Now().UTC().Format(time.RFC3339),
			},
		},
	}
	n.enqueue(payload, title)
}

func (n *DiscordNotifier) worker() {
	for payload := range n.msgChan {
		if n.cfg.WebhookURL == "" {
			continue
		}

		data, err := json.Marshal(payload)
		if err != nil {
			continue
		}

		resp, err := n.httpClient.Post(n.cfg.WebhookURL, "application/json", bytes.NewReader(data))
		if err != nil {
			log.Printf("[Discord] Webhook error: %v", err)
			continue
		}
		_ = resp.Body.Close()

		// Slight throttle
		time.Sleep(300 * time.Millisecond)
	}
}
