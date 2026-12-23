package announcer

import (
	"log"
	"strings"
	"sync"
	"time"

	"palaegis/internal/config"
	"palaegis/internal/restclient"
)

type Announcer struct {
	cfg        *config.Config
	client     *restclient.Client
	greeted    map[string]time.Time
	mu         sync.Mutex
	recordChat func(cat int, catName, sender, message, playerUID string)
}

func NewAnnouncer(cfg *config.Config, client *restclient.Client, recordChat func(int, string, string, string, string)) *Announcer {
	return &Announcer{
		cfg:        cfg,
		client:     client,
		greeted:    make(map[string]time.Time),
		recordChat: recordChat,
	}
}

func (a *Announcer) AnnounceReboot() {
	if !a.cfg.ServerRebootAnnouncement.Enabled || a.cfg.ServerRebootAnnouncement.Message == "" {
		return
	}

	delay := time.Duration(a.cfg.ServerRebootAnnouncement.DelaySeconds * float64(time.Second))
	if delay <= 0 {
		delay = 3 * time.Second
	}

	time.AfterFunc(delay, func() {
		msg := a.cfg.ServerRebootAnnouncement.Message
		if err := a.client.Announce(msg); err != nil {
			log.Printf("[공지] 재부팅 공지 송출 실패: %v", err)
			return
		}
		if a.recordChat != nil {
			a.recordChat(0, "공지", "[공지]", msg, "00000000000000000000000000000000")
		}
		log.Printf("📢 [공지 송출] %s", msg)
	})
}

func (a *Announcer) TriggerWelcome(nickname string) {
	if !a.cfg.WelcomeAnnouncement.Enabled || len(a.cfg.WelcomeAnnouncement.Messages) == 0 {
		return
	}
	if nickname == "" {
		return
	}

	a.mu.Lock()
	lastGreet, exists := a.greeted[nickname]
	// Throttle: don't re-greet within 30 seconds
	if exists && time.Since(lastGreet) < 30*time.Second {
		a.mu.Unlock()
		return
	}
	a.greeted[nickname] = time.Now()
	a.mu.Unlock()

	delay := time.Duration(a.cfg.WelcomeAnnouncement.DelaySeconds * float64(time.Second))
	if delay <= 0 {
		delay = 3 * time.Second
	}
	interval := time.Duration(a.cfg.WelcomeAnnouncement.IntervalSeconds * float64(time.Second))
	if interval <= 0 {
		interval = 1 * time.Second
	}

	time.AfterFunc(delay, func() {
		for i, rawMsg := range a.cfg.WelcomeAnnouncement.Messages {
			msg := strings.ReplaceAll(rawMsg, "{nickname}", nickname)
			sendDelay := time.Duration(i) * interval
			time.AfterFunc(sendDelay, func() {
				if err := a.client.Announce(msg); err != nil {
					log.Printf("[환영 공지] 전송 실패 (%s): %v", msg, err)
					return
				}
				if a.recordChat != nil {
					a.recordChat(0, "공지", "[공지]", msg, "00000000000000000000000000000000")
				}
				log.Printf("📢 [환영 공지 전송] %s", msg)
			})
		}
	})
}
