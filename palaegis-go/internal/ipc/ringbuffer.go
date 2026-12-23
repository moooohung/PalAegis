package ipc

import (
	"sync"
)

type EventRingBuffer struct {
	mu     sync.RWMutex
	items  []SecurityEvent
	maxCap int
}

func NewEventRingBuffer(maxCap int) *EventRingBuffer {
	if maxCap <= 0 {
		maxCap = 50
	}
	return &EventRingBuffer{
		items:  make([]SecurityEvent, 0, maxCap),
		maxCap: maxCap,
	}
}

func (rb *EventRingBuffer) Add(ev SecurityEvent) {
	// Guard against non-violation events polluting security timeline
	if ev.EventType == "MACRO_TELEPORT" || ev.EventType == "SAVE_AUDIT" {
		return
	}

	rb.mu.Lock()
	defer rb.mu.Unlock()

	if len(rb.items) >= rb.maxCap {
		rb.items = rb.items[1:]
	}
	rb.items = append(rb.items, ev)
}

func (rb *EventRingBuffer) GetAll() []SecurityEvent {
	rb.mu.RLock()
	defer rb.mu.RUnlock()

	result := make([]SecurityEvent, len(rb.items))
	copy(result, rb.items)
	return result
}

func (rb *EventRingBuffer) Clear() {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.items = rb.items[:0]
}

type ChatRingBuffer struct {
	mu     sync.RWMutex
	items  []ChatMessage
	maxCap int
}

func NewChatRingBuffer(maxCap int) *ChatRingBuffer {
	if maxCap <= 0 {
		maxCap = 100
	}
	return &ChatRingBuffer{
		items:  make([]ChatMessage, 0, maxCap),
		maxCap: maxCap,
	}
}

func (rb *ChatRingBuffer) Add(msg ChatMessage) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	if len(rb.items) >= rb.maxCap {
		rb.items = rb.items[1:]
	}
	rb.items = append(rb.items, msg)
}

func (rb *ChatRingBuffer) GetAll() []ChatMessage {
	rb.mu.RLock()
	defer rb.mu.RUnlock()

	result := make([]ChatMessage, len(rb.items))
	copy(result, rb.items)
	return result
}
