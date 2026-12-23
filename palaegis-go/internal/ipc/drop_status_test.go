package ipc

import (
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"palaegis/internal/config"
)

func TestDropHeartbeatIsAuthoritative(t *testing.T) {
	for _, packets := range []string{
		`{"event":"HEARTBEAT","pal_drop_drops":7,"hooked":1,"pal_drop_hooked":1,"pal_drop_hook_state":"installed","slot_resync":0}` + "\n" + `{"event":"PAL_DROP_BLOCKED","slot":2}` + "\n",
		`{"event":"PAL_DROP_BLOCKED","slot":2}` + "\n" + `{"event":"HEARTBEAT","pal_drop_drops":7,"hooked":1,"pal_drop_hooked":1,"pal_drop_hook_state":"installed"}` + "\n",
	} {
		s := NewServer(&config.Config{}, nil)
		feedPackets(t, s, packets)
		if got := s.GetStats()["pal_drop_drops"]; got != 7 {
			t.Fatalf("event/heartbeat double count: got %d, want 7", got)
		}
		if atomic.LoadInt32(&s.PalDropHookInstalled) != 1 {
			t.Fatal("drop hook availability missing")
		}
		if got := s.GetPalDropHookState(); got != "installed" {
			t.Fatalf("drop hook state=%q, want installed", got)
		}
		if atomic.LoadInt32(&s.SlotResyncActive) != 0 {
			t.Fatal("unimplemented slot resync must remain inactive")
		}
		feedPackets(t, s, "{\"event\":\"HEARTBEAT\",\"hooked\":0,\"pal_drop_hooked\":0,\"pal_drop_hook_state\":\"failed_dirty\"}\n")
		if atomic.LoadInt32(&s.HookInstalled) != 0 || atomic.LoadInt32(&s.PalDropHookInstalled) != 0 {
			t.Fatal("failed hooks still reported active")
		}
		if got := s.GetPalDropHookState(); got != "failed_dirty" {
			t.Fatalf("dirty failure state lost: %q", got)
		}
	}
}

func feedPackets(t *testing.T, s *Server, packets string) {
	t.Helper()
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() { s.handleConn(server); close(done) }()
	client.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(client, packets); err != nil {
		t.Fatal(err)
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("packet handler did not terminate")
	}
}

type mockStatusProvider struct {
	broadcasts         []string
	enhancementApplied int
}

func (m *mockStatusProvider) GetStatusJSON() ([]byte, error)                          { return nil, nil }
func (m *mockStatusProvider) OnViolation(eventType, severity, player, details string) {}
func (m *mockStatusProvider) ResolvePlayerName(uid string) string                     { return "" }
func (m *mockStatusProvider) BroadcastMessage(message string) {
	m.broadcasts = append(m.broadcasts, message)
}
func (m *mockStatusProvider) OnRaidEvent(event, raidID, baseGUID, baseName, squad string, level, pawnCount int, bx, by, bz float64, bossA, bossB string) {
	if event == "RAID_START" {
		m.BroadcastMessage(fmt.Sprintf("본진 거점에 Lv.%d %s(지휘관: Foxparks) 부대가 침입했습니다!", level, squad))
	} else if event == "RAID_END" {
		m.BroadcastMessage(fmt.Sprintf("%s 습격 부대가 격퇴되거나 퇴각했습니다.", squad))
	}
}
func (m *mockStatusProvider) OnRaidEnhancementApplied(raidID, baseGUID string, tier int, direction string, before, after int64) {
	if raidID != "" && baseGUID != "" && tier == 3 && direction == "incoming" && before == 100 && after == 50 {
		m.enhancementApplied++
	}
}

func TestRaidEventDispatch(t *testing.T) {
	mock := &mockStatusProvider{}
	s := NewServer(&config.Config{}, mock)

	packets := `{"event":"RAID_START","squad":"Raid_Flame_01","base_name":"본진 거점","leader":"Foxparks","enemy_level":45,"base_x":1000.0,"base_y":2000.0,"base_z":300.0,"ts":1700000000}` + "\n" +
		`{"event":"RAID_ENHANCEMENT_APPLIED","raid_id":"11111111-1111-1111-1111-111111111111","base_guid":"22222222-2222-2222-2222-222222222222","tier":3,"direction":"incoming","before":100,"after":50,"ts":1700000020}` + "\n" +
		`{"event":"RAID_AIRBORNE","details":"지형 고립 분대(3마리) 거점 상공 침투 강습 발동","ts":1700000025}` + "\n" +
		`{"event":"RAID_END","squad":"Raid_Flame_01","ts":1700000100}` + "\n"

	feedPackets(t, s, packets)

	if len(mock.broadcasts) != 2 {
		t.Fatalf("expected only lifecycle-proven start/end broadcasts, got %d: %v", len(mock.broadcasts), mock.broadcasts)
	}
	if mock.enhancementApplied != 1 {
		t.Fatalf("expected exact enhancement delta to reach provider once, got %d", mock.enhancementApplied)
	}

	if want := "본진 거점에 Lv.45 Raid_Flame_01(지휘관: Foxparks) 부대가 침입했습니다!"; len(mock.broadcasts[0]) == 0 || !containsSubstr(mock.broadcasts[0], want) {
		t.Errorf("broadcast[0] mismatch: got %q, want to contain %q", mock.broadcasts[0], want)
	}
	if want := "Raid_Flame_01 습격 부대가 격퇴되거나 퇴각했습니다."; !containsSubstr(mock.broadcasts[1], want) {
		t.Errorf("broadcast[1] mismatch: got %q, want to contain %q", mock.broadcasts[1], want)
	}
}

func containsSubstr(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || (len(s) > len(substr) && stringContains(s, substr)))
}

func stringContains(s, substr string) bool {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
