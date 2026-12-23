package engine

import (
	"fmt"
	"log"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"palaegis/internal/config"
	"palaegis/internal/exporter"
	"palaegis/internal/restclient"
)

type PlayerTrackState struct {
	LastX          float64
	LastY          float64
	LastZ          float64
	LastSpeed      float64
	LastTime       time.Time
	LoginTime      time.Time
	GraceUntil     time.Time
	Strikes        int
	LastStrikeTime time.Time
	Name           string
	UserID         string
	IP             string
}

type MovementEngine struct {
	cfg        *config.Config
	mu         sync.RWMutex
	players    map[string]*PlayerTrackState
	onStrike   func(p *PlayerTrackState, speed float64, strikes int)
	onAutoBan  func(p *PlayerTrackState, reason string)
}

func NewMovementEngine(cfg *config.Config, onStrike func(*PlayerTrackState, float64, int), onAutoBan func(*PlayerTrackState, string)) *MovementEngine {
	return &MovementEngine{
		cfg:       cfg,
		players:   make(map[string]*PlayerTrackState),
		onStrike:  onStrike,
		onAutoBan: onAutoBan,
	}
}

func (m *MovementEngine) ProcessPlayers(players []restclient.PlayerData) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	activeUIDs := make(map[string]bool)

	for _, p := range players {
		uid := p.UserID
		if uid == "" {
			uid = p.PlayerID
		}
		if uid == "" {
			continue
		}
		activeUIDs[uid] = true

		state, exists := m.players[uid]
		if !exists {
			// New player registration
			state = &PlayerTrackState{
				LastX:      p.LocationX,
				LastY:      p.LocationY,
				LastZ:      p.LocationZ,
				LastTime:   now,
				LoginTime:  now,
				GraceUntil: now.Add(time.Duration(m.cfg.Detection.InitialLoginGraceSeconds) * time.Second),
				Name:       p.Name,
				UserID:     uid,
				IP:         p.IP,
			}
			m.players[uid] = state
			log.Printf("[3D 모니터링] 신규 등록: %s (%s) @ (%.0f, %.0f, %.0f) [스폰 유예 %.1fs]",
				p.Name, uid, p.LocationX, p.LocationY, p.LocationZ, m.cfg.Detection.InitialLoginGraceSeconds)
			continue
		}

		// Update metadata
		state.Name = p.Name
		state.IP = p.IP
		if p.UserID != "" {
			state.UserID = p.UserID
		} else if state.UserID == "" {
			state.UserID = uid
		}

		// 1. Check if under grace period (spawn, fast travel, login)
		if now.Before(state.GraceUntil) {
			state.LastX = p.LocationX
			state.LastY = p.LocationY
			state.LastZ = p.LocationZ
			state.LastTime = now
			continue
		}

		dt := now.Sub(state.LastTime).Seconds()
		// Jitter guard: network socket lag can report delta time < 0.35s, distorting velocity denominator
		if dt < 0.35 {
			continue
		}

		dx := p.LocationX - state.LastX
		dy := p.LocationY - state.LastY
		dz := p.LocationZ - state.LastZ
		dist3D := math.Sqrt(dx*dx + dy*dy + dz*dz)
		dist2D := math.Sqrt(dx*dx + dy*dy)
		speed3D := dist3D / dt
		state.LastSpeed = speed3D
		zSpeed := dz / dt

		// 2. Fast Travel / Respawn detection (PalDefender Macro Teleport Grace)
		// When a player uses a fast travel statue or respawns, dist3D exceeds TeleportThreshold (15,000u)
		if dist3D >= m.cfg.Detection.TeleportThreshold {
			state.GraceUntil = now.Add(time.Duration(m.cfg.Detection.TeleportGraceSeconds) * time.Second)
			state.LastX = p.LocationX
			state.LastY = p.LocationY
			state.LastZ = p.LocationZ
			state.LastTime = now
			// Log as debug only, NEVER pollute security timeline
			continue
		}

		// 3. Check Undermap / No-Clip (Z < ZUndermapThreshold)
		if p.LocationZ < m.cfg.Detection.ZUndermapThreshold {
			// If moving downward due to falling through floor (UE5 collision glitch), give grace
			if dz < 0 && (dist2D/dt) < 10000.0 {
				state.GraceUntil = now.Add(5 * time.Second)
				state.LastX = p.LocationX
				state.LastY = p.LocationY
				state.LastZ = p.LocationZ
				state.LastTime = now
				continue
			}
			// If moving horizontally under the map at speed, flag as No-Clip exploit
			if (dist2D / dt) > 10000.0 {
				if state.Strikes > 0 && now.Sub(state.LastStrikeTime).Seconds() > m.cfg.Detection.StrikeDecaySeconds {
					state.Strikes = 0
				}
				state.Strikes++
				state.LastStrikeTime = now
				if m.onStrike != nil {
					m.onStrike(state, speed3D, state.Strikes)
				}
				if state.Strikes >= m.cfg.Detection.StrikesRequired && m.cfg.Detection.AutoBan {
					if m.onAutoBan != nil {
						m.onAutoBan(state, fmt.Sprintf("언더맵 고속 침투 (Z=%.0f, speed=%.0f u/s)", p.LocationZ, dist2D/dt))
					}
				}
				state.LastX = p.LocationX
				state.LastY = p.LocationY
				state.LastZ = p.LocationZ
				state.LastTime = now
				continue
			}
		}

		// 4. Vertical Ascent / Fly Hack check (Knockback compensated)
		if zSpeed > m.cfg.Detection.ZAscentThreshold {
			if state.Strikes > 0 && now.Sub(state.LastStrikeTime).Seconds() > m.cfg.Detection.StrikeDecaySeconds {
				state.Strikes = 0
			}
			state.Strikes++
			state.LastStrikeTime = now
			if m.onStrike != nil {
				m.onStrike(state, zSpeed, state.Strikes)
			}
			if state.Strikes >= m.cfg.Detection.StrikesRequired && m.cfg.Detection.AutoBan {
				if m.onAutoBan != nil {
					m.onAutoBan(state, fmt.Sprintf("비인가 수직 급상승 비행 (Z-속도: %.0f u/s)", zSpeed))
				}
			}
			state.LastX = p.LocationX
			state.LastY = p.LocationY
			state.LastZ = p.LocationZ
			state.LastTime = now
			continue
		}

		// 5. 3D Speed Check
		if speed3D > m.cfg.Detection.SpeedThreshold {
			// Strike decay if last strike was long ago
			if state.Strikes > 0 && now.Sub(state.LastStrikeTime).Seconds() > m.cfg.Detection.StrikeDecaySeconds {
				state.Strikes = 0
			}

			state.Strikes++
			state.LastStrikeTime = now
			if m.onStrike != nil {
				m.onStrike(state, speed3D, state.Strikes)
			}
			if state.Strikes >= m.cfg.Detection.StrikesRequired && m.cfg.Detection.AutoBan {
				if m.onAutoBan != nil {
					m.onAutoBan(state, fmt.Sprintf("3D 속도 위반 %.0f u/s (누적 %d회)", speed3D, state.Strikes))
				}
			}
		} else {
			// Gradual strike decay on legitimate movement
			if state.Strikes > 0 && now.Sub(state.LastStrikeTime).Seconds() > m.cfg.Detection.StrikeDecaySeconds {
				state.Strikes--
				state.LastStrikeTime = now
			}
		}

		state.LastX = p.LocationX
		state.LastY = p.LocationY
		state.LastZ = p.LocationZ
		state.LastTime = now
	}

	// Clean disconnected players
	for uid := range m.players {
		if !activeUIDs[uid] {
			delete(m.players, uid)
		}
	}
}

func (m *MovementEngine) GetActiveCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.players)
}

func (m *MovementEngine) GetPlayerState(uid string) *PlayerTrackState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if st, ok := m.players[uid]; ok {
		copied := *st
		return &copied
	}
	return nil
}

func normalizeUID(rawUID string) string {
	raw := strings.TrimSpace(rawUID)
	if raw == "" {
		return ""
	}
	clean := strings.ReplaceAll(raw, "-", "")
	if len(clean) == 32 {
		return strings.ToUpper(clean[:8])
	}
	if len(clean) == 8 {
		if _, err := strconv.ParseUint(clean, 16, 64); err == nil {
			return strings.ToUpper(clean)
		}
	}
	if u, err := strconv.ParseUint(raw, 10, 64); err == nil {
		return fmt.Sprintf("%08X", uint32(u))
	}
	return strings.ToUpper(raw)
}

func (m *MovementEngine) GetActivePlayerTelemetry(players []restclient.PlayerData) []exporter.ActivePlayerStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	res := make([]exporter.ActivePlayerStatus, 0, len(players))

	for _, p := range players {
		trackingKey := p.UserID
		if trackingKey == "" {
			trackingKey = p.PlayerID
		}
		playerUID := normalizeUID(p.PlayerID)
		steamID := p.UserID

		status := exporter.ActivePlayerStatus{
			UID:         trackingKey,
			PlayerUID:   playerUID,
			SteamID:     steamID,
			Name:        p.Name,
			X:           math.Round(p.LocationX*10) / 10,
			Y:           math.Round(p.LocationY*10) / 10,
			Z:         math.Round(p.LocationZ*10) / 10,
			Level:       p.Level,
			Ping:        p.Ping,
		}

		if state, ok := m.players[trackingKey]; ok {
			status.Strikes = state.Strikes
			status.GraceActive = now.Before(state.GraceUntil)
			status.Speed = math.Round(state.LastSpeed*10) / 10
		}
		res = append(res, status)
	}
	return res
}
