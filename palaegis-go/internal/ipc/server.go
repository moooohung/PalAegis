package ipc

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"palaegis/internal/config"
)

type StatusProvider interface {
	GetStatusJSON() ([]byte, error)
	OnViolation(eventType, severity, player, details string)
	ResolvePlayerName(uid string) string
	BroadcastMessage(message string)
	OnRaidEvent(event, raidID, baseGUID, baseName, squad string, level, pawnCount int, bx, by, bz float64, bossA, bossB string)
	OnRaidEnhancementApplied(raidID, baseGUID string, tier int, direction string, before, after int64)
}

type Server struct {
	cfg          *config.Config
	listener     net.Listener
	mu           sync.RWMutex
	conns        []net.Conn
	running      int32
	provider     StatusProvider
	RecentEvents *EventRingBuffer
	ChatHistory  *ChatRingBuffer

	// Deduplication fields
	lastChatMsg    string
	lastChatSender string
	lastChatTime   time.Time

	// Live stats from Shim
	HookInstalled             int32
	PalDropHookInstalled      int32
	SlotResyncActive          int32
	PalDropHookState          string
	ShimPID                   int32
	LastHeartbeat             int64
	PERate                    int64
	PETotal                   int64
	RPCDrops                  int64
	DamageDrops               int64
	RapidDrops                int64
	KillAuraDrops             int64
	DismantleDrops            int64
	ChatDrops                 int64
	PalDropDrops              int64
	BoothDrops                int64
	RaidEnhancementReady      int32
	RaidEnhancementActive     int32
	RaidEnhancementReason     string
	RaidSnapshotAgeSec        int64
	RaidTargetGUID            string
	RaidTier                  int32
	RaidEnhancementApplyCount int64
	SpeedStrikes              int64
}

func NewServer(cfg *config.Config, provider StatusProvider) *Server {
	return &Server{
		cfg:          cfg,
		provider:     provider,
		RecentEvents: NewEventRingBuffer(50),
		ChatHistory:  NewChatRingBuffer(100),
	}
}

func (s *Server) GetPalDropHookState() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.PalDropHookState
}

func (s *Server) Start() error {
	sockPath := s.cfg.IPC.UDSSocketPath
	if sockPath == "" {
		return fmt.Errorf("uds socket path not configured")
	}

	// Ensure parent dir exists
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create socket directory %s: %w", dir, err)
	}

	// Remove stale socket
	_ = os.Remove(sockPath)

	l, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("failed to listen on UDS %s: %w", sockPath, err)
	}
	s.listener = l

	// Chmod socket permissions
	perm := s.cfg.SocketPerm
	if perm == 0 {
		perm = 0666
	}
	_ = os.Chmod(sockPath, perm)

	atomic.StoreInt32(&s.running, 1)
	log.Printf("[IPC UDS] 소켓 리스너 가동 완료: %s (권한: 0o%o)", sockPath, perm)

	s.PreloadChatHistory()

	go s.acceptLoop()
	return nil
}

func (s *Server) Stop() {
	if atomic.CompareAndSwapInt32(&s.running, 1, 0) {
		if s.listener != nil {
			_ = s.listener.Close()
		}
		s.mu.Lock()
		for _, c := range s.conns {
			_ = c.Close()
		}
		s.conns = nil
		s.mu.Unlock()
		_ = os.Remove(s.cfg.IPC.UDSSocketPath)
		log.Printf("[IPC UDS] 소켓 리스너 정상 종료")
	}
}

func (s *Server) PreloadChatHistory() {
	paths := []string{
		"/palworld/Pal/Saved/palaegis_chat.log",
		"/palworld/palaegis_chat.log",
		"palaegis_chat.log",
	}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		defer f.Close()

		var lines []string
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			t := strings.TrimSpace(scanner.Text())
			if t != "" {
				lines = append(lines, t)
			}
		}
		if len(lines) > 100 {
			lines = lines[len(lines)-100:]
		}
		for _, line := range lines {
			var msg ChatMessage
			if err := json.Unmarshal([]byte(line), &msg); err == nil {
				s.ChatHistory.Add(msg)
			}
		}
		log.Printf("[채팅 이력 로드] %s에서 과거 채팅 %d건 사전 로드 완료", p, len(lines))
		break
	}
}

func (s *Server) RecordEvent(eventType, severity, player, details string) {
	ev := SecurityEvent{
		Timestamp: time.Now(),
		TimeStr:   time.Now().Format("2006-01-02 15:04:05"),
		EventType: eventType,
		Severity:  severity,
		Player:    player,
		Details:   details,
	}
	s.RecentEvents.Add(ev)
	if s.provider != nil {
		s.provider.OnViolation(eventType, severity, player, details)
	}
}

func (s *Server) RecordChat(cat int, catName, sender, message, playerUID string) {
	s.mu.Lock()
	now := time.Now()
	if s.lastChatMsg == message && s.lastChatSender == sender && now.Sub(s.lastChatTime) < 2*time.Second {
		s.mu.Unlock()
		return
	}
	s.lastChatMsg = message
	s.lastChatSender = sender
	s.lastChatTime = now
	s.mu.Unlock()

	kst := time.FixedZone("KST", 9*3600)
	msg := ChatMessage{
		Timestamp:    now.Unix(),
		TimeStr:      now.In(kst).Format("15:04:05"),
		Category:     cat,
		CategoryName: catName,
		Sender:       sender,
		Message:      message,
		PlayerUID:    playerUID,
	}
	s.ChatHistory.Add(msg)

	// Append to persistent chat log file for palchat inotify and audit persistence
	if data, err := json.Marshal(msg); err == nil {
		paths := []string{
			"/palworld/Pal/Saved/palaegis_chat.log",
			"/palworld/palaegis_chat.log",
			"palaegis_chat.log",
		}
		var writtenFiles []os.FileInfo
		for _, p := range paths {
			fi, err := os.Stat(p)
			alreadyWritten := false
			if err == nil {
				for _, wf := range writtenFiles {
					if os.SameFile(fi, wf) {
						alreadyWritten = true
						break
					}
				}
			}
			if alreadyWritten {
				continue
			}
			if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0666); err == nil {
				f.Write(append(data, '\n'))
				if fi2, err2 := f.Stat(); err2 == nil {
					writtenFiles = append(writtenFiles, fi2)
				}
				f.Close()
				_ = os.Chmod(p, 0666)
			}
		}
	}
}

func (s *Server) acceptLoop() {
	for atomic.LoadInt32(&s.running) == 1 {
		conn, err := s.listener.Accept()
		if err != nil {
			if atomic.LoadInt32(&s.running) == 0 {
				return
			}
			log.Printf("[IPC UDS] Accept error: %v", err)
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) BroadcastToShim(data []byte) {
	s.mu.RLock()
	conns := make([]net.Conn, len(s.conns))
	copy(conns, s.conns)
	s.mu.RUnlock()

	var deadConns []net.Conn
	for _, c := range conns {
		_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(data); err != nil {
			deadConns = append(deadConns, c)
		}
	}

	if len(deadConns) > 0 {
		s.mu.Lock()
		for _, dc := range deadConns {
			for i, c := range s.conns {
				if c == dc {
					s.conns = append(s.conns[:i], s.conns[i+1:]...)
					break
				}
			}
			_ = dc.Close()
		}
		s.mu.Unlock()
	}
}

func (s *Server) handleConn(conn net.Conn) {
	s.mu.Lock()
	s.conns = append(s.conns, conn)
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		for i, c := range s.conns {
			if c == conn {
				s.conns = append(s.conns[:i], s.conns[i+1:]...)
				break
			}
		}
		s.mu.Unlock()
		conn.Close()
	}()

	scanner := bufio.NewScanner(conn)
	// Buffer up to 1MB for status or batch queries
	buf := make([]byte, 1024*1024)
	scanner.Buffer(buf, len(buf))

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var pkt InboundPacket
		if err := json.Unmarshal(line, &pkt); err != nil {
			continue
		}

		// 1. PST or CLI query for status
		if pkt.Action == "get_status" {
			if s.provider != nil {
				data, err := s.provider.GetStatusJSON()
				if err == nil {
					data = append(data, '\n')
					_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
					if _, wErr := conn.Write(data); wErr != nil {
						return
					}
				}
			}
			continue
		}

		// 2. Events from C++ Shim (libpal_shim.so)
		switch pkt.Event {
		case "SHIM_HELLO":
			atomic.StoreInt32(&s.ShimPID, int32(pkt.PID))
			atomic.StoreInt32(&s.HookInstalled, 0)
			atomic.StoreInt32(&s.PalDropHookInstalled, 0)
			atomic.StoreInt32(&s.SlotResyncActive, 0)
			s.mu.Lock()
			s.PalDropHookState = "uninstalled"
			s.mu.Unlock()
			atomic.StoreInt64(&s.LastHeartbeat, time.Now().Unix())
			log.Printf("[SHIM 연결] PalServer %s 훅 라이브러리 접속 확인 (PID: %d, v%s)", pkt.Arch, pkt.PID, pkt.Version)

			// Reply with CONFIG_SYNC
			blockPalDrop := 0
			if s.cfg.BoothDefense.BlockPalDrop {
				blockPalDrop = 1
			}
			boothActive := 0
			palMinPrice := int32(1000)
			itemRate := 1.0
			if s.cfg.BoothDefense.Enabled {
				boothActive = 1
				if s.cfg.BoothDefense.PalAbsoluteMinPrice > 0 {
					palMinPrice = s.cfg.BoothDefense.PalAbsoluteMinPrice
				}
				if s.cfg.BoothDefense.ItemMinPriceRate > 0 {
					itemRate = s.cfg.BoothDefense.ItemMinPriceRate
				}
			}
			maxDmg := s.cfg.PalDefenderRules.PveDamageBanThreshold
			if s.cfg.CombatDefense.MaxDamageThreshold > 0 {
				maxDmg = s.cfg.CombatDefense.MaxDamageThreshold
			}
			chatMaxLen := s.cfg.ChatDefense.MaxMessageLength
			if chatMaxLen <= 0 {
				chatMaxLen = 256
			}
			foliageCd := s.cfg.WorldDefense.TreeDestructionMinIntervalMs
			if foliageCd <= 0 {
				foliageCd = 100
			}
			adminPw := ""
			if s.cfg.ChatDefense.PreventAdminPasswordInChat {
				adminPw = s.cfg.RestAPI.Password
			}
			syncPkt := ConfigSyncPacket{
				Event:                  "CONFIG_SYNC",
				MaxDamage:              maxDmg,
				MinAttackIntervalMs:    s.cfg.CombatDefense.MinAttackIntervalMs,
				KillAuraMaxTargets:     s.cfg.CombatDefense.KillAuraMaxTargetsPer100ms,
				MaxDismantlePerSec:     s.cfg.GuildDefense.MaxDismantlePerSec,
				MaxInteractionDistance: s.cfg.PalDefenderRules.InteractionDistanceMax,
				TreeLimiterIntervalMs:  s.cfg.WorldDefense.TreeDestructionMinIntervalMs,
				BlockPalDrop:           blockPalDrop,
				BoothDefenseActive:     boothActive,
				PalAbsoluteMinPrice:    palMinPrice,
				PalMinPriceRate:        s.cfg.BoothDefense.PalMinPriceRate,
				ItemMinPriceRate:       itemRate,
				ChatMaxLen:             chatMaxLen,
				FoliageCooldownMs:      foliageCd,
				AdminPW:                adminPw,
				BannedChatWords:        s.cfg.ChatDefense.BannedWords,
				BannedNames:            s.cfg.ChatDefense.BannedNames,
			}
			syncBytes, _ := json.Marshal(syncPkt)
			syncBytes = append(syncBytes, '\n')
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, wErr := conn.Write(syncBytes); wErr != nil {
				return
			}
			log.Printf("[보안 정책 동기화] Shim에 보안 임계값 송신 완료 (데미지: %d, 팰드랍차단: %d, 가판대적정가방어: %d, 팰최저: %dG, 아이템배율: %.2f, 해체제한: %d/s, 벌목쿨: %dms)",
				syncPkt.MaxDamage, syncPkt.BlockPalDrop, syncPkt.BoothDefenseActive, syncPkt.PalAbsoluteMinPrice, syncPkt.ItemMinPriceRate, syncPkt.MaxDismantlePerSec, syncPkt.FoliageCooldownMs)

		case "HEARTBEAT":
			atomic.StoreInt64(&s.LastHeartbeat, time.Now().Unix())
			atomic.StoreInt64(&s.PERate, pkt.PERate)
			atomic.StoreInt64(&s.PETotal, pkt.PETotal)
			atomic.StoreInt64(&s.RPCDrops, pkt.RPCDrops)
			atomic.StoreInt64(&s.DamageDrops, pkt.DamageDrops)
			atomic.StoreInt64(&s.RapidDrops, pkt.RapidDrops)
			atomic.StoreInt64(&s.KillAuraDrops, pkt.KillAuraDrops)
			atomic.StoreInt64(&s.DismantleDrops, pkt.DismantleDrops)
			atomic.StoreInt64(&s.ChatDrops, pkt.ChatDrops)
			atomic.StoreInt64(&s.PalDropDrops, pkt.PalDropDrops)
			atomic.StoreInt64(&s.BoothDrops, pkt.BoothDrops)
			atomic.StoreInt32(&s.HookInstalled, int32(pkt.Hooked))
			atomic.StoreInt32(&s.PalDropHookInstalled, int32(pkt.PalDropHooked))
			atomic.StoreInt32(&s.SlotResyncActive, int32(pkt.SlotResync))
			atomic.StoreInt32(&s.RaidEnhancementReady, int32(pkt.RaidEnhancementReady))
			atomic.StoreInt32(&s.RaidEnhancementActive, int32(pkt.RaidEnhancementActive))
			atomic.StoreInt64(&s.RaidSnapshotAgeSec, pkt.RaidSnapshotAgeSec)
			atomic.StoreInt32(&s.RaidTier, int32(pkt.RaidTier))
			atomic.StoreInt64(&s.RaidEnhancementApplyCount, pkt.RaidEnhancementApplyCount)
			s.mu.Lock()
			s.PalDropHookState = pkt.PalDropHookState
			s.RaidEnhancementReason = pkt.RaidEnhancementReason
			s.RaidTargetGUID = pkt.RaidTargetGUID
			s.mu.Unlock()

		case "DROP_EVENT":
			switch pkt.Type {
			case "DISMANTLE_FLOOD":
				atomic.AddInt64(&s.DismantleDrops, 1)
			case "CHAT_BLOCKED":
				atomic.AddInt64(&s.ChatDrops, 1)
			}
			s.RecordEvent(pkt.Type, "critical", pkt.Sender, pkt.Details)
			log.Printf("🚨 [C++ 훅 차단] Type=%s Player=%s Details=%s", pkt.Type, pkt.Sender, pkt.Details)

		case "PAL_DROP_BLOCKED":
			// The shim heartbeat owns the absolute total. Counting this event
			// again races with a heartbeat that already includes the request.
			details := fmt.Sprintf("동행 팰 바닥 투척 시도 차단 (Slot: %d)", pkt.Slot)
			s.RecordEvent("PAL_DROP_BLOCKED", "warning", pkt.Sender, details)
			log.Printf("🛡️ [PAL DROP 차단] 플레이어(%s) %s", pkt.Sender, details)

		case "BOOTH_UNDERPRICE_BLOCKED":
			atomic.AddInt64(&s.BoothDrops, 1)
			name := pkt.ItemName
			if name == "" {
				name = pkt.Name
			}
			minPrice := pkt.FairPrice
			if minPrice == 0 {
				minPrice = pkt.MinPrice
			}
			count := pkt.Count
			if count <= 0 {
				count = 1
			}
			details := fmt.Sprintf("가판대 헐값 등록 차단: %s (x%d, 등록가: %d G < 적정하한가: %d G)", name, count, pkt.Price, minPrice)
			s.RecordEvent("BOOTH_UNDERPRICE_BLOCKED", "warning", pkt.Sender, details)
			log.Printf("🛡️ [가판대 헐값 차단] 플레이어(%s) %s", pkt.Sender, details)

		case "DAMAGE_EVENT":
			atomic.AddInt64(&s.DamageDrops, 1)
			threshold := s.cfg.PalDefenderRules.PveDamageBanThreshold
			if s.cfg.CombatDefense.MaxDamageThreshold > 0 {
				threshold = s.cfg.CombatDefense.MaxDamageThreshold
			}
			if pkt.Damage > threshold {
				s.RecordEvent("DAMAGE_HACK_DROP", "critical", pkt.Sender, fmt.Sprintf("비인가 과도 데미지: %d (상한: %d)", pkt.Damage, threshold))
				log.Printf("🚨 [데미지 핵 차단] 플레이어(%s) %s", pkt.Sender, pkt.Details)
			} else if pkt.Damage < 0 {
				s.RecordEvent("DAMAGE_NEGATIVE_DROP", "critical", pkt.Sender, fmt.Sprintf("음수 데미지(힐/무적핵 exploit): %d", pkt.Damage))
				log.Printf("🚨 [음수 데미지 차단] 플레이어(%s) %s", pkt.Sender, pkt.Details)
			} else {
				s.RecordEvent("KILL_AURA_DROP", "critical", pkt.Sender, pkt.Details)
				log.Printf("🚨 [킬오라/고속공격 차단] 플레이어(%s) %s", pkt.Sender, pkt.Details)
			}

		case "CHAT_MESSAGE", "CHAT":
			msg := pkt.Message
			if msg == "" {
				msg = pkt.Msg
			}
			cat := pkt.Category
			catName := "전체"
			if cat == 0 {
				catName = "공지"
			} else if cat == 2 {
				catName = "길드"
			} else if cat == 3 {
				catName = "주변"
			}

			sender := pkt.Sender
			if (sender == "" || sender == "Player") && s.provider != nil {
				if resolved := s.provider.ResolvePlayerName(pkt.PlayerUID); resolved != "" {
					sender = resolved
				}
			}

			s.RecordChat(cat, catName, sender, msg, pkt.PlayerUID)

		case "RAID_START":
			baseName := pkt.BaseName
			if baseName == "" {
				baseName = pkt.Details
			}
			squad := pkt.SquadName
			if squad == "" {
				squad = pkt.Sender
			}
			leader := pkt.LeaderPal
			if leader == "" {
				leader = pkt.Message
			}
			lvl := pkt.EnemyLevel
			if lvl <= 0 {
				lvl = pkt.Slot
			}
			bx := pkt.BaseX
			if bx == 0.0 {
				bx = pkt.CoordX
			}
			by := pkt.BaseY
			if by == 0.0 {
				by = pkt.CoordY
			}
			bz := pkt.BaseZ
			if bz == 0.0 {
				bz = pkt.CoordZ
			}
			annMsg := fmt.Sprintf("⚔️ [거점 습격 경보] %s에 Lv.%d %s(지휘관: %s) 부대가 침입했습니다!", baseName, lvl, squad, leader)
			log.Printf("⚔️ [거점 습격 시작] Base=[%s] Squad=%s Leader=%s Lv.%d at (%.0f, %.0f, %.0f)",
				baseName, squad, leader, lvl, bx, by, bz)
			s.RecordEvent("RAID_START", "warning", squad, annMsg)
			if s.provider != nil {
				s.provider.OnRaidEvent("RAID_START", pkt.RaidID, pkt.BaseGUID, baseName, squad, lvl, pkt.PawnCount, bx, by, bz, "", "")
			}

		case "RAID_REQUESTED", "RAID_REGISTERED", "RAID_SPAWN_CONFIRMED", "RAID_FIGHTING", "RAID_CLEANED", "RAID_TRACKING_RETIRED":
			if s.provider != nil {
				s.provider.OnRaidEvent(pkt.Event, pkt.RaidID, pkt.BaseGUID, pkt.BaseName, pkt.SquadName, pkt.EnemyLevel, pkt.PawnCount, pkt.BaseX, pkt.BaseY, pkt.BaseZ, pkt.BossA, pkt.BossB)
			}

		case "RAID_ATTACK_ATTEMPT":
			s.RecordEvent("RAID_ATTACK_ATTEMPT", "info", pkt.RaidID,
				fmt.Sprintf("raid=%s base=%s pawn_count=%d", pkt.RaidID, pkt.BaseGUID, pkt.PawnCount))

		case "RAID_ENHANCEMENT_APPLIED":
			s.RecordEvent("RAID_ENHANCEMENT_APPLIED", "info", pkt.RaidID,
				fmt.Sprintf("raid=%s base=%s tier=%d direction=%s before=%d after=%d",
					pkt.RaidID, pkt.BaseGUID, pkt.Tier, pkt.Direction, pkt.Before, pkt.After))
			if s.provider != nil {
				s.provider.OnRaidEnhancementApplied(pkt.RaidID, pkt.BaseGUID, pkt.Tier, pkt.Direction, pkt.Before, pkt.After)
			}

		case "RAID_WAVE2":
			baseName := pkt.Details
			if baseName == "" {
				baseName = "거점"
			}
			bossA := pkt.Sender
			bossB := pkt.Message
			annMsg := fmt.Sprintf("🚨 [2차 웨이브 난입] 원소 테마 트윈 알파 보스 [%s & %s] (Lv.80, 세계수 강화) 난입! 거점 사수 총력전 돌입!", bossA, bossB)
			log.Printf("🚨 [2차 보스 난입] %s 거점 -> 트윈 보스 [%s & %s] (Lv.80)", baseName, bossA, bossB)
			s.RecordEvent("RAID_WAVE2", "critical", baseName, annMsg)
			if s.provider != nil {
				s.provider.OnRaidEvent("RAID_WAVE2", pkt.RaidID, pkt.BaseGUID, baseName, "", 80, pkt.PawnCount, pkt.BaseX, pkt.BaseY, pkt.BaseZ, bossA, bossB)
			}

		case "RAID_AIRBORNE":
			annMsg := fmt.Sprintf("⚡ [공중 강습 경보] %s", pkt.Details)
			log.Printf("⚡ [공중 강습 발동] %s", pkt.Details)
			s.RecordEvent("RAID_AIRBORNE", "warning", "Raid", annMsg)

		case "RAID_END":
			squad := pkt.SquadName
			if squad == "" {
				squad = pkt.Sender
			}
			if squad == "" {
				squad = "적대"
			}
			annMsg := fmt.Sprintf("🛡️ [거점 습격 종료] %s 습격 부대가 격퇴되거나 퇴각했습니다.", squad)
			log.Printf("🛡️ [거점 습격 종료] Squad=%s defeated or retreated", squad)
			s.RecordEvent("RAID_END", "info", squad, annMsg)
			if s.provider != nil {
				s.provider.OnRaidEvent("RAID_END", pkt.RaidID, pkt.BaseGUID, pkt.BaseName, squad, 0, pkt.PawnCount, pkt.BaseX, pkt.BaseY, pkt.BaseZ, "", "")
			}

		case "INCIDENT_CLEANUP":
			log.Printf("🧹 [인시던트 자가 치유] %s", pkt.Details)
			s.RecordEvent("INCIDENT_CLEANUP", "info", "Watchdog", pkt.Details)
		}
	}
}

func (s *Server) GetStats() map[string]int64 {
	return map[string]int64{
		"pe_rate":         atomic.LoadInt64(&s.PERate),
		"pe_total":        atomic.LoadInt64(&s.PETotal),
		"rpc_drops":       atomic.LoadInt64(&s.RPCDrops),
		"damage_drops":    atomic.LoadInt64(&s.DamageDrops),
		"rapid_drops":     atomic.LoadInt64(&s.RapidDrops),
		"killaura_drops":  atomic.LoadInt64(&s.KillAuraDrops),
		"dismantle_drops": atomic.LoadInt64(&s.DismantleDrops),
		"chat_drops":      atomic.LoadInt64(&s.ChatDrops),
		"pal_drop_drops":  atomic.LoadInt64(&s.PalDropDrops),
		"booth_drops":     atomic.LoadInt64(&s.BoothDrops),
		"speed_strikes":   atomic.LoadInt64(&s.SpeedStrikes),
	}
}
