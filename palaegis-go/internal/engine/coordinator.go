package engine

import (
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"palaegis/internal/announcer"
	"palaegis/internal/auditor"
	"palaegis/internal/config"
	"palaegis/internal/exporter"
	"palaegis/internal/ipc"
	"palaegis/internal/notifier"
	"palaegis/internal/palrules"
	"palaegis/internal/restclient"
	"palaegis/internal/watcher"
)

type Coordinator struct {
	cfg             *config.Config
	restClient      *restclient.Client
	movementEngine  *MovementEngine
	combatEngine    *CombatEngine
	containerEngine *ContainerEngine
	palRuleEngine   *palrules.PalRuleEngine
	boothEngine     *BoothEngine
	saveAuditor     *auditor.SaveAuditor
	announcer       *announcer.Announcer
	dockerWatcher   *watcher.DockerWatcher
	discord         *notifier.DiscordNotifier
	exporter        *exporter.StatusExporter
	ipcServer       *ipc.Server
	raidDirector    *RaidDirector

	startTime        time.Time
	running          int32
	activePlayers    []restclient.PlayerData
	playersMu        sync.RWMutex
	cachedStatusJSON atomic.Value // []byte pre-rendered cache

	lastPalDropAnnounce time.Time
	palDropAnnounceMu   sync.Mutex
}

func NewCoordinator(cfg *config.Config) *Coordinator {
	c := &Coordinator{
		cfg:       cfg,
		startTime: time.Now(),
	}

	c.restClient = restclient.NewClient(&cfg.RestAPI)
	c.discord = notifier.NewDiscordNotifier(&cfg.Discord)
	c.exporter = exporter.NewStatusExporter(cfg)
	c.ipcServer = ipc.NewServer(cfg, c)
	c.raidDirector = NewRaidDirector(cfg, c.restClient, c.discord, func(msg string) {
		c.BroadcastMessage(msg)
	})

	c.announcer = announcer.NewAnnouncer(cfg, c.restClient, func(cat int, catName, sender, msg, uid string) {
		c.ipcServer.RecordChat(cat, catName, sender, msg, uid)
	})

	c.palRuleEngine = palrules.NewPalRuleEngine(cfg)
	c.boothEngine = NewBoothEngine(cfg)

	c.combatEngine = NewCombatEngine(cfg, func(rule, player, details string) {
		c.ipcServer.RecordEvent(rule, "critical", player, details)
		c.discord.SendViolation(rule, "critical", player, details)
	}, func(player, reason string) {
		c.ExecuteBan(player, reason)
	})

	c.containerEngine = NewContainerEngine(cfg, func(rule, player, details string) {
		c.ipcServer.RecordEvent(rule, "warning", player, details)
		c.discord.SendViolation(rule, "warning", player, details)
	})

	c.movementEngine = NewMovementEngine(cfg, func(p *PlayerTrackState, speed float64, strikes int) {
		atomic.AddInt64(&c.ipcServer.SpeedStrikes, 1)
		details := fmt.Sprintf("%s: 3D 속도 위반 %.0f u/s (스트라이크 %d/%d)", p.Name, speed, strikes, cfg.Detection.StrikesRequired)
		c.ipcServer.RecordEvent("SPEED_VIOLATION", "warning", p.Name, details)
		c.discord.SendViolation("SPEED_VIOLATION", "warning", p.Name, details)
		log.Printf("⚠️ %s", details)
	}, func(p *PlayerTrackState, reason string) {
		c.ExecuteBan(p.UserID, fmt.Sprintf("%s (플레이어: %s)", reason, p.Name))
	})

	c.saveAuditor = auditor.NewSaveAuditor(cfg, c.palRuleEngine, func(rule, player, details string) {
		c.ipcServer.RecordEvent(rule, "warning", player, details)
		c.discord.SendViolation(rule, "warning", player, details)
		log.Printf("⚠️ [세이브 이상 감지] %s", details)
	}, func(uid, nickname, palType, reason string) {
		c.ExecuteKick(uid, nickname, palType, reason)
	})

	c.dockerWatcher = watcher.NewDockerWatcher(func(nickname, _ string) {
		c.announcer.TriggerWelcome(nickname)
	}, func(nickname, message string) {
		uid := c.ResolvePlayerUID(nickname)
		c.ipcServer.RecordChat(1, "전체", nickname, message, uid)
		log.Printf("💬 [인게임 채팅 감지] <%s> %s (UID: %s)", nickname, message, uid)
	}, func() {
		// Server container stopped / restarting: automatically purge any pending quarantined assets
		if c.saveAuditor != nil {
			if pending := c.saveAuditor.GetPendingPurgeCount(); pending > 0 {
				log.Printf("🚨 [PalAegis] 서버 정지 감지! 대기 중인 비인가 자산(%d건) 자동 몰수(Purge)를 실행합니다...", pending)
				out, err := exec.Command("docker", "exec", "palworld-server-tool", "/opt/sav-cli-venv/bin/python3", "/game/scripts/purge_quarantine.py").CombinedOutput()
				if err != nil {
					log.Printf("❌ [PalAegis AutoPurge 실패] %v: %s", err, string(out))
				} else {
					c.saveAuditor.ResetPendingPurgeCount()
					log.Printf("✅ [PalAegis AutoPurge 성공]\n%s", string(out))
					_ = exec.Command("docker", "restart", "palworld-server-tool").Run()
				}
			}
		}
	})

	return c
}

func (c *Coordinator) Start() error {
	atomic.StoreInt32(&c.running, 1)

	// 1. Start IPC UDS Server
	if err := c.ipcServer.Start(); err != nil {
		log.Printf("[PalAegis] UDS Server warning: %v", err)
	}

	// 2. Start Save Auditor
	_ = c.saveAuditor.Start()

	// 3. Start Docker Log Watcher
	c.dockerWatcher.Start()

	// 4. Send Server Reboot Announcement
	c.announcer.AnnounceReboot()

	// 5. Start main 3D monitoring & status export loop
	go c.mainLoop()

	// 6. Start Raid Director periodic base camp audit
	go c.raidDirectorLoop()

	return nil
}

func (c *Coordinator) Stop() {
	atomic.StoreInt32(&c.running, 0)
	c.dockerWatcher.Stop()
	c.saveAuditor.Stop()
	c.ipcServer.Stop()
	c.discord.Stop()
}

func (c *Coordinator) mainLoop() {
	for atomic.LoadInt32(&c.running) == 1 {
		players, err := c.restClient.GetPlayers()
		if err != nil {
			time.Sleep(time.Duration(c.cfg.RestAPI.PollIntervalIdle * float64(time.Second)))
			continue
		}

		c.playersMu.Lock()
		c.activePlayers = players
		c.playersMu.Unlock()

		count := len(players)
		if count > 0 {
			c.movementEngine.ProcessPlayers(players)
		}

		// Export status to files (throttled)
		_ = c.exportStatus(false)

		if count > 0 {
			time.Sleep(time.Duration(c.cfg.RestAPI.PollIntervalActive * float64(time.Second)))
		} else {
			time.Sleep(time.Duration(c.cfg.RestAPI.PollIntervalIdle * float64(time.Second)))
		}
	}
}

func (c *Coordinator) ExecuteBan(userID, reason string) {
	for _, adminUID := range c.cfg.AdminWhitelist {
		if strings.EqualFold(userID, adminUID) {
			log.Printf("[AUTO-BAN 면제] 관리자 화이트리스트 유저 (%s): %s", userID, reason)
			return
		}
	}

	banReason := strings.ReplaceAll(c.cfg.Detection.BanReasonTemplate, "{reason}", reason)
	err := c.restClient.BanPlayer(userID, banReason)
	if err != nil {
		log.Printf("❌ [AUTO-BAN 실패] %s (%s): %v", userID, reason, err)
		return
	}

	c.ipcServer.RecordEvent("AUTO_BAN", "ban", userID, fmt.Sprintf("안티치트 자동 영구 추방: %s", reason))
	c.discord.SendViolation("AUTO_BAN", "ban", userID, fmt.Sprintf("영구 밴 집행 완료: %s", reason))
	log.Printf("🔨 [AUTO-BAN 집행] 유저 ID: %s 사유: %s", userID, reason)
	_ = c.exportStatus(true)
}

func (c *Coordinator) ExecuteKick(playerUID, nickname, palDesc, reason string) {
	for _, adminUID := range c.cfg.AdminWhitelist {
		if strings.EqualFold(playerUID, adminUID) {
			log.Printf("[KICK 면제] 관리자 화이트리스트 유저 (%s): %s", playerUID, reason)
			return
		}
	}

	targetID := playerUID
	c.playersMu.RLock()
	for _, p := range c.activePlayers {
		cleanP := strings.ToUpper(strings.ReplaceAll(p.PlayerID, "-", ""))
		cleanU := strings.ToUpper(strings.ReplaceAll(playerUID, "-", ""))
		if strings.EqualFold(p.Name, nickname) || strings.EqualFold(p.PlayerID, playerUID) || strings.EqualFold(p.UserID, playerUID) ||
			(len(cleanP) >= 8 && len(cleanU) >= 8 && (strings.HasPrefix(cleanP, cleanU[:8]) || strings.HasPrefix(cleanU, cleanP[:8]))) {
			if p.UserID != "" {
				targetID = p.UserID
			} else {
				targetID = p.PlayerID
			}
			break
		}
	}
	c.playersMu.RUnlock()

	msg := fmt.Sprintf("비정상 에딧 팰 감지: %s", reason)
	err := c.restClient.KickPlayer(targetID, msg)
	if err != nil {
		log.Printf("⚠️ [KICK 실패 / 오프라인 유저] %s (%s): %v", nickname, targetID, err)
	} else {
		log.Printf("👢 [안전 킥 집행] 유저: %s (%s) 대상 팰: %s 사유: %s", nickname, targetID, palDesc, reason)
	}

	announceMsg := fmt.Sprintf("🚨 [PalAegis] %s 님의 보관함에서 엔진 한계 초과 에딧 팰(%s)이 감지되어 서버 보호를 위해 즉시 격리(Kick) 조치되었습니다.", nickname, palDesc)
	_ = c.restClient.Announce(announceMsg)

	c.ipcServer.RecordEvent("CRASH_RISK_PAL_ISOLATED", "critical", nickname, fmt.Sprintf("비정상 에딧 팰 감지 및 즉시 킥: %s (대상: %s)", reason, palDesc))
	c.discord.SendViolation("CRASH_RISK_PAL_ISOLATED", "critical", nickname, fmt.Sprintf("비정상 에딧 팰 감지: %s | 대상: %s (UID: %s)", reason, palDesc, playerUID))
	_ = c.exportStatus(true)
}

func (c *Coordinator) OnViolation(eventType, severity, player, details string) {
	switch eventType {
	case "BOOTH_UNDERPRICE_BLOCKED":
		msg := c.cfg.BoothDefense.WarningMessage
		if msg == "" {
			msg = "⚠️ 적정가 미만으로는 가판대에 등록할 수 없습니다."
		}
		_ = c.restClient.Announce(msg)
		c.discord.SendViolation(eventType, severity, player, details)
	case "PAL_DROP_BLOCKED":
		c.palDropAnnounceMu.Lock()
		if time.Since(c.lastPalDropAnnounce) > 3*time.Second {
			c.lastPalDropAnnounce = time.Now()
			msg := c.cfg.BoothDefense.PalDropWarningMessage
			if msg == "" {
				msg = "⚠️ 팰을 바닥에 버릴 수 없습니다. 거래는 가판대를 이용해주세요."
			}
			go func(m string) {
				_ = c.restClient.Announce(m)
			}(msg)
			c.ipcServer.RecordChat(0, "공지", "[시스템]", msg, "")
		}
		c.palDropAnnounceMu.Unlock()
		c.discord.SendViolation(eventType, severity, player, details)
	}
	_ = c.exportStatus(true)
}

func (c *Coordinator) exportStatus(force bool) error {
	full := c.buildStatus()
	if data, err := json.Marshal(full); err == nil {
		c.cachedStatusJSON.Store(data)
	}
	_, err := c.exporter.Export(full, force)
	return err
}

func (c *Coordinator) buildStatus() exporter.FullStatus {
	c.playersMu.RLock()
	playersCopy := make([]restclient.PlayerData, len(c.activePlayers))
	copy(playersCopy, c.activePlayers)
	c.playersMu.RUnlock()

	stats := c.ipcServer.GetStats()
	totalBlocked := stats["rpc_drops"] + stats["damage_drops"] + stats["rapid_drops"] +
		stats["killaura_drops"] + stats["dismantle_drops"] + stats["chat_drops"] +
		stats["pal_drop_drops"] + stats["booth_drops"]

	uptime := int64(time.Since(c.startTime).Seconds())

	return exporter.FullStatus{
		Version:       "1.5.0",
		Status:        "active",
		Timestamp:     time.Now().Format("2006-01-02 15:04:05"),
		UptimeSeconds: uptime,
		Engine: exporter.EngineStatus{
			HookActive:        atomic.LoadInt32(&c.ipcServer.HookInstalled) > 0,
			PalDropHookActive: atomic.LoadInt32(&c.ipcServer.PalDropHookInstalled) > 0,
			PalDropHookState:  c.ipcServer.GetPalDropHookState(),
			SlotResyncActive:  atomic.LoadInt32(&c.ipcServer.SlotResyncActive) > 0,
			TargetFunc:        "ProcessEvent",
			HookAddr:          "0x7b21320",
			PETotal:           stats["pe_total"],
			PERate:            stats["pe_rate"],
		},
		Stats: exporter.StatsStatus{
			KillAuraDrops:       stats["killaura_drops"],
			KillAuraDropsOrig:   stats["killaura_drops"],
			DamageDrops:         stats["damage_drops"],
			RapidDrops:          stats["rapid_drops"],
			DismantleDrops:      stats["dismantle_drops"],
			ChatDrops:           stats["chat_drops"],
			PalDropDrops:        stats["pal_drop_drops"],
			BoothDrops:          stats["booth_drops"],
			SpeedStrikes:        stats["speed_strikes"],
			TotalThreatsBlocked: totalBlocked,
		},
		SaveAudit: func() exporter.SaveAuditStatus {
			if c.saveAuditor != nil {
				return c.saveAuditor.GetAuditStatus()
			}
			return exporter.SaveAuditStatus{}
		}(),
		BaseCampWorkers: func() []exporter.BaseCampWorkerGroup {
			if c.saveAuditor != nil {
				return c.saveAuditor.GetBaseCampWorkers()
			}
			return nil
		}(),
		ActivePlayers: c.movementEngine.GetActivePlayerTelemetry(playersCopy),
		RecentEvents:  c.ipcServer.RecentEvents.GetAll(),
		ChatHistory:   c.ipcServer.ChatHistory.GetAll(),
		Policies: exporter.PoliciesStatus{
			MaxSpeed:           c.cfg.Detection.SpeedThreshold,
			TeleportThreshold:  c.cfg.Detection.TeleportThreshold,
			TeleportGraceSec:   c.cfg.Detection.TeleportGraceSeconds,
			KillAuraMaxTargets: c.cfg.CombatDefense.KillAuraMaxTargetsPer100ms,
			MaxDismantlePerSec: c.cfg.GuildDefense.MaxDismantlePerSec,
			MaxChatLength:      c.cfg.ChatDefense.MaxMessageLength,
			StrikesRequired:    c.cfg.Detection.StrikesRequired,
		},
	}
}

func (c *Coordinator) GetStatusJSON() ([]byte, error) {
	if val := c.cachedStatusJSON.Load(); val != nil {
		if data, ok := val.([]byte); ok && len(data) > 0 {
			return data, nil
		}
	}
	status := c.buildStatus()
	data, err := json.Marshal(status)
	if err == nil {
		c.cachedStatusJSON.Store(data)
	}
	return data, err
}

func (c *Coordinator) ResolvePlayerName(uid string) string {
	if uid == "" {
		return ""
	}
	c.playersMu.RLock()
	defer c.playersMu.RUnlock()
	cleanUID := strings.ToUpper(strings.ReplaceAll(uid, "-", ""))
	for _, p := range c.activePlayers {
		pUID := strings.ToUpper(strings.ReplaceAll(p.PlayerID, "-", ""))
		if len(cleanUID) >= 8 && len(pUID) >= 8 && (strings.HasPrefix(cleanUID, pUID[:8]) || strings.HasPrefix(pUID, cleanUID[:8])) {
			return p.Name
		}
		if p.UserID != "" && strings.EqualFold(p.UserID, uid) {
			return p.Name
		}
	}
	return ""
}

func (c *Coordinator) ResolvePlayerUID(name string) string {
	if name == "" {
		return ""
	}
	c.playersMu.RLock()
	defer c.playersMu.RUnlock()
	for _, p := range c.activePlayers {
		if strings.EqualFold(strings.TrimSpace(p.Name), strings.TrimSpace(name)) {
			return p.PlayerID
		}
	}
	return ""
}

func (c *Coordinator) BroadcastMessage(message string) {
	if c.restClient != nil {
		if err := c.restClient.Announce(message); err != nil {
			log.Printf("⚠️ [Raid Announce Error] %v", err)
		}
	}
	if c.discord != nil {
		c.discord.SendBroadcast("⚔️ [거점 습격 경보]", message, 0xe74c3c)
	}
}

func (c *Coordinator) raidDirectorLoop() {
	// Initial delay for PST startup
	time.Sleep(5 * time.Second)
	for atomic.LoadInt32(&c.running) == 1 {
		workers, observedAt, valid := c.saveAuditor.GetBaseCampWorkersSnapshot()
		defenses := c.raidDirector.AuditBaseCampGearScores(workers, observedAt, valid)
		for bg, d := range defenses {
			log.Printf("🏰 [Defense] %s (%s): Online=%v, Tier=%d, GS=%.1f, Workers=%d, DisabledWhy=%q",
				d.GuildName, bg, d.Online, d.Tier, d.GearScore, d.WorkerCount, d.DisabledWhy)
		}
		syncJSON := c.raidDirector.GetNightmareBasesSyncJSON()
		log.Printf("🏰 [RaidDirector] Audited %d defenses (valid=%v, workers=%d). Sync payload len=%d: %s", len(defenses), valid, len(workers), len(syncJSON), string(syncJSON))
		if len(syncJSON) > 0 {
			c.ipcServer.BroadcastToShim(syncJSON)
		}
		time.Sleep(10 * time.Second)
	}
}

func (c *Coordinator) OnRaidEvent(event, raidID, baseGUID, baseName, squad string, level, pawnCount int, bx, by, bz float64, bossA, bossB string) {
	if c.raidDirector != nil {
		switch event {
		case "RAID_REQUESTED":
			c.raidDirector.OnRaidRequested(raidID, baseGUID)
		case "RAID_REGISTERED":
			c.raidDirector.OnRaidRegistered(raidID, baseGUID)
		case "RAID_SPAWN_CONFIRMED":
			c.raidDirector.OnRaidSpawnConfirmed(raidID, baseGUID, pawnCount)
		case "RAID_FIGHTING":
			c.raidDirector.OnRaidFighting(raidID, baseGUID)
		case "RAID_START":
			// Legacy RAID_START has no proven pawn or exact identity. It is
			// telemetry only and must not activate an enhanced raid.
		case "RAID_WAVE2":
			c.raidDirector.OnWave2(raidID, baseGUID, bossA, bossB, pawnCount)
		case "RAID_END":
			c.raidDirector.OnRaidEnd(raidID, baseGUID)
		case "RAID_CLEANED":
			c.raidDirector.OnRaidCleaned(raidID, baseGUID)
		case "RAID_TRACKING_RETIRED":
			c.raidDirector.OnRaidTrackingRetired(raidID, baseGUID)
		}
	}
}

func (c *Coordinator) OnRaidEnhancementApplied(raidID, baseGUID string, tier int,
	direction string, before, after int64) {
	if c.raidDirector != nil {
		c.raidDirector.OnRaidEnhancementApplied(raidID, baseGUID, tier, direction, before, after)
	}
}
