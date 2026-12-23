package exporter

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"palaegis/internal/config"
	"palaegis/internal/ipc"
)

type EngineStatus struct {
	HookActive        bool   `json:"hook_active"`
	PalDropHookActive bool   `json:"pal_drop_hook_active"`
	PalDropHookState  string `json:"pal_drop_hook_state"`
	SlotResyncActive  bool   `json:"slot_resync_active"`
	TargetFunc        string `json:"target_func"`
	HookAddr          string `json:"hook_addr"`
	PETotal           int64  `json:"pe_total"`
	PERate            int64  `json:"pe_rate"`
}

type StatsStatus struct {
	KillAuraDrops       int64 `json:"kill_aura_drops"`
	KillAuraDropsOrig   int64 `json:"killaura_drops"`
	DamageDrops         int64 `json:"damage_drops"`
	RapidDrops          int64 `json:"rapid_drops"`
	DismantleDrops      int64 `json:"dismantle_drops"`
	ChatDrops           int64 `json:"chat_drops"`
	PalDropDrops        int64 `json:"pal_drop_drops"`
	BoothDrops          int64 `json:"booth_drops"`
	AdminPWDrops        int64 `json:"admin_pw_drops"`
	GuildDrops          int64 `json:"guild_drops"`
	ChestDrops          int64 `json:"chest_drops"`
	SpeedStrikes        int64 `json:"speed_strikes"`
	TotalThreatsBlocked int64 `json:"total_threats_blocked"`
}

type SaveAuditStatus struct {
	Status            string `json:"status"`
	LastAuditTime     string `json:"last_audit_time"`
	PlayersScanned    int    `json:"players_scanned"`
	AnomaliesDetected int    `json:"anomalies_detected"`
	PendingPurgeCount int    `json:"pending_purge_count"`
}

type PoliciesStatus struct {
	MaxSpeed           float64 `json:"max_speed"`
	TeleportThreshold  float64 `json:"teleport_threshold"`
	TeleportGraceSec   float64 `json:"teleport_grace_sec"`
	KillAuraMaxTargets int     `json:"kill_aura_max_targets"`
	MaxDismantlePerSec int     `json:"max_dismantle_per_sec"`
	MaxChatLength      int     `json:"max_chat_length"`
	StrikesRequired    int     `json:"strikes_required"`
}

type ActivePlayerStatus struct {
	UID         string  `json:"uid"`
	PlayerUID   string  `json:"player_uid"`
	SteamID     string  `json:"steam_id"`
	Name        string  `json:"name"`
	X           float64 `json:"x"`
	Y           float64 `json:"y"`
	Z           float64 `json:"z"`
	Speed       float64 `json:"speed"`
	Strikes     int     `json:"strikes"`
	GraceActive bool    `json:"grace_active"`
	Level       int     `json:"level"`
	Ping        float64 `json:"ping"`
}

type WorkerPalDetail struct {
	InstanceID          string   `json:"instance_id"`
	Species             string   `json:"species"`
	Level               int      `json:"level"`
	Rank                int      `json:"rank,omitempty"`
	RankAttack          int      `json:"rank_attack,omitempty"`
	RankDefence         int      `json:"rank_defence,omitempty"`
	RankHP              int      `json:"rank_hp,omitempty"`
	RankObserved        bool     `json:"rank_observed,omitempty"`
	RankAttackObserved  bool     `json:"rank_attack_observed,omitempty"`
	RankDefenceObserved bool     `json:"rank_defence_observed,omitempty"`
	RankHPObserved      bool     `json:"rank_hp_observed,omitempty"`
	Gender              string   `json:"gender,omitempty"`
	NickName            string   `json:"nickname,omitempty"`
	PassiveSkills       []string `json:"passive_skills,omitempty"`
	OwnerPlayerUID      string   `json:"owner_player_uid,omitempty"`
	OwnerPlayerName     string   `json:"owner_player_name,omitempty"`
}

type BaseCampWorkerGroup struct {
	GuildGUID       string            `json:"guild_guid"`
	GuildName       string            `json:"guild_name"`
	BaseGUID        string            `json:"base_guid"`
	WorkerContainer string            `json:"worker_container"`
	Workers         []WorkerPalDetail `json:"workers"`
}

type FullStatus struct {
	Version         string                `json:"version"`
	Status          string                `json:"status"`
	Timestamp       string                `json:"timestamp"`
	UptimeSeconds   int64                 `json:"uptime_seconds"`
	Engine          EngineStatus          `json:"engine"`
	Stats           StatsStatus           `json:"stats"`
	SaveAudit       SaveAuditStatus       `json:"save_audit"`
	BaseCampWorkers []BaseCampWorkerGroup `json:"base_camp_workers,omitempty"`
	ActivePlayers   []ActivePlayerStatus  `json:"active_players"`
	RecentEvents    []ipc.SecurityEvent   `json:"recent_events"`
	ChatHistory     []ipc.ChatMessage     `json:"chat_history"`
	Policies        PoliciesStatus        `json:"policies"`
}

type StatusExporter struct {
	cfg         *config.Config
	startTime   time.Time
	exportPaths []string
	lastExport  time.Time
	lastData    []byte
	mu          sync.Mutex
}

func NewStatusExporter(cfg *config.Config) *StatusExporter {
	return &StatusExporter{
		cfg:       cfg,
		startTime: time.Now(),
		exportPaths: []string{
			"/palworld/Pal/Saved/palaegis_status.json",
			"/palworld/security/status.json",
			"/palworld/palaegis_status.json",
			"/palworld/security/status.json",
		},
	}
}

func (e *StatusExporter) Export(status FullStatus, force bool) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	// Throttled: at most once every 1 second unless forced (security event, auto-ban)
	if !force && !e.lastExport.IsZero() && now.Sub(e.lastExport) < 1*time.Second {
		return e.lastData, nil
	}

	data, err := json.MarshalIndent(status, "", "  ")
	if err != nil {
		return nil, err
	}

	// Skip disk write if content has not changed
	if bytes.Equal(e.lastData, data) {
		e.lastExport = now
		return data, nil
	}

	for _, p := range e.exportPaths {
		dir := filepath.Dir(p)
		if dir != "" {
			if _, err := os.Stat(dir); err == nil {
				// Write directly in-place to preserve inode for Linux kernel inotify watchers
				if err := os.WriteFile(p, data, 0666); err == nil {
					_ = os.Chmod(p, 0666)
				}
			}
		}
	}

	e.lastExport = now
	e.lastData = data
	return data, nil
}
