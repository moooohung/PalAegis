package auditor

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"

	"palaegis/internal/config"
	"palaegis/internal/exporter"
	"palaegis/internal/palrules"
)

type PSTPlayerSummary struct {
	PlayerUId string `json:"player_uid"`
	Nickname  string `json:"nickname"`
	Level     int    `json:"level"`
}

type PSTContainerItem struct {
	SlotIndex  int    `json:"SlotIndex"`
	ItemId     string `json:"ItemId"`
	StackCount int    `json:"StackCount"`
}

type PSTPalData struct {
	Level          int      `json:"level"`
	Type           string   `json:"type"`
	Nickname       string   `json:"nickname"`
	Rank           int      `json:"rank"`
	RankAttack     int      `json:"rank_attack"`
	RankDefence    int      `json:"rank_defence"`
	RankCraftspeed int      `json:"rank_craftspeed"`
	Skills         []string `json:"skills"`
	IsTower        bool     `json:"is_tower"`
	IsBoss         bool     `json:"is_boss"`
	IsLucky        bool     `json:"is_lucky"`
}

type PSTPlayerDetail struct {
	PlayerUId string                        `json:"player_uid"`
	Nickname  string                        `json:"nickname"`
	Level     int                           `json:"level"`
	Items     map[string][]PSTContainerItem `json:"items"`
	Pals      []PSTPalData                  `json:"pals"`
}

type QuarantineEntry struct {
	ID             string   `json:"id"`
	PlayerUID      string   `json:"player_uid"`
	PlayerNickname string   `json:"player_nickname"`
	Type           string   `json:"type"`      // "PAL" or "ITEM"
	TargetID       string   `json:"target_id"` // Pal Type or Item ID
	PalNickname    string   `json:"pal_nickname,omitempty"`
	PalLevel       int      `json:"pal_level,omitempty"`
	PalRank        int      `json:"pal_rank,omitempty"`
	Skills         []string `json:"skills,omitempty"`
	StackCount     int      `json:"stack_count,omitempty"`
	Violation      string   `json:"violation"`
	DetectedAt     string   `json:"detected_at"`
	Status         string   `json:"status"` // "pending_purge", "purged", "dismissed"
	PurgedAt       string   `json:"purged_at,omitempty"`
}

type QuarantineLedger struct {
	LastUpdated  string            `json:"last_updated"`
	PendingCount int               `json:"pending_count"`
	Entries      []QuarantineEntry `json:"entries"`
}

type SaveAuditor struct {
	cfg           *config.Config
	palRules      *palrules.PalRuleEngine
	httpClient    *http.Client
	watcher       *fsnotify.Watcher
	debounceLock  sync.Mutex
	debounceTimer *time.Timer
	initialTimer  *time.Timer
	running       int32

	auditMu  sync.Mutex
	statusMu sync.RWMutex

	// Audit metrics
	LastStatus        string
	LastAuditTimeStr  string
	LastScannedCount  int
	LastAnomalies     int
	PendingPurgeCount int
	exemptMap         map[string]bool
	lastItemCounts    map[string]map[string]int // playerUID -> itemID -> count
	lastGoldMap       map[string]int64
	lastDogcoinMap    map[string]int
	ledgerMu          sync.Mutex
	baseCampWorkers   []exporter.BaseCampWorkerGroup
	baseCampWorkersAt time.Time
	baseWorkersValid  bool
	workersMu         sync.RWMutex
	workersScanMu     sync.Mutex

	onAnomaly        func(rule, player, details string)
	onExtremeAnomaly func(uid, player, palType, reason string)
}

func NewSaveAuditor(cfg *config.Config, palRules *palrules.PalRuleEngine, onAnomaly func(string, string, string), onExtremeAnomaly func(string, string, string, string)) *SaveAuditor {
	exempt := make(map[string]bool)
	for _, item := range cfg.SaveAudit.CommonResourceExempt {
		exempt[strings.ToLower(item)] = true
	}

	sa := &SaveAuditor{
		cfg:              cfg,
		palRules:         palRules,
		httpClient:       &http.Client{Timeout: 10 * time.Second},
		LastStatus:       "initializing",
		exemptMap:        exempt,
		lastItemCounts:   make(map[string]map[string]int),
		lastGoldMap:      make(map[string]int64),
		lastDogcoinMap:   make(map[string]int),
		onAnomaly:        onAnomaly,
		onExtremeAnomaly: onExtremeAnomaly,
	}

	ledger := sa.loadLedger()
	sa.PendingPurgeCount = ledger.PendingCount
	return sa
}

func (a *SaveAuditor) getLedgerPath() string {
	paths := []string{
		"/palworld/Pal/Saved/quarantine_ledger.json",
		"/palworld/Pal/Saved/quarantine_ledger.json",
		"quarantine_ledger.json",
		"../data/Pal/Saved/quarantine_ledger.json",
	}
	for _, p := range paths {
		dir := filepath.Dir(p)
		if _, err := os.Stat(dir); err == nil {
			return p
		}
	}
	return "quarantine_ledger.json"
}

func (a *SaveAuditor) loadLedger() QuarantineLedger {
	a.ledgerMu.Lock()
	defer a.ledgerMu.Unlock()
	ledgerPath := a.getLedgerPath()
	var ledger QuarantineLedger
	data, err := os.ReadFile(ledgerPath)
	if err == nil {
		_ = json.Unmarshal(data, &ledger)
	}
	if ledger.Entries == nil {
		ledger.Entries = make([]QuarantineEntry, 0)
	}
	pending := 0
	for _, e := range ledger.Entries {
		if e.Status == "pending_purge" {
			pending++
		}
	}
	ledger.PendingCount = pending
	return ledger
}

func (a *SaveAuditor) saveLedger(ledger QuarantineLedger) error {
	a.ledgerMu.Lock()
	defer a.ledgerMu.Unlock()
	ledgerPath := a.getLedgerPath()
	ledger.LastUpdated = time.Now().Format("2006-01-02 15:04:05")
	pending := 0
	for _, e := range ledger.Entries {
		if e.Status == "pending_purge" {
			pending++
		}
	}
	ledger.PendingCount = pending
	a.statusMu.Lock()
	a.PendingPurgeCount = pending
	a.statusMu.Unlock()

	data, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(ledgerPath, data, 0666)
}

func (a *SaveAuditor) GetAuditStatus() exporter.SaveAuditStatus {
	a.statusMu.RLock()
	defer a.statusMu.RUnlock()
	return exporter.SaveAuditStatus{
		Status:            a.LastStatus,
		LastAuditTime:     a.LastAuditTimeStr,
		PlayersScanned:    a.LastScannedCount,
		AnomaliesDetected: a.LastAnomalies,
		PendingPurgeCount: a.PendingPurgeCount,
	}
}

func (a *SaveAuditor) GetPendingPurgeCount() int {
	a.statusMu.RLock()
	defer a.statusMu.RUnlock()
	return a.PendingPurgeCount
}

func (a *SaveAuditor) ResetPendingPurgeCount() {
	_ = a.loadLedger()
	a.statusMu.Lock()
	a.PendingPurgeCount = 0
	a.statusMu.Unlock()
}

func (a *SaveAuditor) RecordQuarantine(entry QuarantineEntry) {
	ledger := a.loadLedger()
	for _, e := range ledger.Entries {
		if e.PlayerUID == entry.PlayerUID && e.Type == entry.Type && e.TargetID == entry.TargetID && e.Status == "pending_purge" {
			return
		}
	}
	ledger.Entries = append(ledger.Entries, entry)
	_ = a.saveLedger(ledger)
}

func (a *SaveAuditor) Start() error {
	if !a.cfg.SaveAudit.Enabled {
		log.Printf("[SaveAuditor] 세이브 무결성 감사가 비활성화되어 있습니다.")
		return nil
	}

	atomic.StoreInt32(&a.running, 1)

	// Inotify file watcher
	if a.cfg.SaveAudit.UseInotify && a.cfg.SaveAudit.SaveWatchDir != "" {
		if _, err := os.Stat(a.cfg.SaveAudit.SaveWatchDir); err == nil {
			w, err := fsnotify.NewWatcher()
			if err == nil {
				a.watcher = w
				_ = a.watcher.Add(a.cfg.SaveAudit.SaveWatchDir)
				log.Printf("⚡ [커널 inotify] 이벤트 주도형 세이브 감사 가동 (감시 경로: %s)", a.cfg.SaveAudit.SaveWatchDir)
				go a.watchLoop()
			}
		}
	}

	// Trigger initial audit after 5 seconds
	a.debounceLock.Lock()
	a.initialTimer = time.AfterFunc(5*time.Second, func() {
		a.AuditNow()
		go a.ScanBaseCampWorkers()
	})
	a.debounceLock.Unlock()

	return nil
}

func (a *SaveAuditor) GetBaseCampWorkers() []exporter.BaseCampWorkerGroup {
	a.workersMu.RLock()
	defer a.workersMu.RUnlock()
	res := make([]exporter.BaseCampWorkerGroup, len(a.baseCampWorkers))
	copy(res, a.baseCampWorkers)
	return res
}

func (a *SaveAuditor) GetBaseCampWorkersSnapshot() ([]exporter.BaseCampWorkerGroup, time.Time, bool) {
	a.workersMu.RLock()
	defer a.workersMu.RUnlock()
	res := make([]exporter.BaseCampWorkerGroup, len(a.baseCampWorkers))
	copy(res, a.baseCampWorkers)
	return res, a.baseCampWorkersAt, a.baseWorkersValid
}

func (a *SaveAuditor) ScanBaseCampWorkers() {
	a.workersScanMu.Lock()
	defer a.workersScanMu.Unlock()

	if a.cfg.SaveAudit.SaveWatchDir == "" {
		a.workersMu.Lock()
		a.baseWorkersValid = false
		a.workersMu.Unlock()
		return
	}
	savePath := filepath.Join(a.cfg.SaveAudit.SaveWatchDir, "Level.sav")
	inputInfo, err := os.Stat(savePath)
	if err != nil {
		a.workersMu.Lock()
		a.baseWorkersValid = false
		a.workersMu.Unlock()
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "palaegis-recall", "--scan-workers", savePath)
	out, err := cmd.Output()
	if err != nil {
		log.Printf("[SaveAuditor] worker scan error: %v", err)
		a.workersMu.Lock()
		a.baseWorkersValid = false
		a.workersMu.Unlock()
		return
	}
	if ctx.Err() != nil {
		log.Printf("[SaveAuditor] worker scan timed out: %v", ctx.Err())
		a.workersMu.Lock()
		a.baseWorkersValid = false
		a.workersMu.Unlock()
		return
	}
	outputInfo, err := os.Stat(savePath)
	if err != nil || outputInfo.Size() != inputInfo.Size() || !outputInfo.ModTime().Equal(inputInfo.ModTime()) {
		log.Printf("[SaveAuditor] Level.sav changed during worker scan; discarding mixed snapshot")
		a.workersMu.Lock()
		a.baseWorkersValid = false
		a.workersMu.Unlock()
		return
	}

	var groups []exporter.BaseCampWorkerGroup
	if err := json.Unmarshal(out, &groups); err != nil {
		log.Printf("[SaveAuditor] worker unmarshal error: %v", err)
		a.workersMu.Lock()
		a.baseWorkersValid = false
		a.workersMu.Unlock()
		return
	}

	a.workersMu.Lock()
	a.baseCampWorkers = groups
	a.baseCampWorkersAt = inputInfo.ModTime()
	a.baseWorkersValid = true
	a.workersMu.Unlock()
	log.Printf("🏰 [거점 일꾼 실시간 동기화] %d개 길드 거점 일꾼 데이터 갱신 완료", len(groups))
}

func (a *SaveAuditor) Stop() {
	atomic.StoreInt32(&a.running, 0)
	a.debounceLock.Lock()
	if a.debounceTimer != nil {
		a.debounceTimer.Stop()
		a.debounceTimer = nil
	}
	if a.initialTimer != nil {
		a.initialTimer.Stop()
		a.initialTimer = nil
	}
	a.debounceLock.Unlock()
	if a.watcher != nil {
		_ = a.watcher.Close()
	}
}

func (a *SaveAuditor) watchLoop() {
	for atomic.LoadInt32(&a.running) == 1 {
		select {
		case event, ok := <-a.watcher.Events:
			if !ok {
				return
			}
			// Focus on LevelMeta.sav or Level.sav write events
			if event.Has(fsnotify.Write) || event.Has(fsnotify.Create) {
				base := filepath.Base(event.Name)
				if strings.HasPrefix(base, "Level") && strings.HasSuffix(base, ".sav") {
					a.scheduleDebouncedAudit()
				}
			}
		case err, ok := <-a.watcher.Errors:
			if !ok {
				return
			}
			log.Printf("[SaveAuditor] fsnotify error: %v", err)
		}
	}
}

func (a *SaveAuditor) scheduleDebouncedAudit() {
	a.debounceLock.Lock()
	defer a.debounceLock.Unlock()

	delay := time.Duration(a.cfg.SaveAudit.DebounceSeconds * float64(time.Second))
	if delay <= 0 {
		delay = 2 * time.Second
	}

	if a.debounceTimer != nil {
		a.debounceTimer.Stop()
	}
	a.debounceTimer = time.AfterFunc(delay, func() {
		a.AuditNow()
		go a.ScanBaseCampWorkers()
	})
}

func (a *SaveAuditor) fetchPlayerDetail(uid string) (*PSTPlayerDetail, error) {
	url := fmt.Sprintf("%s/api/player/%s", a.cfg.SaveAudit.PSTApiURL, uid)
	resp, err := a.httpClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var detail PSTPlayerDetail
	if err := json.NewDecoder(resp.Body).Decode(&detail); err != nil {
		return nil, err
	}
	return &detail, nil
}

func (a *SaveAuditor) AuditNow() {
	if atomic.LoadInt32(&a.running) == 0 {
		return
	}

	a.auditMu.Lock()
	defer a.auditMu.Unlock()

	if atomic.LoadInt32(&a.running) == 0 {
		return
	}

	url := fmt.Sprintf("%s/api/player", a.cfg.SaveAudit.PSTApiURL)
	resp, err := a.httpClient.Get(url)
	if err != nil {
		log.Printf("[SaveAuditor] PST API GET %s failed: %v", url, err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Printf("[SaveAuditor] PST API GET %s returned %d", url, resp.StatusCode)
		return
	}

	var players []PSTPlayerSummary
	if err := json.NewDecoder(resp.Body).Decode(&players); err != nil {
		log.Printf("[SaveAuditor] PST players decode error: %v", err)
		return
	}

	anomalies := 0
	now := time.Now()
	kickedPlayers := make(map[string]bool)

	for _, p := range players {
		uid := p.PlayerUId
		if uid == "" {
			continue
		}

		detail, err := a.fetchPlayerDetail(uid)
		if err != nil {
			continue
		}

		nickname := detail.Nickname
		if nickname == "" {
			nickname = p.Nickname
		}

		// Calculate gold, dogcoins, and check item stacks
		var totalGold int64 = 0
		var totalDogcoin int = 0

		playerLastItems := a.lastItemCounts[uid]
		if playerLastItems == nil {
			playerLastItems = make(map[string]int)
			a.lastItemCounts[uid] = playerLastItems
		}

		currentItemTotals := make(map[string]int)

		for _, itemsInContainer := range detail.Items {
			for _, item := range itemsInContainer {
				itemLower := strings.ToLower(item.ItemId)
				if itemLower == "money" {
					totalGold += int64(item.StackCount)
				} else if strings.Contains(itemLower, "dogcoin") || strings.Contains(itemLower, "coin") {
					totalDogcoin += item.StackCount
				}

				// Stack limit (money and currency have dedicated caps and are exempt from stack limit)
				if itemLower != "money" && !strings.Contains(itemLower, "dogcoin") && !strings.Contains(itemLower, "coin") {
					if item.StackCount > a.cfg.SaveAudit.MaxStackThreshold {
						anomalies++
						a.report("ILLEGAL_ITEM_STACK", nickname,
							fmt.Sprintf("[%s] 아이템 스택 한도 초과: %s (%d개 > %d개)", nickname, item.ItemId, item.StackCount, a.cfg.SaveAudit.MaxStackThreshold))

						a.RecordQuarantine(QuarantineEntry{
							ID:             fmt.Sprintf("item_%s_%s", uid, item.ItemId),
							PlayerUID:      uid,
							PlayerNickname: nickname,
							Type:           "ITEM",
							TargetID:       item.ItemId,
							StackCount:     item.StackCount,
							Violation:      fmt.Sprintf("아이템 스택 한도 초과: %d개 > %d개", item.StackCount, a.cfg.SaveAudit.MaxStackThreshold),
							DetectedAt:     now.Format("2006-01-02 15:04:05"),
							Status:         "pending_purge",
						})
					}
				}

				currentItemTotals[item.ItemId] += item.StackCount
			}
		}

		// Rapid item surge (non-exempt) checked against total aggregated inventory counts
		for itemId, currentCount := range currentItemTotals {
			itemLower := strings.ToLower(itemId)
			if !a.exemptMap[itemLower] && itemLower != "money" && !strings.Contains(itemLower, "dogcoin") && !strings.Contains(itemLower, "coin") {
				oldCount := playerLastItems[itemId]
				delta := currentCount - oldCount
				if oldCount > 0 && delta > a.cfg.SaveAudit.RapidItemIncreaseThreshold {
					anomalies++
					a.report("RAPID_ITEM_SURGE", nickname,
						fmt.Sprintf("[%s] 희귀/가공 아이템 급증: %s (+%d개)", nickname, itemId, delta))
				}
			}
			playerLastItems[itemId] = currentCount
		}

		// 1. Gold Surge & Max Cap Check
		if totalGold > a.cfg.SaveAudit.MoneyMaxCap {
			anomalies++
			a.report("GOLD_CAP_EXCEEDED", nickname,
				fmt.Sprintf("[%s] 골드 한계치 초과 (%d > %d)", nickname, totalGold, a.cfg.SaveAudit.MoneyMaxCap))
		}
		if lastGold, ok := a.lastGoldMap[uid]; ok {
			delta := totalGold - lastGold
			if delta > a.cfg.SaveAudit.MoneySurgeThreshold {
				anomalies++
				a.report("GOLD_SURGE", nickname,
					fmt.Sprintf("[%s] 골드 급증 감지 (+%d 골드)", nickname, delta))
			}
		}
		a.lastGoldMap[uid] = totalGold

		// 2. DogCoin Surge Check
		if lastDog, ok := a.lastDogcoinMap[uid]; ok {
			delta := totalDogcoin - lastDog
			if delta > a.cfg.SaveAudit.DogcoinSurgeThreshold {
				anomalies++
				a.report("DOGCOIN_SURGE", nickname,
					fmt.Sprintf("[%s] 도그코인 급증 감지 (+%d 개)", nickname, delta))
			}
		}
		a.lastDogcoinMap[uid] = totalDogcoin

		// 3. Pal Rules Audit (Level, Rank, Soul, TowerBoss, Passives)
		for _, pal := range detail.Pals {
			stats := palrules.PalStats{
				CharacterID: pal.Type,
				Nickname:    pal.Nickname,
				Level:       pal.Level,
				Rank:        pal.Rank,
				SoulAttack:  pal.RankAttack,
				SoulDefense: pal.RankDefence,
				SoulCraft:   pal.RankCraftspeed,
				Passives:    pal.Skills,
				IsTowerBoss: pal.IsTower,
			}
			if valid, reason := a.palRules.ValidatePal(stats); !valid {
				anomalies++
				palDesc := pal.Type
				if pal.Nickname != "" {
					palDesc = fmt.Sprintf("%s (%s)", pal.Nickname, pal.Type)
				}
				a.report("ILLEGAL_PAL_STATS", nickname, fmt.Sprintf("[%s] %s | 대상: %s", nickname, reason, palDesc))

				a.RecordQuarantine(QuarantineEntry{
					ID:             fmt.Sprintf("pal_%s_%s_%d", uid, pal.Type, pal.Level),
					PlayerUID:      uid,
					PlayerNickname: nickname,
					Type:           "PAL",
					TargetID:       pal.Type,
					PalNickname:    pal.Nickname,
					PalLevel:       pal.Level,
					PalRank:        pal.Rank,
					Skills:         pal.Skills,
					Violation:      reason,
					DetectedAt:     now.Format("2006-01-02 15:04:05"),
					Status:         "pending_purge",
				})

				// If extreme violation (Lv>80, Rank>5, Passives>4), immediately trigger instant-kick & warning
				if isExtreme, extremeReason := a.palRules.IsExtremeViolation(stats); isExtreme {
					if a.onExtremeAnomaly != nil && !kickedPlayers[uid] {
						kickedPlayers[uid] = true
						a.onExtremeAnomaly(uid, nickname, palDesc, extremeReason)
					}
				}
			}
		}
	}

	ledger := a.loadLedger()

	status := "secure"
	if anomalies > 0 {
		status = "warning"
	}
	a.statusMu.Lock()
	a.LastStatus = status
	a.LastAuditTimeStr = now.Format("2006-01-02 15:04:05")
	a.LastScannedCount = len(players)
	a.LastAnomalies = anomalies
	a.PendingPurgeCount = ledger.PendingCount
	a.statusMu.Unlock()

	log.Printf("✅ [세이브 무결성 감사] %d명의 저장 데이터 검사 완료 (이상/복사 %d건)", len(players), anomalies)
}

func (a *SaveAuditor) report(rule, player, details string) {
	if a.onAnomaly != nil {
		a.onAnomaly(rule, player, details)
	}
}
