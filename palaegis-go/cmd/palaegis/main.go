package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"palaegis/internal/config"
	"palaegis/internal/engine"
)

func main() {
	configPath := flag.String("config", "", "Path to config.json")
	flag.Parse()

	log.SetFlags(log.Ldate | log.Ltime)

	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("[FATAL] 설정 파일을 불러오지 못했습니다: %v", err)
	}

	fmt.Println("===============================================================")
	fmt.Println("🛡️  PalAegis Core (순수 Go 초경량 안티치트 관제 코어 v1.4.1) 가동")
	fmt.Printf("   감시 REST 대상: http://%s:%d\n", cfg.RestAPI.Host, cfg.RestAPI.Port)
	fmt.Printf("   3D 속도 임계값: %.1f u/s (연속 %d회 적발 시 밴)\n", cfg.Detection.SpeedThreshold, cfg.Detection.StrikesRequired)
	fmt.Printf("   Z축 수직 상승 임계값: %.1f u/s (비행핵 감시)\n", cfg.Detection.ZAscentThreshold)
	fmt.Printf("   언더맵 한계 좌표: Z < %.1f u (No-Clip 감시)\n", cfg.Detection.ZUndermapThreshold)
	fmt.Printf("   전투/데미지핵 방어: 활성화 (상한 %d)\n", cfg.PalDefenderRules.PveDamageBanThreshold)
	fmt.Printf("   연사/킬아우라 방어: 활성화 (최소간격 %dms, 100ms당 최대 %d타겟)\n",
		cfg.CombatDefense.MinAttackIntervalMs, cfg.CombatDefense.KillAuraMaxTargetsPer100ms)
	fmt.Printf("   기지/철거 테러 방어: 활성화 (초당 %d회 철거 제한, 팰상자 보호)\n", cfg.GuildDefense.MaxDismantlePerSec)
	fmt.Printf("   채팅/신원위장 방어: 활성화 (최대 %d자, 관리자비번 누출방지, 위장닉 차단)\n", cfg.ChatDefense.MaxMessageLength)
	fmt.Printf("   세이브 무결성 감사: 활성화 (%s)\n", cfg.SaveAudit.PSTApiURL)
	fmt.Printf("   관리자 화이트리스트: %v\n", cfg.AdminWhitelist)
	fmt.Println("===============================================================")

	coord := engine.NewCoordinator(cfg)
	if err := coord.Start(); err != nil {
		log.Fatalf("[FATAL] 안티치트 코디네이터 구동 실패: %v", err)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	<-sigChan
	log.Println("[INFO] 종료 시그널 수신, PalAegis Core를 정상 종료합니다...")
	coord.Stop()
	log.Println("[INFO] PalAegis Core 종료 완료.")
}
