package watcher

import (
	"bufio"
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

type DockerWatcher struct {
	running      int32
	onJoin       func(nickname, playerUID string)
	onChat       func(nickname, message string)
	onServerStop func()
	cancelFunc   context.CancelFunc
}

func NewDockerWatcher(onJoin func(string, string), onChat func(string, string), onServerStop func()) *DockerWatcher {
	return &DockerWatcher{
		onJoin:       onJoin,
		onChat:       onChat,
		onServerStop: onServerStop,
	}
}

func (w *DockerWatcher) Start() {
	atomic.StoreInt32(&w.running, 1)
	ctx, cancel := context.WithCancel(context.Background())
	w.cancelFunc = cancel

	go w.tailLoop(ctx)
}

func (w *DockerWatcher) Stop() {
	atomic.StoreInt32(&w.running, 0)
	if w.cancelFunc != nil {
		w.cancelFunc()
	}
}

func (w *DockerWatcher) isContainerRunning(ctx context.Context) bool {
	inspectCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	out, err := exec.CommandContext(inspectCtx, "docker", "inspect", "-f", "{{.State.Running}}", "palworld-server").Output()
	if err == nil {
		return strings.TrimSpace(string(out)) == "true"
	}

	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", "/var/run/docker.sock")
			},
		},
	}
	req, err := http.NewRequestWithContext(inspectCtx, "GET", "http://localhost/containers/palworld-server/json", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var info struct {
		State struct {
			Running bool `json:"Running"`
		} `json:"State"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return false
	}
	return info.State.Running
}

func (w *DockerWatcher) tailLoop(ctx context.Context) {
	joinRegex := regexp.MustCompile(`\[LOG\]\s+(.+?)\s+joined the server`)
	chatRegex := regexp.MustCompile(`\[CHAT\]\s+<([^>]+)>\s*(.*)`)

	wasRunning := false

	for atomic.LoadInt32(&w.running) == 1 {
		if !w.isContainerRunning(ctx) {
			if wasRunning {
				wasRunning = false
				if w.onServerStop != nil {
					w.onServerStop()
				}
			}
			time.Sleep(2 * time.Second)
			continue
		}
		wasRunning = true

		// Attempt 1: Run 'docker logs -f --tail 0 palworld-server'
		cmd := exec.CommandContext(ctx, "docker", "logs", "-f", "--tail", "0", "palworld-server")
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			// If docker cli is not directly executable, fallback to unix socket /var/run/docker.sock
			w.tailSocket(ctx, joinRegex, chatRegex)
			if atomic.LoadInt32(&w.running) == 1 && wasRunning {
				wasRunning = false
				if w.onServerStop != nil {
					w.onServerStop()
				}
			}
			time.Sleep(3 * time.Second)
			continue
		}

		if err := cmd.Start(); err != nil {
			w.tailSocket(ctx, joinRegex, chatRegex)
			if atomic.LoadInt32(&w.running) == 1 && wasRunning {
				wasRunning = false
				if w.onServerStop != nil {
					w.onServerStop()
				}
			}
			time.Sleep(3 * time.Second)
			continue
		}

		log.Printf("📡 [DockerWatcher] 실시간 팰월드 서버 컨테이너 로그 스트림 감시 가동")

		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := scanner.Text()
			if matches := joinRegex.FindStringSubmatch(line); len(matches) > 1 {
				nickname := strings.TrimSpace(matches[1])
				if nickname != "" && w.onJoin != nil {
					w.onJoin(nickname, "")
				}
			} else if matches := chatRegex.FindStringSubmatch(line); len(matches) > 2 {
				nickname := strings.TrimSpace(matches[1])
				message := strings.TrimSpace(matches[2])
				if nickname != "" && message != "" && w.onChat != nil {
					w.onChat(nickname, message)
				}
			}
		}

		_ = cmd.Wait()
		if atomic.LoadInt32(&w.running) == 1 {
			if wasRunning {
				wasRunning = false
				if w.onServerStop != nil {
					w.onServerStop()
				}
			}
			time.Sleep(2 * time.Second)
		}
	}
}

// Fallback: Direct Docker Engine HTTP API over /var/run/docker.sock
func (w *DockerWatcher) tailSocket(ctx context.Context, joinRegex *regexp.Regexp, chatRegex *regexp.Regexp) {
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", "/var/run/docker.sock")
			},
		},
	}

	req, err := http.NewRequestWithContext(ctx, "GET", "http://localhost/containers/palworld-server/logs?follow=true&stdout=true&stderr=true&tail=0", nil)
	if err != nil {
		return
	}

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if matches := joinRegex.FindStringSubmatch(line); len(matches) > 1 {
			nickname := strings.TrimSpace(matches[1])
			if nickname != "" && w.onJoin != nil {
				w.onJoin(nickname, "")
			}
		} else if matches := chatRegex.FindStringSubmatch(line); len(matches) > 2 {
			nickname := strings.TrimSpace(matches[1])
			message := strings.TrimSpace(matches[2])
			if nickname != "" && message != "" && w.onChat != nil {
				w.onChat(nickname, message)
			}
		}
	}
}
