package restclient

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"palaegis/internal/config"
)

type PlayerData struct {
	Name      string  `json:"name"`
	PlayerID  string  `json:"playerId"`
	UserID    string  `json:"userId"`
	IP        string  `json:"ip"`
	Ping      float64 `json:"ping"`
	LocationX float64 `json:"location_x"`
	LocationY float64 `json:"location_y"`
	LocationZ float64 `json:"location_z"`
	Level     int     `json:"level"`
}

type PlayersResponse struct {
	Players []PlayerData `json:"players"`
}

type Client struct {
	cfg        *config.RestAPIConfig
	httpClient *http.Client
	baseURL    string
}

func NewClient(cfg *config.RestAPIConfig) *Client {
	transport := &http.Transport{
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     60 * time.Second,
		DisableKeepAlives:   false,
	}

	return &Client{
		cfg: cfg,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   3 * time.Second,
		},
		baseURL: fmt.Sprintf("http://%s:%d", cfg.Host, cfg.Port),
	}
}

func (c *Client) GetPlayers() ([]PlayerData, error) {
	url := fmt.Sprintf("%s/v1/api/players", c.baseURL)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(c.cfg.User, c.cfg.Password)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("unexpected status %d: %s", resp.StatusCode, string(body))
	}

	var data PlayersResponse
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, fmt.Errorf("failed to decode players json: %w", err)
	}

	return data.Players, nil
}

func (c *Client) Announce(message string) error {
	url := fmt.Sprintf("%s/v1/api/announce", c.baseURL)
	payload := map[string]string{"message": message}
	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest("POST", url, bytes.NewReader(jsonBytes))
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.cfg.User, c.cfg.Password)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("announce failed %d: %s", resp.StatusCode, string(body))
	}

	return nil
}

func (c *Client) BanPlayer(userID, reason string) error {
	url := fmt.Sprintf("%s/v1/api/ban", c.baseURL)
	payload := map[string]string{
		"userid":  userID,
		"message": reason,
	}
	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest("POST", url, bytes.NewReader(jsonBytes))
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.cfg.User, c.cfg.Password)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("ban failed %d: %s", resp.StatusCode, string(body))
	}

	return nil
}

func (c *Client) KickPlayer(userID, reason string) error {
	url := fmt.Sprintf("%s/v1/api/kick", c.baseURL)
	payload := map[string]string{
		"userid":  userID,
		"message": reason,
	}
	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest("POST", url, bytes.NewReader(jsonBytes))
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.cfg.User, c.cfg.Password)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("kick failed %d: %s", resp.StatusCode, string(body))
	}

	return nil
}
