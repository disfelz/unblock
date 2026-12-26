package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

type HostKeyChange struct {
	Host           string `json:"host"`
	OldFingerprint string `json:"old_fingerprint"`
	NewFingerprint string `json:"new_fingerprint"`
}

type ErrHostKeyChanged struct{ HostKeyChange }

func (e *ErrHostKeyChanged) Error() string {
	return fmt.Sprintf("ключ SSH роутера %s изменился (%s → %s)", e.Host, e.OldFingerprint, e.NewFingerprint)
}

type knownRouter struct {
	Fingerprint string `json:"fingerprint"`
	LegacyRSA   bool   `json:"legacy_rsa"`
}

// AutoDial tries modern host keys first. Explicit pins bypass TOFU.
func AutoDial(ctx context.Context, cfg Config, accepted *HostKeyChange) (*Client, error) {
	if _, ok := localHost(cfg.Host); !ok {
		return nil, errors.New("для SSH требуется частный IPv4-адрес роутера")
	}
	if cfg.Fingerprint != "" && !validFingerprint(cfg.Fingerprint) {
		return nil, errors.New("введите проверенный отпечаток ключа SSH в формате SHA256")
	}
	if cfg.Fingerprint == "" {
		ip, _ := localHost(cfg.Host)
		cfg.Host = ip.String()
		root, err := os.UserConfigDir()
		if err != nil {
			return nil, errors.New("каталог доверенных ключей недоступен")
		}
		return autoDial(ctx, cfg, accepted, filepath.Join(root, "UNBLOCK", "known_routers.json"))
	}
	return autoDial(ctx, cfg, nil, "")
}

func autoDial(ctx context.Context, cfg Config, accepted *HostKeyChange, path string) (*Client, error) {
	verify := func(fingerprint string, legacy bool) error {
		if cfg.Fingerprint != "" {
			if cfg.Fingerprint != fingerprint {
				return errors.New("отпечаток ключа SSH не совпал")
			}
			return nil
		}
		return trustKey(ctx, path, cfg.Host, knownRouter{Fingerprint: fingerprint, LegacyRSA: legacy}, accepted)
	}
	client, err := dial(ctx, cfg, cfg.LegacyRSA, verify)
	var negotiation *ssh.AlgorithmNegotiationError
	if !cfg.LegacyRSA && errors.As(err, &negotiation) &&
		negotiation.What == "host key" && slices.Contains(negotiation.RequestedAlgorithms, ssh.KeyAlgoRSA) {
		return nil, errors.New("роутер предлагает устаревший ssh-rsa. Сверьте ключ и явно выберите этот режим для данного устройства")
	}
	return client, err
}

func trustKey(ctx context.Context, path, host string, observed knownRouter, accepted *HostKeyChange) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return errors.New("каталог доверенных ключей недоступен")
	}
	const storeError = "не удалось обновить хранилище ключей SSH"
	// Read and replace under an exclusive lock shared by CLI and Wails.
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return errors.New(storeError)
	}
	defer lock.Close()
	lockCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	for {
		acquired, err := tryTrustLock(lock)
		if err != nil {
			return errors.New(storeError)
		}
		if acquired {
			break
		}
		select {
		case <-lockCtx.Done():
			return errors.New("хранилище ключей SSH занято")
		case <-time.After(25 * time.Millisecond):
		}
	}
	routers := make(map[string]knownRouter)
	info, err := os.Lstat(path)
	switch {
	case err == nil && info.Mode().IsRegular() && info.Size() <= 1<<20:
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, &routers) != nil || routers == nil {
			return errors.New("хранилище ключей SSH повреждено")
		}
		for ip, entry := range routers {
			if _, ok := localHost(ip); !ok || !validFingerprint(entry.Fingerprint) {
				return errors.New("хранилище ключей SSH повреждено")
			}
		}
	case !errors.Is(err, os.ErrNotExist):
		return errors.New("хранилище ключей SSH недоступно")
	}
	if saved, ok := routers[host]; ok {
		if saved.Fingerprint != observed.Fingerprint {
			change := HostKeyChange{Host: host, OldFingerprint: saved.Fingerprint, NewFingerprint: observed.Fingerprint}
			if accepted == nil || *accepted != change {
				return &ErrHostKeyChanged{change}
			}
		} else if saved == observed {
			if err := protectTrustFile(path); err != nil {
				return errors.New(storeError)
			}
			return nil
		}
	}
	routers[host] = observed
	tmp, err := os.CreateTemp(filepath.Dir(path), ".known-routers-*")
	if err != nil {
		return errors.New(storeError)
	}
	defer os.Remove(tmp.Name())
	if err := protectTrustFile(tmp.Name()); err != nil {
		tmp.Close()
		return errors.New(storeError)
	}
	writeErr := json.NewEncoder(tmp).Encode(routers)
	if err := errors.Join(writeErr, tmp.Sync(), tmp.Close()); err != nil {
		return errors.New(storeError)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return errors.New(storeError)
	}
	return nil
}

// PreviousFingerprint is only a comparison aid for desktop migration. The old
// catalog was keyed by IP alone, so it cannot authorize a new desktop identity.
func PreviousFingerprint(host string) string {
	root, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return previousFingerprint(filepath.Join(root, "UNBLOCK", "known_routers.json"), host)
}

func previousFingerprint(path, host string) string {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return ""
	}
	var old map[string]knownRouter
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &old) != nil || !validFingerprint(old[host].Fingerprint) {
		return ""
	}
	return old[host].Fingerprint
}
