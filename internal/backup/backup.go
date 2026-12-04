package backup

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

type Source interface {
	ReadFile(context.Context, string, int) ([]byte, error)
	Run(context.Context, string, io.Reader) (*transport.ExecResult, error)
}

type metadata struct {
	Timestamp time.Time         `json:"timestamp_utc"`
	Host      string            `json:"host"`
	Model     string            `json:"model"`
	OSType    probe.OSType      `json:"os_type"`
	Firmware  string            `json:"firmware_version"`
	Files     map[string]string `json:"sha256"`
}

var unsafeName = regexp.MustCompile(`[^a-zA-Z0-9._-]`)

func Create(ctx context.Context, root string, c Source, p *probe.DevicePassport) (string, error) {
	dir, err := os.UserConfigDir()
	if root == "" {
		if err != nil {
			return "", err
		}
		root = filepath.Join(dir, "UNBLOCK", "backups")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	now := time.Now().UTC()
	name := unsafeName.ReplaceAllString(p.Model, "_")
	if len(name) > 48 {
		name = name[:48]
	}
	target := filepath.Join(root, name+"-"+now.Format("20060102-150405"))
	if err := os.Mkdir(target, 0700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
		target, err = os.MkdirTemp(root, filepath.Base(target)+"-")
		if err != nil {
			return "", err
		}
	}
	saved := make([]string, 0, 8)
	success := false
	defer func() {
		if success {
			return
		}
		for _, file := range saved {
			os.Remove(file)
		}
		os.Remove(target)
	}()
	meta := metadata{now, p.Host, p.Model, p.OSType, p.FirmwareVersion, map[string]string{}}
	save := func(name string, data []byte) error {
		file := filepath.Join(target, name)
		saved = append(saved, file)
		if err := os.WriteFile(file, data, 0600); err != nil {
			return err
		}
		meta.Files[name] = fmt.Sprintf("%x", sha256.Sum256(data))
		return nil
	}
	for _, remote := range []string{"/etc/config/firewall", "/etc/config/network", "/etc/config/dhcp", "/etc/firewall.user"} {
		data, err := c.ReadFile(ctx, remote, 256<<10)
		if errors.Is(err, transport.ErrFileMissing) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("чтение системного снимка: %w", err)
		}
		if err := save(filepath.Base(remote), sanitizeConfig(string(data))); err != nil {
			return "", err
		}
	}
	commands := map[string]string{"ip-rule.txt": "ip -4 rule show", "ip-route.txt": "ip -4 route show table all"}
	if p.Firewall == probe.FirewallIptables {
		commands["iptables.txt"] = "iptables-save"
	} else {
		commands["nftables.txt"] = "nft list ruleset"
	}
	for name, cmd := range commands {
		res, err := c.Run(ctx, cmd, nil)
		if err != nil {
			return "", err
		}
		if res.ExitCode != 0 {
			return "", errors.New("не удалось прочитать состояние " + name)
		}
		if err := save(name, sanitizeDump(res.Stdout)); err != nil {
			return "", err
		}
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return "", err
	}
	file := filepath.Join(target, "meta.json")
	saved = append(saved, file)
	if err := os.WriteFile(file, data, 0600); err != nil {
		return "", err
	}
	success = true
	return target, nil
}

var sectionTypes = map[string]bool{"interface": true, "device": true, "route": true, "rule": true, "zone": true, "forwarding": true, "defaults": true, "redirect": true, "dhcp": true, "dnsmasq": true}
var numericOptions = map[string]bool{"mtu": true, "metric": true, "start": true, "limit": true, "enabled": true, "masq": true, "src_port": true, "dest_port": true}
var addressOptions = map[string]bool{"ipaddr": true, "netmask": true, "gateway": true, "dns": true, "target": true, "src_ip": true, "dest_ip": true}

func sanitizeConfig(data string) []byte {
	var out strings.Builder
	out.WriteString("# Диагностический снимок. Не импортировать как конфигурацию.\n")
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "config" && sectionTypes[strings.Trim(f[1], "'\"")] {
			fmt.Fprintf(&out, "config %s\n", strings.Trim(f[1], "'\""))
		}
		if len(f) != 3 || (f[0] != "option" && f[0] != "list") {
			continue
		}
		k, v := strings.Trim(f[1], "'\""), strings.Trim(f[2], "'\"")
		_, numErr := strconv.ParseUint(v, 10, 32)
		_, addrErr := netip.ParseAddr(v)
		_, prefixErr := netip.ParsePrefix(v)
		if (numericOptions[k] && numErr == nil) || (addressOptions[k] && (addrErr == nil || prefixErr == nil)) {
			fmt.Fprintf(&out, "  %s %s %s\n", f[0], k, v)
		}
	}
	return []byte(out.String())
}

func sanitizeDump(data string) []byte {
	var out strings.Builder
	for _, line := range strings.Split(data, "\n") {
		// Quoted firewall matches and comments can contain arbitrary strings.
		// Drop the whole line to avoid retaining adjacent fragments of a credential.
		if strings.ContainsAny(line, "'\"\\") || strings.Contains(line, "://") {
			continue
		}
		line, _, _ = strings.Cut(line, "#")
		lower := strings.ToLower(line)
		if strings.Contains(lower, "secret") || strings.Contains(lower, "password") || strings.Contains(lower, "key") || strings.Contains(lower, "comment") {
			continue
		}
		if line = strings.TrimRight(line, " \t\r"); line != "" {
			out.WriteString(line + "\n")
		}
	}
	return []byte(out.String())
}
