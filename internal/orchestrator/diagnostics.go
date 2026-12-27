package orchestrator

import (
	"context"
	"strings"

	"github.com/disfelz/unblock/internal/backup"
	"github.com/disfelz/unblock/internal/clientcheck"
	"github.com/disfelz/unblock/internal/drivers"
)

type clientDiagnostics interface {
	CheckBeforePilot(context.Context) clientcheck.Measurement
	CheckDuringPilot(context.Context, clientcheck.Measurement) clientcheck.Result
}

var logHints = map[string]string{
	"tls_handshake":       "TLS или сертификат upstream",
	"timeout":             "Истёк тайм-аут соединения",
	"connection_refused":  "Удалённое соединение отклонено",
	"network_unreachable": "Сетевой маршрут недоступен",
	"authentication":      "Профиль отклонён сервером",
	"dns_resolution":      "Ошибка разрешения DNS",
	"interface_bind":      "Ошибка привязки к WAN-интерфейсу",
	"connection_reset":    "Удалённый сервер сбросил соединение (EOF/reset)",
	"reality_mismatch":    "Ошибка параметров REALITY (pbk/sid/sni)",
	"permission_denied":   "Недостаточно прав для сетевой операции",
	"engine_fatal":        "Ошибка запуска sing-box",
	"engine_warning":      "Предупреждение sing-box",
}

func annotateHealth(ctx context.Context, c backup.Source, h *HealthReport) {
	if !h.ServiceRunning {
		h.FailureHints = append(h.FailureHints, "sing-box завершился во время проверки")
	}
	for _, probe := range []struct {
		ok      *bool
		caption string
	}{
		{h.DNSOK, "DNS роутера"}, {h.TunnelDNSOK, "DNS через туннель"}, {h.DirectHTTPSOK, "Прямой HTTPS"}, {h.TunnelHTTPSOK, "HTTPS через туннель"},
	} {
		switch {
		case probe.ok == nil:
			h.FailureHints = append(h.FailureHints, probe.caption+" не удалось измерить")
		case !*probe.ok:
			h.FailureHints = append(h.FailureHints, probe.caption+": проверка не прошла")
		}
	}
	if len(h.FailureHints) == 0 {
		return
	}
	switch h.ProbeCodes["tunnel_curl_code"] {
	case "7":
		h.FailureHints = append(h.FailureHints, "curl не смог подключиться к локальному контрольному прокси")
	case "28":
		h.FailureHints = append(h.FailureHints, "curl исчерпал время ожидания через прокси")
	case "97":
		h.FailureHints = append(h.FailureHints, "curl сообщил об ошибке согласования с прокси")
	}
	data, err := c.ReadFile(ctx, drivers.PilotLogPath, 8192)
	if err != nil {
		return
	}
	var messages []string
	for _, line := range strings.Split(string(data), "\n") {
		if hint := logHints[strings.TrimSpace(line)]; hint != "" {
			messages = append(messages, hint)
		}
	}
	if len(messages) > 25 {
		messages = messages[len(messages)-25:]
	}
	h.SanitizedLogTail = strings.Join(messages, "\n")
}

// Keep the original result visible even if the second verified host works.
// An older installation may not report fallback measurements at all.
func httpsNotices(h *HealthReport) {
	for _, probe := range []struct {
		key, caption string
		ok           *bool
	}{
		{"direct", "Прямой HTTPS", h.DirectHTTPSOK}, {"tunnel", "HTTPS через туннель", h.TunnelHTTPSOK},
	} {
		code := h.ProbeCodes[probe.key+"_curl_code"]
		var detail string
		switch code {
		case "35":
			detail = "не удалось согласовать TLS с example.com."
		case "51", "60":
			detail = "роутер не принял сертификат example.com."
		case "77":
			detail = "curl не смог прочитать локальный файл доверенных центров сертификации."
		default:
			continue
		}
		fallback := h.ProbeCodes[probe.key+"_fallback_curl_code"]
		if fallback == "0" && h.ProbeCodes[probe.key+"_fallback_http_status"] == "200" && probe.ok != nil && *probe.ok {
			detail += " Сертификат 1.1.1.1 принят, получен ответ HTTP 200."
		} else if fallback != "" {
			info := "curl " + fallback
			if status := h.ProbeCodes[probe.key+"_fallback_http_status"]; status != "" {
				info += ", HTTP " + status
			}
			detail += " Резервный HTTPS на 1.1.1.1 тоже не подтверждён (" + info + ")."
		}
		h.ProbeNotices = append(h.ProbeNotices, probe.caption+" (curl "+code+") — "+detail)
	}
	if h.ProbeCodes["direct_curl_code"] == "60" && h.ProbeCodes["tunnel_curl_code"] == "60" {
		h.ProbeNotices = append(h.ProbeNotices, "Обе пробы отклонили сертификат одного сайта. Проверьте дату и время, доверенные корни прошивки и DNS роутера. Не отключайте проверку TLS.")
	}
}
