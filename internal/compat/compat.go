package compat

import (
	"fmt"
	"strings"

	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/probe"
)

type CheckStatus string

const (
	StatusPass CheckStatus = "pass"
	StatusWarn CheckStatus = "warn"
	StatusFail CheckStatus = "fail"
)

type RequirementCheck struct {
	ID       string      `json:"id"`
	Title    string      `json:"title"`
	Status   CheckStatus `json:"status"`
	Detail   string      `json:"detail"`
	Blocking bool        `json:"blocking"`
}

type Report struct {
	Supported       bool                      `json:"supported"`
	CanPersist      bool                      `json:"can_persist"`
	Tier            string                    `json:"tier"` // full | pilot_only | unsupported
	Summary         string                    `json:"summary"`
	DriverName      string                    `json:"driver_name"`
	Mechanism       string                    `json:"mechanism"` // tun_iptables | tun_nftables | tproxy_nftables | tproxy_iptables | none
	StorageStrategy artifacts.StorageStrategy `json:"storage_strategy,omitempty"`
	LANInterface    string                    `json:"lan_interface"`
	Checks          []RequirementCheck        `json:"checks"`
	Blockers        []string                  `json:"blockers,omitempty"`
	Warnings        []string                  `json:"warnings,omitempty"`
}

func Evaluate(p *probe.DevicePassport, driverName string, supportsPermanent bool, manifest artifacts.Engine) Report {
	r := Report{
		DriverName:   driverName,
		LANInterface: "br-lan",
	}
	if p == nil {
		r.Tier = "unsupported"
		r.Summary = "Паспорт роутера не получен"
		r.Blockers = []string{"не удалось прочитать параметры роутера"}
		return r
	}
	if p.LANInterface != "" {
		r.LANInterface = p.LANInterface
	}

	add := func(c RequirementCheck) {
		r.Checks = append(r.Checks, c)
		switch c.Status {
		case StatusFail:
			if c.Blocking {
				r.Blockers = append(r.Blockers, c.Title+": "+c.Detail)
			}
		case StatusWarn:
			r.Warnings = append(r.Warnings, c.Title+": "+c.Detail)
		}
	}

	if p.IsRoot {
		add(RequirementCheck{ID: "root_access", Title: "Права root по SSH", Status: StatusPass, Detail: "UID 0 подтверждён"})
	} else {
		add(RequirementCheck{ID: "root_access", Title: "Права root по SSH", Status: StatusFail, Detail: "Для настройки маршрутизации требуется вход под root", Blocking: true})
	}

	if p.UserspaceArch == "" || p.UserspaceArch == "unknown" {
		add(RequirementCheck{ID: "cpu_arch", Title: "Архитектура процессора", Status: StatusFail, Detail: fmt.Sprintf("Не удалось подтвердить ELF userspace (ядро %s)", p.KernelArch), Blocking: true})
	} else if _, ok := manifest.Artifacts[p.UserspaceArch]; !ok {
		add(RequirementCheck{ID: "cpu_arch", Title: "Архитектура процессора", Status: StatusFail, Detail: fmt.Sprintf("Нет готового бинарника sing-box для %s", p.UserspaceArch), Blocking: true})
	} else {
		add(RequirementCheck{ID: "cpu_arch", Title: "Архитектура процессора", Status: StatusPass, Detail: fmt.Sprintf("%s (ядро %s) — sing-box %s поддерживается", p.UserspaceArch, p.KernelArch, manifest.Version)})
	}

	minRAM := manifest.MinRAM
	if minRAM <= 0 {
		minRAM = 64
	}
	if p.TotalRAMMB >= minRAM {
		add(RequirementCheck{ID: "ram", Title: "Оперативная память", Status: StatusPass, Detail: fmt.Sprintf("%d МиБ (минимум %d МиБ)", p.TotalRAMMB, minRAM)})
	} else {
		add(RequirementCheck{ID: "ram", Title: "Оперативная память", Status: StatusFail, Detail: fmt.Sprintf("Доступно %d МиБ при минимуме %d МиБ", p.TotalRAMMB, minRAM), Blocking: true})
	}

	const estRawMB = 28
	const estGzMB = 12
	effPersist, effTmp := p.PersistentFreeMB, p.TmpFreeMB
	persistDetail := fmt.Sprintf("свободно %d МиБ", p.PersistentFreeMB)
	tmpDetail := fmt.Sprintf("свободно %d МиБ", p.TmpFreeMB)
	if p.PermanentInstalled {
		effPersist += p.ExistingPersistentMB
		effTmp += p.ExistingTmpMB
		persistDetail += fmt.Sprintf(" + %d МиБ текущей установки", p.ExistingPersistentMB)
		tmpDetail += fmt.Sprintf(" + %d МиБ текущей установки", p.ExistingTmpMB)
	}
	storageCanPersist := false
	switch {
	case effPersist >= estRawMB:
		r.StorageStrategy = artifacts.PersistentRaw
		storageCanPersist = true
		add(RequirementCheck{ID: "storage", Title: "Память для движка", Status: StatusPass, Detail: fmt.Sprintf("%s: %s (прямая установка)", p.PersistentDir, persistDetail)})
	case p.HasGzip && effPersist >= estGzMB && effTmp >= estRawMB+4:
		r.StorageStrategy = artifacts.PersistentGzip
		storageCanPersist = true
		add(RequirementCheck{ID: "storage", Title: "Память для движка", Status: StatusPass, Detail: fmt.Sprintf("%s: %s; /tmp: %s (сжатый sing-box.gz)", p.PersistentDir, persistDetail, tmpDetail)})
	case effTmp >= estRawMB+4:
		r.StorageStrategy = artifacts.TmpPilot
		add(RequirementCheck{ID: "storage", Title: "Память для движка", Status: StatusWarn, Detail: fmt.Sprintf("Доступен только временный тест: %s — %s; /tmp — %s", p.PersistentDir, persistDetail, tmpDetail)})
	default:
		add(RequirementCheck{ID: "storage", Title: "Память для движка", Status: StatusFail, Detail: fmt.Sprintf("Недостаточно места: %s — %s; /tmp — %s", p.PersistentDir, persistDetail, tmpDetail), Blocking: true})
	}

	switch {
	case p.SupportsIpsetSelective():
		r.Mechanism = "tun_iptables"
		add(RequirementCheck{ID: "routing", Title: "Перехват трафика", Status: StatusPass, Detail: "Policy-TUN + ipset/dnsmasq для выборочной установки: прямой IPv4-трафик минует sing-box и сохраняет возможность аппаратного ускорения"})
	case p.UseScopedPolicyTUN() && p.Firewall == probe.FirewallIptables:
		r.Mechanism = "tun_iptables"
		add(RequirementCheck{ID: "routing", Title: "Перехват трафика", Status: StatusPass, Detail: "Policy-TUN (unblock0) + iptables MARK + NAT DNS redirect (совместимо с ECM/SFE)"})
	case p.UseScopedPolicyTUN() && p.Firewall == probe.FirewallNftables:
		r.Mechanism = "tun_nftables"
		add(RequirementCheck{ID: "routing", Title: "Перехват трафика", Status: StatusPass, Detail: "Policy-TUN (unblock0) + nftables MARK + DNS redirect"})
	case p.HasTProxy && p.HasIP && p.Firewall == probe.FirewallNftables:
		r.Mechanism = "tproxy_nftables"
		add(RequirementCheck{ID: "routing", Title: "Перехват трафика", Status: StatusPass, Detail: "TPROXY + nftables + ip готовы"})
	case p.HasTProxy && p.HasIP && p.Firewall == probe.FirewallIptables:
		r.Mechanism = "tproxy_iptables"
		add(RequirementCheck{ID: "routing", Title: "Перехват трафика", Status: StatusPass, Detail: "TPROXY + iptables + ip готовы"})
	case p.HasTun && p.HasIP:
		r.Mechanism = "none"
		add(RequirementCheck{ID: "routing", Title: "Перехват трафика", Status: StatusFail, Detail: "Без iptables или nftables режим TUN может изменить маршруты всей сети. Пилот и установка отключены.", Blocking: true})
	default:
		r.Mechanism = "none"
		add(RequirementCheck{ID: "routing", Title: "Перехват трафика", Status: StatusFail, Detail: fmt.Sprintf("Нет рабочего сочетания TUN/TPROXY + %s + ip", p.Firewall), Blocking: true})
	}

	if driverName == "" {
		add(RequirementCheck{ID: "driver", Title: "Драйвер прошивки", Status: StatusFail, Detail: fmt.Sprintf("Прошивка %s (%s) не поддерживается", p.OSType, p.Model), Blocking: true})
	} else {
		add(RequirementCheck{ID: "driver", Title: "Драйвер прошивки", Status: StatusPass, Detail: strings.TrimSpace(fmt.Sprintf("%s (%s %s)", driverName, p.Model, p.FirmwareVersion))})
	}

	add(RequirementCheck{ID: "lan_iface", Title: "Интерфейс локальной сети", Status: StatusPass, Detail: "Определён интерфейс " + r.LANInterface})

	if !p.HasFlock || !p.HasIP {
		add(RequirementCheck{ID: "tools", Title: "Системные утилиты", Status: StatusFail, Detail: "Требуются утилиты ip и flock", Blocking: true})
	} else {
		add(RequirementCheck{ID: "tools", Title: "Системные утилиты", Status: StatusPass, Detail: "ip и flock доступны"})
	}

	switch {
	case p.PermanentInstalled:
		add(RequirementCheck{ID: "state", Title: "Состояние роутера", Status: StatusWarn, Detail: "Уже установлена постоянная конфигурация UNBLOCK (можно обновить или удалить)"})
	case p.PilotStatePresent || p.PilotNetworkState == "present":
		add(RequirementCheck{ID: "state", Title: "Состояние роутера", Status: StatusFail, Detail: "Обнаружены остатки предыдущего пилота — сначала выполните откат", Blocking: true})
	default:
		add(RequirementCheck{ID: "state", Title: "Состояние роутера", Status: StatusPass, Detail: "Таблица 100 и цепочка UNBLOCK свободны"})
	}

	if len(p.OffloadModules) > 0 {
		if p.UseScopedPolicyTUN() {
			add(RequirementCheck{
				ID:     "offload",
				Title:  "Ускорение трафика",
				Status: StatusPass,
				Detail: fmt.Sprintf("Обнаружены %s — выбран режим Policy-TUN (обходит ускорение без остановки ECM)", strings.Join(p.OffloadModules, ", ")),
			})
		} else {
			add(RequirementCheck{
				ID:     "offload",
				Title:  "Ускорение трафика",
				Status: StatusWarn,
				Detail: fmt.Sprintf("Активны модули %s — без /dev/net/tun клиентские потоки могут обходить TPROXY", strings.Join(p.OffloadModules, ", ")),
			})
		}
	}

	r.Supported = len(r.Blockers) == 0
	r.CanPersist = r.Supported && storageCanPersist && supportsPermanent && r.Mechanism != "none"

	switch {
	case !r.Supported:
		r.Tier = "unsupported"
		r.Summary = "Роутер не проходит обязательные условия для автоматического обхода"
	case r.CanPersist:
		r.Tier = "full"
		r.Summary = fmt.Sprintf("Роутер полностью совместим (%s · %s): доступна проверка и постоянная настройка на всю сеть", driverName, r.Mechanism)
	default:
		r.Tier = "pilot_only"
		r.Summary = fmt.Sprintf("Доступен безопасный тест на 60 секунд (%s), но для постоянной установки не хватает места в %s", r.Mechanism, p.PersistentDir)
	}
	return r
}
