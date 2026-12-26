package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/disfelz/unblock/internal/discovery"
	"github.com/disfelz/unblock/internal/domains"
	"github.com/disfelz/unblock/internal/drivers/all"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/orchestrator"
	"github.com/disfelz/unblock/internal/transport"
	"github.com/disfelz/unblock/internal/version"
	"golang.org/x/term"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) < 2 {
		return errors.New("unblock-cli discover | check | probe | prepare | wizard | auto | apply | update-domains | uninstall | rollback | rollback-route | rollback-locked")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()

	sub := os.Args[1]
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	switch sub {
	case "version", "--version":
		fmt.Println(version.Current)
		return nil
	case "discover":
		return out.Encode(discovery.DiscoverRouters(ctx))
	case "check", "probe", "prepare", "wizard", "auto", "apply", "update-domains", "uninstall", "rollback", "rollback-route", "rollback-locked":
	default:
		return errors.New("неизвестная команда")
	}

	flags := flag.NewFlagSet(sub, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cfg := transport.Config{}
	flags.StringVar(&cfg.Host, "host", "", "IPv4 роутера (по умолчанию определяется автоматически)")
	flags.IntVar(&cfg.Port, "port", 22, "порт SSH")
	flags.StringVar(&cfg.Username, "user", "root", "логин SSH")
	flags.StringVar(&cfg.Fingerprint, "fingerprint", "", "заранее проверенный отпечаток ключа SHA256")
	flags.BoolVar(&cfg.LegacyRSA, "legacy-rsa", false, "явно использовать ssh-rsa")
	fromStdin := flags.Bool("stdin", false, "читать пароль и профиль из stdin")
	mode := flags.String("mode", "selective", "selective | global")
	preset := flags.String("preset", "ru-direct", "ru-direct | blocked-only; для update-domains: default")
	merge := flags.Bool("merge", false, "update-domains: дополнить текущий список")
	preview := flags.Bool("preview", false, "update-domains: показать изменения без записи")
	domainsFlag := flags.String("domains", "", "доменные суффиксы через запятую")
	domainsFile := flags.String("domains-file", "", "путь к .txt файлу со списком доменов")
	upstream := flags.String("upstream-ip", "", "ручное переопределение IPv4 upstream")
	pilot := flags.String("pilot-ip", "", "IPv4 пилотного LAN-устройства (по умолчанию адрес этого ПК)")
	waitCleanup := flags.Bool("wait-cleanup", false, "дождаться автоотката и подтвердить чистое состояние")
	permanent := flags.Bool("permanent", false, "для wizard: установить навсегда на всю сеть после успешного теста 60с")
	testOnly := flags.Bool("test-only", false, "для wizard: выполнить только безопасный тест 60с без постоянной установки")
	wireguard := flags.Bool("wireguard", false, "WireGuard из stdin после строки с паролем")
	fetch := flags.Bool("fetch", false, "скачать и проверить бинарник на ПК")
	confirm := flags.Bool("confirm-pilot", false, "подтвердить 60-секундный пилот и откат")
	backupDir := flags.String("backup-dir", "", "снимок до пилота для аварийного отката")
	confirmRoute := flags.Bool("confirm-route-cleanup", false, "подтвердить удаление только local default dev lo из таблицы 100")
	lockPID := flags.Int("lock-holder-pid", 0, "PID подтверждённого процесса журнала")
	verifyLock := flags.Bool("confirm-lock-recovery", false, "подтвердить завершение процесса и откат пилота")
	skip := flags.Bool("skip-checksum", false, "только сборка unblockdev")
	if err := flags.Parse(os.Args[2:]); err != nil {
		if err == flag.ErrHelp {
			flags.SetOutput(os.Stderr)
			flags.PrintDefaults()
			return nil
		}
		return errors.New("недопустимый параметр. Справка доступна с --help")
	}
	if sub != "update-domains" && (*merge || *preview) {
		return errors.New("--merge и --preview доступны только для update-domains")
	}
	if sub == "apply" && !*confirm {
		return errors.New("для apply требуется --confirm-pilot")
	}
	if sub == "rollback-route" && (!*confirmRoute || *backupDir == "") {
		return errors.New("для rollback-route нужны --backup-dir и --confirm-route-cleanup")
	}
	if sub == "rollback-locked" && (!*verifyLock || *lockPID <= 1 || *backupDir == "" || *pilot == "") {
		return errors.New("для rollback-locked нужны --lock-holder-pid, --pilot-ip, --backup-dir и --confirm-lock-recovery")
	}
	if flags.NArg() != 0 {
		return errors.New("неожиданный позиционный аргумент")
	}
	if cfg.Host == "" && sub != "rollback-route" && sub != "rollback-locked" {
		discoverCtx, stop := context.WithTimeout(ctx, 8*time.Second)
		cfg.Host = discovery.Recommended(discovery.DiscoverRouters(discoverCtx))
		stop()
		if cfg.Host == "" {
			return errors.New("роутер с доступным SSH не найден. Проверьте LAN или передайте --host")
		}
	}
	if sub == "auto" {
		if *pilot == "" {
			ip, err := discovery.DetectLocalClientIP(cfg.Host)
			if err != nil {
				return err
			}
			*pilot = ip
		}
		fmt.Fprintf(os.Stderr, "Пилот IPv4 на 60 секунд: роутер %s:%d, клиент %s, режим %s.\n", cfg.Host, cfg.Port, *pilot, *mode)
		*confirm = true
	}

	pipe := !term.IsTerminal(int(os.Stdin.Fd())) || *fromStdin
	if *wireguard && !pipe {
		return errors.New("для многострочного WireGuard используйте --stdin")
	}
	reader := bufio.NewReaderSize(io.LimitReader(os.Stdin, 45000), 8192)
	var err error
	if cfg.Password, err = secret(reader, pipe, "Пароль SSH"); err != nil {
		return err
	}

	o := orchestrator.New(all.DefaultRegistry(), singbox.New(), singbox.Upstream, func(ev orchestrator.ProgressEvent) {
		fmt.Fprintf(os.Stderr, "[%d%%] %s\n", ev.Percent, ev.Message)
		if ev.SanitizedLogTail != "" {
			fmt.Fprintln(os.Stderr, ev.SanitizedLogTail)
		}
	})

	switch sub {
	case "check":
		res, err := o.InspectWithCompat(ctx, cfg, nil)
		if err != nil {
			return err
		}
		return out.Encode(res)
	case "probe":
		p, err := o.Probe(ctx, cfg)
		if err != nil {
			return err
		}
		return out.Encode(p)
	case "uninstall":
		res, err := o.UninstallPermanent(ctx, cfg, nil)
		if err != nil {
			return err
		}
		return out.Encode(res)
	case "rollback":
		res, err := o.Rollback(ctx, cfg)
		if err != nil {
			return err
		}
		return out.Encode(res)
	case "rollback-route":
		res, err := o.RecoverOrphanRoute(ctx, cfg, *backupDir, *confirmRoute)
		if err != nil {
			return err
		}
		return out.Encode(res)
	case "rollback-locked":
		res, err := o.RecoverLockedPilot(ctx, cfg, *lockPID, *pilot, *backupDir, *verifyLock)
		if err != nil {
			return err
		}
		return out.Encode(res)
	}

	var domainList []string
	if strings.TrimSpace(*domainsFile) != "" {
		data, err := domains.ReadImport(*domainsFile)
		if err != nil {
			return fmt.Errorf("чтение файла доменов: %w", err)
		}
		parsed, invalid := domains.ParseText(string(data))
		if len(invalid) != 0 {
			return errors.New("файл содержит недопустимые домены")
		}
		domainList = append(domainList, parsed...)
	}
	if strings.TrimSpace(*domainsFlag) != "" {
		parsed, invalid := domains.ParseText(*domainsFlag)
		if len(invalid) != 0 {
			return errors.New("список содержит недопустимые домены")
		}
		domainList = append(domainList, parsed...)
	}
	if sub == "update-domains" {
		if len(domainList) == 0 {
			if *domainsFile != "" || *domainsFlag != "" || *preset != "default" && *preset != "blocked-only" {
				return errors.New("задайте --domains, --domains-file или --preset default")
			}
			domainList = domains.DefaultList()
		}
		current, err := o.ReadInstalledDomains(ctx, cfg)
		if err != nil {
			return err
		}
		delta, err := domains.Preview(current, domainList, *merge)
		if err != nil {
			return err
		}
		if *preview {
			return out.Encode(delta)
		}
		result, err := o.UpdateDomainsChecked(ctx, cfg, delta.Domains, current)
		if err != nil {
			return err
		}
		return out.Encode(result)
	}
	if *mode == "selective" && *preset == "blocked-only" && len(domainList) == 0 {
		store, err := domains.DefaultStore()
		if err != nil {
			return err
		}
		domainList, err = store.Load()
		if err != nil {
			return err
		}
		if len(domainList) == 0 {
			return errors.New("список доменов пуст")
		}
	}
	profile := engines.ConfigRequest{
		Mode:           engines.RoutingMode(*mode),
		Preset:         *preset,
		UpstreamIP:     *upstream,
		DomainSuffixes: domainList,
	}
	if *wireguard {
		data, err := io.ReadAll(io.LimitReader(reader, 32769))
		if err != nil || len(data) > 32768 {
			return errors.New("некорректный ввод WireGuard")
		}
		profile.WireGuard = string(data)
	} else {
		profile.ProxyURI, err = secret(reader, pipe, "Ссылка прокси")
		if err != nil {
			return err
		}
	}

	if sub == "wizard" {
		installPerm := *permanent && !*testOnly
		res, err := o.RunWizard(ctx, cfg, orchestrator.WizardRequest{
			Profile:          profile,
			PilotIP:          *pilot,
			InstallPermanent: installPerm,
		}, nil)
		if err != nil {
			return err
		}
		return out.Encode(res)
	}

	req := orchestrator.Request{PilotIP: *pilot, FetchBinary: *fetch, Confirmed: *confirm, WaitCleanup: *waitCleanup, Profile: profile}
	if sub == "apply" || sub == "auto" {
		result, err := o.ApplyPilot(ctx, cfg, req, *skip)
		if err != nil {
			return err
		}
		if err = out.Encode(result); err != nil {
			return err
		}
		if result.Status == "cleanup_unconfirmed" {
			return errors.New("проверка отката не завершилась; см. cleanup_error")
		}
		return nil
	}

	p, err := o.Probe(ctx, cfg)
	if err != nil {
		return err
	}
	result, err := o.Prepare(ctx, p, req, *skip)
	if err != nil {
		return err
	}
	return out.Encode(result)
}

func secret(r *bufio.Reader, pipe bool, label string) (string, error) {
	if !pipe {
		fmt.Fprint(os.Stderr, label+" > ")
		data, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(data), err
	}
	data, err := r.ReadSlice('\n')
	if err == io.EOF && len(data) > 0 {
		err = nil
	}
	if err != nil {
		return "", errors.New("не удалось прочитать строку из stdin")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"), nil
}
