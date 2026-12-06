import { useEffect, useRef, useState } from 'react'
import type {
  ApplyResult,
  CompatReport,
  DevicePassport,
  HostKeyChange,
  OptionalOverrides,
  ProgressEvent,
  RoutePreset,
  RoutingMode,
  WizardResult,
} from './types'
import './styles.css'

const stages = [
  'Поиск роутера и подключение по SSH',
  'Проверка условий совместимости и бэкап',
  'Загрузка sing-box и проверка конфигурации',
  'Безопасный тест 60с и проверки с роутера',
  'Проверка DNS, HTTPS и внешнего IPv4 с ПК',
  'Откат теста и закрепление настройки',
]

const stageIndex: Record<string, number> = {
  client_address: 0, connect: 0, probe: 1, compatibility: 1, preflight: 1, backup: 1,
  upload: 2, client_baseline: 2, watchdog: 2, check: 2,
  start: 3, verify: 3, client_check: 4, active: 5, cleanup: 5, install: 5, rollback: 5, done: 5,
}

function profileFormat(value: string, wireguard: boolean) {
  if (wireguard) return /^\s*\[Interface\]/m.test(value) && /^\s*\[Peer\]/m.test(value)
  if (/^ss:\/\/[^\s]+$/i.test(value)) return true
  try {
    const link = new URL(value)
    return ['vless:', 'hysteria2:', 'hy2:', 'trojan:'].includes(link.protocol) && !!link.hostname && !!link.username
  } catch {
    return false
  }
}

function Outcome({ value, yes = 'Работает', no = 'Проверка не прошла' }: {
  value?: boolean | null; yes?: string; no?: string
}) {
  return <span className={value == null ? 'unmeasured' : value ? 'pass' : 'fail'}>{value == null ? 'Не измерено' : value ? yes : no}</span>
}

function CompatCard({ compat, passport }: { compat: CompatReport; passport?: DevicePassport }) {
  return <section className="stack diagnostics" aria-label="Проверка совместимости">
    <h2>{passport ? `${passport.model} · ${compat.driver_name || passport.os_type}` : 'Совместимость роутера'}</h2>
    <p className={compat.supported ? 'pass' : 'fail'}>{compat.summary}</p>
    <ul className="checklist">
      {compat.checks.map(item => (
        <li key={item.id}>
          <span>{item.title}<br /><small className="caption">{item.detail}</small></span>
          <strong className={item.status === 'pass' ? 'pass' : item.status === 'warn' ? 'warning' : 'fail'}>
            {item.status === 'pass' ? 'OK' : item.status === 'warn' ? 'Внимание' : 'Блокер'}
          </strong>
        </li>
      ))}
    </ul>
  </section>
}

function PilotSummary({ data, blockedOnly }: { data: ApplyResult; blockedOnly: boolean }) {
  const { health, client_check: client } = data
  return <section className="stack diagnostics" aria-labelledby="result-title">
    <h2 id="result-title">{data.cleanup?.clean ? 'Тест завершён и чисто откачен' : 'Откат требует проверки'}</h2>
    <dl>
      <dt>Клиент</dt><dd>{data.pilot_ip}</dd>
      <dt>Служба</dt><dd><Outcome value={health.service_running} /></dd>
      <dt>DNS с роутера</dt><dd><Outcome value={health.dns_ok} /></dd>
      <dt>Прямой HTTPS</dt><dd><Outcome value={health.direct_https_ok} /></dd>
      <dt>DNS через туннель</dt><dd><Outcome value={health.tunnel_dns_ok} /></dd>
      <dt>HTTPS через туннель</dt><dd><Outcome value={health.tunnel_https_ok} /></dd>
      <dt>DNS с этого ПК</dt><dd><Outcome value={client?.during.dns_ok} /></dd>
      <dt>HTTPS с этого ПК</dt><dd><Outcome value={client?.during.https_ok} /></dd>
      <dt>Внешний IPv4</dt>
      <dd>
        {blockedOnly && client?.egress_changed === false
          ? <span className="pass">Прямой (api.ipify.org не в списке)</span>
          : <Outcome value={client?.egress_changed} yes="Изменился" no="Совпадает с исходным" />}
      </dd>
      <dt>Чистота отката</dt><dd><Outcome value={data.cleanup?.clean ?? false} yes="Подтверждена" no="Требуется проверка" /></dd>
    </dl>
    {data.warnings?.map(w => <p className="warning" key={w}>{w}</p>)}
    {health.failure_hints?.map(w => <p className="warning" key={w}>{w}</p>)}
    {data.cleanup_error && <p role="alert" className="fail">{data.cleanup_error}</p>}
    <details>
      <summary>Бэкап и очищенная диагностика</summary>
      <p className="backupPath">{data.backup_dir}</p>
      {health.sanitized_log_tail && <pre>{health.sanitized_log_tail}</pre>}
      <dl>{Object.entries(health.probe_codes ?? {}).flatMap(([key, value]) => [<dt key={key}>{key}</dt>, <dd key={key + '-value'}>{value}</dd>])}</dl>
    </details>
  </section>
}

export default function App() {
  const bridge = window.go?.app?.App
  const [discovered, setDiscovered] = useState('')
  const [discovering, setDiscovering] = useState(false)
  const [override, setOverride] = useState('')
  const [port, setPort] = useState(22)
  const [username, setUsername] = useState('root')
  const [routePreset, setRoutePreset] = useState<RoutePreset>('blocked-only')
  const [lastRunPreset, setLastRunPreset] = useState<RoutePreset>('blocked-only')
  const [installPermanent, setInstallPermanent] = useState(true)
  const [clientIP, setClientIP] = useState('')
  const [pilotOverride, setPilotOverride] = useState('')
  const [upstream, setUpstream] = useState('')
  const [fingerprint, setFingerprint] = useState('')
  const [legacyRSA, setLegacyRSA] = useState(false)
  const [wireguard, setWireguard] = useState(false)
  const [password, setPassword] = useState('')
  const [profile, setProfile] = useState('')

  // Pre-installed & editable domain list state
  const [domains, setDomains] = useState<string[]>([])
  const [domainInput, setDomainInput] = useState('')
  const [domainFilter, setDomainFilter] = useState('')
  const [bulkMode, setBulkMode] = useState(false)
  const [bulkText, setBulkText] = useState('')
  const [domainNotice, setDomainNotice] = useState('')
  const [domainError, setDomainError] = useState('')
  const [installedDomainText, setInstalledDomainText] = useState<string>()

  const [passport, setPassport] = useState<DevicePassport>()
  const [compat, setCompat] = useState<CompatReport>()
  const [wizard, setWizard] = useState<WizardResult>()
  const [busy, setBusy] = useState<'wizard' | 'check' | 'uninstall' | 'domains-load' | 'domains-update'>()
  const [pendingAction, setPendingAction] = useState<'wizard' | 'check' | 'uninstall'>('wizard')
  const operation = useRef(false)
  const [progress, setProgress] = useState<ProgressEvent>()
  const [lastStep, setLastStep] = useState(-1)
  const [message, setMessage] = useState('')
  const [notice, setNotice] = useState('')
  const [keyChange, setKeyChange] = useState<HostKeyChange>()
  const keyDialog = useRef<HTMLDialogElement>(null)
  const passwordInput = useRef<HTMLInputElement>(null)

  const host = override.trim() || discovered
  const chosenIP = pilotOverride.trim() || clientIP
  const credentials = !!host && port >= 1 && port <= 65535 && !!username.trim() && !!password
  const validProfile = profileFormat(profile.trim(), wireguard)
  const domainsReady = routePreset !== 'blocked-only' || domains.length > 0

  const filteredDomains = domainFilter.trim()
    ? domains.filter(d => d.includes(domainFilter.trim().toLowerCase()))
    : domains

  async function refresh() {
    if (!bridge) return
    setDiscovering(true)
    try {
      const candidates = await bridge.Discover()
      setDiscovered(candidates.find(c => c.ssh_open)?.ip ?? '')
    } catch {
      setDiscovered('')
    } finally {
      setDiscovering(false)
    }
  }

  useEffect(() => {
    void refresh()
    if (!bridge) return
    void bridge.GetDomains().then(list => {
      setDomains(list ?? [])
      setBulkText((list ?? []).join('\n'))
    }).catch(() => {})
  }, [bridge])

  useEffect(() => {
    setClientIP('')
    setPassport(undefined)
    setCompat(undefined)
    setWizard(undefined)
    setInstalledDomainText(undefined)
    if (!bridge || !host) return
    let cancelled = false
    void bridge.DetectLocalClientIP(host).then(ip => {
      if (!cancelled) setClientIP(ip)
    }).catch(() => {})
    return () => { cancelled = true }
  }, [bridge, host, port, username])

  useEffect(() => {
    const runtime = window.runtime
    if (!runtime) return
    runtime.EventsOn('unblock:progress', event => {
      setProgress(event)
      const index = stageIndex[event.stage]
      if (index !== undefined) setLastStep(previous => Math.max(previous, index))
    })
    return () => runtime.EventsOff('unblock:progress')
  }, [])

  useEffect(() => {
    if (keyChange && !keyDialog.current?.open) keyDialog.current?.showModal()
  }, [keyChange])

  function dismissKey() {
    keyDialog.current?.close()
    setKeyChange(undefined)
  }

  async function addDomainEntries() {
    if (!bridge || !domainInput.trim()) return
    setDomainError('')
    setDomainNotice('')
    try {
      const res = await bridge.AddDomains(domainInput)
      setDomains(res.domains ?? [])
      setBulkText((res.domains ?? []).join('\n'))
      setDomainInput('')
      const parts = [`Добавлено: ${res.added}`]
      if (res.duplicates > 0) parts.push(`уже в списке: ${res.duplicates}`)
      if (res.invalid?.length) parts.push(`пропущено некорректных: ${res.invalid.length}`)
      setDomainNotice(parts.join(' · '))
    } catch (error) {
      setDomainError(String(error))
    }
  }

  async function saveBulkDomains() {
    if (!bridge) return
    setDomainError('')
    setDomainNotice('')
    try {
      const res = await bridge.ReplaceDomains(bulkText)
      setDomains(res.domains ?? [])
      setBulkText((res.domains ?? []).join('\n'))
      setBulkMode(false)
      const note = res.invalid?.length
        ? `Список сохранён (${res.total}), пропущено некорректных: ${res.invalid.length}`
        : `Список сохранён (${res.total} доменов)`
      setDomainNotice(note)
    } catch (error) {
      setDomainError(String(error))
    }
  }

  async function removeSingleDomain(target: string) {
    if (!bridge) return
    setDomainError('')
    setDomainNotice('')
    try {
      const next = await bridge.RemoveDomain(target)
      setDomains(next ?? [])
      setBulkText((next ?? []).join('\n'))
    } catch (error) {
      setDomainError(String(error))
    }
  }

  async function importDomains(replace: boolean) {
    if (!bridge) return
    setDomainError('')
    setDomainNotice('')
    try {
      const res = await bridge.ImportDomainsFile(replace)
      if (res.cancelled) return
      setDomains(res.domains ?? [])
      setBulkText((res.domains ?? []).join('\n'))
      setBulkMode(false)
      if (replace) {
        setDomainNotice(`Загружен новый список из файла (${res.total} доменов)`)
      } else {
        const parts = [`Импортировано: ${res.added}`]
        if (res.duplicates > 0) parts.push(`дубликатов: ${res.duplicates}`)
        if (res.invalid?.length) parts.push(`некорректных: ${res.invalid.length}`)
        setDomainNotice(parts.join(' · '))
      }
    } catch (error) {
      setDomainError(String(error))
    }
  }

  async function resetDefaultDomains() {
    if (!bridge) return
    setDomainError('')
    setDomainNotice('')
    try {
      const list = await bridge.ResetDomains()
      setDomains(list ?? [])
      setBulkText((list ?? []).join('\n'))
      setDomainFilter('')
      setBulkMode(false)
      setDomainNotice(`Восстановлен предустановленный список (${(list ?? []).length} доменов)`)
    } catch (error) {
      setDomainError(String(error))
    }
  }

  async function run(kind: 'wizard' | 'check' | 'uninstall', trust?: HostKeyChange) {
    if (!bridge || operation.current || !credentials) return
    if (kind === 'wizard' && (!validProfile || !domainsReady)) return
    operation.current = true
    setPendingAction(kind)
    setBusy(kind)
    setMessage('')
    setNotice('')
    setProgress(undefined)
    if (kind === 'wizard') {
      setWizard(undefined)
      setLastStep(-1)
      setLastRunPreset(routePreset)
    }
    let pendingTrust = false
    try {
      const connection = { host, port, username: username.trim(), password, fingerprint: fingerprint.trim(), legacyRSA }
      if (kind === 'check') {
        const res = await bridge.InspectRouter(connection, trust ?? null)
        if (res.host_key_changed) {
          pendingTrust = true
          setKeyChange(res.host_key_changed)
        } else {
          setPassport(res.passport)
          setCompat(res.compat)
        }
      } else if (kind === 'uninstall') {
        const res = await bridge.UninstallRouter(connection, trust ?? null)
        if (res.clean) {
          setNotice('UNBLOCK полностью удалён с роутера, сетевые правила очищены.')
          setWizard(undefined)
          setPassport(undefined)
          setCompat(undefined)
          setInstalledDomainText(undefined)
        }
      } else {
        const mode: RoutingMode = routePreset === 'global' ? 'global' : 'selective'
        const preset = routePreset === 'global' ? '' : routePreset
        const opts: OptionalOverrides = {
          host, port, username: connection.username, fingerprint: connection.fingerprint,
          legacy_rsa: legacyRSA, mode, preset,
          domains: routePreset === 'blocked-only' ? domains : undefined,
          pilot_ip: chosenIP, upstream_ip: upstream.trim(),
          wireguard, install_permanent: installPermanent, trust,
        }
        const report = await bridge.RunWizard(password, profile.trim(), opts)
        if (report.host_key_changed) {
          if (trust) throw new Error('Ключ снова изменился. Проверьте адрес роутера.')
          pendingTrust = true
          setKeyChange(report.host_key_changed)
        } else {
          setWizard(report)
          setPassport(report.passport)
          setCompat(report.compat)
        }
      }
    } catch (error) {
      setMessage(String(error))
    } finally {
      if (!pendingTrust) {
        setPassword('')
        if (kind === 'wizard') setProfile('')
      }
      operation.current = false
      setBusy(undefined)
    }
  }

  async function routerDomains(update: boolean) {
    if (!bridge || operation.current || !credentials) return
    const suffixes = installedDomainText?.trim().split(/[\s,]+/).filter(Boolean) ?? []
    if (update && suffixes.length === 0) return
    operation.current = true
    setBusy(update ? 'domains-update' : 'domains-load')
    setMessage('')
    setNotice('')
    setProgress(undefined)
    const connection = { host, port, username: username.trim(), password, fingerprint: fingerprint.trim(), legacyRSA }
    try {
      if (update) {
        const result = await bridge.UpdateRouterDomains({ connection, domains: suffixes })
        const status = result.hot_reload ? 'Обновлено без перезапуска обхода' : 'Конфигурация обновлена'
        setNotice(`${status} · доменов: ${result.domain_count}, статических подсетей: ${result.static_cidr_count}`)
      } else {
        const list = await bridge.LoadInstalledDomains(connection)
        setInstalledDomainText(list.join('\n'))
      }
    } catch (error) {
      setMessage(String(error))
    } finally {
      if (update) setPassword('')
      setBusy(undefined)
      operation.current = false
    }
  }

  function stepState(index: number) {
    if (wizard?.status === 'installed_permanent') return 'Готово'
    if (wizard?.status === 'unsupported' && index === 1) return 'Не совместим'
    if (wizard?.pilot && index < 3) return 'Готово'
    if (wizard?.pilot && index === 3) return wizard.pilot.health.failure_hints?.length ? 'Есть ошибки' : 'Готово'
    if (wizard?.pilot && index === 4) {
      if (!wizard.pilot.client_check) return 'Не измерено'
      const client = wizard.pilot.client_check
      const ok = client.during.dns_ok && client.during.https_ok && (lastRunPreset === 'blocked-only' || client.egress_changed)
      return ok ? 'Готово' : 'Есть ошибки'
    }
    if (wizard?.pilot && index === 5) return wizard.pilot.cleanup?.clean ? 'Готово' : 'Требует проверки'
    if (index < lastStep) return 'Готово'
    if (index === lastStep) return busy ? 'Выполняется' : 'Остановлено'
    return 'Ожидает'
  }

  return <main>
    <header>
      <span className="brand"><i aria-hidden="true" />UNBLOCK</span>
      <button type="button" className="secondary compact" disabled={discovering || !!busy} onClick={() => void refresh()}>Обновить поиск</button>
    </header>
    <p className="routerStatus" role="status">
      {discovering ? 'Поиск роутера…' : override.trim() ? `Роутер указан вручную · ${host}` : host ? `Роутер найден · ${host}` : 'Роутер с доступным SSH не найден'}
    </p>

    <section className="panel" aria-labelledby="setup-title">
      <form onSubmit={event => { event.preventDefault(); void run('wizard') }}>
        <h1 id="setup-title">Мастер настройки роутера</h1>
        <fieldset disabled={!!busy}>
          <label>Пароль роутера (SSH)
            <input ref={passwordInput} type="password" autoComplete="off" value={password} onChange={e => setPassword(e.target.value)} />
          </label>
          <label>{wireguard ? 'Конфигурация WireGuard' : 'Ссылка VLESS / Hysteria2 / Trojan / SS'}
            <textarea autoComplete="off" spellCheck={false} aria-invalid={!!profile.trim() && !validProfile}
              placeholder={wireguard ? '[Interface]' : 'vless://'} value={profile} onChange={e => setProfile(e.target.value)} />
          </label>
          {profile.trim() && !validProfile && <p className="fail">Проверьте формат ссылки и вставьте её целиком.</p>}

          <label>Режим обхода
            <select value={routePreset} onChange={e => setRoutePreset(e.target.value as RoutePreset)}>
              <option value="blocked-only">По списку доменов ({domains.length})</option>
              <option value="ru-direct">Все сайты, кроме .ru / .рф</option>
              <option value="global">Весь трафик через прокси</option>
            </select>
          </label>

          {routePreset === 'blocked-only' && <div className="domainBox">
            <div className="domainHead">
              <span className="domainTitle">Список доменов для обхода · {domains.length}</span>
              <div className="domainActions">
                <button type="button" className="secondary compact" onClick={() => void importDomains(false)}>+ Из .txt</button>
                <button type="button" className="secondary compact" onClick={() => void importDomains(true)}>Заменить .txt</button>
                <button type="button" className="secondary compact" onClick={() => { setBulkText(domains.join('\n')); setBulkMode(v => !v) }}>
                  {bulkMode ? 'Списком' : 'Текстом'}
                </button>
                <button type="button" className="secondary compact" onClick={() => void resetDefaultDomains()}>Сбросить</button>
              </div>
            </div>

            {!bulkMode ? <>
              <div className="domainRow">
                <input
                  value={domainInput}
                  onChange={e => setDomainInput(e.target.value)}
                  onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); void addDomainEntries() } }}
                  placeholder="Добавить домен или URL (например youtube.com, instagram.com)"
                  spellCheck={false}
                />
                <button type="button" className="secondary" disabled={!domainInput.trim()} onClick={() => void addDomainEntries()}>Добавить</button>
              </div>

              {domains.length > 8 && (
                <input
                  value={domainFilter}
                  onChange={e => setDomainFilter(e.target.value)}
                  placeholder="Поиск в списке доменов…"
                  spellCheck={false}
                />
              )}

              <ul className="domainList" aria-label="Список доменов для обхода">
                {filteredDomains.map(d => (
                  <li key={d}>
                    <code>{d}</code>
                    <button type="button" className="iconBtn" title={`Удалить ${d}`} aria-label={`Удалить ${d}`} onClick={() => void removeSingleDomain(d)}>×</button>
                  </li>
                ))}
                {filteredDomains.length === 0 && <li><span className="caption">{domains.length === 0 ? 'Список пуст — добавьте домены или нажмите «Сбросить».' : 'Ничего не найдено.'}</span></li>}
              </ul>
            </> : <>
              <textarea
                className="bulkArea"
                spellCheck={false}
                value={bulkText}
                onChange={e => setBulkText(e.target.value)}
                placeholder="По одному домену на строку…"
              />
              <div className="pair">
                <button type="button" onClick={() => void saveBulkDomains()}>Сохранить список</button>
                <button type="button" className="secondary" onClick={() => setBulkMode(false)}>Отмена</button>
              </div>
            </>}

            {domainNotice && <p className="pass domainNote">{domainNotice}</p>}
            {domainError && <p className="fail domainNote">{domainError}</p>}
            {domains.length === 0 && <p className="fail domainNote">Добавьте хотя бы один домен для этого режима.</p>}
          </div>}

          <label className="checkbox">
            <input type="checkbox" checked={installPermanent} onChange={e => setInstallPermanent(e.target.checked)} />
            Настроить навсегда на всю сеть (автоматически после безопасного теста 60с)
          </label>
        </fieldset>

        <div className="pair">
          <button disabled={!bridge || !credentials || !validProfile || !domainsReady || !!busy}>
            {installPermanent ? 'Проверить и настроить' : 'Запустить тест 60с'}
          </button>
          <button type="button" className="secondary" disabled={!bridge || !credentials || !!busy} onClick={() => void run('check')}>
            Проверить условия
          </button>
        </div>

        {(passport?.permanent_installed || wizard?.status === 'installed_permanent') && <>
          <div className="domainBox">
            <div className="domainHead">
              <span className="domainTitle">Обновить список доменов</span>
              <button type="button" className="secondary compact" disabled={!bridge || !credentials || !!busy} onClick={() => void routerDomains(false)}>
                Прочитать с роутера
              </button>
            </div>
            {installedDomainText !== undefined && <>
              <label>Домены на роутере
                <textarea className="bulkArea" spellCheck={false} disabled={!!busy}
                  value={installedDomainText} onChange={event => setInstalledDomainText(event.target.value)} />
              </label>
              <div className="pair">
                <button type="button" className="secondary compact" disabled={!!busy} onClick={() => {
                  void bridge?.DefaultDomainPreset().then(list => setInstalledDomainText(list.join('\n'))).catch(error => setMessage(String(error)))
                }}>Предустановленный список</button>
                <button type="button" className="secondary compact" disabled={!!busy || domains.length === 0}
                  onClick={() => setInstalledDomainText(domains.join('\n'))}>Мой список на ПК</button>
              </div>
              <button type="button" disabled={!credentials || !!busy || !installedDomainText.trim()} onClick={() => void routerDomains(true)}>
                Применить список к роутеру
              </button>
            </>}
          </div>
          <button type="button" className="secondary" disabled={!bridge || !credentials || !!busy} onClick={() => void run('uninstall')}>
            Удалить UNBLOCK с роутера
          </button>
        </>}

        <details>
          <summary>Расширенные настройки</summary>
          <fieldset disabled={!!busy}>
            <div className="address">
              <label>IPv4 роутера<input value={override} onChange={e => setOverride(e.target.value)} placeholder={discovered || '192.168.31.1'} /></label>
              <label>Порт<input type="number" min={1} max={65535} value={port} onChange={e => setPort(Number(e.target.value))} /></label>
            </div>
            <label>Логин SSH<input value={username} onChange={e => setUsername(e.target.value)} /></label>
            <label>IPv4 клиента для теста<input value={pilotOverride} onChange={e => setPilotOverride(e.target.value)} placeholder={clientIP || 'Определяется автоматически'} /></label>
            <label>IPv4 сервера прокси<input value={upstream} onChange={e => setUpstream(e.target.value)} placeholder="Определяется по профилю" /></label>
            <label className="checkbox"><input type="checkbox" checked={wireguard} onChange={e => { setWireguard(e.target.checked); setProfile('') }} />Профиль WireGuard</label>
            <label>Отпечаток ключа SSH (необязательно)<input value={fingerprint} onChange={e => setFingerprint(e.target.value)} placeholder="SHA256:…" autoComplete="off" /></label>
            <label className="checkbox"><input type="checkbox" checked={legacyRSA} onChange={e => setLegacyRSA(e.target.checked)} />Явно использовать ssh-rsa</label>
            <button type="button" className="secondary" disabled={!credentials} onClick={() => void run('uninstall')}>Удалить / Откатить всё по SSH</button>
          </fieldset>
        </details>
      </form>

      {(busy === 'wizard' || wizard || (message && lastStep >= 0)) && <ol className="checklist" aria-label="Ход мастера">
        {stages.map((title, index) => <li key={title}><span>{title}</span><strong>{stepState(index)}</strong></li>)}
      </ol>}

      {busy && <div className="activity" role="status">
        <span>{progress?.message ?? 'Подключение по SSH…'}</span>
        <progress aria-label="Ход операции" value={progress?.percent} max={100} />
        {busy === 'wizard' && progress?.stage === 'active'
          ? <button type="button" className="secondary" onClick={() => void bridge?.FinishAutoSetup()}>Завершить тест сейчас</button>
          : <button type="button" className="secondary" onClick={() => void bridge?.Cancel()}>Отменить</button>}
      </div>}

      {wizard && <section className="stack diagnostics">
        <h2>{wizard.status === 'installed_permanent' ? 'Настройка завершена' : wizard.status === 'unsupported' ? 'Роутер не подходит' : 'Результат проверки'}</h2>
        <p className={wizard.status === 'installed_permanent' || wizard.status === 'pilot_passed' ? 'pass' : 'fail'}>{wizard.summary}</p>
        {wizard.permanent && <dl>
          <dt>Каталог</dt><dd>{wizard.permanent.remote_dir}</dd>
          <dt>Автозапуск</dt><dd>{wizard.permanent.autostart_mode}</dd>
          <dt>Механизм</dt><dd>{wizard.permanent.mechanism} ({wizard.permanent.lan_interface})</dd>
          <dt>Хранение</dt><dd>{wizard.permanent.storage_strategy}</dd>
        </dl>}
      </section>}

      {compat && <CompatCard compat={compat} passport={passport} />}
      {wizard?.pilot && <PilotSummary data={wizard.pilot} blockedOnly={lastRunPreset === 'blocked-only'} />}
      {notice && <p role="status" className="pass diagnostics">{notice}</p>}
      {message && <p role="alert" className="fail diagnostics">{message}</p>}
    </section>

    <dialog ref={keyDialog} aria-labelledby="key-title" onCancel={() => { dismissKey(); setPassword('') }}>
      {keyChange && <div className="stack">
        <h2 id="key-title">Ключ роутера обновился</h2>
        <p>Проверьте новый отпечаток для {keyChange.host} перед продолжением.</p>
        <dl>
          <dt>Старый ключ</dt><dd>{keyChange.old_fingerprint}</dd>
          <dt>Новый ключ</dt><dd>{keyChange.new_fingerprint}</dd>
        </dl>
        <button className="secondary" autoFocus onClick={() => { dismissKey(); setPassword('') }}>Отмена</button>
        <button onClick={() => { dismissKey(); void run(pendingAction, keyChange) }}>Доверять новому и продолжить</button>
      </div>}
    </dialog>
  </main>
}
