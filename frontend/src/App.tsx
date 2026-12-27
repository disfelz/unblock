import { Servers } from './Servers'
import { Updates } from './Updates'
import Diagnostics from './Diagnostics'
import DomainTools from './DomainTools'
import type { Library, Router, Settings } from './types'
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
import { domainDiff, mergeDomainDraft, parseDomainDraft } from './domainDraft'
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
          ? <span className="pass">Совпадает с исходным. Для выборочного режима это возможно.</span>
          : <Outcome value={client?.egress_changed} yes="Изменился" no="Совпадает с исходным" />}
      </dd>
      <dt>Чистота отката</dt><dd><Outcome value={data.cleanup?.clean ?? false} yes="Подтверждена" no="Требуется проверка" /></dd>
    </dl>
    {data.warnings?.map(w => <p className="warning" key={w}>{w}</p>)}
    {health.probe_notices?.map(w => <p className="warning" key={w}>{w}</p>)}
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
  const [library,setLibrary] = useState<Library>({Servers:[],Routers:[],Selected:'',Active:'',Warning:''})
  const [ready,setReady] = useState(false)
  const [serversOpen,setServersOpen] = useState(false)
  const [name,setName] = useState('')
  const [remember,setRemember] = useState(false)
  const [legacy,setLegacy] = useState(false)
  const [candidates,setCandidates] = useState<string[]>([])
  const [override,setOverride] = useState('')
  const [pilotSignature,setPilotSignature] = useState('')
  const [verifiedHealth,setVerifiedHealth] = useState<ApplyResult['health']|null>(null)
  const [problem,setProblem] = useState(false)
  const [setup,setSetup] = useState(false)
  const router = library.Routers.find(r=>r.ID===library.Active)
  const server = library.Servers.find(s=>s.ID===library.Selected&&!s.Unavailable)
  const [port, setPort] = useState(22)
  const [username, setUsername] = useState('root')
  const [routePreset, setRoutePreset] = useState<RoutePreset>('blocked-only')
  const [lastRunPreset, setLastRunPreset] = useState<RoutePreset>('blocked-only')
  const [clientIP, setClientIP] = useState('')
  const [pilotOverride, setPilotOverride] = useState('')
  const [upstream, setUpstream] = useState('')
  const [fingerprint, setFingerprint] = useState('')
  const [legacyRSA, setLegacyRSA] = useState(false)
  const [password, setPassword] = useState('')

  // Pre-installed & editable domain list state
  const [domains, setDomains] = useState<string[]>([])
  const [domainInput, setDomainInput] = useState('')
  const [domainFilter, setDomainFilter] = useState('')
  const [bulkMode, setBulkMode] = useState(false)
  const [bulkText, setBulkText] = useState('')
  const [domainNotice, setDomainNotice] = useState('')
  const [domainError, setDomainError] = useState('')
  const [installedDomainText, setInstalledDomainText] = useState<string>()
  const [installedBaseline, setInstalledBaseline] = useState<string[]>()
  const [confirmRemoval, setConfirmRemoval] = useState(false)
  const [domainVerify, setDomainVerify] = useState<ApplyResult['health']>()
  const draft = parseDomainDraft(installedDomainText ?? '')
  const changes = domainDiff(installedBaseline ?? [], draft.domains)
  const canApplyDomains = !!installedBaseline && draft.valid &&
    (changes.added.length + changes.removed.length > 0) &&
    (!changes.removed.length || confirmRemoval)


  const [passport, setPassport] = useState<DevicePassport>()
  const [compat, setCompat] = useState<CompatReport>()
  const [wizard, setWizard] = useState<WizardResult>()
  const [busy, setBusy] = useState<'wizard' | 'check' | 'uninstall' | 'domains-load' | 'domains-update' | 'local' | 'search'>()
  const [pendingAction, setPendingAction] = useState<'wizard' | 'check' | 'uninstall'>('wizard')
  const operation = useRef(false)
  const [progress, setProgress] = useState<ProgressEvent>()
  const [lastStep, setLastStep] = useState(-1)
  const [message, setMessage] = useState('')
  const [notice, setNotice] = useState('')
  const [keyChange, setKeyChange] = useState<HostKeyChange>()
  const keyDialog = useRef<HTMLDialogElement>(null)
  const passwordInput = useRef<HTMLInputElement>(null)

  const host = override.trim()
  const chosenIP = pilotOverride.trim() || clientIP
  const credentials = !!host && port >= 1 && port <= 65535 && !!username.trim() && (!!password || !!router?.Remembered || legacy)
  const domainsReady = routePreset !== 'blocked-only' || domains.length > 0
  const installed = passport?.permanent_installed || wizard?.status === 'installed_permanent'
  const connection = {router_id:library.Active, host, port, username:username.trim(), password, fingerprint, legacyRSA, name:name.trim(), remember, use_legacy:legacy}
  const signature = JSON.stringify([library.Active, library.Selected, routePreset, chosenIP, upstream, domains])
  const status = busy ? 'Операция выполняется' : problem ? 'Есть проблема' : !passport ? 'Не проверено' :
    installed && verifiedHealth?.service_running && verifiedHealth.direct_https_ok === true && verifiedHealth.tunnel_https_ok === true && verifiedHealth.dns_ok === true ? 'Работает' :
    installed && verifiedHealth && (!verifiedHealth.service_running || verifiedHealth.direct_https_ok === false || verifiedHealth.tunnel_https_ok === false || verifiedHealth.dns_ok === false) ? 'Есть проблема' :
    installed ? 'Установлен · проверьте работу' : 'Не установлен'

  const filteredDomains = domainFilter.trim()
    ? domains.filter(d => d.includes(domainFilter.trim().toLowerCase()))
    : domains

  function restore(r?:Router) {
    setOverride(r?.Host??'')
    setPort(r?.Port??22)
    setName(r?.Name??'')
    setUsername(r?.Username??'root')
    setFingerprint(r?.Fingerprint??'')
    setLegacyRSA(!!r?.LegacyRSA)
    setRoutePreset(r?.Preset??'blocked-only')
    setPilotOverride(r?.Pilot??'')
    setUpstream(r?.Upstream??'')
    setPassword('');setLegacy(false);setRemember(false)
    setLastStep(-1);setProgress(undefined);setVerifiedHealth(null);setProblem(false);setPassport(undefined);setWizard(undefined);setCompat(undefined)
    setInstalledDomainText(undefined);setInstalledBaseline(undefined);setDomainVerify(undefined)
    setSetup(!r);setCandidates([]);setPilotSignature('')
  }
  async function reload(reset=false) {
    if(!bridge)return
    const next=await bridge.Library()
    setLibrary(next)
    if(reset)restore(next.Routers.find(r=>r.ID===next.Active))
    setReady(true)
    return next
  }
  async function transact(fn:()=>Promise<void>,reset=false) {
    if(!bridge||operation.current)return
    operation.current=true;setBusy('local');setMessage('');setNotice('')
    try{await fn(); await reload(reset)}
    catch(e){setMessage(String(e))}
    finally{operation.current=false;setBusy(undefined)}
  }
  function save(changes:Partial<Settings>={},reset=false) {
    if(!bridge)return
    const settings={RouterID:library.Active,Name:name.trim(),Profile:library.Selected,Preset:routePreset,Pilot:pilotOverride.trim(),Upstream:upstream.trim(),...changes}
    void transact(async()=>{
      await bridge.SaveSettings(settings)
      setRoutePreset(settings.Preset);setUpstream(settings.Upstream)
      setNotice('Выбор сохранён на этом ПК.')
    },reset)
  }
  function choose(id:string) {
    if(installedDomainText!==undefined&&(changes.removed.length||changes.added.length||draft.invalid.length)&&!window.confirm('Сменить роутер? Несохранённые изменения списка будут потеряны.'))return
    const next=library.Routers.find(r=>r.ID===id)
    save({RouterID:id, Name:next?.Name??'', Profile:next?.Profile??library.Selected, Preset:next?.Preset??'blocked-only',Pilot:next?.Pilot??'',Upstream:next?.Upstream??''},true)
  }
  async function refresh() {
    if (!bridge||operation.current) return
    operation.current=true;setBusy('search');setMessage('');setNotice('')
    try {
      const found=(await bridge.Discover()).filter(c=>c.ssh_open).map(c=>c.ip)
      setCandidates(found)
      if(!found.length)setMessage('Роутер с доступным SSH не найден. Проверьте подключение к сети и введите адрес вручную.')
    }catch(e){setMessage(String(e))}
    finally{operation.current=false;setBusy(undefined)}
  }
  useEffect(() => {
    if(!bridge)return
    void transact(async()=>{
      const list=await bridge.GetDomains().catch(e=>{setDomainError(String(e));return []})
      setDomains(list??[])
      setBulkText((list??[]).join('\n'))
    },true)
  }, [bridge])

  useEffect(() => {
    setClientIP('')
    setPassport(undefined)
    setCompat(undefined)
    setWizard(undefined)
    setInstalledDomainText(undefined)
    setInstalledBaseline(undefined)
    setConfirmRemoval(false)
    setDomainVerify(undefined)
    if (!bridge || !host || !router) return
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

  async function localAction(fn:()=>Promise<void>){
    if(operation.current)return
    operation.current=true;setBusy('local')
    try{await fn()}finally{operation.current=false;setBusy(undefined)}
  }
  async function addDomainEntries() {
    if (!bridge || !domainInput.trim()) return
    setDomainError('')
    setDomainNotice('')
    try {
      const res = await bridge.AddDomains(domainInput)
      setDomains(res.domains ?? [])
      setBulkText((res.domains ?? []).join('\n'))
      if(!res.invalid?.length)setDomainInput('')
      const parts = [`Добавлено: ${res.added}`]
      if (res.duplicates > 0) parts.push(`уже в списке: ${res.duplicates}`)
      if (res.invalid?.length) parts.push(`пропущено некорректных: ${res.invalid.length}`)
      if(res.invalid?.length)setDomainError(parts.join(' · ')+'. Проверьте ввод.');else setDomainNotice(parts.join(' · '))
    } catch (error) {
      setDomainError(String(error))
    }
  }

  async function saveBulkDomains() {
    if (!bridge) return
    const parsed=parseDomainDraft(bulkText)
    if(!parsed.valid){setDomainError('Проверьте список, он должен содержать 1–8192 домена без ошибок.');return}
    const diff=domainDiff(domains,parsed.domains)
    if(!window.confirm('Заменить локальный список? Добавится '+diff.added.length+', удалится '+diff.removed.length+'.'))return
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
    if (!bridge || !window.confirm('Удалить '+target+' из списка на компьютере?')) return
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
    if (replace && domains.length && !window.confirm('Заменить весь локальный список? Пользовательские домены могут быть удалены.')) return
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
        if(res.invalid?.length)setDomainError(parts.join(' · ')+'. Проверьте ввод.');else setDomainNotice(parts.join(' · '))
      }
    } catch (error) {
      setDomainError(String(error))
    }
  }

  async function resetDefaultDomains() {
    if (!bridge) return
    if (domains.length && !window.confirm('Сбросить локальный список? Добавленные вручную домены могут быть удалены.')) return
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

  async function run(kind: 'wizard' | 'check' | 'uninstall', trust?: HostKeyChange, installPermanent=false) {
    if (!bridge || operation.current || !credentials) return
    if(kind==='check'&&installedDomainText!==undefined&&(changes.removed.length||changes.added.length||draft.invalid.length)&&!window.confirm('Проверить заново? Несохранённые изменения списка роутера будут потеряны.'))return
    if (kind === 'wizard' && (!server || !domainsReady || installed || !passport)) return
    if(installPermanent&&(pilotSignature!==signature||!window.confirm('Повторить безопасный тест и после успеха установить UNBLOCK на всю сеть с автозапуском?')))return
    if(kind==='uninstall'&&!window.confirm('Удалить UNBLOCK и его правила с этого роутера? Подключение может прерваться.'))return
    setProblem(false);setVerifiedHealth(null)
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
    try {
      if (kind === 'check') {
        setWizard(undefined);setPassport(undefined);setCompat(undefined);setPilotSignature('');setInstalledDomainText(undefined);setInstalledBaseline(undefined);setDomainVerify(undefined);setConfirmRemoval(false)
        const res = await bridge.InspectRouter(connection, trust ?? null)
        if (res.host_key_changed) {
          if(res.host_key_changed.old_fingerprint){setPassword('');setLegacy(false);setRemember(false)}
          setKeyChange(res.host_key_changed)
        } else {
          const updated=await reload()
          const active=updated?.Routers.find(r=>r.ID===updated.Active)
          if(!active)throw Error('Повторите проверку роутера.')
          setFingerprint(active.Fingerprint)
          setName(active.Name);setLegacy(false);setRemember(false)
          setRoutePreset(active.Preset||'blocked-only');setUpstream(active.Upstream??'');setPilotOverride(active.Pilot??'')
          if(active.Remembered&&(remember||!password))setPassword('')
          setSetup(!res.passport?.permanent_installed)
          setProblem(!res.passport?.is_root)
          setPassport(res.passport)
          setCompat(res.compat)
        }
      } else if (kind === 'uninstall') {
        const res = await bridge.UninstallRouter(connection, trust ?? null)
        if (res.clean) {
          setSetup(true);setPilotSignature('')
          setNotice('Удаление подтверждено.')
          setWizard(undefined)
          setPassport(undefined)
          setCompat(undefined)
          setInstalledDomainText(undefined)
          setInstalledBaseline(undefined)
          setConfirmRemoval(false)
          setDomainVerify(undefined)
        } else { setProblem(true);setMessage('Удаление не подтверждено. Повторите проверку.') }
      } else {
        setPilotSignature('')
        await bridge.SaveSettings({RouterID:library.Active,Name:name,Profile:library.Selected,Preset:routePreset,Pilot:pilotOverride,Upstream:upstream})
        const mode: RoutingMode = routePreset === 'global' ? 'global' : 'selective'
        const preset = routePreset === 'global' ? '' : routePreset
        const opts: OptionalOverrides = {
          host, port, username: connection.username, fingerprint: connection.fingerprint,
          legacy_rsa: legacyRSA, mode, preset,
          domains: routePreset === 'blocked-only' ? domains : undefined,
          pilot_ip: chosenIP, upstream_ip: upstream.trim(),
          router_id:library.Active, profile_id:library.Selected, wireguard:server?.Protocol==='wireguard', install_permanent: installPermanent, trust,
        }
        const report = await bridge.RunWizard(password, '', opts)
        if (report.host_key_changed) {
          if (trust) throw new Error('Ключ снова изменился. Проверьте адрес роутера.')
          setKeyChange(report.host_key_changed)
        } else {
          if(report.status==='pilot_passed'&&report.pilot?.cleanup?.clean)setPilotSignature(signature)
          setProblem(report.status==='pilot_failed'||report.status==='unsupported')
          setVerifiedHealth(report.permanent?.health??null)
          setWizard(report)
          setPassport(report.passport)
          setCompat(report.compat)
        }
      }
    } catch (error) {
      setProblem(true);setMessage(String(error))
    } finally {
      operation.current = false
      setBusy(undefined)
    }
  }

  function rollbackPilot() {
    if(!bridge || !credentials || !window.confirm('Остановить временный тест и проверить очистку его правил?'))return
    void transact(async()=>{
      const outcome=await bridge.RollbackRouter(connection)
      if(!outcome.clean)throw Error('Очистка не подтверждена. Повторите проверку по SSH.')
      setPilotSignature('');setWizard(undefined);setVerifiedHealth(null)
      setNotice('Очистка временных правил подтверждена.')
    })
  }

  function editInstalledDomains(text: string) {
    setInstalledDomainText(text)
    setConfirmRemoval(false)
    setDomainVerify(undefined)
  }

  async function mergeDefaultPreset() {
    if (!bridge || operation.current || !installedBaseline) return
    operation.current = true
    setBusy('domains-load')
    try {
      const list = await bridge.DefaultDomainPreset()
      editInstalledDomains(mergeDomainDraft(installedDomainText ?? '', list))
    } catch (error) {
      setMessage(String(error))
    } finally {
      operation.current = false
      setBusy(undefined)
    }
  }

  async function routerDomains(update: boolean) {
    if (!bridge || operation.current || !credentials) return
    if (update && (!canApplyDomains || !installedBaseline)) return
    if (!update && installedDomainText !== undefined && (!installedBaseline || changes.added.length || changes.removed.length || draft.invalid.length) &&
        !window.confirm('Перечитать список с роутера? Несохранённые изменения будут потеряны.')) return
    operation.current = true
    setBusy(update ? 'domains-update' : 'domains-load')
    setMessage('')
    setNotice('')
    setDomainVerify(undefined)
    setProgress(undefined)
    try {
      if (update && installedBaseline) {
        setVerifiedHealth(null)
        const result = await bridge.UpdateRouterDomains({ connection, domains: draft.domains, expected_domains: installedBaseline })
        const status = result.hot_reload ? 'Список обновлён без перезапуска sing-box (DNS перезапущен)' : 'Конфигурация обновлена'
        setNotice(`${status} · доменов: ${result.domain_count}, статических подсетей: ${result.static_cidr_count}`)
        setInstalledBaseline(draft.domains)
        setInstalledDomainText(draft.domains.join('\n'))
        setConfirmRemoval(false)
        setVerifiedHealth(result.verify);setDomainVerify(result.verify)
      } else {
        const list = await bridge.LoadInstalledDomains(connection)
        setInstalledBaseline(list)
        editInstalledDomains(list.join('\n'))
      }
    } catch (error) {
      setMessage(String(error))
      if (update) {
        setConfirmRemoval(false)
        // The outcome can be uncertain after an interruption. Require a fresh read.
        setInstalledBaseline(undefined)
      }
    } finally {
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
      <button type="button" className="secondary compact" disabled={!ready||!!busy} onClick={()=>setServersOpen(!serversOpen)}>{serversOpen?'К роутеру':'Серверы'}</button>
    </header>
    <section className="panel stack">
      {!bridge&&<p className="fail">Нет связи с приложением. Откройте UNBLOCK на компьютере.</p>}
      {bridge&&ready&&message&&!busy&&<button type="button" className="secondary compact" onClick={()=>void transact(async()=>{},true)}>Обновить библиотеку</button>}
      {bridge&&!ready&&!busy&&<button type="button" onClick={()=>void transact(async()=>{setDomains(await bridge.GetDomains())},true)}>Повторить загрузку</button>}
      {library.Warning&&<p className="warning">{library.Warning}</p>}
      {(library.Servers.some(s=>s.Session)||router?.Session)&&<p className="warning">Часть данных доступна только в этом сеансе. Проверьте доступ к хранилищу Windows.</p>}
      <fieldset disabled={!ready||!!busy}>
        <div className="domainHead">
          <h1>{router?.Name||'Настроить роутер'}</h1>
          <strong role="status" className={status==='Есть проблема'?'fail':status==='Работает'?'pass':'caption'}>{status}</strong>
        </div>
        {!!library.Routers.length&&<label>Роутер
          <select value={library.Active} onChange={e=>choose(e.target.value)}>
            <option value="">Добавить роутер…</option>
            {library.Routers.map(r=><option key={r.ID} value={r.ID}>{r.Name} · {r.Host}:{r.Port} · {r.Fingerprint.slice(-6)}</option>)}
          </select>
        </label>}
        {router&&<button type="button" className="secondary compact" onClick={()=>choose('')}>Другой роутер</button>}
        {router&&<p className="caption">{router.Model} · {router.Firmware}<br/>Последняя проверка {new Date(router.Checked).toLocaleString('ru-RU')} · {router.LastStatus}</p>}
        <div className="domainHead">
          <span>Сервер на ПК · <strong>{server?.Name||'Не выбран'}</strong></span>
          <button type="button" className="secondary compact" onClick={()=>setServersOpen(!serversOpen)}>{serversOpen?'Закрыть список':server?'Сменить сервер':'Добавить сервер'}</button>
        </div>
        {serversOpen&&bridge&&<Servers bridge={bridge} library={library} transact={fn=>{setPilotSignature('');return transact(fn)}} select={id=>{save({Profile:id,Upstream:''});setServersOpen(false)}}/>}
        {!router&&<>
          <button type="button" className="secondary" onClick={()=>void refresh()}>Найти роутер</button>
          <div className="domainActions">{candidates.map(ip=><button type="button" key={ip} onClick={()=>{setOverride(ip);setPassword('')}}>{ip}</button>)}</div>
          <label>Адрес роутера<input value={override} onChange={e=>{setOverride(e.target.value);setPassword('')}} placeholder="192.168.31.1"/></label>
        </>}
        {(!router?.Remembered||!passport||!!password)&&<>
          <label>{router?.Remembered?'Новый пароль (оставьте пустым для сохранённого)':'Пароль администратора роутера'}
            <input ref={passwordInput} type="password" autoComplete="off" disabled={legacy} value={password} onChange={e=>setPassword(e.target.value)} />
          </label>
          <label className="checkbox"><input type="checkbox" checked={remember} onChange={e=>setRemember(e.target.checked)}/>Запомнить пароль на этом компьютере</label>
        </>}
        <details>
          <summary>Подключение и ключ SSH</summary>
          <fieldset>
            <p>Нужен официальный доступ SSH с правами root. Проверьте инструкцию производителя для вашей модели и версии прошивки. Без этого доступа установка невозможна.</p>
            <label>Название роутера<input maxLength={100} value={name} onChange={e=>setName(e.target.value)}/></label>
            <fieldset disabled={!!router}>
              <label>Порт<input type="number" min={1} max={65535} value={port} onChange={e=>{setPort(Number(e.target.value));setPassword('')}}/></label>
              <label>Логин SSH<input value={username} onChange={e=>{setUsername(e.target.value);setPassword('')}}/></label>
              <label className="checkbox"><input type="checkbox" checked={legacyRSA} onChange={e=>setLegacyRSA(e.target.checked)}/>Использовать старый алгоритм ssh-rsa</label>
            </fieldset>
            {fingerprint&&<p>Подтверждённый ключ · {fingerprint}</p>}
            {!router?.Remembered&&<label className="checkbox"><input type="checkbox" checked={legacy} onChange={e=>{setPassword('');setLegacy(e.target.checked)}}/>Взять пароль из RouterSecrets-v1 для подтверждённого ключа. Исходный файл сохранится.</label>}
            {router&&<button type="button" className="secondary" onClick={()=>save()}>Сохранить имя</button>}
            {router?.Remembered&&bridge&&<button type="button" className="secondary" onClick={()=>void transact(async()=>{await bridge.ForgetPassword(router.ID);setPassword('');setRemember(false)})}>Забыть пароль</button>}
          </fieldset>
        </details>
        <button type="button" disabled={!credentials} onClick={()=>void run('check')}>{problem?'Повторить':router?'Проверить':'Настроить'}</button>
        {notice&&<p role="status" className="pass">{notice}</p>}
        {message&&<p role="alert" className="fail">{message}</p>}
        {passport&&!passport.is_root&&<p className="fail">Нет прав root. Проверьте учётную запись администратора.</p>}
        {passport&&<Diagnostics key={library.Active} connection={connection} busy={!!busy} onHealth={value=>{setVerifiedHealth(value);if(value)setProblem(false)}} transact={fn=>transact(fn)} passport={wizard?.permanent?.installed?{...passport,permanent_installed:true}:passport} profileID={server?.ID??''} profileName={server?.Name??''}/>}
        {installed&&<p>Выбор сервера на ПК сам по себе не изменяет настройки роутера. Если замена недоступна, сохраните список сайтов, удалите установку и повторите настройку с тестом.</p>}
        {setup&&!installed&&passport?.is_root&&compat?.supported&&<>
          {!server&&<p className="warning">Выберите сервер в библиотеке для запуска теста.</p>}
          <label>Режим обхода
            <select value={routePreset} onChange={e => save({Preset:e.target.value as RoutePreset})}>
              <option value="blocked-only">По списку доменов ({domains.length})</option>
              <option value="ru-direct">Все сайты, кроме .ru / .рф</option>
              <option value="global">Внешний IPv4 через прокси</option>
            </select>
          </label>

        </>}
        <details>
          <summary aria-label="Мой список на ПК">Мой список на ПК · {domains.length}</summary>
          <p>Меняется только список на компьютере. Чтобы дополнить установленный список, откройте «Сайты и приложения» и прочитайте его с роутера.</p>
          <div className="domainBox">
            <div className="domainHead">
              <span className="domainTitle">Список доменов для обхода · {domains.length}</span>
              <div className="domainActions">
                <button type="button" className="secondary compact" onClick={() => void localAction(()=>importDomains(false))}>+ Из .txt</button>
                <button type="button" className="secondary compact" onClick={() => void localAction(()=>importDomains(true))}>Заменить .txt</button>
                <button type="button" className="secondary compact" onClick={() => { setBulkText(domains.join('\n')); setBulkMode(v => !v) }}>
                  {bulkMode ? 'Списком' : 'Текстом'}
                </button>
                <button type="button" className="secondary compact" onClick={() => void localAction(()=>resetDefaultDomains())}>Сбросить</button>
              </div>
            </div>

            <DomainTools domains={domains} disabled={!!busy} onAdd={(list:string[])=>{setBulkText(mergeDomainDraft(bulkMode?bulkText:domains.join('\n'),list));setBulkMode(true)}}/>
            {!bulkMode ? <>
              <div className="domainRow">
                <input
                  value={domainInput}
                  onChange={e => setDomainInput(e.target.value)}
                  onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); void localAction(()=>addDomainEntries()) } }}
                  aria-label="Добавить домен или URL" placeholder="Добавить домен или URL (например youtube.com, instagram.com)"
                  spellCheck={false}
                />
                <button type="button" className="secondary" disabled={!domainInput.trim()} onClick={() => void localAction(()=>addDomainEntries())}>Добавить</button>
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
                    <button type="button" className="iconBtn" title={`Удалить ${d}`} aria-label={`Удалить ${d}`} onClick={() => void localAction(()=>removeSingleDomain(d))}>×</button>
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
                <button type="button" onClick={() => void localAction(()=>saveBulkDomains())}>Сохранить список</button>
                <button type="button" className="secondary" onClick={() => setBulkMode(false)}>Отмена</button>
              </div>
            </>}

            {domainNotice && <p className="pass domainNote">{domainNotice}</p>}
            {domainError && <p className="fail domainNote">{domainError}</p>}
            {domains.length === 0 && <p className="fail domainNote">Добавьте хотя бы один домен для этого режима.</p>}
          </div>
        </details>
        {setup&&!installed&&passport?.is_root&&compat?.supported&&<>
          <details>
            <summary>Расширенные настройки теста</summary>
            <fieldset>
              <label>IPv4 клиента<input value={pilotOverride} onChange={e=>setPilotOverride(e.target.value)} placeholder={clientIP||'Автоматически'}/></label>
              <label>IPv4 сервера прокси<input value={upstream} onChange={e=>setUpstream(e.target.value)} placeholder="Из профиля"/></label>
              <button type="button" className="secondary" onClick={()=>save()}>Сохранить параметры</button>
            </fieldset>
          </details>
          <p className="caption">Проверка HTTPS использует example.com. При ошибке TLS дополнительно проверяется 1.1.1.1, проверка сертификатов остаётся включённой.</p>
          <button type="button" disabled={!credentials||!server||!domainsReady||bulkMode} onClick={()=>void run('wizard')}>Запустить тест на 60 секунд</button>
          {!bulkMode&&signature===pilotSignature&&compat.can_persist&&<button type="button" disabled={!credentials} onClick={()=>void run('wizard',undefined,true)}>Установить на всю сеть</button>}
        </>}
        {installed&&<>
          <h2>Сайты и приложения</h2>
          <div className="domainBox">
            <div className="domainHead">
              <span className="domainTitle">Обновить список доменов</span>
              <button type="button" className="secondary compact" disabled={!bridge || !credentials || !!busy} onClick={() => void routerDomains(false)}>
                Прочитать с роутера
              </button>
            </div>
            {installedDomainText !== undefined && <>
              <DomainTools domains={draft.domains} disabled={!!busy||!installedBaseline} onAdd={(list:string[])=>editInstalledDomains(mergeDomainDraft(installedDomainText,list))}/>
              <label>Домены на роутере
                <textarea className="bulkArea" spellCheck={false} disabled={!!busy}
                  value={installedDomainText} onChange={event => editInstalledDomains(event.target.value)} />
              </label>
              <div className="pair">
                <button type="button" className="secondary compact" disabled={!!busy || !installedBaseline} onClick={() => void mergeDefaultPreset()}>Дополнить пресетом</button>
                <button type="button" className="secondary compact" disabled={!!busy || !installedBaseline || domains.length === 0}
                  onClick={() => editInstalledDomains(mergeDomainDraft(installedDomainText, domains))}>Дополнить списком с ПК</button>
              </div>
              {!installedBaseline && <p className="warning">Перед применением прочитайте актуальный список с роутера заново.</p>}
              {draft.invalid.length > 0 && <p role="alert" className="fail">Некорректных записей: {draft.invalid.length}. Исправьте их перед применением.</p>}
              {draft.domains.length === 0 && <p className="warning">Список не должен быть пустым.</p>}
              {draft.domains.length > 8192 && <p className="warning">Максимум 8192 уникальных домена.</p>}
              {installedBaseline && <>
                <p className="caption">Было {installedBaseline.length} · станет {draft.domains.length} · добавится {changes.added.length} · удалится {changes.removed.length}</p>
                {changes.added.length > 0 && <details><summary>Добавляемые домены ({changes.added.length})</summary><ul className="domainList">{changes.added.map(d => <li key={d}><code>{d}</code></li>)}</ul></details>}
                {changes.removed.length > 0 && <>
                  <details open><summary>Удаляемые домены ({changes.removed.length})</summary><ul className="domainList">{changes.removed.map(d => <li key={d}><code>{d}</code></li>)}</ul></details>
                  <label className="checkbox"><input type="checkbox" checked={confirmRemoval} onChange={e => setConfirmRemoval(e.target.checked)} />Подтверждаю удаление указанных доменов</label>
                </>}
              </>}
              <button type="button" disabled={!credentials || !!busy || !canApplyDomains} onClick={() => void routerDomains(true)}>
                Применить изменения к роутеру
              </button>
              {domainVerify && <section className="stack diagnostics" aria-label="Диагностика после изменения списка">
                <h2>Проверка после обновления</h2>
                <dl>
                  <dt>Служба</dt><dd><Outcome value={domainVerify.service_running} /></dd>
                  <dt>DNS роутера</dt><dd><Outcome value={domainVerify.dns_ok} /></dd>
                  <dt>Прямой HTTPS</dt><dd><Outcome value={domainVerify.direct_https_ok} /></dd>
                  <dt>DNS через туннель</dt><dd><Outcome value={domainVerify.tunnel_dns_ok} /></dd>
                  <dt>HTTPS через туннель</dt><dd><Outcome value={domainVerify.tunnel_https_ok} /></dd>
                </dl>
                {domainVerify.probe_notices?.map(w=><p className="warning" key={w}>{w}</p>)}
                <p className="caption">Проверки выполнялись на роутере. Работа конкретного приложения на ПК или телефоне не подтверждена.</p>
              </section>}
            </>}
          </div>
        </>}
        {router&&<details>
          <summary>Восстановить или удалить</summary>
          <p>После обрыва связи дождитесь таймера и проверьте роутер. Откат теста и удаление постоянной установки выполняются отдельно.</p>
          <button type="button" className="secondary" disabled={!credentials||!!installed} onClick={rollbackPilot}>Откатить временный тест</button>
          <button type="button" className="secondary" disabled={!credentials} onClick={()=>void run('uninstall')}>Удалить UNBLOCK с роутера</button>
        </details>}
      </fieldset>
      {(busy === 'wizard' || wizard || (message && lastStep >= 0)) && <ol className="checklist" aria-label="Ход мастера">
        {stages.map((title, index) => <li key={title}><span>{title}</span><strong>{stepState(index)}</strong></li>)}
      </ol>}

      {busy && busy!=='local' && <div className="activity" role="status">
        <span>{busy==='search'?'Поиск роутера…':progress?.message ?? 'Подключение по SSH…'}</span>
        <progress aria-label="Ход операции" value={progress?.percent} max={100} />
        {busy === 'wizard' && progress?.stage === 'active'
          ? <button type="button" className="secondary" onClick={() => void bridge?.FinishAutoSetup()}>Завершить тест сейчас</button>
          : (busy==='check'||busy==='domains-load')&&<button type="button" className="secondary" onClick={() => void bridge?.Cancel()}>Отменить</button>}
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
    </section>
    <Updates />
    <dialog ref={keyDialog} aria-labelledby="key-title" onCancel={() => { dismissKey(); setPassword('') }}>
      {keyChange && <div className="stack">
        <h2 id="key-title">{keyChange.old_fingerprint?'Ключ роутера изменился':'Первое подключение'}</h2>
        <p>Сверьте отпечаток {keyChange.host} с доверенным источником. При несовпадении отмените подключение.</p>
        <dl>
          {keyChange.old_fingerprint&&<><dt>Старый ключ</dt><dd>{keyChange.old_fingerprint}</dd></>}
          <dt>Новый ключ</dt><dd>{keyChange.new_fingerprint}</dd>
        </dl>
        {keyChange.old_fingerprint&&<label>Введите пароль для нового ключа<input type="password" autoComplete="off" value={password} onChange={e=>setPassword(e.target.value)}/></label>}
        <button className="secondary" autoFocus onClick={() => { dismissKey(); setPassword('') }}>Отмена</button>
        <button disabled={!!keyChange.old_fingerprint&&!password} onClick={() => { dismissKey(); void run(pendingAction, keyChange) }}>Доверять новому и продолжить</button>
      </div>}
    </dialog>
  </main>
}
