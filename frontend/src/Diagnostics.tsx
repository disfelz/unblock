import { useState } from 'react'
import type { Connection, DevicePassport, ApplyResult } from './types'

type Health = ApplyResult['health']
type Result = {
  Engine:string; Mechanism:string; Config?:boolean; Rules?:boolean; Autostart?:boolean
  Health?:Health; Domain:string; Matches?:boolean; IPSetMode:boolean
  Addresses?: {Address:string; IPSet?:boolean; Route:string}[]
}
type API = {
  Diagnose(c:Connection, domain:string): Promise<Result>
  SwitchServer(c:Connection,id:string,confirmed:boolean): Promise<Health>
  ExportDiagnostics(metrics:object): Promise<boolean>
}
type Props = {
  connection:Connection; busy:boolean; passport:DevicePassport; profileID:string; profileName:string
  onHealth?: (value:Health|null)=>void
  transact?: (fn:()=>Promise<void>)=>Promise<void>
}
function yes(value?:boolean|null){
  return value == null ? 'Нет замера' : value ? 'Да' : 'Нет'
}
const size=(n?:number)=>n==null?'Нет замера':n+' МиБ'
export default function Diagnostics({connection,busy,passport:p,profileID,profileName,transact,onHealth}:Props){
  const api=window.go?.app?.App as unknown as API
  const [details,setDetails]=useState<Result>()
  const [site,setSite]=useState<Result>()
  const [health,setHealth]=useState<Health>()
  const [domain,setDomain]=useState('')
  const [pending,setPending]=useState('')
  const [notice,setNotice]=useState('')
  const [error,setError]=useState('')
  async function perform(label:string,task:()=>Promise<void>){
    if(busy||pending)return
    setPending(label);setError('');setNotice('')
    try{
      const run=async()=>{try{await task()}catch(e){setError(String(e))}}
      if(transact)await transact(run)
      else await run()
    }finally{setPending('')}
  }
  function change(){
    if(!profileID || !window.confirm('Проверить и применить «'+profileName+'» на роутере? Служба перезапустится. Связь и DNS могут прерваться. При сбое UNBLOCK попытается восстановить прежние файлы.'))return
    void perform('Смена сервера и проверка связи…',async()=>{
      setSite(undefined);setDetails(undefined);setHealth(undefined);onHealth?.(null)
      const h=await api.SwitchServer(connection,profileID,true)
      setHealth(h);onHealth?.(h);setNotice('Сервер изменён. Проверен HTTPS через новый профиль. Доступ конкретного приложения проверьте отдельно.')
    })
  }
  function diagnose(name:string){
    void perform('Идёт проверка…',async()=>{
      if(name)setSite(undefined)
      else{setHealth(undefined);setDetails(undefined);onHealth?.(null)}
      const report=await api.Diagnose(connection,name)
      if(name)setSite(report)
      else{setDetails(report);setHealth(report.Health);onHealth?.(report.Health??null)}
    })
  }
  function save(){
    void perform('Сохранение…',async()=>{
      const saved=await api.ExportDiagnostics({
        Installed:p.permanent_installed,Root:p.is_root,Tun:p.has_tun,IPSet:!!p.has_ipset,
        RAM:p.total_ram_mb,Available:p.available_ram_mb??null,FreeTmp:p.tmp_free_mb,FreePersistent:p.persistent_free_mb,
        Service:health?.service_running??null,DNS:health?.dns_ok??null,Direct:health?.direct_https_ok??null,
        Tunnel:health?.tunnel_https_ok??null,TunnelDNS:health?.tunnel_dns_ok??null,
        Rules:details?.Rules??null,Autostart:details?.Autostart??null
      })
      if(saved)setNotice('Обезличенный отчёт сохранён.')
    })
  }

  return <section className="stack diagnostics" aria-label="Диагностика роутера">
    {p.permanent_installed && profileID && <button type="button" className="secondary" disabled={busy||!!pending} onClick={change}>Применить «{profileName}» на роутере</button>}
    <details>
      <summary>Диагностика, маршруты и отчёт</summary>
      <fieldset disabled={busy||!!pending} className="stack">
        <dl>
          <dt>Архитектура</dt><dd>{p.userspace_arch || p.kernel_arch || 'Нет замера'}</dd>
          <dt>Доступно / всего</dt><dd>{size(p.available_ram_mb)} / {size(p.total_ram_mb)}</dd>
          <dt>Свободно временно</dt><dd>{size(p.tmp_free_mb)}</dd>
          <dt>Свободно постоянно</dt><dd>{size(p.persistent_free_mb)}</dd>
          <dt>Права root</dt><dd>{yes(p.is_root)}</dd>
          <dt>Сетевые функции</dt><dd>{p.firewall} · TUN {yes(p.has_tun)} · ipset {yes(p.has_ipset)}</dd>
        </dl>
        {p.permanent_installed && <>
          <button type="button" className="secondary" onClick={()=>diagnose('')}>Проверить службу, DNS и HTTPS</button>
          <p className="caption">Роутер проверит example.com напрямую и через туннель. При ошибке TLS будет проверен второй узел 1.1.1.1. Такая проверка не подтверждает вход в аккаунт или доступ к отдельному сервису.</p>
        </>}
        {details && <dl>
          <dt>По данным установки</dt><dd>{details.Engine || 'Версия неизвестна'} · {details.Mechanism || 'Механизм неизвестен'}</dd>
          <dt>Файл конфигурации</dt><dd>{yes(details.Config)}</dd>
          <dt>Правила найдены</dt><dd>{yes(details.Rules)}</dd>
          <dt>Автозапуск найден</dt><dd>{yes(details.Autostart)}</dd>
        </dl>}
        {health && <dl>
          <dt>Служба работает</dt><dd>{yes(health.service_running)}</dd>
          <dt>DNS роутера</dt><dd>{yes(health.dns_ok)}</dd>
          <dt>DNS через туннель</dt><dd>{yes(health.tunnel_dns_ok)}</dd>
          <dt>Прямой HTTPS</dt><dd>{yes(health.direct_https_ok)}</dd>
          <dt>HTTPS через туннель</dt><dd>{yes(health.tunnel_https_ok)}</dd>
        </dl>}
        {health?.probe_notices?.map(w=><p className="warning" key={w}>{w}</p>)}
        <label>Домен для проверки<input placeholder="medal.tv" value={domain} onChange={e=>{setDomain(e.target.value);setSite(undefined)}}/></label>
        <button type="button" className="secondary" disabled={!domain.trim()} onClick={()=>diagnose(domain.trim())}>Запросить DNS и проверить маршрут</button>
        {site && <>
          <p>{site.Domain} · совпадение со списком — {yes(site.Matches)}</p>
          <ul>{site.Addresses?.map(a=><li key={a.Address}>{a.Address} · {a.Address.includes(':')?'IPv6 вне охвата':(site.IPSetMode?'ipset — '+yes(a.IPSet)+' · ':'')+'маршрут роутера — '+(a.Route==='unblock'?'UNBLOCK':a.Route==='other'?'другой интерфейс':'нет замера')}</li>)}</ul>
        </>}
        <p className="caption">Здесь показан маршрут самого роутера без метки клиента. IPv6, DoH, другой DNS или UDP/QUIC могут идти напрямую. Настройки сети не меняются.</p>
        <button type="button" className="secondary" onClick={save}>Сохранить обезличенный отчёт</button>
      </fieldset>
    </details>
    {(pending||notice) && <p role="status">{pending||notice}</p>}
    {error&&<p role="alert" className="fail">{error}</p>}
  </section>
}
