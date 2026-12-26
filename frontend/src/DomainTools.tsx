import { useState } from 'react'

type Props = {domains: string[], disabled?: boolean, onAdd: (domains: string[]) => void}
type API = { ExportDomains(list:string[]):Promise<boolean>, PreviewDomains(text:string):Promise<string[]> }

const groups = {
  'Medal': ['medal.tv','api.medal.tv','cdn.medal.tv'],
  'Telegram': ['telegram.org','t.me','telegram.me','tdesktop.com','telegram-cdn.org'],
  'Видео': ['youtube.com','youtu.be','googlevideo.com','ytimg.com'],
  'Discord': ['discord.com','discord.gg','discordapp.net','discordapp.com'],
  'Roblox': ['roblox.com','rbxcdn.com','rbx.com']
}
export default function DomainTools({domains,onAdd,disabled}:Props) {
  const api = window.go?.app?.App as unknown as API
  const [query,filter]=useState('')
  const [raw,setRaw]=useState('')
  const [preview,setPreview]=useState<string[]>([])
  const [status,message]=useState('')
  const [working,pending]=useState(false)
  const matches = query.trim() ? domains.filter(d=>d.includes(query.trim().toLowerCase())) : []
  async function perform(task:()=>Promise<void>){
    if(working || disabled)return
    pending(true);message('')
    try{await task()}catch(e){message(String(e))}finally{pending(false)}
  }
  return <details>
    <summary>Поиск, наборы сайтов и экспорт TXT</summary>
    <fieldset disabled={disabled || working} style={{border:0,padding:0,minWidth:0}} className="stack">
      <label>Найти в списке<input type="search" value={query} onChange={e=>filter(e.target.value)}/></label>
      {query.trim() && <p className="caption">Найдено {matches.length} · {matches.slice(0,20).join(', ')}</p>}
      <div className="domainActions">{Object.entries(groups).map(([label,list])=><button type="button" className="secondary compact" title={list.join(', ')} key={label} onClick={()=>onAdd(list)}>+ {label}</button>)}</div>
      <label>Ссылки или домены для добавления<textarea rows={3} value={raw} onChange={e=>{setRaw(e.target.value);setPreview([])}} placeholder="https://example.org/page  # комментарий"/></label>
      <button type="button" disabled={!raw.trim()} className="secondary compact" onClick={()=>void perform(async()=>setPreview(await api.PreviewDomains(raw)))}>Показать домены</button>
      {preview.length>0 && <><div className="domainList">{preview.join(', ')}</div><button type="button" onClick={()=>{onAdd(preview);setPreview([]);setRaw('')}}>Добавить в список</button></>}
      <button type="button" className="secondary compact" disabled={!domains.length} onClick={()=>void perform(async()=>message(await api.ExportDomains(domains)?'Список сохранён в TXT':''))}>Экспортировать {domains.length} доменов</button>
      {status && <p role="status">{status}</p>}
    </fieldset>
  </details>
}
