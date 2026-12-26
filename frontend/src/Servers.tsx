import { useState } from 'react'
import type { Bridge, Library, Server } from './types'

type Props = {
  bridge:Bridge
  library:Library
  transact:(fn:()=>Promise<void>)=>Promise<void>
  select:(id:string)=>void
}

export function Servers({bridge,library,transact,select}:Props) {
  const [name,setName]=useState('')
  const [raw,setRaw]=useState('')
  const [edit,setEdit]=useState('')
  const [query,setQuery]=useState('')
  const [checks,setChecks]=useState<Record<string,string>>({})
  const [sort,setSort]=useState<'Name'|'Protocol'|'Host'>('Name')
  const [notice,setNotice]=useState('')
  const [errors,setErrors]=useState<string[]>([])
  function start(item?:Server) {
    setRaw('')
    setName(item?.Name ?? '')
    setEdit(item?.ID ?? '')
    setErrors([])
    setNotice('')
    document.getElementById('profileName')?.focus()
  }
  async function submit(legacy=false) {
    setNotice('')
    setErrors([])
    await transact(async()=>{
      const res=legacy?await bridge.ImportLegacyProfiles():await bridge.ImportProfiles(raw,name,edit)
      if(res.Added){setChecks({});setRaw('');setName('');setEdit('');setQuery('')}
      setNotice(`Сохранено ${res.Added} · уже в списке ${res.Duplicates} · отклонено ${res.Rejected.length}`)
      setErrors(res.Rejected)
    })
  }
  const visible=library.Servers.filter(s=>[s.Name,s.Protocol,s.Host,String(s.Port)].join(' ').toLowerCase().includes(query.trim().toLowerCase()))
    .sort((a,b)=>a[sort].localeCompare(b[sort],'ru')||a.ID.localeCompare(b.ID))
  return <section className="stack domainBox" aria-label="Библиотека серверов">
    <h2>{edit?'Изменить сервер':'Добавить серверы'}</h2>
    <p className="caption">Вставьте по одной ссылке VLESS, Hysteria2, Trojan или Shadowsocks в строке либо один файл WireGuard. До 256 записей и 1 МБ.</p>
    <label>Название (по умолчанию из ссылки)
      <input id="profileName" maxLength={100} value={name} onChange={e=>setName(e.target.value)}/>
    </label>
    <label>{edit?'Новая ссылка или конфигурация (оставьте пустым для переименования)':'Ссылки или конфигурация'}
      <textarea className="private" autoComplete="off" spellCheck={false} value={raw} onChange={e=>setRaw(e.target.value)} />
    </label>
    <label>Загрузить с компьютера
      <input type="file" accept=".txt,.conf,.ini" onChange={e=>{
        const file=e.target.files?.[0]
        e.target.value=''
        if(!file)return
        void transact(async()=>{
          if(file.size>1048576)throw Error('Файл больше 1 МБ')
          setRaw(new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer()))
        })
      }}/>
    </label>
    <div className="pair">
      <button type="button" disabled={!raw.trim()&&!edit} onClick={()=>void submit()}>{edit?'Сохранить':'Импортировать'}</button>
      <button type="button" className="secondary" onClick={()=>start()}>{edit?'Отмена':'Очистить'}</button>
    </div>
    {!edit&&<details>
      <summary>Перенос из предыдущей Windows-версии</summary>
      <p>Скопирует поддерживаемые профили VlessProfiles-v1. Старые файлы останутся на месте.</p>
      <button type="button" className="secondary" onClick={()=>void submit(true)}>Импортировать старые профили</button>
    </details>}
    {notice&&<p role="status">{notice}</p>}
    {!!errors.length&&<ul className="domainList fail">{errors.map(msg=><li key={msg}>{msg}</li>)}</ul>}
    <div className="pair">
      <label>Найти<input type="search" value={query} onChange={e=>setQuery(e.target.value)}/></label>
      <label>Сортировка<select value={sort} onChange={e=>setSort(e.target.value as typeof sort)}>
        <option value="Name">Название</option><option value="Protocol">Протокол</option><option value="Host">Адрес</option>
      </select></label>
    </div>
    <p className="caption">Проверяется формат. Доступность сервера и вход проверяйте отдельно при тесте с роутера.</p>
    {visible.map(s=><article key={s.ID} className="server">
      <strong>{s.Name}</strong>
      {s.Unavailable?<p className="warning">Проверьте учётную запись Windows или замените профиль.</p>:<>
        <p>{s.Protocol} · {s.Host}:{s.Port}</p>
        <span className="pass">Формат корректен</span>
      </>}
      {checks[s.ID]&&<p role="status">{checks[s.ID]}</p>}
      <div className="domainActions">
        {!s.Unavailable&&!['wireguard','hysteria2'].includes(s.Protocol)&&<button type="button" className="secondary compact" onClick={()=>{
          if(window.confirm('Проверить адрес '+s.Host+':'+s.Port+' с этого ПК? Будут выполнены прямой DNS-запрос для имени и попытка TCP-подключения без авторизации.'))
            void transact(async()=>{const result=await bridge.CheckEndpoint(s.ID);setChecks({...checks,[s.ID]:result})})
        }}>Проверить DNS/TCP</button>}
        <button type="button" className="compact" disabled={s.Unavailable||library.Selected===s.ID} onClick={()=>select(s.ID)}>{library.Selected===s.ID?'Выбран':'Выбрать'}</button>
        <button type="button" className="secondary compact" onClick={()=>start(s)}>Изменить</button>
        <button type="button" className="secondary compact" onClick={()=>{
          if(window.confirm('Удалить «'+s.Name+'» с этого ПК и убрать выбор у всех роутеров? Действующая установка не изменится.'))
            void transact(async()=>{await bridge.DeleteProfile(s.ID);if(edit===s.ID)start()})
        }}>Удалить</button>
      </div>
    </article>)}
    {!visible.length&&<p>{query?'Ничего не найдено':'Сохранённых серверов пока нет'}</p>}
  </section>
}
