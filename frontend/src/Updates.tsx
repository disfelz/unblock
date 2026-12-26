import { useEffect, useState } from 'react'

type Status = {
  current: string; auto: boolean; preview: boolean; version: string
  notes: string; message: string; running: boolean; progress: number
  ready: boolean; installing: boolean; disabled: boolean; trusted: boolean; projectSigned?: boolean
}
type UpdateBridge = {
  UpdateStatus(): Promise<Status>
  ConfigureUpdates(auto: boolean, preview: boolean): Promise<void>
  CheckUpdates(installVersion: string): Promise<void>
  CancelUpdate(): Promise<void>
}

export function Updates() {
  const api = window.go?.app?.App as unknown as UpdateBridge | undefined
  const [state, setState] = useState<Status>()
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    if (!api?.UpdateStatus) return
    let stopped = false
    let timer: number | undefined
    async function poll() {
      try {
        const next = await api!.UpdateStatus()
        if (stopped) return
        setState(next)
        if (next.running) timer = window.setTimeout(poll, 500)
      } catch {
        if (!stopped) setError('Не удалось получить состояние обновлений.')
      }
    }
    void poll()
    return () => { stopped = true; window.clearTimeout(timer) }
  }, [api, revision])
  if (!state || !api) return error ? <p role="alert">{error}</p> : null
  const s = state
  async function run(action: () => Promise<void>) {
    if (pending) return
    setPending(true)
    setError('')
    try { await action() }
    catch (e) { setError(String(e)) }
    finally { setPending(false); setRevision(value => value + 1) }
  }
  return <section aria-label="Обновления приложения" style={{ overflowWrap: 'anywhere' }}>
    <details>
      <summary>UNBLOCK {s.current} · Обновления{s.version ? ' · ' + s.version : ''}</summary>
      <fieldset disabled={pending || s.disabled || s.installing}>
        <label className="checkbox"><input type="checkbox" checked={s.auto}
          onChange={() => run(() => api.ConfigureUpdates(!s.auto, s.preview))} />
          Автоматически обновлять UNBLOCK при запуске</label>
        <label className="checkbox"><input type="checkbox" checked={s.preview}
          onChange={() => run(() => api.ConfigureUpdates(s.auto, !s.preview))} />
          Получать экспериментальные версии (beta и RC)</label>
        {s.projectSigned && <p className="caption">Проверяются подпись обновления и сертификат проекта UNBLOCK. Windows может не распознать издателя.</p>}
        {!s.trusted && <p className="warning">В этой сборке нет ключа подписи. Доступна только проверка версий.</p>}
        <button type="button" className="secondary" disabled={s.running}
          onClick={() => run(() => api.CheckUpdates(''))}>Проверить обновления</button>
        {s.ready && <button type="button" onClick={() => run(() => api.CheckUpdates(s.version))}>
          Установить {s.version} и перезапустить</button>}
        {s.notes && <p style={{ whiteSpace: 'pre-wrap', maxHeight: '12em', overflow: 'auto' }}>{s.notes}</p>}
      </fieldset>
    </details>
    <p className="caption" role="status">{s.version && 'Версия ' + s.version + ' · '}{s.message}</p>
    {s.progress >= 0 && <progress aria-label="Загрузка обновления" max={100} value={s.progress} />}
    {s.running && !s.installing && <button type="button" className="secondary compact"
      disabled={pending} onClick={() => run(() => api.CancelUpdate())}>Отменить обновление</button>}
    {error && <p role="alert">{error}</p>}
  </section>
}

export default Updates