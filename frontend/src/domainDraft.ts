const maxDomains = 8192
const label = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/

// Match the backend's strict suffix format; do not silently drop bad entries.
export function parseDomainDraft(text: string) {
  const values = text.replace(/#.*$/gm, '').trim().split(/[\s,;]+/).filter(Boolean)
  const domains: string[] = []
  const invalid: string[] = []
  const seen = new Set<string>()
  for (const raw of values) {
    const value = raw.toLowerCase().replace(/^\*\./, '').replace(/^\.+|\.+$/g, '')
    const ipv4 = /^[0-9.]+$/.test(value)
    if (!value.includes('.') || value.length > 253 || ipv4 || !value.split('.').every(part => label.test(part))) {
      invalid.push(raw)
    } else if (!seen.has(value)) {
      seen.add(value)
      domains.push(value)
    }
  }
  return { domains, invalid, valid: invalid.length === 0 && domains.length > 0 && domains.length <= maxDomains }
}

export function mergeDomainDraft(text: string, incoming: string[]) {
  // Keep the existing draft including invalid entries so they can be corrected.
  const seen = new Set(parseDomainDraft(text).domains)
  const additions: string[] = []
  for (const domain of parseDomainDraft(incoming.join('\n')).domains) {
    if (!seen.has(domain)) {
      seen.add(domain)
      additions.push(domain)
    }
  }
  return [text.trim(), ...additions].filter(Boolean).join('\n')
}

export function domainDiff(previous: string[], next: string[]) {
  const before = new Set(previous)
  const after = new Set(next)
  return { added: next.filter(d => !before.has(d)), removed: previous.filter(d => !after.has(d)) }
}
