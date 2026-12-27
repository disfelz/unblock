export interface Server {
  ID:string; Name:string; Protocol:string; Host:string; Port:number; Unavailable:boolean; Session:boolean
}
export interface Router {
  ID:string; Name:string; Host:string; Port:number; Username:string; Fingerprint:string; LegacyRSA:boolean
  Model:string; Firmware:string; Checked:string; LastStatus:string; Profile:string; Preset:RoutePreset
  Pilot:string; Upstream:string; Remembered:boolean; Session:boolean
}
export interface Library {
  Servers: Server[]; Routers: Router[]; Active:string; Selected:string; Warning:string
}
export interface Settings {
  RouterID:string; Profile:string; Preset:RoutePreset; Name:string; Upstream:string; Pilot:string
}
export interface ImportReport { Added:number; Duplicates:number; Rejected:string[] }
export interface Connection {
  router_id?: string
  name?: string
  remember?: boolean
  use_legacy?: boolean
  host: string
  port: number
  username: string
  password: string
  fingerprint: string
  legacyRSA: boolean
}

export interface DevicePassport {
  host: string
  os_type: string
  model: string
  firmware_version: string
  kernel_version: string
  kernel_arch: string
  userspace_arch: string
  is_root: boolean
  lan_interface: string
  firewall: string
  persistent_dir: string
  persistent_free_mb: number
  existing_persistent_mb?: number
  existing_tmp_mb?: number
  tmp_free_mb: number
  has_ipset?: boolean
  has_xt_set?: boolean
  has_dnsmasq_ipset?: boolean
  dnsmasq_conf_dir?: string
  available_ram_mb?: number
  total_ram_mb: number
  has_tun: boolean
  has_tproxy: boolean
  has_ip: boolean
  has_nohup: boolean
  curl_protocols?: string[]
  dns_listen_addr?: string
  offload_modules?: string[]
  permanent_installed: boolean
  pilot_blockers?: string[]
  has_nfqueue: boolean
  preparation_available: boolean
  warnings?: string[]
}

export interface RequirementCheck {
  id: string
  title: string
  status: 'pass' | 'warn' | 'fail'
  detail: string
  blocking: boolean
}

export interface CompatReport {
  supported: boolean
  can_persist: boolean
  tier: 'full' | 'pilot_only' | 'unsupported'
  summary: string
  driver_name: string
  mechanism: string
  storage_strategy?: StorageStrategy
  lan_interface: string
  checks: RequirementCheck[]
  blockers?: string[]
  warnings?: string[]
}

export interface InspectionResult {
  passport?: DevicePassport
  compat: CompatReport
  host_key_changed?: HostKeyChange
}

export interface DomainUpdateResult {
  domains: string[]
  added: number
  duplicates: number
  invalid?: string[]
  total: number
  cancelled?: boolean
}

export type RoutingMode = 'selective' | 'global'
export type RoutePreset = 'blocked-only' | 'ru-direct' | 'global'
export type StorageStrategy = 'persistent_raw' | 'persistent_gz_to_tmp' | 'tmp_pilot_only'

export interface ApplyResult {
  status: 'pilot_active' | 'pilot_clean' | 'cleanup_unconfirmed'
  pilot_ip: string
  cleanup?: RollbackResult
  cleanup_error?: string
  client_check?: {
    before: ClientMeasurement
    during: ClientMeasurement
    egress_changed: boolean | null
  }
  storage_strategy: StorageStrategy
  remote_dir: string
  backup_dir: string
  watchdog_seconds: number
  expires_at: string
  health: {
    service_running: boolean
    dns_ok: boolean | null
    direct_https_ok: boolean | null
    tunnel_https_ok: boolean | null
    tunnel_dns_ok: boolean | null
    failure_hints?: string[]
    probe_notices?: string[]
    sanitized_log_tail?: string
    probe_codes?: Record<string, string>
  }
  warnings?: string[]
}

export interface PermanentResult {
  installed: boolean
  remote_dir: string
  autostart_mode: string
  storage_strategy: StorageStrategy
  mechanism: string
  lan_interface: string
  backup_dir?: string
  health: ApplyResult['health']
}

export interface WizardResult {
  status: 'installed_permanent' | 'pilot_passed' | 'pilot_failed' | 'unsupported' | 'host_key_changed'
  summary: string
  passport?: DevicePassport
  compat: CompatReport
  pilot?: ApplyResult
  permanent?: PermanentResult
  host_key_changed?: HostKeyChange
}

interface ClientMeasurement {
  dns_ok: boolean
  https_ok: boolean
  masked_ipv4?: string
}

export interface RollbackResult {
  status: 'rolled_back' | 'orphan_route_removed' | 'already_clear' | 'uninstalled'
  clean: boolean
}

export interface ProgressEvent {
  stage: string
  message: string
  percent: number
  failure_hints?: string[]
  sanitized_log_tail?: string
}

export interface HostKeyChange {
  host: string
  old_fingerprint: string
  new_fingerprint: string
}

export interface OptionalOverrides {
  router_id?:string
  profile_id?:string
  host: string
  port: number
  username: string
  mode: RoutingMode
  preset: string
  domains?: string[]
  pilot_ip: string
  upstream_ip: string
  wireguard: boolean
  install_permanent: boolean
  fingerprint: string
  legacy_rsa: boolean
  trust?: HostKeyChange
}

export interface Bridge {
  CheckEndpoint(id:string):Promise<string>
  Library():Promise<Library>
  SaveSettings(settings:Settings):Promise<void>
  ForgetPassword(id:string):Promise<void>
  ImportProfiles(raw:string,name:string,editID:string):Promise<ImportReport>
  ImportLegacyProfiles():Promise<ImportReport>
  DeleteProfile(id:string):Promise<void>
  DetectLocalClientIP(host: string): Promise<string>
  Discover(): Promise<{ ip: string; ssh_open: boolean }[]>
  GetDomains(): Promise<string[]>
  AddDomains(raw: string): Promise<DomainUpdateResult>
  ReplaceDomains(raw: string): Promise<DomainUpdateResult>
  RemoveDomain(domain: string): Promise<string[]>
  ResetDomains(): Promise<string[]>
  DefaultDomainPreset(): Promise<string[]>
  LoadInstalledDomains(connection: Connection): Promise<string[]>
  UpdateRouterDomains(request: { connection: Connection; domains: string[]; expected_domains: string[] }): Promise<{
    domain_count: number
    static_cidr_count: number
    hot_reload: boolean
    verify: ApplyResult['health']
  }>
  ImportDomainsFile(replace: boolean): Promise<DomainUpdateResult>
  InspectRouter(connection: Connection, trust?: HostKeyChange | null): Promise<InspectionResult>
  ProbeRouter(connection: Connection): Promise<DevicePassport>
  RollbackRouter(connection: Connection): Promise<RollbackResult>
  UninstallRouter(connection: Connection, trust?: HostKeyChange | null): Promise<RollbackResult>
  RunWizard(password: string, profile: string, options: OptionalOverrides): Promise<WizardResult>
  RunAutoSetup(password: string, profile: string, options: OptionalOverrides): Promise<{
    pilot?: ApplyResult; host_key_changed?: HostKeyChange
  }>
  FinishAutoSetup(): Promise<void>
  Cancel(): Promise<void>
}

declare global {
  interface Window {
    go?: { app?: { App?: Bridge } }
    runtime?: {
      EventsOn(name: string, callback: (event: ProgressEvent) => void): void
      EventsOff(name: string): void
    }
  }
}
