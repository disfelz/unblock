export namespace app {

	export class AutoSetupResult {
	    pilot?: orchestrator.ApplyResult;
	    host_key_changed?: transport.HostKeyChange;

	    static createFrom(source: any = {}) {
	        return new AutoSetupResult(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.pilot = this.convertValues(source["pilot"], orchestrator.ApplyResult);
	        this.host_key_changed = this.convertValues(source["host_key_changed"], transport.HostKeyChange);
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ImportReport {
	    Added: number;
	    Duplicates: number;
	    Rejected: string[];

	    static createFrom(source: any = {}) {
	        return new ImportReport(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.Added = source["Added"];
	        this.Duplicates = source["Duplicates"];
	        this.Rejected = source["Rejected"];
	    }
	}
	export class Router {
	    ID: string;
	    Name: string;
	    Host: string;
	    Port: number;
	    Username: string;
	    Fingerprint: string;
	    LegacyRSA: boolean;
	    Model: string;
	    Firmware: string;
	    Checked: string;
	    LastStatus: string;
	    Profile: string;
	    Preset: string;
	    Pilot: string;
	    Upstream: string;
	    Remembered: boolean;
	    Session: boolean;

	    static createFrom(source: any = {}) {
	        return new Router(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ID = source["ID"];
	        this.Name = source["Name"];
	        this.Host = source["Host"];
	        this.Port = source["Port"];
	        this.Username = source["Username"];
	        this.Fingerprint = source["Fingerprint"];
	        this.LegacyRSA = source["LegacyRSA"];
	        this.Model = source["Model"];
	        this.Firmware = source["Firmware"];
	        this.Checked = source["Checked"];
	        this.LastStatus = source["LastStatus"];
	        this.Profile = source["Profile"];
	        this.Preset = source["Preset"];
	        this.Pilot = source["Pilot"];
	        this.Upstream = source["Upstream"];
	        this.Remembered = source["Remembered"];
	        this.Session = source["Session"];
	    }
	}
	export class Server {
	    ID: string;
	    Name: string;
	    Protocol: string;
	    Host: string;
	    Port: number;
	    Unavailable: boolean;
	    Session: boolean;

	    static createFrom(source: any = {}) {
	        return new Server(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ID = source["ID"];
	        this.Name = source["Name"];
	        this.Protocol = source["Protocol"];
	        this.Host = source["Host"];
	        this.Port = source["Port"];
	        this.Unavailable = source["Unavailable"];
	        this.Session = source["Session"];
	    }
	}
	export class Library {
	    Servers: Server[];
	    Routers: Router[];
	    Active: string;
	    Selected: string;
	    Warning: string;

	    static createFrom(source: any = {}) {
	        return new Library(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.Servers = this.convertValues(source["Servers"], Server);
	        this.Routers = this.convertValues(source["Routers"], Router);
	        this.Active = source["Active"];
	        this.Selected = source["Selected"];
	        this.Warning = source["Warning"];
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class OptionalOverrides {
	    router_id: string;
	    profile_id: string;
	    host: string;
	    port: number;
	    username: string;
	    mode: string;
	    preset: string;
	    domains?: string[];
	    pilot_ip: string;
	    upstream_ip: string;
	    wireguard: boolean;
	    install_permanent: boolean;
	    fingerprint: string;
	    legacy_rsa: boolean;
	    trust?: transport.HostKeyChange;

	    static createFrom(source: any = {}) {
	        return new OptionalOverrides(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.router_id = source["router_id"];
	        this.profile_id = source["profile_id"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.username = source["username"];
	        this.mode = source["mode"];
	        this.preset = source["preset"];
	        this.domains = source["domains"];
	        this.pilot_ip = source["pilot_ip"];
	        this.upstream_ip = source["upstream_ip"];
	        this.wireguard = source["wireguard"];
	        this.install_permanent = source["install_permanent"];
	        this.fingerprint = source["fingerprint"];
	        this.legacy_rsa = source["legacy_rsa"];
	        this.trust = this.convertValues(source["trust"], transport.HostKeyChange);
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ReportMetrics {
	    Installed: boolean;
	    Root: boolean;
	    Tun: boolean;
	    IPSet: boolean;
	    RAM: number;
	    Available?: number;
	    FreeTmp: number;
	    FreePersistent: number;
	    Service?: boolean;
	    DNS?: boolean;
	    Direct?: boolean;
	    Tunnel?: boolean;
	    TunnelDNS?: boolean;
	    Rules?: boolean;
	    Autostart?: boolean;

	    static createFrom(source: any = {}) {
	        return new ReportMetrics(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.Installed = source["Installed"];
	        this.Root = source["Root"];
	        this.Tun = source["Tun"];
	        this.IPSet = source["IPSet"];
	        this.RAM = source["RAM"];
	        this.Available = source["Available"];
	        this.FreeTmp = source["FreeTmp"];
	        this.FreePersistent = source["FreePersistent"];
	        this.Service = source["Service"];
	        this.DNS = source["DNS"];
	        this.Direct = source["Direct"];
	        this.Tunnel = source["Tunnel"];
	        this.TunnelDNS = source["TunnelDNS"];
	        this.Rules = source["Rules"];
	        this.Autostart = source["Autostart"];
	    }
	}


	export class Settings {
	    RouterID: string;
	    Profile: string;
	    Preset: string;
	    Pilot: string;
	    Upstream: string;
	    Name: string;

	    static createFrom(source: any = {}) {
	        return new Settings(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.RouterID = source["RouterID"];
	        this.Profile = source["Profile"];
	        this.Preset = source["Preset"];
	        this.Pilot = source["Pilot"];
	        this.Upstream = source["Upstream"];
	        this.Name = source["Name"];
	    }
	}
	export class UpdateDomainsRequest {
	    connection: transport.Config;
	    domains: string[];
	    expected_domains: string[];

	    static createFrom(source: any = {}) {
	        return new UpdateDomainsRequest(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.connection = this.convertValues(source["connection"], transport.Config);
	        this.domains = source["domains"];
	        this.expected_domains = source["expected_domains"];
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class UpdateStatus {
	    current: string;
	    auto: boolean;
	    preview: boolean;
	    version: string;
	    notes: string;
	    message: string;
	    running: boolean;
	    ready: boolean;
	    installing: boolean;
	    progress: number;
	    disabled: boolean;
	    trusted: boolean;
	    projectSigned: boolean;

	    static createFrom(source: any = {}) {
	        return new UpdateStatus(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.current = source["current"];
	        this.auto = source["auto"];
	        this.preview = source["preview"];
	        this.version = source["version"];
	        this.notes = source["notes"];
	        this.message = source["message"];
	        this.running = source["running"];
	        this.ready = source["ready"];
	        this.installing = source["installing"];
	        this.progress = source["progress"];
	        this.disabled = source["disabled"];
	        this.trusted = source["trusted"];
	        this.projectSigned = source["projectSigned"];
	    }
	}

}

export namespace clientcheck {

	export class Measurement {
	    dns_ok: boolean;
	    https_ok: boolean;
	    masked_ipv4?: string;

	    static createFrom(source: any = {}) {
	        return new Measurement(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.dns_ok = source["dns_ok"];
	        this.https_ok = source["https_ok"];
	        this.masked_ipv4 = source["masked_ipv4"];
	    }
	}
	export class Result {
	    before: Measurement;
	    during: Measurement;
	    egress_changed?: boolean;

	    static createFrom(source: any = {}) {
	        return new Result(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.before = this.convertValues(source["before"], Measurement);
	        this.during = this.convertValues(source["during"], Measurement);
	        this.egress_changed = source["egress_changed"];
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace compat {

	export class RequirementCheck {
	    id: string;
	    title: string;
	    status: string;
	    detail: string;
	    blocking: boolean;

	    static createFrom(source: any = {}) {
	        return new RequirementCheck(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.status = source["status"];
	        this.detail = source["detail"];
	        this.blocking = source["blocking"];
	    }
	}
	export class Report {
	    supported: boolean;
	    can_persist: boolean;
	    tier: string;
	    summary: string;
	    driver_name: string;
	    mechanism: string;
	    storage_strategy?: string;
	    lan_interface: string;
	    checks: RequirementCheck[];
	    blockers?: string[];
	    warnings?: string[];

	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.supported = source["supported"];
	        this.can_persist = source["can_persist"];
	        this.tier = source["tier"];
	        this.summary = source["summary"];
	        this.driver_name = source["driver_name"];
	        this.mechanism = source["mechanism"];
	        this.storage_strategy = source["storage_strategy"];
	        this.lan_interface = source["lan_interface"];
	        this.checks = this.convertValues(source["checks"], RequirementCheck);
	        this.blockers = source["blockers"];
	        this.warnings = source["warnings"];
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace discovery {

	export class Candidate {
	    ip: string;
	    ssh_open: boolean;

	    static createFrom(source: any = {}) {
	        return new Candidate(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ip = source["ip"];
	        this.ssh_open = source["ssh_open"];
	    }
	}

}

export namespace domains {

	export class UpdateResult {
	    domains: string[];
	    added: number;
	    duplicates: number;
	    invalid?: string[];
	    total: number;
	    cancelled?: boolean;

	    static createFrom(source: any = {}) {
	        return new UpdateResult(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.domains = source["domains"];
	        this.added = source["added"];
	        this.duplicates = source["duplicates"];
	        this.invalid = source["invalid"];
	        this.total = source["total"];
	        this.cancelled = source["cancelled"];
	    }
	}

}

export namespace drivers {

	export class Plan {
	    driver: string;
	    directory: string;
	    mechanism: string;
	    lan_interface: string;
	    storage_strategy?: string;
	    binary_path?: string;
	    runtime_binary_path?: string;
	    pilot_only: boolean;
	    permanent: boolean;
	    autostart_mode?: string;

	    static createFrom(source: any = {}) {
	        return new Plan(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.driver = source["driver"];
	        this.directory = source["directory"];
	        this.mechanism = source["mechanism"];
	        this.lan_interface = source["lan_interface"];
	        this.storage_strategy = source["storage_strategy"];
	        this.binary_path = source["binary_path"];
	        this.runtime_binary_path = source["runtime_binary_path"];
	        this.pilot_only = source["pilot_only"];
	        this.permanent = source["permanent"];
	        this.autostart_mode = source["autostart_mode"];
	    }
	}

}

export namespace engines {

	export class ConfigRequest {
	    mode: string;
	    proxy_uri: string;
	    wireguard: string;
	    upstream_ip: string;
	    preset: string;
	    domain_suffixes: string[];
	    tproxy_port: number;

	    static createFrom(source: any = {}) {
	        return new ConfigRequest(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.mode = source["mode"];
	        this.proxy_uri = source["proxy_uri"];
	        this.wireguard = source["wireguard"];
	        this.upstream_ip = source["upstream_ip"];
	        this.preset = source["preset"];
	        this.domain_suffixes = source["domain_suffixes"];
	        this.tproxy_port = source["tproxy_port"];
	    }
	}

}

export namespace orchestrator {

	export class AddressCheck {
	    Address: string;
	    IPSet?: boolean;
	    Route: string;

	    static createFrom(source: any = {}) {
	        return new AddressCheck(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.Address = source["Address"];
	        this.IPSet = source["IPSet"];
	        this.Route = source["Route"];
	    }
	}
	export class HealthReport {
	    service_running: boolean;
	    dns_ok?: boolean;
	    direct_https_ok?: boolean;
	    tunnel_dns_ok?: boolean;
	    probe_notices?: string[];
	    failure_hints?: string[];
	    sanitized_log_tail?: string;
	    tunnel_https_ok?: boolean;
	    probe_codes?: Record<string, string>;
	    raw_details: string;

	    static createFrom(source: any = {}) {
	        return new HealthReport(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.service_running = source["service_running"];
	        this.dns_ok = source["dns_ok"];
	        this.direct_https_ok = source["direct_https_ok"];
	        this.tunnel_dns_ok = source["tunnel_dns_ok"];
	        this.probe_notices = source["probe_notices"];
	        this.failure_hints = source["failure_hints"];
	        this.sanitized_log_tail = source["sanitized_log_tail"];
	        this.tunnel_https_ok = source["tunnel_https_ok"];
	        this.probe_codes = source["probe_codes"];
	        this.raw_details = source["raw_details"];
	    }
	}
	export class RollbackResult {
	    status: string;
	    clean: boolean;
	    remote_dir?: string;

	    static createFrom(source: any = {}) {
	        return new RollbackResult(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.status = source["status"];
	        this.clean = source["clean"];
	        this.remote_dir = source["remote_dir"];
	    }
	}
	export class ApplyResult {
	    pilot_ip: string;
	    client_check?: clientcheck.Result;
	    cleanup?: RollbackResult;
	    cleanup_error?: string;
	    status: string;
	    storage_strategy: string;
	    remote_dir: string;
	    backup_dir: string;
	    watchdog_seconds: number;
	    expires_at: string;
	    health: HealthReport;
	    warnings?: string[];

	    static createFrom(source: any = {}) {
	        return new ApplyResult(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.pilot_ip = source["pilot_ip"];
	        this.client_check = this.convertValues(source["client_check"], clientcheck.Result);
	        this.cleanup = this.convertValues(source["cleanup"], RollbackResult);
	        this.cleanup_error = source["cleanup_error"];
	        this.status = source["status"];
	        this.storage_strategy = source["storage_strategy"];
	        this.remote_dir = source["remote_dir"];
	        this.backup_dir = source["backup_dir"];
	        this.watchdog_seconds = source["watchdog_seconds"];
	        this.expires_at = source["expires_at"];
	        this.health = this.convertValues(source["health"], HealthReport);
	        this.warnings = source["warnings"];
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Diagnostic {
	    Engine: string;
	    Mechanism: string;
	    Rules?: boolean;
	    Autostart?: boolean;
	    Config?: boolean;
	    Health?: HealthReport;
	    Domain: string;
	    Matches?: boolean;
	    IPSetMode: boolean;
	    Addresses: AddressCheck[];

	    static createFrom(source: any = {}) {
	        return new Diagnostic(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.Engine = source["Engine"];
	        this.Mechanism = source["Mechanism"];
	        this.Rules = source["Rules"];
	        this.Autostart = source["Autostart"];
	        this.Config = source["Config"];
	        this.Health = this.convertValues(source["Health"], HealthReport);
	        this.Domain = source["Domain"];
	        this.Matches = source["Matches"];
	        this.IPSetMode = source["IPSetMode"];
	        this.Addresses = this.convertValues(source["Addresses"], AddressCheck);
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

	export class InspectionResult {
	    passport?: probe.DevicePassport;
	    compat: compat.Report;
	    host_key_changed?: transport.HostKeyChange;

	    static createFrom(source: any = {}) {
	        return new InspectionResult(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.passport = this.convertValues(source["passport"], probe.DevicePassport);
	        this.compat = this.convertValues(source["compat"], compat.Report);
	        this.host_key_changed = this.convertValues(source["host_key_changed"], transport.HostKeyChange);
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class PermanentResult {
	    installed: boolean;
	    remote_dir: string;
	    autostart_mode: string;
	    storage_strategy: string;
	    mechanism: string;
	    lan_interface: string;
	    backup_dir?: string;
	    health: HealthReport;

	    static createFrom(source: any = {}) {
	        return new PermanentResult(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.installed = source["installed"];
	        this.remote_dir = source["remote_dir"];
	        this.autostart_mode = source["autostart_mode"];
	        this.storage_strategy = source["storage_strategy"];
	        this.mechanism = source["mechanism"];
	        this.lan_interface = source["lan_interface"];
	        this.backup_dir = source["backup_dir"];
	        this.health = this.convertValues(source["health"], HealthReport);
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Preparation {
	    plan: drivers.Plan;
	    engine_version: string;
	    binary_bytes?: number;
	    config_bytes: number;
	    status: string;
	    warnings?: string[];

	    static createFrom(source: any = {}) {
	        return new Preparation(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.plan = this.convertValues(source["plan"], drivers.Plan);
	        this.engine_version = source["engine_version"];
	        this.binary_bytes = source["binary_bytes"];
	        this.config_bytes = source["config_bytes"];
	        this.status = source["status"];
	        this.warnings = source["warnings"];
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Request {
	    profile: engines.ConfigRequest;
	    pilot_ip: string;
	    fetch_binary: boolean;
	    wait_cleanup: boolean;
	    confirmed: boolean;

	    static createFrom(source: any = {}) {
	        return new Request(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.profile = this.convertValues(source["profile"], engines.ConfigRequest);
	        this.pilot_ip = source["pilot_ip"];
	        this.fetch_binary = source["fetch_binary"];
	        this.wait_cleanup = source["wait_cleanup"];
	        this.confirmed = source["confirmed"];
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

	export class UpdateDomainsResult {
	    domain_count: number;
	    static_cidr_count: number;
	    hot_reload: boolean;
	    verify: HealthReport;

	    static createFrom(source: any = {}) {
	        return new UpdateDomainsResult(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.domain_count = source["domain_count"];
	        this.static_cidr_count = source["static_cidr_count"];
	        this.hot_reload = source["hot_reload"];
	        this.verify = this.convertValues(source["verify"], HealthReport);
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class WizardResult {
	    status: string;
	    summary: string;
	    passport?: probe.DevicePassport;
	    compat: compat.Report;
	    pilot?: ApplyResult;
	    permanent?: PermanentResult;
	    host_key_changed?: transport.HostKeyChange;

	    static createFrom(source: any = {}) {
	        return new WizardResult(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.status = source["status"];
	        this.summary = source["summary"];
	        this.passport = this.convertValues(source["passport"], probe.DevicePassport);
	        this.compat = this.convertValues(source["compat"], compat.Report);
	        this.pilot = this.convertValues(source["pilot"], ApplyResult);
	        this.permanent = this.convertValues(source["permanent"], PermanentResult);
	        this.host_key_changed = this.convertValues(source["host_key_changed"], transport.HostKeyChange);
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace probe {

	export class PilotNetworkEvidence {
	    rule: string;
	    route: string;
	    firewall: string;

	    static createFrom(source: any = {}) {
	        return new PilotNetworkEvidence(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.rule = source["rule"];
	        this.route = source["route"];
	        this.firewall = source["firewall"];
	    }
	}
	export class PilotLockHolder {
	    pid: number;
	    role: string;
	    start_ticks?: number;

	    static createFrom(source: any = {}) {
	        return new PilotLockHolder(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.pid = source["pid"];
	        this.role = source["role"];
	        this.start_ticks = source["start_ticks"];
	    }
	}
	export class DevicePassport {
	    host: string;
	    os_type: string;
	    model: string;
	    firmware_version: string;
	    kernel_version: string;
	    kernel_arch: string;
	    userspace_arch: string;
	    is_root: boolean;
	    lan_interface: string;
	    firewall: string;
	    persistent_dir: string;
	    persistent_free_mb: number;
	    tmp_free_mb: number;
	    existing_persistent_mb?: number;
	    existing_tmp_mb?: number;
	    available_ram_mb?: number;
	    total_ram_mb: number;
	    has_tun: boolean;
	    has_tproxy: boolean;
	    has_nfqueue: boolean;
	    has_gzip: boolean;
	    has_sha256: boolean;
	    has_flock: boolean;
	    has_setsid: boolean;
	    has_nohup: boolean;
	    has_ip: boolean;
	    has_uci: boolean;
	    has_procd: boolean;
	    has_entware: boolean;
	    has_systemd: boolean;
	    has_curl: boolean;
	    has_ipset?: boolean;
	    has_xt_set?: boolean;
	    has_dnsmasq_ipset?: boolean;
	    dnsmasq_conf_dir?: string;
	    curl_protocols?: string[];
	    dns_listen_addr?: string;
	    ip_route_local_sample?: string[];
	    offload_modules?: string[];
	    permanent_installed: boolean;
	    preparation_available: boolean;
	    pilot_lock_holders: PilotLockHolder[];
	    pilot_network_evidence: PilotNetworkEvidence;
	    pilot_network_state: string;
	    pilot_state_present: boolean;
	    pilot_blockers?: string[];
	    warnings?: string[];

	    static createFrom(source: any = {}) {
	        return new DevicePassport(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.host = source["host"];
	        this.os_type = source["os_type"];
	        this.model = source["model"];
	        this.firmware_version = source["firmware_version"];
	        this.kernel_version = source["kernel_version"];
	        this.kernel_arch = source["kernel_arch"];
	        this.userspace_arch = source["userspace_arch"];
	        this.is_root = source["is_root"];
	        this.lan_interface = source["lan_interface"];
	        this.firewall = source["firewall"];
	        this.persistent_dir = source["persistent_dir"];
	        this.persistent_free_mb = source["persistent_free_mb"];
	        this.tmp_free_mb = source["tmp_free_mb"];
	        this.existing_persistent_mb = source["existing_persistent_mb"];
	        this.existing_tmp_mb = source["existing_tmp_mb"];
	        this.available_ram_mb = source["available_ram_mb"];
	        this.total_ram_mb = source["total_ram_mb"];
	        this.has_tun = source["has_tun"];
	        this.has_tproxy = source["has_tproxy"];
	        this.has_nfqueue = source["has_nfqueue"];
	        this.has_gzip = source["has_gzip"];
	        this.has_sha256 = source["has_sha256"];
	        this.has_flock = source["has_flock"];
	        this.has_setsid = source["has_setsid"];
	        this.has_nohup = source["has_nohup"];
	        this.has_ip = source["has_ip"];
	        this.has_uci = source["has_uci"];
	        this.has_procd = source["has_procd"];
	        this.has_entware = source["has_entware"];
	        this.has_systemd = source["has_systemd"];
	        this.has_curl = source["has_curl"];
	        this.has_ipset = source["has_ipset"];
	        this.has_xt_set = source["has_xt_set"];
	        this.has_dnsmasq_ipset = source["has_dnsmasq_ipset"];
	        this.dnsmasq_conf_dir = source["dnsmasq_conf_dir"];
	        this.curl_protocols = source["curl_protocols"];
	        this.dns_listen_addr = source["dns_listen_addr"];
	        this.ip_route_local_sample = source["ip_route_local_sample"];
	        this.offload_modules = source["offload_modules"];
	        this.permanent_installed = source["permanent_installed"];
	        this.preparation_available = source["preparation_available"];
	        this.pilot_lock_holders = this.convertValues(source["pilot_lock_holders"], PilotLockHolder);
	        this.pilot_network_evidence = this.convertValues(source["pilot_network_evidence"], PilotNetworkEvidence);
	        this.pilot_network_state = source["pilot_network_state"];
	        this.pilot_state_present = source["pilot_state_present"];
	        this.pilot_blockers = source["pilot_blockers"];
	        this.warnings = source["warnings"];
	    }

		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}


}

export namespace transport {

	export class Config {
	    router_id?: string;
	    remember?: boolean;
	    name?: string;
	    use_legacy?: boolean;
	    host: string;
	    port: number;
	    username: string;
	    password: string;
	    fingerprint: string;
	    legacyRSA: boolean;

	    static createFrom(source: any = {}) {
	        return new Config(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.router_id = source["router_id"];
	        this.remember = source["remember"];
	        this.name = source["name"];
	        this.use_legacy = source["use_legacy"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.username = source["username"];
	        this.password = source["password"];
	        this.fingerprint = source["fingerprint"];
	        this.legacyRSA = source["legacyRSA"];
	    }
	}
	export class HostKeyChange {
	    host: string;
	    old_fingerprint: string;
	    new_fingerprint: string;

	    static createFrom(source: any = {}) {
	        return new HostKeyChange(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.host = source["host"];
	        this.old_fingerprint = source["old_fingerprint"];
	        this.new_fingerprint = source["new_fingerprint"];
	    }
	}

}

