export interface Summary {
  requests: number;
  uniqueVisitors: number;
  totalBytes: number;
  errors: number;
  errorRate: number;
  avgBytes: number;
  class2: number;
  class3: number;
  class4: number;
  class5: number;
}

export interface TimePoint {
  bucket: number;
  total: number;
  class2: number;
  class3: number;
  class4: number;
  class5: number;
  bytes: number;
}

export interface Bucketed {
  key: string;
  count: number;
  bytes?: number;
  country?: string | null;
  city?: string | null;
}

export interface StatusCount {
  status: number;
  count: number;
}

export interface CountryStat {
  country: string;
  count: number;
  uniqueVisitors: number;
  lat: number | null;
  lon: number | null;
}

export interface HostStat {
  hostId: number | null;
  label: string;
  requests: number;
  errors: number;
  bytes: number;
  uniqueVisitors: number;
}

export interface Overview {
  filter: Record<string, unknown>;
  bucketMs: number;
  summary: Summary;
  timeseries: TimePoint[];
  statusBreakdown: StatusCount[];
  methods: Bucketed[];
  topPaths: Bucketed[];
  topClients: Bucketed[];
  topReferers: Bucketed[];
  topUserAgents: Bucketed[];
  geo: CountryStat[];
  perHost: HostStat[];
  bannedClients: string[];
}

export interface AccessRow {
  id: number;
  hostId: number | null;
  hostLabel: string;
  ts: number;
  status: number;
  method: string;
  host: string;
  uri: string;
  client: string;
  bytes: number;
  country: string | null;
  city: string | null;
  userAgent: string;
  referer: string;
  banned?: boolean;
}

export interface ErrorRow {
  id: number;
  hostId: number | null;
  hostLabel: string;
  ts: number;
  level: string;
  message: string;
  client: string | null;
  request: string | null;
  upstream: string | null;
}

export interface HostMeta {
  id: number;
  label: string;
  domainNames: string[];
  enabled: boolean;
  forward: string;
}

export interface Meta {
  bounds: { min: number | null; max: number | null };
  hosts: HostMeta[];
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface RuleConfig {
  enabled: boolean;
  severity: Severity;
  threshold?: number;
  patterns?: string[];
  instantBan?: boolean;
}

export interface ThreatConfig {
  windowMinutes: number;
  alertEmail: string;
  alertMinSeverity: Severity;
  cooldownMinutes: number;
  alertMinFindings: number;
  autoBan: {
    enabled: boolean;
    minSeverity: Severity;
    minFindings: number;
    minScore: number;
    durationsHours: number[];
  };
  blockedPaths: {
    block: boolean;
    autoBan: boolean;
    patterns: string[];
  };
  suggestions: {
    enabled: boolean;
    email: boolean;
  };
  exceptions: string[];
  rules: Record<string, RuleConfig>;
}

export interface Ban {
  ip: string;
  reason: string;
  rule: string | null;
  auto: boolean;
  createdTs: number;
  expiresTs: number | null;
  strikes: number;
  country: string | null;
  city: string | null;
  /** Requests logged from this actor since the ban (turned away by nginx). */
  hits: number;
  hits24h: number;
  lastHitTs: number | null;
}

export interface ReloadStatus {
  pending: boolean;
  lastReloadTs: number | null;
  ok: boolean | null;
  message: string | null;
}

export interface UnbanResponse {
  ok: boolean;
  /** Ban entries actually removed (a bare IPv6 address lifts its /64). */
  removed: string[];
  /** Range bans still in force over the address. */
  stillCoveredBy: string[];
  canReload: boolean;
  /** nginx has reloaded since the change, so the client is let through now. */
  applied: boolean;
  reload: ReloadStatus;
}

export interface BansResponse {
  canReload: boolean;
  canWrite: boolean;
  reload: ReloadStatus;
  instantRules: string[];
  durationsHours: number[];
  summary: {
    active: number;
    auto: number;
    permanent: number;
    expiringSoon: number;
    newToday: number;
    repeatOffenders: number;
    blockedHits24h: number;
  };
  bans: Ban[];
}

export interface DetectorMeta {
  id: string;
  title: string;
  description: string;
  editable: { threshold: boolean; patterns: boolean; instantBan: boolean };
}

export interface Finding {
  id: number;
  rule: string;
  subject: string;
  severity: Severity;
  title: string;
  detail: string;
  hostLabel: string | null;
  sample: string | null;
  count: number;
  firstTs: number;
  lastTs: number;
  acknowledged: boolean;
  country: string | null;
  city: string | null;
  targets?: { hostId: number | null; label: string; count: number }[];
  banned?: boolean;
}

export interface ThreatsResponse {
  counts: Record<Severity, number>;
  findings: Finding[];
}

export interface ThreatConfigResponse {
  config: ThreatConfig;
  emailConfigured: boolean;
  detectors: DetectorMeta[];
}

export interface Filters {
  from: number;
  to: number;
  hostId: string; // "all" | "fallback" | numeric id as string
  statusClass?: string;
  method?: string;
  search?: string;
  country?: string;
  client?: string;
}

export interface SuggestionEvidence {
  hits: number;
  actors: number;
  flaggedShare?: number;
  samples: string[];
  lastTs: number;
  /** E.g. the CVEs that use this path. */
  refs?: Array<{ id: string; name: string; url: string; added?: string }>;
}

export interface Suggestion {
  id: number;
  target: "badPaths";
  pattern: string;
  source: string;
  reason: string;
  evidence: SuggestionEvidence;
  status: "pending" | "accepted" | "dismissed";
  createdTs: number;
  updatedTs: number;
}

export interface SuggestionSourceState {
  id: string;
  fetchedTs: number | null;
  error: string | null;
  note?: string | null;
  entries: number;
}

export interface SuggestionsResponse {
  enabled: boolean;
  email: boolean;
  emailReady: boolean;
  running: boolean;
  lastRun: {
    ts: number;
    ok: boolean;
    error: string | null;
    added: number;
    sources: SuggestionSourceState[];
  } | null;
  sources: Array<{
    id: string;
    name: string;
    homepage: string;
    licence: string;
    state: SuggestionSourceState | null;
  }>;
  suggestions: Suggestion[];
}
