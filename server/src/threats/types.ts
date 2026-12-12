export type Severity = "info" | "low" | "medium" | "high" | "critical";

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/**
 * How much each finding contributes to a subject's auto-ban score. The scale
 * is deliberately non-linear: two weak signals (e.g. an empty user agent plus
 * a 401 burst) should not add up to the same evidence as one critical hit.
 */
export const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 3,
  high: 6,
  critical: 10,
};

/** Per-rule, user-editable configuration. */
export interface RuleConfig {
  enabled: boolean;
  severity: Severity;
  /** Count over the window at which the rule fires (where applicable). */
  threshold?: number;
  /** SQL LIKE patterns (where applicable), one entry per pattern. */
  patterns?: string[];
  /**
   * Ban as soon as a matching log line is ingested, rather than waiting for
   * the engine's next pass and its score gate. Pattern rules only.
   */
  instantBan?: boolean;
}

/** Whole threat-detection configuration, persisted in app_settings. */
export interface ThreatConfig {
  windowMinutes: number;
  alertEmail: string;
  alertMinSeverity: Severity;
  cooldownMinutes: number;
  /** Minimum number of qualifying findings in a cycle before an email is sent. */
  alertMinFindings: number;
  /** Auto-ban behaviour. */
  autoBan: {
    enabled: boolean;
    /** Minimum finding severity that counts toward an auto-ban. */
    minSeverity: Severity;
    /** Distinct findings an IP must trigger in a cycle before being banned. */
    minFindings: number;
    /**
     * Minimum combined severity score (sum of SEVERITY_WEIGHT over distinct
     * rules) before a ban fires. Stops two weak signals from banning anyone.
     */
    minScore: number;
    /**
     * Auto-ban length in hours for each successive offence by the same
     * target. Past the end of the list, bans are permanent; an empty list
     * makes every auto-ban permanent.
     */
    durationsHours: number[];
  };
  /** Files, extensions or paths that are never served on this instance. */
  blockedPaths: {
    /** Return 444 for matching requests at nginx, on every proxy host. */
    block: boolean;
    /** Ban a client as soon as it requests a matching path. */
    autoBan: boolean;
    /** See blockedPaths.ts for the pattern format. */
    patterns: string[];
  };
  /** Daily rule suggestions from trusted lists and your own traffic. */
  suggestions: {
    /** Run the daily job (fetches public lists over HTTPS). */
    enabled: boolean;
    /** Email new suggestions to alertEmail. */
    email: boolean;
  };
  /** IPs or CIDR ranges to ignore in all detectors (e.g. your own address). */
  exceptions: string[];
  rules: Record<string, RuleConfig>;
}

/** What a detector emits before severity/title are attached. */
export interface RawFinding {
  /** IP, host, or "global" — the unique target of the finding. */
  subject: string;
  count: number;
  detail: string;
  sample?: string;
  hostLabel?: string;
}

/** A persisted finding. */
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
}
