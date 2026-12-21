import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { isValidBanTarget } from "./store.js";

// The include path is the NPM container's view of its custom dir, which is
// always /data/nginx/custom regardless of where we mount it.
const BAN_FILENAME = "proxylogs-bans.conf";
const NPM_INCLUDE_PATH = `/data/nginx/custom/${BAN_FILENAME}`;
const INCLUDE_LINE = `include ${NPM_INCLUDE_PATH}; # proxylogs-bans`;
const BAN_HEADER = "# Managed by ProxyLogs — do not edit. Banned client IPs.\n";

const BLOCKED_FILENAME = "proxylogs-blocked-paths.conf";
const BLOCKED_INCLUDE_PATH = `/data/nginx/custom/${BLOCKED_FILENAME}`;
const BLOCKED_INCLUDE_LINE = `include ${BLOCKED_INCLUDE_PATH}; # proxylogs-blocked-paths`;
const BLOCKED_HEADER =
  "# Managed by ProxyLogs — do not edit. Paths never served on this instance.\n";

/**
 * Minimum time between nginx reloads. Every reload starts a fresh set of
 * workers and leaves the old ones draining their connections, so reloading on
 * every ban during a sustained attack piles up memory. Changes made inside the
 * gap are folded into the next reload.
 */
const DEFAULT_MIN_RELOAD_GAP_MS = 15_000;
const DOCKER_TIMEOUT_MS = 20_000;

export interface EnforcerOpts {
  customDir: string;
  dockerSocket: string;
  npmContainer: string;
  log: (msg: string, extra?: unknown) => void;
  minReloadGapMs?: number;
  dockerTimeoutMs?: number;
}

/** Outcome of the most recent nginx reload, for the UI. */
export interface EnforcerStatus {
  /** A reload is queued behind the minimum gap. */
  pending: boolean;
  lastReloadTs: number | null;
  /** null until the first reload attempt. */
  ok: boolean | null;
  /** nginx's own message when a test or reload failed, or a note. */
  message: string | null;
}

type TestResult = { verdict: "ok" | "failed" | "unknown"; output: string };

/**
 * Materialises the ban list as an nginx `deny` snippet inside NPM's custom
 * config directory, ensures NPM includes it in every proxy host, and (if a
 * Docker socket and container name are configured) reloads nginx so the bans
 * take effect.
 *
 * Reloads are queued and rate-limited, and each is preceded by `nginx -t`. If
 * the test fails because of one of our snippets, the snippet is put back to
 * the last version nginx accepted, so a bad file can never stop NPM from
 * starting on its next restart.
 */
export class BanEnforcer {
  #opts: EnforcerOpts;
  #minGap: number;
  /** Last content of each managed file that passed `nginx -t`. */
  #lastGood = new Map<string, string>();
  /** Content nginx rejected, so it is not written straight back. */
  #rejected = new Map<string, string>();
  #timer: NodeJS.Timeout | null = null;
  #running: Promise<void> | null = null;
  #dirty = false;
  /** The queued reload is for an operator action: skip the minimum gap. */
  #urgent = false;
  #lastAttempt = 0;
  #status: EnforcerStatus = { pending: false, lastReloadTs: null, ok: null, message: null };

  constructor(opts: EnforcerOpts) {
    this.#opts = opts;
    this.#minGap = opts.minReloadGapMs ?? DEFAULT_MIN_RELOAD_GAP_MS;
  }

  get canReload(): boolean {
    return Boolean(this.#opts.npmContainer) && fs.existsSync(this.#opts.dockerSocket);
  }

  /** Whether we can actually write the deny file (perms on the custom dir). */
  get canWrite(): boolean {
    try {
      fs.mkdirSync(this.#opts.customDir, { recursive: true });
      fs.accessSync(this.#opts.customDir, fs.constants.W_OK);
      return true;
    } catch {
      return false;
    }
  }

  get status(): EnforcerStatus {
    return { ...this.#status, pending: this.#status.pending || this.#running !== null };
  }

  /**
   * Write the deny file from the current list and queue a reload. `urgent`
   * reloads as soon as any running reload finishes instead of waiting out the
   * minimum gap: for an operator's own ban or unban, which they expect to
   * apply now and which are too rare to cause reload churn.
   */
  async sync(ips: string[], opts: { urgent?: boolean } = {}): Promise<void> {
    const { customDir, log } = this.#opts;
    try {
      fs.mkdirSync(customDir, { recursive: true });
    } catch (err) {
      log("ban enforce: cannot create custom dir", { customDir, err });
      return;
    }
    const safe = ips.filter(isValidBanTarget);
    const body = BAN_HEADER + safe.map((ip) => `deny ${ip};`).join("\n") + "\n";
    const target = path.join(customDir, BAN_FILENAME);

    this.#ensureInclude(NPM_INCLUDE_PATH, INCLUDE_LINE);
    // Skip the write + reload when nothing changed, so repeated syncs (boot,
    // reconcile, batched bans) cost nothing under a sustained attack.
    if (this.#write(target, body)) this.#queueReload(opts.urgent);
  }

  /**
   * Write the never-served paths snippet: a regex location returning 444, or
   * an empty (comment-only) file when blocking is off. The file is written
   * before the include is added, since nginx refuses to load a config that
   * includes a missing file. `regex` must come from blockedPathsRegex(), whose
   * character whitelist keeps it from escaping the location directive.
   */
  async syncBlockedPaths(regex: string | null): Promise<void> {
    const target = path.join(this.#opts.customDir, BLOCKED_FILENAME);
    const body =
      BLOCKED_HEADER + (regex ? `location ~* "${regex}" {\n  return 444;\n}\n` : "");
    const changed = this.#write(target, body);
    if (!fs.existsSync(target)) return; // write failed; never include a missing file
    const included = this.#ensureInclude(BLOCKED_INCLUDE_PATH, BLOCKED_INCLUDE_LINE);
    if (changed || included) this.#queueReload();
  }

  /** Queue a reload regardless of whether anything changed. */
  requestReload(): void {
    this.#queueReload();
  }

  /**
   * Resolve once no reload is queued or running, or after `timeoutMs`,
   * whichever comes first. Unlike settle(), it does not jump the queue.
   */
  async waitIdle(timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while ((this.#timer || this.#running) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
  }

  /** Resolves once any queued or running reload has finished. For tests and shutdown. */
  async settle(): Promise<void> {
    while (this.#timer || this.#running) {
      if (this.#timer) {
        clearTimeout(this.#timer);
        this.#timer = null;
        await this.#runReload();
      } else {
        await this.#running;
      }
    }
  }

  /**
   * Atomically replace a managed file. Returns true if its content changed.
   * Content nginx has already rejected is not written again.
   */
  #write(target: string, body: string): boolean {
    let existing: string | null = null;
    try {
      existing = fs.readFileSync(target, "utf8");
    } catch {
      existing = null;
    }
    // Until nginx -t has vouched for a version, treat what was on disk before
    // our first write as good: it is most likely what nginx is running, and
    // rolling back to it beats rolling back to an empty ban list.
    if (existing !== null && !this.#lastGood.has(target)) this.#lastGood.set(target, existing);
    if (existing === body) return false;
    if (this.#rejected.get(target) === body) return false;
    try {
      fs.mkdirSync(path.dirname(target), { recursive: true });
      const tmp = `${target}.tmp`;
      fs.writeFileSync(tmp, body, { mode: 0o644 });
      fs.renameSync(tmp, target);
      return true;
    } catch (err) {
      this.#opts.log("ban enforce: cannot write snippet", { target, err });
      return false;
    }
  }

  /**
   * Make sure NPM's per-host config includes one of our snippets. Returns true
   * when the include line was added just now.
   */
  #ensureInclude(includePath: string, includeLine: string): boolean {
    const { customDir, log } = this.#opts;
    const serverProxy = path.join(customDir, "server_proxy.conf");
    try {
      let current = "";
      if (fs.existsSync(serverProxy)) current = fs.readFileSync(serverProxy, "utf8");
      if (current.includes(includePath)) return false; // already included
      const next =
        (current.trimEnd() ? current.trimEnd() + "\n" : "") + includeLine + "\n";
      fs.writeFileSync(serverProxy, next, { mode: 0o644 });
      log("ban enforce: added include to server_proxy.conf", { includePath });
      return true;
    } catch (err) {
      log("ban enforce: cannot update server_proxy.conf", { serverProxy, err });
      return false;
    }
  }

  // --- reload queue ---------------------------------------------------------

  #queueReload(urgent = false): void {
    if (!this.canReload) return;
    this.#dirty = true;
    this.#status.pending = true;
    if (urgent) this.#urgent = true;
    if (this.#running) return; // picked up when that finishes
    if (this.#timer) {
      if (!urgent) return; // already queued
      // Pull a queued reload forward rather than wait out the gap.
      clearTimeout(this.#timer);
      this.#timer = null;
    }
    const wait = this.#urgent
      ? 0
      : Math.max(0, this.#lastAttempt + this.#minGap - Date.now());
    this.#timer = setTimeout(() => {
      this.#timer = null;
      void this.#runReload();
    }, wait);
    this.#timer.unref?.();
  }

  #runReload(): Promise<void> {
    this.#running ??= this.#testAndReload().finally(() => {
      this.#running = null;
      if (this.#dirty) this.#queueReload(this.#urgent);
      else this.#status.pending = false;
    });
    return this.#running;
  }

  async #testAndReload(): Promise<void> {
    const { log } = this.#opts;
    this.#dirty = false;
    this.#urgent = false;
    this.#lastAttempt = Date.now();
    try {
      const id = await this.#resolveContainer();
      if (!id) {
        this.#setStatus(false, `NPM container "${this.#opts.npmContainer}" not found`);
        log("ban enforce: NPM container not found", { npmContainer: this.#opts.npmContainer });
        return;
      }

      let test = await this.#nginxTest(id);
      let note: string | null = null;
      if (test.verdict === "failed") {
        const rolledBack = this.#rollBack();
        const retest = rolledBack.length ? await this.#nginxTest(id) : test;
        if (retest.verdict === "failed") {
          // Our snippets were not the problem: put them back and leave nginx
          // running its current config until the real fault is fixed.
          this.#undoRollBack(rolledBack);
          this.#setStatus(false, `nginx config test failed: ${lastLines(test.output)}`);
          log("ban enforce: nginx -t failed, not reloading", { output: test.output });
          return;
        }
        note = `nginx rejected an updated snippet, so the previous version was kept: ${lastLines(test.output)}`;
        log("ban enforce: rolled back rejected snippet", {
          files: rolledBack.map((r) => path.basename(r.file)),
          output: test.output,
        });
        test = retest;
      }
      if (test.verdict === "ok") this.#rememberGood();

      // Detached: the reload needs no output, and this is the call shape
      // that has always worked through the socket proxy.
      await this.#exec(id, ["nginx", "-s", "reload"], { detach: true });
      if (note) this.#setStatus(false, note);
      else if (test.verdict === "unknown") {
        this.#setStatus(true, "Reloaded; nginx -t output could not be read, so the config was not pre-checked");
      } else this.#setStatus(true, null);
      log("ban enforce: reloaded nginx", { container: this.#opts.npmContainer });
    } catch (err) {
      this.#setStatus(false, `reload failed: ${err instanceof Error ? err.message : String(err)}`);
      log("ban enforce: nginx reload failed", { err });
    }
  }

  #setStatus(ok: boolean, message: string | null): void {
    this.#status = { pending: false, lastReloadTs: Date.now(), ok, message };
  }

  #managedFiles(): Array<{ file: string; empty: string }> {
    const dir = this.#opts.customDir;
    return [
      { file: path.join(dir, BAN_FILENAME), empty: BAN_HEADER },
      { file: path.join(dir, BLOCKED_FILENAME), empty: BLOCKED_HEADER },
    ];
  }

  #rememberGood(): void {
    for (const { file } of this.#managedFiles()) {
      try {
        this.#lastGood.set(file, fs.readFileSync(file, "utf8"));
      } catch {
        // Not written yet: nothing to remember.
      }
    }
  }

  /**
   * Put each managed file that changed since nginx last accepted it back to
   * that version (or to an empty snippet if none was ever accepted). Returns
   * what was replaced so the caller can undo it.
   */
  #rollBack(): Array<{ file: string; replaced: string }> {
    const out: Array<{ file: string; replaced: string }> = [];
    for (const { file, empty } of this.#managedFiles()) {
      let current: string;
      try {
        current = fs.readFileSync(file, "utf8");
      } catch {
        continue;
      }
      const good = this.#lastGood.get(file) ?? empty;
      if (current === good) continue;
      fs.writeFileSync(file, good, { mode: 0o644 });
      this.#rejected.set(file, current);
      out.push({ file, replaced: current });
    }
    return out;
  }

  #undoRollBack(rolledBack: Array<{ file: string; replaced: string }>): void {
    for (const { file, replaced } of rolledBack) {
      fs.writeFileSync(file, replaced, { mode: 0o644 });
      this.#rejected.delete(file);
    }
  }

  /**
   * Run `nginx -t`. Reading its output needs the exec's attached stream,
   * which a socket proxy might not pass through; if it cannot be read, the
   * verdict is "unknown" and the reload goes ahead unchecked, as it did
   * before tests existed, rather than bans silently never applying.
   */
  async #nginxTest(id: string): Promise<TestResult> {
    try {
      const output = await this.#exec(id, ["nginx", "-t"]);
      return { verdict: parseNginxTest(output), output };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.#opts.log("ban enforce: could not read nginx -t output", { err: msg });
      return { verdict: "unknown", output: "" };
    }
  }

  /** Run a command in the NPM container and return its combined output. */
  async #exec(id: string, cmd: string[], opts: { detach?: boolean } = {}): Promise<string> {
    const exec = await this.#docker<{ Id: string }>(
      "POST",
      `/containers/${encodeURIComponent(id)}/exec`,
      { AttachStdout: true, AttachStderr: true, Cmd: cmd },
    );
    const raw = await this.#dockerRaw("POST", `/exec/${exec.Id}/start`, {
      Detach: Boolean(opts.detach),
      Tty: false,
    });
    return demuxDockerStream(raw);
  }

  /**
   * Resolve the configured value to a real container id. Accepts either the
   * exact container name/id or a Compose *service* name (e.g. "app"), since the
   * service name is usually not the container name.
   */
  async #resolveContainer(): Promise<string | null> {
    const want = this.#opts.npmContainer;
    const list = await this.#docker<
      Array<{ Id: string; Names?: string[]; Labels?: Record<string, string> }>
    >("GET", "/containers/json", null);
    const match = list.find(
      (c) =>
        c.Names?.some((n) => n === `/${want}` || n === want) ||
        c.Labels?.["com.docker.compose.service"] === want,
    );
    return match?.Id ?? null;
  }

  async #docker<T = unknown>(method: string, urlPath: string, payload: unknown): Promise<T> {
    const raw = await this.#dockerRaw(method, urlPath, payload);
    try {
      return (raw.length ? JSON.parse(raw.toString("utf8")) : {}) as T;
    } catch {
      return {} as T;
    }
  }

  #dockerRaw(method: string, urlPath: string, payload: unknown): Promise<Buffer> {
    const data = payload === null ? "" : JSON.stringify(payload);
    return new Promise<Buffer>((resolve, reject) => {
      const req = http.request(
        {
          socketPath: this.#opts.dockerSocket,
          method,
          path: urlPath,
          timeout: this.#opts.dockerTimeoutMs ?? DOCKER_TIMEOUT_MS,
          headers: data
            ? {
                "Content-Type": "application/json",
                "Content-Length": Buffer.byteLength(data),
              }
            : {},
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("end", () => {
            const body = Buffer.concat(chunks);
            if ((res.statusCode ?? 500) >= 400) {
              reject(new Error(`docker ${res.statusCode}: ${body.toString("utf8").slice(0, 200)}`));
              return;
            }
            resolve(body);
          });
          res.on("error", reject);
        },
      );
      req.on("timeout", () => req.destroy(new Error("docker request timed out")));
      req.on("error", reject);
      if (data) req.write(data);
      req.end();
    });
  }
}

/** Classify `nginx -t` output. */
export function parseNginxTest(output: string): TestResult["verdict"] {
  if (/test is successful/i.test(output)) return "ok";
  if (/test failed|\[emerg\]/i.test(output)) return "failed";
  return "unknown";
}

/**
 * Docker multiplexes an exec's stdout and stderr into frames of an 8-byte
 * header (stream type, 3 zero bytes, big-endian length) then the payload.
 * Anything that does not look like that is returned as plain text.
 */
export function demuxDockerStream(buf: Buffer): string {
  let out = "";
  let i = 0;
  while (i + 8 <= buf.length) {
    const type = buf[i];
    if (type === undefined || type > 2 || buf[i + 1] || buf[i + 2] || buf[i + 3]) {
      return buf.toString("utf8");
    }
    const len = buf.readUInt32BE(i + 4);
    out += buf.subarray(i + 8, i + 8 + len).toString("utf8");
    i += 8 + len;
  }
  return i === 0 ? buf.toString("utf8") : out;
}

function lastLines(output: string): string {
  return output.trim().split("\n").slice(-3).join(" ").slice(0, 500);
}
