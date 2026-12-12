import { describe, it, expect, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {
  BanEnforcer,
  demuxDockerStream,
  parseNginxTest,
} from "../src/bans/enforcer.js";

function frame(type: number, text: string): Buffer {
  const payload = Buffer.from(text);
  const header = Buffer.alloc(8);
  header[0] = type;
  header.writeUInt32BE(payload.length, 4);
  return Buffer.concat([header, payload]);
}

describe("docker exec output", () => {
  it("demultiplexes stdout and stderr frames", () => {
    const buf = Buffer.concat([frame(2, "nginx: syntax is ok\n"), frame(1, "done\n")]);
    expect(demuxDockerStream(buf)).toBe("nginx: syntax is ok\ndone\n");
  });
  it("passes plain (TTY) output through", () => {
    expect(demuxDockerStream(Buffer.from("plain text output"))).toBe("plain text output");
  });
  it("classifies nginx -t", () => {
    expect(parseNginxTest("nginx: configuration file /etc/nginx/nginx.conf test is successful")).toBe("ok");
    expect(parseNginxTest('nginx: [emerg] invalid parameter "x" in /data/nginx/custom/a.conf:2')).toBe("failed");
    expect(parseNginxTest("nginx: configuration file /etc/nginx/nginx.conf test failed")).toBe("failed");
    expect(parseNginxTest("")).toBe("unknown");
  });
});

/**
 * A stand-in for the Docker API on a unix socket. `nginx -t` fails whenever
 * the ban file contains a line matching `poison`, mimicking nginx rejecting
 * a snippet; `fail` makes every test fail, as if the fault were elsewhere.
 */
class FakeDocker {
  server: http.Server;
  socket: string;
  commands: string[] = [];
  poison: RegExp | null = null;
  fail = false;
  /** Never answer an attached `nginx -t`, like a proxy that drops the stream. */
  hangTest = false;
  #execs = new Map<string, string[]>();
  #n = 0;

  constructor(dir: string, private customDir: string) {
    this.socket = path.join(dir, "docker.sock");
    this.server = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => this.#route(req, res, body));
    });
  }

  listen(): Promise<void> {
    return new Promise((r) => this.server.listen(this.socket, r));
  }
  close(): Promise<void> {
    this.server.closeAllConnections();
    return new Promise((r) => this.server.close(() => r()));
  }

  #route(req: http.IncomingMessage, res: http.ServerResponse, body: string) {
    const url = req.url ?? "";
    if (url === "/containers/json") {
      res.end(JSON.stringify([{ Id: "abc123", Names: ["/npm-app"] }]));
      return;
    }
    const create = url.match(/^\/containers\/([^/]+)\/exec$/);
    if (create) {
      const id = `exec${++this.#n}`;
      this.#execs.set(id, (JSON.parse(body) as { Cmd: string[] }).Cmd);
      res.end(JSON.stringify({ Id: id }));
      return;
    }
    const start = url.match(/^\/exec\/([^/]+)\/start$/);
    if (start) {
      const cmd = this.#execs.get(start[1]!) ?? [];
      this.commands.push(cmd.join(" "));
      res.setHeader("Content-Type", "application/vnd.docker.raw-stream");
      if (cmd[1] === "-t" && this.hangTest) return;
      if (cmd[1] === "-t") {
        const bans = fs.readFileSync(path.join(this.customDir, "proxylogs-bans.conf"), "utf8");
        const bad = this.fail || (this.poison !== null && this.poison.test(bans));
        res.end(
          frame(
            2,
            bad
              ? "nginx: [emerg] bad thing in /data/nginx/custom/proxylogs-bans.conf:2\nnginx: configuration file /etc/nginx/nginx.conf test failed\n"
              : "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful\n",
          ),
        );
      } else {
        res.end(frame(2, "signal process started\n"));
      }
      return;
    }
    res.statusCode = 404;
    res.end("{}");
  }
}

describe("BanEnforcer reloads", () => {
  let dir: string;
  let customDir: string;
  let docker: FakeDocker;
  let enforcer: BanEnforcer;

  beforeEach(async () => {
    // Unix socket paths are length-limited, so keep the dir short.
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "enf-"));
    customDir = path.join(dir, "custom");
    docker = new FakeDocker(dir, customDir);
    await docker.listen();
    enforcer = new BanEnforcer({
      customDir,
      dockerSocket: docker.socket,
      npmContainer: "npm-app",
      log: () => {},
      minReloadGapMs: 50,
    });
  });
  afterEach(async () => {
    await enforcer.settle();
    await docker.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const banFile = () => fs.readFileSync(path.join(customDir, "proxylogs-bans.conf"), "utf8");

  it("tests the config before reloading", async () => {
    await enforcer.sync(["198.51.100.1"]);
    await enforcer.settle();
    expect(docker.commands).toEqual(["nginx -t", "nginx -s reload"]);
    expect(enforcer.status).toMatchObject({ ok: true, message: null, pending: false });
  });

  it("folds changes made inside the gap into one reload", async () => {
    await enforcer.sync(["198.51.100.1"]);
    await enforcer.sync(["198.51.100.1", "198.51.100.2"]);
    await enforcer.sync(["198.51.100.1", "198.51.100.2", "198.51.100.3"]);
    await enforcer.settle();
    expect(docker.commands.filter((c) => c.endsWith("reload"))).toHaveLength(1);
    expect(banFile()).toContain("deny 198.51.100.3;");
  });

  it("rolls back a snippet nginx rejects and keeps the last good one", async () => {
    await enforcer.sync(["198.51.100.1"]);
    await enforcer.settle();

    docker.poison = /198\.51\.100\.66/;
    await enforcer.sync(["198.51.100.1", "198.51.100.66"]);
    await enforcer.settle();

    expect(banFile()).toContain("deny 198.51.100.1;");
    expect(banFile()).not.toContain("198.51.100.66");
    expect(enforcer.status.ok).toBe(false);
    expect(enforcer.status.message).toContain("previous version was kept");
    // The rolled-back (good) config was still reloaded.
    expect(docker.commands.at(-1)).toBe("nginx -s reload");

    // The same rejected list is not written straight back on the next sync...
    const before = docker.commands.length;
    await enforcer.sync(["198.51.100.1", "198.51.100.66"]);
    await enforcer.settle();
    expect(docker.commands.length).toBe(before);
    // ...but a different list is.
    docker.poison = null;
    await enforcer.sync(["198.51.100.1", "198.51.100.2"]);
    await enforcer.settle();
    expect(banFile()).toContain("deny 198.51.100.2;");
    expect(enforcer.status.ok).toBe(true);
  });

  it("leaves its files and nginx alone when the fault is elsewhere", async () => {
    docker.fail = true;
    await enforcer.sync(["198.51.100.1"]);
    await enforcer.settle();
    expect(banFile()).toContain("deny 198.51.100.1;");
    expect(docker.commands).not.toContain("nginx -s reload");
    expect(enforcer.status.ok).toBe(false);
    expect(enforcer.status.message).toContain("config test failed");
  });

  it("still reloads when nginx -t output cannot be read", async () => {
    docker.hangTest = true;
    const quick = new BanEnforcer({
      customDir,
      dockerSocket: docker.socket,
      npmContainer: "npm-app",
      log: () => {},
      minReloadGapMs: 0,
      dockerTimeoutMs: 200,
    });
    await quick.sync(["198.51.100.1"]);
    await quick.settle();
    expect(docker.commands.at(-1)).toBe("nginx -s reload");
    expect(quick.status.ok).toBe(true);
    expect(quick.status.message).toContain("not pre-checked");
  });

  it("reports a missing container", async () => {
    const other = new BanEnforcer({
      customDir,
      dockerSocket: docker.socket,
      npmContainer: "nope",
      log: () => {},
      minReloadGapMs: 0,
    });
    await other.sync(["198.51.100.1"]);
    await other.settle();
    expect(other.status).toMatchObject({ ok: false });
    expect(other.status.message).toContain("not found");
  });
});
