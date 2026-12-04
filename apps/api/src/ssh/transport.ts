import { Client, type ConnectConfig, type ClientChannel } from "ssh2";
import { spawn, type ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import { StringDecoder } from "node:string_decoder";

export interface ServerAuth {
  host: string;
  port: number;
  username: string;
  authType: "key" | "password" | "local";
  secret: string | null;        // password or PEM text
  passphrase: string | null;
  sudoMode: "none" | "nopasswd" | "password";
  sudoPassword: string | null;  // falls back to SSH password when empty
}

export interface ExecResult { stdout: string; stderr: string; code: number | null }

/** A running remote command whose output is streamed line by line. */
export class RemoteStream extends EventEmitter {
  private buf = "";
  // a UTF-8 character split across two chunks stays whole
  private dec = new StringDecoder("utf8");
  constructor(private killer: () => void) { super(); }
  pushData(chunk: Buffer | string) {
    // split once per chunk (not once per line): days of log history stream through here
    const parts = (this.buf + (typeof chunk === "string" ? chunk : this.dec.write(chunk))).split("\n");
    this.buf = parts.pop() ?? "";
    for (const l of parts) this.emit("line", l.endsWith("\r") ? l.slice(0, -1) : l);
  }
  pushErr(chunk: Buffer | string) { this.emit("stderr", chunk.toString()); }
  finish(code: number | null) {
    this.buf += this.dec.end();
    if (this.buf) this.emit("line", this.buf);
    this.buf = "";
    this.emit("close", code);
  }
  kill() { try { this.killer(); } catch { /* ignore */ } }
}

export const shQuote = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

/**
 * One connection per server. SSH via ssh2 (persistent, multiplexed channels, keep-alive)
 * or "local" (runs on the machine hosting the API).
 */
export class Transport {
  private client: Client | null = null;
  private connecting: Promise<void> | null = null;
  private alive = false;

  constructor(public auth: ServerAuth) {}

  get isLocal() { return this.auth.authType === "local"; }

  private assertLocalSupported() {
    if (this.isLocal && process.platform !== "linux")
      throw new Error(`"This machine" monitoring needs Linux (dashboard is running on ${process.platform}). Add the server over SSH instead.`);
  }

  async connect(): Promise<void> {
    if (this.isLocal || this.alive) return;
    if (this.connecting) return this.connecting;
    this.connecting = new Promise<void>((resolve, reject) => {
      const c = new Client();
      const cfg: ConnectConfig = {
        host: this.auth.host,
        port: this.auth.port,
        username: this.auth.username,
        readyTimeout: 15000,
        keepaliveInterval: 10000,
        keepaliveCountMax: 3,
      };
      if (this.auth.authType === "key") {
        cfg.privateKey = this.auth.secret ?? undefined;
        if (this.auth.passphrase) cfg.passphrase = this.auth.passphrase;
      } else {
        cfg.password = this.auth.secret ?? undefined;
        cfg.tryKeyboard = true;
      }
      c.on("keyboard-interactive", (_n, _i, _l, prompts, finish) => finish(prompts.map(() => this.auth.secret ?? "")));
      c.once("ready", () => { this.client = c; this.alive = true; this.connecting = null; resolve(); });
      // Must be `on`, not `once`: ssh2 can emit several errors on one connection (keepalive timeout,
      // then ECONNRESET). An 'error' with no listener throws and would crash the whole dashboard process.
      c.on("error", (e) => {
        this.connecting = null; this.alive = false;
        if (this.client === c) this.client = null;
        reject(e);   // no-op once the connect promise has settled
      });
      c.on("close", () => { this.alive = false; this.client = null; });
      c.connect(cfg);
    });
    return this.connecting;
  }

  close() {
    this.alive = false;
    this.client?.end();
    this.client = null;
  }

  /** Wrap a command so it runs with the configured sudo strategy. Returns [command, stdinPrefix]. */
  wrapSudo(cmd: string, useSudo: boolean, mode = this.auth.sudoMode): [string, string | null] {
    if (!useSudo || mode === "none") return [cmd, null];
    const inner = `bash -c ${shQuote(cmd)}`;
    if (mode === "nopasswd") return [`if [ "$(id -u)" -eq 0 ]; then ${inner}; else sudo -n ${inner}; fi`, null];
    const pw = this.auth.sudoPassword || (this.auth.authType === "password" ? this.auth.secret : "") || "";
    return [`if [ "$(id -u)" -eq 0 ]; then ${inner}; else sudo -S -p '' ${inner}; fi`, pw + "\n"];
  }

  async exec(cmd: string, opts: { sudo?: boolean; timeoutMs?: number; stdin?: string } = {}): Promise<ExecResult> {
    const [full, sudoIn] = this.wrapSudo(cmd, !!opts.sudo);
    const input = (sudoIn ?? "") + (opts.stdin ?? "");
    const timeoutMs = opts.timeoutMs ?? 30000;

    if (this.isLocal) {
      this.assertLocalSupported();
      return new Promise((resolve) => {
        const p = spawn("bash", ["-c", full], { stdio: ["pipe", "pipe", "pipe"] });
        let out = "", err = "";
        const t = setTimeout(() => p.kill("SIGKILL"), timeoutMs);
        p.stdout.on("data", (d) => (out += d));
        p.stderr.on("data", (d) => (err += d));
        p.on("close", (code) => { clearTimeout(t); resolve({ stdout: out, stderr: err, code }); });
        if (input) p.stdin.write(input);
        p.stdin.end();
      });
    }

    await this.connect();
    return new Promise((resolve, reject) => {
      this.client!.exec(full, (err, ch) => {
        if (err) { this.alive = false; return reject(err); }
        let out = "", e = "", exitCode: number | null = null;
        const t = setTimeout(() => { try { ch.close(); } catch { /* */ } }, timeoutMs);
        ch.on("error", (er: Error) => { e += String(er?.message ?? er); });
        ch.on("data", (d: Buffer) => (out += d));
        ch.stderr.on("data", (d: Buffer) => (e += d));
        ch.on("exit", (code: number | null) => { exitCode = code ?? null; });
        ch.on("close", () => { clearTimeout(t); resolve({ stdout: out, stderr: e, code: exitCode }); });
        if (input) ch.write(input);
        ch.end();
      });
    });
  }

  async stream(cmd: string, opts: { sudo?: boolean; sudoMode?: ServerAuth["sudoMode"] } = {}): Promise<RemoteStream> {
    const [full, sudoIn] = this.wrapSudo(cmd, !!opts.sudo, opts.sudoMode);

    if (this.isLocal) {
      this.assertLocalSupported();
      const p: ChildProcess = spawn("bash", ["-c", full], { stdio: ["pipe", "pipe", "pipe"], detached: true });
      const rs = new RemoteStream(() => { try { process.kill(-p.pid!, "SIGTERM"); } catch { p.kill(); } });
      p.stdout!.on("data", (d) => rs.pushData(d));
      p.stderr!.on("data", (d) => rs.pushErr(d));
      p.on("close", (code) => rs.finish(code));
      if (sudoIn) p.stdin!.write(sudoIn);
      p.stdin!.end();
      return rs;
    }

    await this.connect();
    return new Promise((resolve, reject) => {
      this.client!.exec(full, (err, ch: ClientChannel) => {
        if (err) { this.alive = false; return reject(err); }
        const rs = new RemoteStream(() => { try { ch.signal("TERM"); } catch { /* */ } try { ch.close(); } catch { /* */ } });
        ch.on("error", (e: Error) => rs.pushErr(String(e?.message ?? e)));
        ch.on("data", (d: Buffer) => rs.pushData(d));
        ch.stderr.on("data", (d: Buffer) => rs.pushErr(d));
        let exitCode: number | null = null;
        ch.on("exit", (code: number | null) => { exitCode = code ?? null; });
        ch.on("close", () => rs.finish(exitCode));
        if (sudoIn) ch.write(sudoIn);
        ch.end();
        resolve(rs);
      });
    });
  }
}
