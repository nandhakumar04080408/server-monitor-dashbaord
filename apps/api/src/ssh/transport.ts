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
 * A streamed command (tail -F, journalctl -f, the probe loop …) wrapped so it can never outlive its SSH channel.
 *
 * Why: closing an SSH channel (or sending it a signal) reaches only the login user's shell. A command started through
 * `sudo` keeps running as root — `tail -F` holding an inotify instance for ever, one more after every reconnect or restart
 * (sudo's use_pty keeps it from even getting SIGPIPE). So the guard keeps the channel's input open and, the moment it
 * ends — the stream stopped, the connection lost, the dashboard stopped or killed — sends TERM to the command's whole
 * process group. sudo (same real user, signalled from another process group) relays it to the root command.
 *
 * The command runs as a job with its own process group (`set -m`); its stdin is /dev/null (or the sudo password line,
 * read first by the guard so it never stays on the channel); its stdout/stderr are the channel's. Costs one `cat` per stream.
 */
export function guardedCommand(cmd: string, readPassword: boolean): string {
  const script = [
    readPassword ? "IFS= read -r SM_PW" : "",
    "set -m",
    readPassword ? `{ ${cmd}\n} <<<"$SM_PW" &` : `{ ${cmd}\n} </dev/null &`,
    "J=$!",
    readPassword ? "unset SM_PW" : "",
    // the channel's input ends → stop the command's process group
    "{ cat >/dev/null; kill -TERM -- -$J 2>/dev/null; } &",
    "W=$!",
    "exec 2>/dev/null",   // the guard's own job messages never reach the dashboard; the command keeps the real stderr
    "wait $J; S=$?",
    "kill -- -$W 2>/dev/null",
    "exit $S",
  ].filter(Boolean).join("\n");
  return `exec bash -c ${shQuote(script)}`;
}

/**
 * One connection per server. SSH via ssh2 (persistent, multiplexed channels, keep-alive)
 * or "local" (runs on the machine hosting the API).
 */
export class Transport {
  private client: Client | null = null;
  private connecting: Promise<void> | null = null;
  private alive = false;
  /** channels open on this connection now (sshd allows 10 per connection by default) */
  channels = 0;
  /** last time a channel closed (for idle shared connections) */
  idleSince = Date.now();
  private channelClosed() { this.channels = Math.max(0, this.channels - 1); if (!this.channels) this.idleSince = Date.now(); }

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

  /** Count a channel from the moment it is asked for (a shared connection is picked by its count), then connect. */
  private async openChannel(): Promise<Client> {
    this.channels++;
    try {
      await this.connect();
      if (!this.client) throw new Error("SSH connection closed");
      return this.client;
    } catch (e) { this.channelClosed(); throw e; }
  }

  /** A channel could not be opened. Only a dead connection is dropped (and opened again next time): one that just has no
   *  channel free (sshd MaxSessions) keeps running, so the commands already on it are never cut off — or left behind. */
  private channelFailed(e: unknown) {
    if (/not connected|no response|closed/i.test(String((e as Error)?.message ?? e))) this.close();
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

    const client = await this.openChannel();
    return new Promise((resolve, reject) => {
      const fail = (e: unknown) => { this.channelClosed(); reject(e); };
      try { client.exec(full, (err, ch) => {
        if (err) { this.channelFailed(err); return fail(err); }
        ch.once("close", () => this.channelClosed());
        let out = "", e = "", exitCode: number | null = null;
        const t = setTimeout(() => { try { ch.close(); } catch { /* */ } }, timeoutMs);
        ch.on("error", (er: Error) => { e += String(er?.message ?? er); });
        ch.on("data", (d: Buffer) => (out += d));
        ch.stderr.on("data", (d: Buffer) => (e += d));
        ch.on("exit", (code: number | null) => { exitCode = code ?? null; });
        ch.on("close", () => { clearTimeout(t); resolve({ stdout: out, stderr: e, code: exitCode }); });
        if (input) ch.write(input);
        ch.end();
      }); } catch (e) { this.channelFailed(e); fail(e); }
    });
  }

  /** Run a long-lived command and stream its output. It stops — on the server too, sudo or not — when the stream is
   *  killed, when the connection is lost, or when the dashboard stops (see guardedCommand). */
  async stream(cmd: string, opts: { sudo?: boolean; sudoMode?: ServerAuth["sudoMode"] } = {}): Promise<RemoteStream> {
    const [full, sudoIn] = this.wrapSudo(cmd, !!opts.sudo, opts.sudoMode);
    const guarded = guardedCommand(full, !!sudoIn);

    if (this.isLocal) {
      this.assertLocalSupported();
      const p: ChildProcess = spawn("bash", ["-c", guarded], { stdio: ["pipe", "pipe", "pipe"], detached: true });
      const rs = new RemoteStream(() => {
        try { p.stdin!.end(); } catch { /* */ }   // the guard stops the command
        setTimeout(() => { try { process.kill(-p.pid!, "SIGTERM"); } catch { /* already gone */ } }, 3000).unref();
      });
      p.stdout!.on("data", (d) => rs.pushData(d));
      p.stderr!.on("data", (d) => rs.pushErr(d));
      p.stdin!.on("error", () => { /* the command ended first */ });
      p.on("close", (code) => rs.finish(code));
      if (sudoIn) p.stdin!.write(sudoIn);
      return rs;   // stdin stays open: it is the command's lifeline
    }

    const client = await this.openChannel();
    return new Promise((resolve, reject) => {
      const fail = (e: unknown) => { this.channelClosed(); reject(e); };
      try { client.exec(guarded, (err, ch: ClientChannel) => {
        if (err) { this.channelFailed(err); return fail(err); }
        // end of input (EOF) is what stops the command on the server; close frees the channel
        const rs = new RemoteStream(() => { try { ch.end(); } catch { /* */ } try { ch.close(); } catch { /* */ } });
        ch.on("error", (e: Error) => rs.pushErr(String(e?.message ?? e)));
        ch.on("data", (d: Buffer) => rs.pushData(d));
        ch.stderr.on("data", (d: Buffer) => rs.pushErr(d));
        let exitCode: number | null = null;
        ch.on("exit", (code: number | null) => { exitCode = code ?? null; });
        ch.on("close", () => { this.channelClosed(); rs.finish(exitCode); });
        if (sudoIn) ch.write(sudoIn);   // the first line: read by the guard, handed to sudo
        resolve(rs);                    // the channel's input stays open: it is the command's lifeline
      }); } catch (e) { this.channelFailed(e); fail(e); }
    });
  }
}
