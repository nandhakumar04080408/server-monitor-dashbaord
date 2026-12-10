// Log streams on the monitored servers stay bounded: one tail per (server, log file) however often the settings are
// reloaded, nothing left running after a stop, shared SSH connections with a channel limit, and one command per live log
// view however many tabs show it. Runs without SSH: the remote commands are fakes that record whether they still run.
// Run: npx tsx --test test/streams.test.ts
import { test, after, mock } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DB_PATH = join(mkdtempSync(join(tmpdir(), "sm-streams-")), "test.db");
const { migrate, run } = await import("../src/db/index.js");
const { RemoteStream, Transport } = await import("../src/ssh/transport.js");
const { manager } = await import("../src/monitor/manager.js");
const { tailers } = await import("../src/omn/tailer.js");
const { liveLogs } = await import("../src/monitor/live-logs.js");
migrate(() => undefined);
after(() => setTimeout(() => process.exit(0), 50));

/** A fake remote command: `-F` (follow) runs until killed, anything else ends at once. */
interface Fake { cmd: string; running: boolean; stream: InstanceType<typeof RemoteStream> }
const fakes: Fake[] = [];
function fake(cmd: string, onEnd: () => void = () => undefined): InstanceType<typeof RemoteStream> {
  const f: Fake = { cmd, running: true, stream: null as any };
  const end = () => { if (!f.running) return; f.running = false; onEnd(); setImmediate(() => f.stream.finish(0)); };
  f.stream = new RemoteStream(end);
  fakes.push(f);
  if (!/ -F /.test(cmd)) end();
  return f.stream;
}
const running = (re: RegExp) => fakes.filter((f) => f.running && re.test(f.cmd)).length;
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

run("INSERT INTO servers(id, name, host, username, auth_type) VALUES (1, 'web', 'example.com', 'monitor', 'key')");

test("shared log connections: at most 8 channels each, 4 per server, freed when the streams end", async () => {
  const orig = Transport.prototype.stream;
  Transport.prototype.stream = async function (this: InstanceType<typeof Transport>, cmd: string) {
    this.channels++;
    return fake(cmd, () => { this.channels--; });
  };
  try {
    const streams = await Promise.all(Array.from({ length: 20 }, () => manager.logStream(1, () => ({ cmd: "tail -n0 -F /var/log/a.log", sudo: false }))));
    assert.deepEqual(manager.logPoolStatus(), [{ serverId: 1, connections: 3, channels: 20 }]);
    const more = await Promise.all(Array.from({ length: 12 }, () => manager.logStream(1, () => ({ cmd: "tail -n0 -F /var/log/a.log", sudo: false }))));
    assert.deepEqual(manager.logPoolStatus(), [{ serverId: 1, connections: 4, channels: 32 }]);
    await assert.rejects(manager.logStream(1, () => ({ cmd: "tail -n0 -F /var/log/a.log", sudo: false })), /too many log streams/);
    for (const s of [...streams, ...more]) s!.kill();
    assert.equal(manager.logPoolStatus()[0].channels, 0);
    assert.equal(await manager.logStream(999, () => ({ cmd: "x", sudo: false })), null, "unknown server: no stream");
  } finally {
    Transport.prototype.stream = orig;
    manager.closeLogPool(1);
  }
});

test("one tail per log file, whatever reloads run at once; stopped tails end on the server", async () => {
  const orig = manager.logStream.bind(manager);
  // a slow start, like an SSH connect: reloads overlap with starts
  manager.logStream = async (_id, spec) => { await wait(20); const s = spec({ auth: { sudoMode: "nopasswd" } } as any); return fake(s.cmd); };
  try {
    run(`INSERT INTO omn_services(id, name, server_id, log_path, log_files, path_regex) VALUES
         (11, 'search', 1, '/var/log/a.log', '[{"path":"/var/log/a.log","type":"access"}]', '^/search'),
         (12, 'orders', 1, '/var/log/a.log', '[{"path":"/var/log/a.log","type":"access"},{"path":"/var/log/b.log","type":"access"}]', '^/orders')`);
    const tailA = /tail -c \+.* -F '\/var\/log\/a\.log'/, tailB = /tail -c \+.* -F '\/var\/log\/b\.log'/;
    await Promise.all([tailers.startAll(), tailers.reload(), tailers.reload(), tailers.reload()]);
    await wait(50);
    assert.equal(running(tailA), 1, "a.log: one tail for both APIs");
    assert.equal(running(tailB), 1, "b.log: one tail");
    const started = fakes.filter((f) => tailA.test(f.cmd)).length;

    await tailers.reload();   // nothing changed: nothing restarted
    await wait(50);
    assert.equal(fakes.filter((f) => tailA.test(f.cmd)).length, started, "a plain reload keeps the running tails");

    await tailers.reload([12]);   // API 12 collected again: its files' tails start over (fresh history boundary), once
    await wait(80);
    assert.equal(running(tailA), 1);
    assert.equal(running(tailB), 1);

    run("UPDATE omn_services SET enabled=0 WHERE id=12");   // b.log no longer needed
    await tailers.reload();
    await wait(50);
    assert.equal(running(tailB), 0, "a tail no API needs is stopped");
    assert.equal(running(tailA), 1);

    run("UPDATE omn_services SET enabled=0");
    await tailers.reload();
    await wait(50);
    assert.equal(running(/ -F /), 0, "no tail left running");
  } finally {
    manager.logStream = orig;
  }
});

test("live log views: one command per log for all tabs, stopped after the last tab leaves", async () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    let opened = 0;
    const open = async () => { opened++; return fake("tail -n 200 -F /var/log/app.log"); };
    const got1: string[] = [], got2: string[] = [];
    const sub = (got: string[]) => ({ line: (l: string) => got.push(l), end: () => got.push("<end>"), error: (m: string) => got.push(`<error ${m}>`) });
    const off1 = liveLogs.subscribe(1, "app", 100, open, sub(got1));
    await Promise.resolve(); await Promise.resolve();
    const f = fakes[fakes.length - 1];
    f.stream.pushData("one\ntwo\n");
    const off2 = liveLogs.subscribe(1, "app", 100, open, sub(got2));
    assert.equal(opened, 1, "the second tab shares the running command");
    assert.deepEqual(got2, ["one", "two"], "a tab joining later sees the latest lines");
    off1(); off2();
    assert.equal(f.running, true, "kept a moment (page reload)");
    mock.timers.tick(10_001);
    assert.equal(f.running, false, "stopped after the last tab left");

    // every tab leaves while the command is still starting: it is stopped as soon as it is there
    let release!: () => void;
    const slow = () => new Promise<InstanceType<typeof RemoteStream>>((r) => { release = () => r(fake("journalctl -f")); });
    const off3 = liveLogs.subscribe(1, "slow", 100, slow, sub([]));
    off3();
    mock.timers.tick(10_001);
    release();
    await new Promise((r) => setImmediate(r));
    assert.equal(running(/journalctl/), 0);

    // a bounded number of different logs per server
    const errs: string[] = [];
    const offs = Array.from({ length: 7 }, (_, i) => liveLogs.subscribe(1, `log${i}`, 10, async () => fake(`tail -F /l${i}`), sub(errs)));
    assert.match(errs.join(), /6 different logs/);
    offs.forEach((o) => o());
    mock.timers.tick(10_001);
    await new Promise((r) => setImmediate(r));
    assert.equal(running(/tail -F \/l/), 0);
  } finally {
    mock.timers.reset();
  }
});
