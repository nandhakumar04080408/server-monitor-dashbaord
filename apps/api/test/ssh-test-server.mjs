// Dev-only: a tiny SSH server that runs exec requests with local bash — lets you test the real SSH path without sshd.
// Usage: node test/ssh-test-server.mjs 2222   (user: tester / password: secret, or the key written to /tmp/omn_test_key)
import ssh2 from "ssh2";
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
const { Server, utils } = ssh2;
const port = Number(process.argv[2] ?? 2222);
const host = utils.generateKeyPairSync("ed25519");
const client = utils.generateKeyPairSync("ed25519");
writeFileSync("/tmp/omn_test_key", client.private, { mode: 0o600 });
const allowedPub = utils.parseKey(client.public);

new Server({ hostKeys: [host.private] }, (c) => {
  c.on("authentication", (ctx) => {
    if (ctx.username !== "tester") return ctx.reject();
    if (ctx.method === "password" && ctx.password === "secret") return ctx.accept();
    if (ctx.method === "publickey" && ctx.key.algo === allowedPub.type && Buffer.compare(ctx.key.data, allowedPub.getPublicSSH()) === 0) return ctx.accept();
    ctx.reject(["password", "publickey"]);
  });
  c.on("ready", () => c.on("session", (accept) => {
    const s = accept();
    s.on("exec", (acc, _rej, info) => {
      const ch = acc();
      const p = spawn("bash", ["-c", info.command], { detached: true });
      p.stdout.pipe(ch, { end: false }); p.stderr.pipe(ch.stderr, { end: false }); ch.pipe(p.stdin);
      p.on("close", (code) => { try { ch.exit(code ?? 0); ch.end(); } catch {} });
      ch.on("close", () => { try { process.kill(-p.pid, "SIGTERM"); } catch {} });
    });
  }));
  c.on("error", () => {});
}).listen(port, "127.0.0.1", () => console.log(`test sshd on ${port}`));
