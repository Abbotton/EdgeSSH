// 独立 SSH 服务只监听本机，真实交换版本、密钥和凭据，跳板只转发到下一台测试服务。
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { createConnection } from 'node:net';
import { Readable, Writable } from 'node:stream';
import { build } from 'esbuild';
import ssh2 from '../cli/node_modules/ssh2/lib/index.js';

const bundle = await build({ entryPoints: ['src/backend/session.ts'], bundle: true, format: 'esm', platform: 'neutral', write: false });
const { SSHSession } = await import('data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].text).toString('base64'));

// Windows 上主动断开嵌套连接时，另一端可能在最后一帧写完前收到 TCP 重置。
function checkDisconnect(error) {
  if (!['ECONNRESET', 'ECONNABORTED', 'EPIPE'].includes(error.code)) throw error;
}

async function server(t, name, onAuth, next) {
  const key = ssh2.utils.generateKeyPairSync('ecdsa', { bits: 256 });
  const fingerprint = 'SHA256:' + createHash('sha256').update(Buffer.from(key.public.split(' ')[1], 'base64')).digest('base64').replace(/=+$/, '');
  const connections = new Set();
  const actions = [];
  const listener = new ssh2.Server({ hostKeys: [key.private] }, client => {
    connections.add(client);
    client.on('error', checkDisconnect);
    client.on('close', () => connections.delete(client));
    client.on('authentication', ctx => {
      assert.equal(ctx.username, name);
      assert.equal(ctx.password, name + '-test');
      actions.push('auth');
      onAuth(ctx);
    });
    client.on('tcpip', (accept, reject, info) => {
      actions.push('direct-tcpip');
      assert.equal(info.destIP, '127.0.0.1');
      assert.equal(info.destPort, next.port);
      const socket = createConnection(next.port, '127.0.0.1', () => {
        const channel = accept();
        channel.on('error', checkDisconnect);
        channel.pipe(socket).pipe(channel);
        channel.on('close', () => socket.destroy());
      });
      socket.on('error', checkDisconnect);
    });
    client.on('session', accept => {
      actions.push('session');
      accept().on('exec', (accept, reject, info) => {
        assert.equal(info.command, 'fixture');
        actions.push('exec');
        const stream = accept();
        stream.write('nested-ok');
        stream.exit(0);
        stream.end();
      });
    });
  });
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  t.after(async () => {
    const stopped = once(listener, 'close');
    for (const client of connections) client.end();
    listener.close();
    await stopped;
  });
  const port = listener.address().port;
  const config = { host: '127.0.0.1', port, username: name, authMethod: 'password', password: name + '-test', expectedFingerprint: fingerprint };
  return { port, config, actions };
}

async function connect(t, target, hops) {
  const socket = createConnection((hops[0] ?? target).port, '127.0.0.1');
  await once(socket, 'connect');
  const closed = Promise.withResolvers();
  const messages = [];
  const session = new SSHSession({
    readyState: WebSocket.OPEN,
    send: value => messages.push(JSON.parse(value)),
    close: code => closed.resolve(code),
  }, {
    readable: Readable.toWeb(socket), writable: Writable.toWeb(socket), close: () => socket.destroy(),
  }, { ...target.config, mode: 'exec', command: 'fixture', timeoutMs: 8000 },
  hops.map(hop => ({ config: hop.config, nextAddress: '127.0.0.1' })));
  t.after(() => session.close(true));
  return { session, messages, closed: closed.promise };
}

for (const count of [0, 2]) {
  test('SSH exec waits for final authentication through ' + count + ' jump hosts', { timeout: 12000 }, async t => {
    const auth = Promise.withResolvers();
    const target = await server(t, 'target', auth.resolve);
    const hops = [];
    for (let i = 0; i < count; i++) hops.unshift(await server(t, 'hop' + i, ctx => ctx.accept(), hops[0] ?? target));
    const { session, messages, closed } = await connect(t, target, hops);
    let started = false;
    const start = session.start().then(() => { started = true; });
    const ctx = await Promise.race([auth.promise, start.then(() => assert.fail('premature start'))]);
    assert.equal(started, false);
    assert.equal(messages.some(m => m.type === 'ready' || m.type.endsWith('_attach')), false);
    assert.deepEqual(messages.filter(m => m.type === 'host_key').map(m => m.fingerprint), [target.config.expectedFingerprint]);
    ctx.accept();
    await start;
    assert.equal(await closed, 1000);
    assert.deepEqual(target.actions, ['auth', 'session', 'exec']);
    for (const hop of hops) assert.deepEqual(hop.actions, ['auth', 'direct-tcpip']);
    assert.equal(messages.filter(m => m.type === 'ready').length, 1);
    assert.equal(Buffer.from(messages.find(m => m.type === 'exec_output').data, 'base64').toString(), 'nested-ok');
    assert.equal(messages.find(m => m.type === 'exec_result').exitCode, 0);
  });
}

test('a mismatched jump fingerprint stops before authentication or target connection', { timeout: 10000 }, async t => {
  const target = await server(t, 'target', ctx => ctx.accept());
  const jump = await server(t, 'jump', ctx => ctx.accept(), target);
  jump.config.expectedFingerprint = target.config.expectedFingerprint;
  const { session, messages, closed } = await connect(t, target, [jump]);
  await assert.rejects(session.start(), { name: 'SSHAuthDefectError' });
  assert.equal(await closed, 4001);
  assert.deepEqual(jump.actions, []);
  assert.deepEqual(target.actions, []);
  assert.deepEqual(messages.map(m => m.type), ['error']);
});
