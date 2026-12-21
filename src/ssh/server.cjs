// Disposable loopback fixture. No shell, no user accounts or persistent keys.
const { Server, utils } = require('../../target/ssh-test/node_modules/ssh2');
const { randomBytes } = require('node:crypto');
const host = utils.generateKeyPairSync('rsa', { bits: 2048 });
const user = utils.generateKeyPairSync('rsa', { bits: 2048 });
const publicKey = utils.parseKey(user.public);
const secret = randomBytes(24).toString('hex');
let auths = 0;
const server = new Server({hostKeys: [host.private]}, client => {
  client.on('error', () => {});
  client.on('authentication', ctx => {
    auths++;
    if (ctx.username === 'delay') return;
    if (ctx.username !== 'tester') return ctx.reject();
    if (ctx.method === 'password' && ctx.password === secret) return ctx.accept();
    if (ctx.method === 'publickey' && ctx.key.data.equals(publicKey.getPublicSSH()) &&
        (!ctx.signature || publicKey.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true))
      return ctx.accept();
    ctx.reject();
  });
  client.on('ready', () => client.on('session', accept => {
    const session = accept();
    let cols, rows, term, timer;
    function resize(ok, _, info) {
      ({cols, rows} = info);
      if (term) term.resize(cols, rows);
      if (ok) ok();
    }
    session.on('pty', resize);
    session.on('window-change', resize);
    session.on('shell', accept => {
      const stream = accept();
      stream.on('error', () => {});
      stream.on('close', () => { clearInterval(timer); if (term) term.kill(); });
      stream.on('data', data => {
        if (term) return term.write(data.toString());
        switch (data.toString()) {
          case 'auths': return stream.write(String(auths));
          case 'size': return stream.write(rows + ' ' + cols);
          case 'load':
            timer = setInterval(() => {
              if (!stream.writableNeedDrain) stream.write('0123456789abcdef'.repeat(32) + '\r\n');
            }, 10);
            return;
          case 'vim':
          case 'stty': {
            const pty = require('../../target/ssh-test/node_modules/node-pty');
            const vim = data.toString() === 'vim';
            const bin = process.env.ProgramFiles + '\\Git\\usr\\bin\\';
            term = pty.spawn(bin + (vim ? 'vim.exe' : 'stty.exe'),
              vim ? ['-Nu', 'NONE', '-i', 'NONE', '-n', '-Z'] : ['size'], {cols, rows});
            term.onData(s => stream.write(s));
            term.onExit(e => { term = undefined; stream.write('DONE-' + e.exitCode); });
            return;
          }
          default: stream.write(data);
        }
      });
    });
  }));
});
server.listen(0, '127.0.0.1', () => {
  process.stdout.write([server.address().port, secret, Buffer.from(user.private).toString('base64')].join(' ') + '\n');
});
process.stdin.resume();
process.stdin.on('end', () => process.exit());
