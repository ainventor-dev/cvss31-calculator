'use strict';
// Run with Node and headless Firefox.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {pathToFileURL} = require('node:url');
const {once} = require('node:events');
const vm = require('node:vm');
const net = require('node:net');
const path = require('node:path');
const {spawn} = require('node:child_process');

const qa = fs.mkdtempSync(path.join(__dirname, '.qa-'));
const profile = path.join(qa, 'profile');
fs.mkdirSync(profile);
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const port = 20000 + Math.floor(Math.random() * 20000);
fs.writeFileSync(path.join(profile, 'user.js'), Object.entries({
  'marionette.port': port, 'browser.shell.checkDefaultBrowser': false,
  'datareporting.policy.dataSubmissionEnabled': false,
  'network.dns.disablePrefetch': true, 'network.predictor.enabled': false
}).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join('\n'));

let socket, buffer = Buffer.alloc(0), nextId = 1;
const waiting = new Map();

function onData(chunk) {
  buffer = Buffer.concat([buffer, chunk]);
  for (;;) {
    const colon = buffer.indexOf(':');
    if (colon < 0) return;
    const length = Number(buffer.subarray(0, colon));
    if (buffer.length < colon + 1 + length) return;
    const message = JSON.parse(buffer.subarray(colon + 1, colon + 1 + length));
    buffer = buffer.subarray(colon + 1 + length);
    if (!Array.isArray(message)) continue;
    const [, id, error, result] = message;
    const pending = waiting.get(id);
    waiting.delete(id);
    if (error) pending.reject(Error(error.error + ': ' + error.message));
    else pending.resolve(result);
  }
}

function send(name, params = {}) {
  const id = nextId++;
  const body = JSON.stringify([0, id, name, params]);
  socket.write(Buffer.byteLength(body) + ':' + body);
  return new Promise((resolve, reject) => waiting.set(id, {resolve, reject}));
}

async function connect() {
  for (let i = 0; i < 180; i++) {
    try {
      await new Promise((resolve, reject) => {
        socket = net.connect(port, '127.0.0.1');
        socket.once('connect', resolve);
        socket.once('error', reject);
      });
      socket.on('data', onData);
      socket.on('error', () => {});
      socket.on('close', () => {
        for (const pending of waiting.values()) pending.reject(Error('Firefox closed the Marionette connection.'));
        waiting.clear();
      });
      return;
    } catch { await sleep(500); }
  }
  throw Error('Firefox did not open its Marionette port.');
}

// Expected scores checked independently using FIRST §7.1, §7.4 and Appendix A.
const vectors = [
  ['AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', '9.8', 'Critical'],
  ['AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', '10.0', 'Critical'],
  ['AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N', '5.4', 'Medium'],
  ['AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', '7.8', 'High'],
  ['AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N', '3.1', 'Low'],
  ['AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N', '0.0', 'None'],
  ['AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:L/A:N', '5.5', 'Medium'],
  ['AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:N', '3.8', 'Low']
];
const execute = async (script, args = []) =>
  (await send('WebDriver:ExecuteScript', {script, args})).value;

async function main() {
  const snap = '/snap/firefox/current/usr/lib/firefox/firefox';
  const executable = process.env.FIREFOX || (fs.existsSync(snap) ? snap : 'firefox');
  const browser = spawn(executable, ['--headless', '--no-remote', '--marionette',
    '-remote-allow-system-access', '--profile', profile], {
    stdio: 'ignore', env: {...process.env, TMPDIR: qa, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1'}
  });
  const closed = once(browser, 'close');
  try {
    await connect();
    await send('WebDriver:NewSession', {capabilities: {alwaysMatch: {}}});
    await send('WebDriver:SetWindowRect', {width: 1200, height: 1050});
    const file = path.join(__dirname, 'index.html');
    const url = pathToFileURL(file).href;
    const html = fs.readFileSync(file, 'utf8');
    const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
    new vm.Script(script);
    const roundup = vm.runInNewContext(script.slice(
      script.indexOf('function roundup'), script.indexOf('function computeBase')) + '\nroundup');
    for (const [input, expected] of [[0.1 + 0.2, 0.3], [4.000001, 4], [4.00001, 4.1], [4.01, 4.1]]) {
      assert.equal(roundup(input), expected, 'FIRST Appendix A Roundup for ' + input);
    }
    assert.match(html, /Content-Security-Policy" content="default-src 'none';/);
    await send('WebDriver:Navigate', {url});

    const paste = vector => execute(
      `const input = document.getElementById('vectorInput');
      input.value = arguments[0];
      input.dispatchEvent(new InputEvent('input', {inputType: 'insertFromPaste', bubbles: true}));
      return {
        result: ['scoreNum', 'scoreBand', 'vecStr'].map(id => document.getElementById(id).textContent),
        values: Array.from(document.querySelectorAll('select'), control => control.value),
        invalid: input.getAttribute('aria-invalid'),
        error: document.getElementById('vectorError').textContent
      };`, [vector]);

    for (const [index, [vector, score, band]] of vectors.entries()) {
      const prefix = index % 2 === 0 ? 'CVSS:3.1/' : '';
      const actual = await paste(prefix + vector);
      assert.deepEqual(actual.result, [score, band, 'CVSS:3.1/' + vector]);
      assert.deepEqual(actual.values, vector.split('/').map(metric => metric.split(':')[1]));
      assert.equal(actual.invalid, null);
      assert.equal(actual.error, '');
      console.log('PASS paste', vector, score, band);
    }

    const [, , [example]] = vectors;
    const canonical = 'CVSS:3.1/' + example;
    const accepted = await paste('  ' + example.split('/').reverse().join('/') + '  ');
    assert.deepEqual(accepted.result, ['5.4', 'Medium', canonical]);
    for (const invalid of [
      example.replace('AV:N', 'AV:Z'), 'AV:N/AC:L', example.replace('A:N', 'I:H'),
      'CVSS:3.0/' + example, example + '/E:P', ''
    ]) {
      const rejected = await paste(invalid);
      assert.equal(rejected.invalid, 'true');
      assert.match(rejected.error, /last valid vector/);
      assert.deepEqual(rejected.result, accepted.result);
      assert.deepEqual(rejected.values, accepted.values);
    }
    const synced = await execute(`
      const scope = document.getElementById('s');
      scope.value = 'C';
      scope.dispatchEvent(new Event('change', {bubbles: true}));
      const input = document.getElementById('vectorInput');
      return [input.value, input.getAttribute('aria-invalid'),
        document.getElementById('vectorError').textContent];`);
    assert.deepEqual(synced, [canonical.replace('/S:U/', '/S:C/'), null, '']);

    await paste(canonical);
    const copied = await execute(`
      const captured = [];
      Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {
        writeText: text => { captured.push(text); return Promise.resolve(); }
      }});
      document.getElementById('copyFindingBtn').click();
      document.getElementById('copyBtn').click();
      return captured;`);
    const finding = '5.4 Medium (' + canonical + ')';
    assert.deepEqual(copied, [finding, canonical]);
    const manual = await execute(`
      Object.defineProperty(navigator, 'clipboard', {value: undefined});
      document.execCommand = () => false;
      document.getElementById('copyFindingBtn').click();
      const field = document.getElementById('manualText');
      return [document.getElementById('manualCopy').hidden, field.value, field.selectionEnd];`);
    assert.deepEqual(manual, [false, finding, finding.length]);
    console.log('PASS atomic validation, selector sync, both clipboard payloads and manual fallback');

    const page = await execute(`return {
      links: Array.from(document.links, link => link.href),
      externalResources: performance.getEntriesByType('resource')
        .filter(entry => /^https?:/.test(entry.name)).map(entry => entry.name)
    };`);
    assert.deepEqual(page.links, []);
    assert.deepEqual(page.externalResources, []);

    const fixture = path.join(qa, 'phone.html');
    fs.writeFileSync(fixture, '<iframe style="width:400px;height:900px;border:0" src="' + url + '"></iframe>');
    await send('WebDriver:Navigate', {url: pathToFileURL(fixture).href});
    const frame = await send('WebDriver:FindElement', {using: 'css selector', value: 'iframe'});
    await send('WebDriver:SwitchToFrame', {element: Object.values(frame.value)[0]});
    const [viewport, visible, content] = await execute(`
      const root = document.documentElement;
      return [innerWidth, root.clientWidth, root.scrollWidth];`);
    assert.equal(viewport, 400);
    assert.equal(content, visible, 'No horizontal overflow at phone width');
    await send('WebDriver:SwitchToFrame', {id: null});

    await send('Marionette:SetContext', {value: 'chrome'});
    try {
      const errors = await execute(`return Services.console.getMessageArray()
        .filter(message => message instanceof Ci.nsIScriptError &&
          !(message.flags & Ci.nsIScriptError.warningFlag) && message.sourceName === arguments[0])
        .map(message => message.errorMessage);`, [url]);
      assert.deepEqual(errors, []);
    } finally {
      await send('Marionette:SetContext', {value: 'content'});
    }
    console.log('PASS Roundup, CSP, zero outbound links or external resources, console and 400 px layout');
    await send('WebDriver:Navigate', {url});
    const image = await send('WebDriver:TakeScreenshot', {full: true});
    if (process.env.CVSS_SCREENSHOT) {
      fs.writeFileSync(process.env.CVSS_SCREENSHOT, Buffer.from(image.value, 'base64'));
    }
  } finally {
    socket?.destroy();
    browser.kill();
    await closed;
    fs.rmSync(qa, {recursive: true, force: true});
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
