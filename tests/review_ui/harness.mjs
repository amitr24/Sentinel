// Drives the review page in headless Chrome with real key and mouse events. Needs Node 22+ and an
// installed Chrome or Edge, no packages. The browser cannot reach any host except this local server.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const BROWSERS = [
  process.env.CHROME_PATH,
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
];
const TYPES = { '.html': 'text/html', '.js': 'text/javascript' };
const KEYS = { Tab: 9, Enter: 13, Escape: 27, ' ': 32, ArrowDown: 40 };
export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const within = (promise, ms, what) => {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${what} took over ${ms} ms`)), ms); })])
    .finally(() => clearTimeout(timer));
};

// `overrides` maps a file name to its contents, or to null to serve it as missing.
export async function openPage(site, overrides = {}) {
  const executable = BROWSERS.find((file) => file && fs.existsSync(file));
  if (!executable) throw new Error('No Chrome or Edge found. Set CHROME_PATH.');
  const server = http.createServer((request, response) => {
    const name = new URL(request.url, 'http://localhost').pathname.slice(1) || 'index.html';
    const file = path.join(site, path.basename(name));
    const body = name in overrides ? overrides[name] : fs.existsSync(file) ? fs.readFileSync(file) : null;
    response.writeHead(body === null ? 404 : 200, { 'content-type': TYPES[path.extname(name)] || 'text/plain', 'cache-control': 'no-store' });
    response.end(body ?? '');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}/`;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-ui-'));
  const browser = spawn(executable, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run',
    '--disable-background-networking', '--disable-component-update', '--disable-extensions', '--no-proxy-server', '--disable-gpu', '--disable-background-timer-throttling', '--disable-renderer-backgrounding', '--disable-backgrounding-occluded-windows',
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', '--window-size=1366,900', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });

  // On Windows, ending the first browser process leaves its helpers running, so end the whole tree.
  const stopBrowser = () => {
    if (browser.exitCode !== null) return;
    if (process.platform === 'win32') spawnSync('taskkill', ['/PID', String(browser.pid), '/T', '/F'], { stdio: 'ignore' }); else browser.kill('SIGKILL');
  };
  process.once('exit', stopBrowser);
  const errors = [], requests = [], pending = new Map(), loads = [];
  let socket, sequence = 0;
  async function close() {
    stopBrowser(); browser.stderr.destroy(); browser.unref(); socket?.close();
    process.off('exit', stopBrowser); server.close(); server.closeAllConnections();
    for (let i = 0; i < 20; i++) { try { fs.rmSync(profile, { recursive: true, force: true }); break; } catch { await sleep(50); } }
  }
  const send = (method, params = {}) => within(new Promise((resolve, reject) => {
    pending.set(++sequence, { resolve, reject });
    socket.send(JSON.stringify({ id: sequence, method, params }));
  }), 60000, method);
  try {
    const endpoint = await within(new Promise((resolve, reject) => {
      let text = '';
      browser.stderr.on('data', (chunk) => { text += chunk; const found = /ws:\/\/\S+/.exec(text); if (found) resolve(found[0]); });
      browser.on('exit', () => reject(new Error('The browser exited early.')));
    }), 20000, 'Starting the browser');
    const targets = await (await fetch(`http://127.0.0.1:${new URL(endpoint).port}/json`)).json();
    socket = new WebSocket(targets.find((target) => target.type === 'page').webSocketDebuggerUrl);
    await within(new Promise((resolve) => { socket.onopen = resolve; }), 10000, 'Connecting');
  } catch (error) { await close(); throw error; }
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    if (message.id) {
      const { resolve, reject } = pending.get(message.id); pending.delete(message.id);
      if (message.error) reject(new Error(message.error.message)); else resolve(message.result);
    } else if (message.method === 'Runtime.exceptionThrown') errors.push(message.params.exceptionDetails.exception?.description || message.params.exceptionDetails.text);
    else if (message.method === 'Network.requestWillBeSent') requests.push(message.params.request.url);
    else if (message.method === 'Page.loadEventFired') loads.splice(0).forEach((resolve) => resolve());
  };
  for (const domain of ['Page', 'Runtime', 'Network', 'DOM']) await send(`${domain}.enable`);
  await send('Emulation.setFocusEmulationEnabled', { enabled: true });

  const afterLoad = async (method, params) => {
    const loaded = within(new Promise((resolve) => loads.push(resolve)), 60000, 'Loading the page');
    await send(method, params); await loaded; await sleep(80);
  };
  const evaluate = async (expression) => {
    const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, userGesture: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description || exceptionDetails.text);
    return result.value;
  };
  return {
    base, errors, requests, send, evaluate, close,
    // A new query string makes every address a fresh load, without a slow trip through a blank page.
    async goto(address = '') { await afterLoad('Page.navigate', { url: address.startsWith('file:') ? address : `${base}?load=${++sequence}${address}` }); },
    // Changes the address without loading the page again.
    async show(address) { await evaluate(`location.hash=${JSON.stringify(address)}`); await sleep(60); },
    reload: () => afterLoad('Page.reload', {}),
    async key(key, { shift = false } = {}) {
      const event = { key, code: key === ' ' ? 'Space' : key, windowsVirtualKeyCode: KEYS[key], modifiers: shift ? 8 : 0 };
      const text = { Enter: '\r', ' ': ' ' }[key];
      await send('Input.dispatchKeyEvent', { type: 'keyDown', ...event, ...(text && { text }) });
      await send('Input.dispatchKeyEvent', { type: 'keyUp', ...event }); await sleep(40);
    },
    async type(text) { await send('Input.insertText', { text }); await sleep(60); },
    async click(expression) {
      const [x, y] = await evaluate(`(()=>{const e=${expression};e.scrollIntoView({block:'nearest'});const r=e.getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]})()`);
      for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await send('Input.dispatchMouseEvent', { type, x, y, button: type === 'mouseMoved' ? 'none' : 'left', clickCount: type === 'mouseMoved' ? 0 : 1 });
      await sleep(60);
    },
    async resize(width, height = 900) { await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false }); await sleep(120); },
    async screenshot(file) { fs.writeFileSync(file, Buffer.from((await send('Page.captureScreenshot')).data, 'base64')); },
  };
}
