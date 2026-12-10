const logger = {
  verbose: true, // enable for debug logs

  init() {
    this.console = document.getElementById('console');
  },
  info(msg) {
    this.log('[+]', `${msg}`);
  },
  error(msg) {
    this.log('[-]', `${msg}`);
  },
  debug(msg) {
    if (this.verbose) this.log('[*]', `${msg}`);
  },
  log(prefix, msg) {
    if (!this.console) return;

    this.console.append(`${prefix} ${String(msg).replace(/\n/g, `\n${prefix} `)}\n`);
    this.console.scrollTop = this.console.scrollHeight;
  },
};

window.onerror = function (message, source, line, column, error) {
  let msg = message;

  if (error && error.stack) {
    msg += `\n${error.stack}`;
  } else {
    msg += `\n@${source}:${line}:${column}`;
  }

  logger.error(msg);
  return true;
};

window.onunhandledrejection = function (event) {
  const err = event.reason;

  let msg = err && err.message ? err.message : String(err);

  if (err && err.stack) {
    msg += `\n${err.stack}`;
  }

  logger.error(msg);
};

function load_script(src) {
  return new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = src;
    script.onload = resolve;
    script.onerror = () => {
      reject(new Error(`Failed to load script: ${src}`));
    };
    document.head.appendChild(script);
  });
}

async function load_file(src) {
  const res = await fetch(src);

  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${src}`);
  }

  const buf = await res.arrayBuffer();
  return new Uint8Array(buf);
}

async function main() {
  await load_script('src/misc.js');

  version.init();

  switch (version.console) {
    case 4:
      await load_script('src/ps4/impl.js');
      break;
    case 5:
      await load_script('src/ps5/impl.js');
      break;
    default:
      throw new Error(`Unsupported console ${version.console}`);
  }

  // Fetch probe.js source text before ARW — post-ARW <script> tags never
  // fire onload (ARW corrupts WebKit's script-load machinery entirely).
  // After ARW, (0,eval) executes the source: function declarations become
  // global, so probe_main() is accessible without any network or script tag.
  const _pr = await fetch('src/ps4/probe.js');
  if (!_pr.ok) throw new Error(`HTTP ${_pr.status}: probe.js prefetch`);
  window._probe_src = await _pr.text();

  await load_script('src/userland.js');
  await userland_main();

  // Minimal fn.* shims (normally defined by kernel.js).
  fn.open       = fn.open       || new NativeFunction(0x5,   'number');
  fn.close      = fn.close      || new NativeFunction(0x6,   'number');
  fn.ioctl      = fn.ioctl      || new NativeFunction(0x36,  'number');
  fn.socket     = fn.socket     || new NativeFunction(0x61,  'number');
  fn.setsockopt = fn.setsockopt || new NativeFunction(0x69,  'number');
  fn.getsockopt = fn.getsockopt || new NativeFunction(0x76,  'number');
  fn.getpid     = fn.getpid     || new NativeFunction(0x14,  'number');
  fn.mmap       = fn.mmap       || new NativeFunction(0x1dd, 'bint');
  fn.munmap     = fn.munmap     || new NativeFunction(0x49,  'number');

  // eval in global scope: function decls (probe_open/socket/kqueue/probe_main)
  // all become global — no script tag, no network, no onload needed.
  (0, eval)(window._probe_src);
  await probe_main();
}

logger.init();
main();
