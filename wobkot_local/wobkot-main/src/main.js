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

  // TEMP: kernel.js removed — probe-only path.
  if (new URLSearchParams(location.search).get('probe') === '1') {
    const _r = await fetch('src/ps4/probe.js');
    if (!_r.ok) throw new Error(`HTTP ${_r.status}: probe.js prefetch`);
    window._probe_blob = URL.createObjectURL(
      new Blob([await _r.text()], {type: 'application/javascript'}));
  }

  await load_script('src/userland.js');
  await userland_main();

  if (window._probe_blob) {
    // Minimal fn.* shims that kernel.js would normally define.
    fn.open        = fn.open        || new NativeFunction(0x5,   'number');
    fn.close       = fn.close       || new NativeFunction(0x6,   'number');
    fn.ioctl       = fn.ioctl       || new NativeFunction(0x36,  'number');
    fn.socket      = fn.socket      || new NativeFunction(0x61,  'number');
    fn.setsockopt  = fn.setsockopt  || new NativeFunction(0x69,  'number');
    fn.getsockopt  = fn.getsockopt  || new NativeFunction(0x76,  'number');
    fn.getpid      = fn.getpid      || new NativeFunction(0x14,  'number');
    fn.mmap        = fn.mmap        || new NativeFunction(0x1dd, 'bint');
    fn.munmap      = fn.munmap      || new NativeFunction(0x49,  'number');
    await load_script(window._probe_blob);
    await probe_main();
  }
}

logger.init();
main();
