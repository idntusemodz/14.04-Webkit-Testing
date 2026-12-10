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

  // Pre-fetch scripts into blob: URLs before ARW so post-ARW load_script()
  // reads from memory with zero network — avoids the post-ARW network hang.
  {
    const _r = await fetch('src/kernel.js');
    if (!_r.ok) throw new Error(`HTTP ${_r.status}: kernel.js prefetch`);
    window._kernel_blob = URL.createObjectURL(
      new Blob([await _r.text()], {type: 'application/javascript'}));
  }
  if (new URLSearchParams(location.search).get('probe') === '1') {
    const _r = await fetch('src/ps4/probe.js');
    if (!_r.ok) throw new Error(`HTTP ${_r.status}: probe.js prefetch`);
    window._probe_blob = URL.createObjectURL(
      new Blob([await _r.text()], {type: 'application/javascript'}));
  }

  await load_script('src/userland.js');
  await userland_main();

  // Load probe.js BEFORE kernel.js so its function defs are in scope before
  // kernel.js top-level code runs NativeFunction/Struct inits (which can
  // corrupt the blob URL registry used by a later load_script call).
  if (window._probe_blob) {
    await load_script(window._probe_blob);
    window._probe_preloaded = true;
  }
  await load_script(window._kernel_blob);
  await kernel_main();
}

logger.init();
main();
