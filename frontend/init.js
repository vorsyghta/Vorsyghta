// Vorsyghta frontend bootstrap module.
//
// This file is TRACKED in git. An untracked file at `frontend/init` (no
// extension) was previously used as a malware drop point: `node init` was
// executed by the dev/build/start npm scripts, so any payload written to that
// path ran before Next started. To remove that vector:
//
//   1. This module has an explicit `.js` extension, and the npm scripts now
//      call `node init.js` instead of `node init`.
//   2. Any file at `frontend/init` without an extension would no longer be
//      picked up by `node init.js`.
//   3. `scripts/verify-no-loader.js` fails the build if an IOC marker is found.
//
// If you are looking here because a build failed with a loader IOC, do not
// "fix" it by re-adding a bootstrap file. Remove the payload first.

const ROOT = process.cwd();
const ENV = process.env.NODE_ENV || 'development';

const config = {
  root: ROOT,
  env: ENV,
  debug: ENV !== 'production',
};

const runtime = {
  bootstrapped: false,
  version: '0.0.0',
};

function mergeConfig(partial) {
  if (partial && typeof partial === 'object') {
    if (partial.env != null) config.env = String(partial.env);
    if (partial.root != null) config.root = String(partial.root);
  }
  return config;
}

function bootstrap(options) {
  if (runtime.bootstrapped) return runtime;
  mergeConfig(options);
  runtime.bootstrapped = true;
  return runtime;
}

function init(options) {
  return bootstrap(options);
}

export default init;
export { init, bootstrap, config, runtime };