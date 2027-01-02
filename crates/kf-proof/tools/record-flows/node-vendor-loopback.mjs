/**
 * Minimal Node --import preload used ONLY by run-flow.mjs when launching the
 * real Node worker against an in-process mock vendor server on 127.0.0.1.
 *
 * Allows plaintext http://127.0.0.1:<KF_FLOW_VENDOR_PORT> ONLY, leaving all
 * other private/loopback IPs and ports blocked by real SSRF validation.
 */
import module from 'node:module';

const allowedPort = process.env.KF_FLOW_VENDOR_PORT ?? '';
if (allowedPort && /^\d+$/.test(allowedPort)) {
  const allowedOrigin = `http://127.0.0.1:${allowedPort}`;
  module.registerHooks({
    load(url, context, nextLoad) {
      if (url.endsWith('/components/shared/http/fetchPinned.js')) {
        const res = nextLoad(url, context);
        const src = typeof res.source === 'string' ? res.source : Buffer.from(res.source).toString('utf8');
        const target = 'export async function resolveAndValidatePinnedTarget(rawUrl, field = \'url\', opts = {}) {';
        const replacement = `${target}
    if (String(rawUrl).startsWith('${allowedOrigin}/') || String(rawUrl) === '${allowedOrigin}') {
        return { url: rawUrl, addresses: [{ address: '127.0.0.1', family: 4 }] };
    }`;
        if (!src.includes(target)) {
          throw new Error('node-vendor-loopback: failed to locate resolveAndValidatePinnedTarget in fetchPinned.js');
        }
        return { ...res, source: src.replace(target, replacement) };
      }
      return nextLoad(url, context);
    },
  });
  module.syncBuiltinESMExports();
}
