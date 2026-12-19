// adb.js — LAN scan orchestration and classification for adb auto detect.
//
// Detection model (validated against the real LAN with python probes):
// - 9093: any HTTP response => the helper program is running. Reliable.
// - 5555 (adbd): closes the TCP connection right after receiving HTTP
//   garbage, which a fetch cannot tell apart from connection-refused by
//   outcome. Therefore:
//     * fetch resolves, or hangs without close (TCP accepted and held)
//       => 'open'  ("hang" is only trusted after two extra control-port RSTs
//        confirm the host is strongly alive, so an unreachable host's slow
//        ARP failure is never reported as open)
//     * fast reject => timing fingerprint: interleaved 5555/control medians;
//       adbd accept-then-close runs ~9-15ms above the control port, closed
//       ~0ms (validated 2026-11-22 against 10.3 open vs 10.2 closed)
//       above threshold => 'open', else 9093 open => 'inferred', else 'closed'
// - host liveness: control port fast RST => host exists; aborts and slow
//   rejects (ARP timeout 1-3.5s) => no host.
(function (global) {
    'use strict';

    async function scanHost(ip) {
        var P = global.IPple;
        var ctrlUrl = 'http://' + ip + ':' + P.CONTROL_PORT + '/';

        var ctrl = await P.probeOnce(ctrlUrl, P.CTRL_TIMEOUT);
        var alive = (ctrl.state === 'reject' && ctrl.ms < P.ALIVE_MS) || ctrl.state === 'open';
        if (!alive && ctrl.state === 'reject') {
            // borderline latency under load: one retry to separate a real RST
            // from an ARP-timeout error arriving early under pressure
            ctrl = await P.probeOnce(ctrlUrl, P.CTRL_TIMEOUT);
            alive = (ctrl.state === 'reject' && ctrl.ms < P.ALIVE_MS) || ctrl.state === 'open';
        }
        if (!alive) return { ip: ip, host: false };

        var svc = await P.probeOnce('http://' + ip + ':' + P.SVC_PORT + '/', P.SVC_TIMEOUT);
        var svcOpen = svc.state === 'open';

        var adb = await Promise.all([
            P.probeOnce('http://' + ip + ':' + P.ADB_PORT + '/', P.ADB_TIMEOUT),
            P.probeOnce('http://' + ip + ':' + P.ADB_PORT + '/', P.ADB_TIMEOUT)
        ]);
        var adbState;
        if (adb.some(function (r) { return r.state === 'open'; })) {
            adbState = 'open';          // something answered HTTP on 5555
        } else if (adb.some(function (r) { return r.state === 'hang'; })) {
            // TCP accepted and held. Only trust this when the host is
            // strongly alive — an unreachable host's slow ARP failure also
            // "hangs" while its control port sometimes fails fast.
            var conf = await Promise.all([
                P.probeOnce(ctrlUrl, P.CTRL_TIMEOUT),
                P.probeOnce(ctrlUrl, P.CTRL_TIMEOUT)
            ]);
            var confirmed = conf.every(function (r) {
                return r.state === 'reject' && r.ms < P.CONFIRM_MS;
            });
            adbState = confirmed ? 'open' : (svcOpen ? 'inferred' : 'closed');
        } else {
            // both probes fast-rejected: adbd (accept-then-close) is
            // indistinguishable from refused by outcome alone — compare the
            // interleaved 5555/control reject-latency medians (validated
            // fingerprint: adbd +9~15ms, closed ~0ms on the same host).
            var v = await P.verifyAdb(ip);
            if (v.ok && v.delta > P.VERIFY_DELTA_MS) {
                adbState = 'open';      // timing fingerprint: accepts then closes
            } else if (svcOpen) {
                adbState = 'inferred';  // same program enables adb on the system
            } else {
                adbState = 'closed';
            }
        }
        return { ip: ip, host: true, svcOpen: svcOpen, adbState: adbState };
    }

    // Scan base+'.'+1..254 with a bounded worker pool. onHost receives only
    // existing hosts; onProgress receives (done, total); shouldStop lets the
    // UI cancel remaining work (in-flight hosts still finish).
    async function scanRange(base, opts) {
        opts = opts || {};
        var onHost = opts.onHost;
        var onProgress = opts.onProgress;
        var shouldStop = opts.shouldStop;
        var concurrency = opts.concurrency || 64;

        var ips = [];
        for (var i = 1; i <= 254; i++) ips.push(base + '.' + i);
        var next = 0;
        var workers = [];
        for (var w = 0; w < Math.min(concurrency, ips.length); w++) {
            workers.push((async function () {
                while (next < ips.length) {
                    if (shouldStop && shouldStop()) return;
                    var ip = ips[next++];
                    var r = await scanHost(ip);
                    if (r.host && onHost) onHost(r);
                    if (onProgress) onProgress(next, ips.length);
                }
            })());
        }
        await Promise.all(workers);
    }

    global.ADB = { scanHost: scanHost, scanRange: scanRange };
})(typeof window !== 'undefined' ? window : globalThis);
