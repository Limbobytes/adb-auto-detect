// IP — LAN probing primitives for adb auto detect. Defines window.IPple,
// which program/main.js and program/adb.js depend on. Note: the same-named
// script/IPple.js is the site's common logic (UA guard + theme switcher)
// and is unrelated to this file.
// Runtime: WebView (Chromium 97). No WASM, no raw sockets — port state is
// derived purely from no-cors fetch outcomes and timing.
(function (global) {
    'use strict';

    // Chromium refuses to even connect to a fixed list of restricted ports
    // (ERR_UNSAFE_PORT, fails instantly without any network I/O).
    // 49999 is not in that list and is normally closed.
    var CONTROL_PORT = 49999;   // fast RST here proves the host exists
    var ADB_PORT = 5555;
    var SVC_PORT = 9093;

    var CTRL_TIMEOUT = 3500;    // must exceed ARP give-up (~1-3s) on missing hosts
    var SVC_TIMEOUT = 3000;
    var ADB_TIMEOUT = 3000;
    var ALIVE_MS = 1500;        // RST faster than this => host exists
    var BLOCK_MS = 5;           // faster than this => blocked, no network touched

    // Timing fingerprint (validated 2026-11-22 on the real LAN, same-subnet
    // hosts): 5555 open (adbd) accepts the TCP connection and closes after
    // reading the HTTP request — reject latency = RTT + adbd processing.
    // 5555 closed = plain RST at RTT. Raw-socket delta ~9ms, fetch-level
    // delta ~15ms, closed hosts ~0ms. Interleaved medians on one host cancel
    // RTT drift. 2026-11-24: on ROUTED (NAT'd) hosts, NAT/ARP asymmetry can
    // fake a positive — so the verdict now requires BOTH halves of 8 rounds
    // to be above threshold.
    var VERIFY_ROUNDS = 8;      // interleaved 5555/control sample pairs
    var VERIFY_DELTA_MS = 5;    // delta above this => 5555 accepts then closes
    var VERIFY_TIMEOUT = 2000;
    var CONFIRM_MS = 800;       // strict control-port RST for trusting "hang"

    // Subnet classification (validated 2026-11-24): probing EMPTY slots of
    // the phone's own subnet makes the phone's own ARP give up — fetch
    // rejects at ~1.2-3.5s (EHOSTUNREACH). On routed (upstream/NAT) subnets
    // the failure is silent — fetch hangs to the abort timeout (or, with an
    // ICMP-generating gateway, fails fast <1s). Ground truth: own
    // 192.168.10.250-.252 rejected at ~2.3s; routed 192.168.102.250-.251
    // hung past 4s.
    var CLASSIFY_SLOTS = ['.250', '.251', '.252'];
    var CLASSIFY_TIMEOUT = 4000;
    var SLOW_FLOOR_MS = 1200;   // rejects at/above this = own-ARP give-up

    // One no-cors fetch probe. Resolves { state, ms }:
    //   open   — some HTTP response arrived (TCP connected and answered)
    //   hang   — aborted at timeout, nothing back (TCP may be held, or host missing)
    //   reject — connection failed (refused / reset / unreachable)
    function probeOnce(url, timeoutMs) {
        return new Promise(function (resolve) {
            var t0 = performance.now();
            var ac = new AbortController();
            var timer = setTimeout(function () { ac.abort(); }, timeoutMs);
            fetch(url, { mode: 'no-cors', cache: 'no-store', redirect: 'follow', signal: ac.signal })
                .then(function () {
                    clearTimeout(timer);
                    resolve({ state: 'open', ms: performance.now() - t0 });
                })
                .catch(function () {
                    clearTimeout(timer);
                    resolve({ state: ac.signal.aborted ? 'hang' : 'reject', ms: performance.now() - t0 });
                });
        });
    }

    // Cleartext sanity check against the gateway (base.1). A file:// page is a
    // secure context, so if every request fails instantly the WebView is
    // blocking plain HTTP (mixed content / cleartext policy), not the network.
    function cleartextOk(base) {
        var url = 'http://' + base + '.1:' + CONTROL_PORT + '/';
        return Promise.all([
            probeOnce(url, CTRL_TIMEOUT),
            probeOnce(url, CTRL_TIMEOUT),
            probeOnce(url, CTRL_TIMEOUT)
        ]).then(function (rs) {
            var allReject = rs.every(function (r) { return r.state === 'reject'; });
            var fastest = Math.min(rs[0].ms, rs[1].ms, rs[2].ms);
            return !(allReject && fastest < BLOCK_MS);
        });
    }

    function median(arr) {
        var s = arr.slice().sort(function (a, b) { return a - b; });
        var m = s.length >> 1;
        return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
    }

    // Timing fingerprint for a fast-rejecting 5555: interleave VERIFY_ROUNDS
    // pairs of 5555 and control probes, compare reject-latency medians on the
    // same host. Robust verdict: the FIRST and SECOND half of the rounds must
    // independently show a delta above the threshold, so a burst of NAT/ARP
    // asymmetry on routed hosts cannot fake an "open". Returns { ok, delta }
    // with delta = the smaller half-delta (0 when inconclusive).
    async function verifyAdb(ip) {
        var adb = [[], []];
        var ctrl = [[], []];
        for (var i = 0; i < VERIFY_ROUNDS; i++) {
            var half = i < VERIFY_ROUNDS / 2 ? 0 : 1;
            var a = await probeOnce('http://' + ip + ':' + ADB_PORT + '/', VERIFY_TIMEOUT);
            if (a.state === 'reject') adb[half].push(a.ms);
            var c = await probeOnce('http://' + ip + ':' + CONTROL_PORT + '/', VERIFY_TIMEOUT);
            if (c.state === 'reject') ctrl[half].push(c.ms);
        }
        var deltas = [];
        for (var h = 0; h < 2; h++) {
            if (adb[h].length < 2 || ctrl[h].length < 2) return { ok: false, delta: 0 };
            deltas.push(median(adb[h]) - median(ctrl[h]));
        }
        if (deltas[0] > VERIFY_DELTA_MS && deltas[1] > VERIFY_DELTA_MS) {
            return { ok: true, delta: Math.min(deltas[0], deltas[1]) };
        }
        return { ok: false, delta: Math.min(deltas[0], deltas[1]) };
    }

    // 'own' — the phone's L2 subnet (empty slots fail via own-ARP give-up),
    // 'routed' — reachable only through a gateway (silent/ICMP failures),
    // 'unknown' — mixed evidence.
    async function classifySubnet(base) {
        var rs = await Promise.all(CLASSIFY_SLOTS.map(function (suf) {
            return probeOnce('http://' + base + suf + ':' + CONTROL_PORT + '/', CLASSIFY_TIMEOUT);
        }));
        if (rs.some(function (r) { return r.state === 'reject' && r.ms >= SLOW_FLOOR_MS; })) return 'own';
        if (rs.every(function (r) { return r.state === 'hang'; })) return 'routed';
        return 'unknown';
    }

    // TLS-side liveness check for when the HTTP sweep finds nothing: https is
    // not subject to mixed-content blocking, so any NON-instant outcome
    // (open, hang, or a reject after real network I/O >=10ms, e.g. a TLS
    // cert failure) proves the network stack is alive — plain HTTP must be
    // blocked. Instant rejects (<3ms) are route errors: no WLAN.
    async function anyTlsAlive(cands, onProgress) {
        var next = 0;
        var CONC = 64;
        var alive = false;
        var workers = [];
        for (var w = 0; w < Math.min(CONC, cands.length); w++) {
            workers.push((async function () {
                while (next < cands.length && !alive) {
                    var ip = cands[next++];
                    var r = await probeOnce('https://' + ip + ':443/', 900);
                    if (r.state === 'open' || r.state === 'hang' ||
                        (r.state === 'reject' && r.ms >= 10)) alive = true;
                    if (onProgress) onProgress(next, cands.length);
                }
            })());
        }
        await Promise.all(workers);
        return alive;
    }

    global.IPple = {
        CONTROL_PORT: CONTROL_PORT,
        ADB_PORT: ADB_PORT,
        SVC_PORT: SVC_PORT,
        CTRL_TIMEOUT: CTRL_TIMEOUT,
        SVC_TIMEOUT: SVC_TIMEOUT,
        ADB_TIMEOUT: ADB_TIMEOUT,
        ALIVE_MS: ALIVE_MS,
        VERIFY_ROUNDS: VERIFY_ROUNDS,
        VERIFY_DELTA_MS: VERIFY_DELTA_MS,
        CONFIRM_MS: CONFIRM_MS,
        probeOnce: probeOnce,
        cleartextOk: cleartextOk,
        verifyAdb: verifyAdb,
        classifySubnet: classifySubnet,
        anyTlsAlive: anyTlsAlive
    };
})(typeof window !== 'undefined' ? window : globalThis);
