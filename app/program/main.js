// main.js — page wiring for adb auto detect.
// Scripts load from <head> before the DOM exists, so all DOM work is
// deferred to DOMContentLoaded.
//
// Subnet auto-detection (no hardcoded default anywhere):
//   1. a remembered subnet is used only if its gateway still answers HTTP
//      on port 80 (protects against using a stale subnet on a new WLAN);
//   2. WebRTC ICE (works on some WebViews; WebView 97 returns mDNS names);
//   3. gateway sweep — only the phone's own subnet can respond: other
//      private ranges fail instantly without network I/O (no route, <3ms,
//      filtered), empty same-subnet slots fail via slow ARP timeout
//      (>=200ms, filtered), while the real subnet's .1/.254 either serves
//      HTTP (open) or fast-RSTs (confirmed once on the control port);
//   4. nothing found => "未连接到 WLAN", manual input remains available.
(function (global) {
    'use strict';
    if (typeof document === 'undefined') return;   // non-browser (tests)

    var W = global.webapp || null;   // MT webapp private bridge (packaged builds only)

    var store = {
        get: function (k) {
            try { return W ? W.getsave(k, '', true) : (global.localStorage ? localStorage.getItem(k) || '' : ''); }
            catch (e) { return ''; }
        },
        set: function (k, v) {
            try {
                if (W) W.putsave(k, v, true);
                else if (global.localStorage) localStorage.setItem(k, v);
            } catch (e) {}
        }
    };

    function notify(msg) { try { if (W && W.toast) W.toast(msg); } catch (e) {} }

    function validBase(s) {
        var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s || '').trim());
        if (!m) return null;
        for (var i = 1; i <= 3; i++) if (+m[i] > 255) return null;
        return String(s).trim();
    }

    // Best-effort local subnet discovery via WebRTC ICE. Newer Chromium
    // obfuscates host candidates as mDNS names => resolves null.
    function detectBase() {
        return new Promise(function (resolve) {
            var done = false;
            function finish(v) { if (!done) { done = true; resolve(v); } }
            try {
                var pc = new RTCPeerConnection({ iceServers: [] });
                pc.createDataChannel('x');
                pc.onicecandidate = function (e) {
                    if (!e.candidate) { finish(null); return; }
                    var m = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/.exec(e.candidate.candidate);
                    if (m && m[1].indexOf('127.') !== 0 && m[1].indexOf('169.254.') !== 0) finish(m[1]);
                };
                pc.createOffer()
                    .then(function (o) { return pc.setLocalDescription(o); })
                    .catch(function () { finish(null); });
            } catch (e) { finish(null); }
            setTimeout(function () { finish(null); }, 1200);
        });
    }

    // Candidate gateways across common private subnets. Only the phone's own
    // subnet and subnets routed through it can respond.
    function gatewayCandidates() {
        var cands = [];
        for (var x = 0; x <= 255; x++) {
            cands.push('192.168.' + x + '.1');
            cands.push('192.168.' + x + '.254');
        }
        for (var y = 16; y <= 31; y++) cands.push('172.' + y + '.0.1');
        cands.push('10.0.0.1');
        return cands;
    }

    // HTTP sweep of the candidate gateways. Returns { bases, instantFails } —
    // bases ordered by best (smallest) latency, instantFails counting
    // <3ms rejects (no-route or mixed-content block, no network I/O).
    function sweepBases(cands, onProgress) {
        var hits = {};
        var instantFails = 0;
        var next = 0;
        var total = cands.length;
        var CONC = 64;

        function hit(ip, ms) {
            var base = ip.split('.').slice(0, 3).join('.');
            if (!(base in hits) || ms < hits[base]) hits[base] = ms;
        }

        var workers = [];
        for (var w = 0; w < CONC; w++) {
            workers.push((async function () {
                while (next < total) {
                    var ip = cands[next++];
                    var r = await global.IPple.probeOnce('http://' + ip + ':80/', 900);
                    if (r.state === 'open') {
                        hit(ip, r.ms);   // HTTP answer: unambiguous, cannot be an instant block
                    } else if (r.state === 'reject' && r.ms >= 3 && r.ms < 200) {
                        // possible same-subnet RST (host without :80) — confirm
                        // once on the control port before trusting it; instant
                        // no-route failures (<3ms) and slow ARP/ICMP failures
                        // (>=200ms) never pass both rounds. NOTE: a routed
                        // gateway's fast RST also passes — the sweep only
                        // yields CANDIDATES; classifySubnet() then decides.
                        var c = await global.IPple.probeOnce('http://' + ip + ':49999/', 900);
                        if (c.state === 'reject' && c.ms >= 3 && c.ms < 200) hit(ip, Math.min(r.ms, c.ms));
                    }
                    if (onProgress) onProgress(next, total);
                }
            })());
        }
        return Promise.all(workers).then(function () {
            return {
                bases: Object.keys(hits).sort(function (a, b) { return hits[a] - hits[b]; }),
                instantFails: instantFails
            };
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        var input = document.getElementById('subnet');
        var toggleBtn = document.getElementById('toggle');
        var bar = document.getElementById('bar');
        var count = document.getElementById('count');
        var statusEl = document.getElementById('status');
        var tally = document.getElementById('tally');
        var tbody = document.getElementById('results');
        if (!input || !toggleBtn || !tbody) return;

        var scanning = false;
        var stopFlag = false;

        // single merged button: idle "开始扫描" / scanning "停止"
        function setToggle() {
            toggleBtn.textContent = scanning ? '停止' : '开始扫描';
        }

        function rowFor(r) {
            var tr = document.createElement('tr');
            var tdIp = document.createElement('td');
            tdIp.textContent = r.ip;
            var tdSvc = document.createElement('td');
            tdSvc.textContent = r.svcOpen ? '开放' : '关闭';
            var tdAdb = document.createElement('td');
            tdAdb.textContent = r.adbState === 'open' ? '开放'
                : (r.adbState === 'inferred' ? '开放(推断)' : '关闭');
            var tdGo = document.createElement('td');
            if (r.svcOpen) {
                var a = document.createElement('a');
                a.href = 'http://' + r.ip + ':' + global.IPple.SVC_PORT + '/';
                a.textContent = '前往 9093 服务页';
                tdGo.appendChild(a);
            } else {
                tdGo.textContent = '—';
            }
            tr.appendChild(tdIp);
            tr.appendChild(tdSvc);
            tr.appendChild(tdAdb);
            tr.appendChild(tdGo);
            return tr;
        }

        function start() {
            if (scanning) return;
            var base = validBase(input.value);
            if (!base) {
                statusEl.textContent = '网段格式应为前三段,如 192.168.1';
                notify('网段格式不正确');
                return;
            }
            store.set('subnet', base);
            scanning = true;
            stopFlag = false;
            setToggle();
            tbody.textContent = '';
            bar.max = 254;
            bar.value = 0;
            count.textContent = '0/254';
            tally.textContent = '';
            statusEl.textContent = '自检中…';
            var alive = 0;
            var svc = 0;
            var t0 = performance.now();

            global.IPple.cleartextOk(base).then(function (ok) {
                if (stopFlag) throw { stopped: true };
                if (!ok) throw { blocked: true };
                statusEl.textContent = '扫描中 ' + base + '.0/24';
                return global.ADB.scanRange(base, {
                    concurrency: 64,
                    shouldStop: function () { return stopFlag; },
                    onProgress: function (d, t) {
                        bar.max = t;
                        bar.value = d;
                        count.textContent = d + '/' + t;
                    },
                    onHost: function (r) {
                        alive++;
                        if (r.svcOpen) svc++;
                        tbody.appendChild(rowFor(r));
                        tally.textContent = '存活 ' + alive + ' · 服务开放 ' + svc;
                    }
                });
            }).then(function () {
                scanning = false;
                setToggle();
                var secs = ((performance.now() - t0) / 1000).toFixed(1);
                if (stopFlag) {
                    statusEl.textContent = '已停止 · 存活 ' + alive + ' · 服务开放 ' + svc;
                } else {
                    statusEl.textContent = '扫描完成 · 存活 ' + alive + ' · 服务开放 ' + svc + ' · 用时 ' + secs + 's';
                    notify('扫描完成:存活 ' + alive + ',服务开放 ' + svc);
                }
            }).catch(function (e) {
                scanning = false;
                setToggle();
                if (e && e.stopped) {
                    statusEl.textContent = '已停止';
                    return;
                }
                if (e && e.blocked) {
                    statusEl.textContent = '扫描中止:明文 HTTP 请求疑似被 WebView 拦截(混合内容/明文限制),请在打包设置允许 HTTP 后重试';
                    notify('明文请求被拦截,扫描中止');
                    return;
                }
                statusEl.textContent = '扫描出错:' + e;
            });
        }

        toggleBtn.addEventListener('click', function () {
            if (scanning) {
                stopFlag = true;
                return;
            }
            start();
        });

        function finishDetect() {
            toggleBtn.disabled = false;
            setToggle();
        }

        function autoDetect(saved) {
            toggleBtn.disabled = true;
            toggleBtn.textContent = '探测中…';
            statusEl.textContent = '自动探测网段中…';
            detectBase().then(function (ip) {
                var base = ip ? validBase(ip.split('.').slice(0, 3).join('.')) : null;
                if (base) {
                    finishDetect();
                    input.value = base;
                    start();
                    return null;
                }
                return sweepBases(gatewayCandidates(), function (d, t) {
                    statusEl.textContent = '自动探测网段中… ' + d + '/' + t;
                }).then(function (res) {
                    finishDetect();
                    if (!res.bases.length) {
                        input.value = '';
                        // empty sweep: either no WLAN at all (everything fails
                        // instantly with no route) or plain HTTP is blocked
                        // (https would still do network I/O) — tell them apart
                        statusEl.textContent = '确认网络状态…';
                        return global.IPple.anyTlsAlive(gatewayCandidates()).then(function (alive) {
                            if (alive) {
                                statusEl.textContent = '扫描中止:明文 HTTP 请求疑似被 WebView 拦截(混合内容/明文限制),请在打包设置允许 HTTP 后重试';
                                notify('明文请求被拦截');
                                return;
                            }
                            statusEl.textContent = '未连接到 WLAN,可手动输入网段后扫描';
                            notify('未连接到 WLAN');
                        });
                    }
                    // classify the fastest candidates: only the phone's own
                    // subnet shows the own-ARP give-up fingerprint on empty slots
                    statusEl.textContent = '判定所在网段…';
                    var cands = res.bases.slice(0, 4);
                    return Promise.all(cands.map(function (b) {
                        return global.IPple.classifySubnet(b).then(function (kind) {
                            return { base: b, kind: kind };
                        });
                    })).then(function (ks) {
                        var own = ks.filter(function (k) { return k.kind === 'own'; })
                            .map(function (k) { return k.base; });
                        var rest = ks.filter(function (k) { return k.kind !== 'own'; })
                            .map(function (k) { return k.base; });
                        var base;
                        if (own.length) {
                            base = (saved && own.indexOf(saved) >= 0) ? saved : own[0];
                            if (own.length > 1) notify('多个网段疑似所在网段,已选择 ' + base);
                        } else {
                            base = (saved && rest.indexOf(saved) >= 0) ? saved : rest[0];
                            notify('未确认所在网段,已选择候选 ' + base);
                        }
                        input.value = base;
                        start();
                    });
                });
            }).catch(function () {
                finishDetect();
                statusEl.textContent = '自动探测失败,可手动输入网段后扫描';
            });
        }

        (function init() {
            toggleBtn.disabled = true;
            toggleBtn.textContent = '探测中…';
            var saved = validBase(store.get('subnet'));
            if (saved) {
                statusEl.textContent = '校验已保存网段…';
                // trust the saved subnet only while its gateway still answers
                // HTTP on port 80 (an open result can never be an instant block)
                global.IPple.probeOnce('http://' + saved + '.1:80/', 900).then(function (r) {
                    if (r.state === 'open') {
                        finishDetect();
                        input.value = saved;
                        start();
                        return;
                    }
                    return autoDetect(saved);
                }).catch(function () {
                    return autoDetect(saved);
                });
                return;
            }
            autoDetect(null);
        })();
    });
})(typeof window !== 'undefined' ? window : globalThis);
