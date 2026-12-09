/* ===========================================================================
   AstroGurdian (AG) — GNSS Integrity Monitor
   Single-file simulation. No network, no radio, no external assets.

   LAYERS
     1. Flight model   -> ground truth (the detector never sees this)
     2. GNSS receiver  -> what a real L1 receiver would report
     3. IMU            -> accelerometer with random-walk bias
     4. Attacker       -> modifies layer 2 only
     5. Detector       -> 6 rules, 2 tiers, airframe-derived thresholds
     6. Scorer         -> compares verdict against layer 1
   =========================================================================== */
(function () {
'use strict';

/* ============================== 1. MATH ================================== */

// Seeded PRNG (mulberry32) so every benchmark is reproducible.
function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    var t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
// Box-Muller normal deviate
function randn(rng) {
  var u = 0, v = 0;
  while (u === 0) u = rng();
  while (v === 0) v = rng();
  return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
}
function clamp(v, lo, hi) { return v < lo ? lo : (v > hi ? hi : v); }
function hypot(a, b) { return Math.sqrt(a * a + b * b); }
function mean(a) { var s = 0, i; for (i = 0; i < a.length; i++) s += a[i]; return s / a.length; }
function stdev(a) {
  var m = mean(a), s = 0, i;
  for (i = 0; i < a.length; i++) s += (a[i] - m) * (a[i] - m);
  return Math.sqrt(s / a.length);
}
function median(a) {
  if (!a.length) return NaN;
  var b = a.slice().sort(function (x, y) { return x - y; });
  var h = Math.floor(b.length / 2);
  return b.length % 2 ? b[h] : (b[h - 1] + b[h]) / 2;
}

var M_PER_DEG_LAT = 110574;
function mPerDegLon(lat) { return 111320 * Math.cos(lat * Math.PI / 180); }

// Great-circle distance in metres — the same formula named in the concept note.
function haversineMeters(lat1, lon1, lat2, lon2) {
  var R = 6371000, toRad = function (d) { return d * Math.PI / 180; };
  var dLat = toRad(lat2 - lat1), dLon = toRad(lon2 - lon1);
  var a = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
          Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) *
          Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

/* ======================== 2. AIRFRAME PROFILES =========================== */
/* Thresholds are DERIVED from the airframe, not hand-picked. That is the
   answer to "why 120 m?" — because for this aircraft it is 2 seconds of
   travel at its own maximum speed, plus a margin for receiver noise.       */

var PROFILES = [
  { key: 'agri',   name: 'Agri sprayer',      detail: 'DJI Agras-class · 10 kg',
    cruise: 7,  vMax: 12, aMax: 4.0, imuBias: 0.020, velTol: 0.90, field: 320 },
  { key: 'survey', name: 'Mapping / survey',  detail: 'Phantom-class · 1.5 kg',
    cruise: 12, vMax: 20, aMax: 6.0, imuBias: 0.025, velTol: 1.10, field: 540 },
  { key: 'bvlos',  name: 'Logistics BVLOS',   detail: 'Fixed-wing · 25 kg',
    cruise: 24, vMax: 36, aMax: 8.0, imuBias: 0.015, velTol: 1.40, field: 1080 }
];
function limits(p) {
  return {
    pos:     p.vMax * 2 + 6,   // 2 s of travel at vMax, +6 m receiver noise margin
    spd:     p.vMax * 1.5,     // 50 % over the airframe's own ceiling
    clk:     1.5,              // seconds of receiver clock jump
    cn0Lo:   26, cn0Hi: 53,    // dB-Hz, L1 C/A tracking band
    jamSd:   7.0,              // dB — above this the loss is uneven, so it is
                               // an obstruction (terrain, foliage) and not a
                               // jammer, which lifts the noise floor evenly
    spread:  1.8,              // dB — a real sky is never this uniform
    vel:     p.velTol          // m/s GNSS-vs-IMU velocity disagreement
  };
}

/* ============================ 3. CORRIDORS =============================== */

var HOTSPOTS = [
  { name: 'Delhi IGI / NCR',        short: 'Delhi IGI',  lat: 28.56, lon: 77.10, india: true },
  { name: 'Mumbai CSMIA & Port',    short: 'Mumbai',     lat: 19.09, lon: 72.87, india: true },
  { name: 'Bengaluru KIA Corridor', short: 'Bengaluru',  lat: 13.20, lon: 77.71, india: true },
  { name: 'Hyderabad RGIA Zone',    short: 'Hyderabad',  lat: 17.24, lon: 78.43, india: true },
  { name: 'Kolkata CCU Sector',     short: 'Kolkata',    lat: 22.65, lon: 88.45, india: true },
  { name: 'Chennai MAA Coast',      short: 'Chennai',    lat: 12.99, lon: 80.17, india: true },
  { name: 'Amritsar ATQ Border',    short: 'Amritsar',   lat: 31.71, lon: 74.80, india: true },
  { name: 'Jaipur JAI Corridor',    short: 'Jaipur',     lat: 26.82, lon: 75.81, india: true },
  { name: 'Strait of Hormuz',       short: 'Hormuz',     lat: 26.60, lon: 56.30, india: false },
  { name: 'Rotterdam Port',         short: 'Rotterdam',  lat: 51.90, lon:  4.10, india: false }
];

/* ======================= 4. ATTACK DEFINITIONS =========================== */

var ATTACKS = {
  normal:   { label: 'Normal flight',  severity: 'none' },
  teleport: { label: 'Teleport spoof', severity: 'spoof' },
  time:     { label: 'Clock spoof',    severity: 'spoof' },
  jam:      { label: 'Jamming',        severity: 'jam'   },
  replay:   { label: 'Replay / meaconing', severity: 'spoof' },
  drift:    { label: 'Slow drift spoof',   severity: 'spoof' },
  stealth:  { label: 'Stealth drift spoof', severity: 'spoof' }
};

/* ========================= 5. THE SIMULATION ============================= */
/* createSim() returns an independent world. The live HUD drives one; the
   benchmark spins up hundreds. Nothing is shared, so nothing can leak.     */

function createSim(cfg) {
  var prof = cfg.profile, hs = cfg.hotspot, rng = cfg.rng;
  var mLon = mPerDegLon(hs.lat);

  // ---- mission: a lawnmower survey pattern, the real agri/mapping shape ----
  var W = prof.field, H = Math.round(prof.field * 0.62), PASSES = 6;
  var wps = [], i;
  for (i = 0; i < PASSES; i++) {
    var n = -H / 2 + (H / (PASSES - 1)) * i;
    var a = (i % 2 === 0) ? -W / 2 : W / 2;
    wps.push({ n: n, e: a });
    wps.push({ n: n, e: -a });
  }

  // ---- ground truth ----
  var truth = { n: wps[0].n, e: wps[0].e, vN: 0, vE: 0, aN: 0, aE: 0 };
  var wpIdx = 1, windN = 0, windE = 0;

  // ---- GNSS receiver state ----
  var biasN = 0, biasE = 0;                     // correlated position noise walk
  var clockBias = 0;
  var sats = [];
  for (i = 0; i < 9; i++) {
    sats.push({
      el: 18 + (i / 8) * 64 + (rng() - 0.5) * 5,   // 18°–82°, well spread
      elRate: (rng() - 0.5) * 0.05,
      az: rng() * 360
    });
  }

  // ---- IMU state ----
  var imuBiasN = 0, imuBiasE = 0;

  // ---- attacker state ----
  var mode = cfg.mode || 'normal';
  var atkT = 0, atkOn = false;
  var teleN = 0, teleE = 0, clkSpoof = 0;
  var driftRate = 0, driftRamp = 0, driftDirN = 0, driftDirE = 0, driftV = 0;
  var driftOffN = 0, driftOffE = 0;
  var spoofPower = 48;
  var histN = [], histE = [];                   // for replay / meaconing
  var jamDepth = 0;

  // Benign signal obstruction — terrain, foliage, a building, the airframe
  // banking over an antenna. It is NOT an attack, and it is the main reason a
  // C/N0 threshold produces false alarms in the real world. Modelled so the
  // false-alarm rate on screen is earned rather than assumed.
  var obsLeft = 0, obsDepth = 0, obsSeed = 0, obsUniform = false;

  var t = 0, lastGpsN = null, lastGpsE = null;

  function armAttack(m) {
    mode = m; atkT = 0; atkOn = (m !== 'normal');
    clkSpoof = 0;
    driftOffN = 0; driftOffE = 0; driftV = 0;
    var ang = rng() * Math.PI * 2;
    driftDirN = Math.cos(ang); driftDirE = Math.sin(ang);
    if (m === 'drift') {
      driftRate = 1.6 + rng() * 2.4;     // 1.6–4.0 m/s final drift
      driftRamp = 0.35 + rng() * 0.5;    // fast ramp: easily felt by the IMU
      spoofPower = 42 + rng() * 8;
    } else if (m === 'stealth') {
      driftRate = 2.5 + rng() * 2.5;     // ends up fast, but gets there slowly
      driftRamp = 0.045 + rng() * 0.040; // 0.045–0.085 m/s²: ~0.005 g, below
                                         // what the IMU can tell from its own bias
      spoofPower = 0;                    // power-matched: spread is preserved
    } else if (m === 'jam') {
      jamDepth = 20 + rng() * 10;
    }
  }
  armAttack(mode);

  function step(dt) {
    t += dt;
    if (atkOn) atkT += dt;

    /* ---------- layer 1: ground truth flight ---------- */
    var wp = wps[wpIdx];
    var dn = wp.n - truth.n, de = wp.e - truth.e;
    var dist = hypot(dn, de);
    if (dist < Math.max(8, prof.cruise * 1.2)) {
      wpIdx = (wpIdx + 1) % wps.length;
      wp = wps[wpIdx];
      dn = wp.n - truth.n; de = wp.e - truth.e; dist = hypot(dn, de) || 1;
    }
    var ux = dn / dist, uy = de / dist;
    var aN = (ux * prof.cruise - truth.vN) / dt;
    var aE = (uy * prof.cruise - truth.vE) / dt;
    var am = hypot(aN, aE);
    if (am > prof.aMax) { aN *= prof.aMax / am; aE *= prof.aMax / am; }
    // light turbulence
    windN = windN * 0.92 + randn(rng) * 0.10;
    windE = windE * 0.92 + randn(rng) * 0.10;
    truth.aN = aN; truth.aE = aE;
    truth.vN += (aN + windN) * dt; truth.vE += (aE + windE) * dt;
    truth.n += truth.vN * dt; truth.e += truth.vE * dt;

    histN.push(truth.n); histE.push(truth.e);
    if (histN.length > 120) { histN.shift(); histE.shift(); }

    /* ---------- layer 3: IMU (feels the real world only) ---------- */
    imuBiasN = clamp(imuBiasN + randn(rng) * 0.0016, -prof.imuBias, prof.imuBias);
    imuBiasE = clamp(imuBiasE + randn(rng) * 0.0016, -prof.imuBias, prof.imuBias);
    var imu = {
      aN: truth.aN + windN + imuBiasN + randn(rng) * 0.02,
      aE: truth.aE + windE + imuBiasE + randn(rng) * 0.02
    };

    /* ---------- layer 2: GNSS receiver ---------- */
    // Correlated (Ornstein–Uhlenbeck) position noise, as a real L1 fix wanders.
    biasN = biasN * 0.94 + randn(rng) * 0.42;
    biasE = biasE * 0.94 + randn(rng) * 0.42;
    clockBias += randn(rng) * 0.004;

    var gN = truth.n + biasN, gE = truth.e + biasE;
    // Doppler-derived velocity: far more accurate than differenced position.
    var gvN = truth.vN + randn(rng) * 0.06, gvE = truth.vE + randn(rng) * 0.06;
    var rxTime = t + clockBias + randn(rng) * 0.02;

    var cn0 = [], j;
    for (j = 0; j < sats.length; j++) {
      var s = sats[j];
      s.el = clamp(s.el + s.elRate * dt, 12, 86);
      cn0.push(30 + 18 * Math.sin(s.el * Math.PI / 180) + randn(rng) * 1.1);
    }

    // benign obstruction episode (no attacker involved)
    if (obsLeft <= 0 && rng() < 0.0025) {
      obsLeft = 2 + Math.floor(rng() * 5);
      obsDepth = 11 + rng() * 13;
      obsSeed = rng();
      // Most obstruction takes satellites down unevenly — a treeline, a
      // building edge — and the spread widens. But about a third of the time
      // the loss IS even: the airframe banks and masks the antenna against the
      // whole sky at once. Those episodes are genuinely indistinguishable from
      // light jamming, and they are where our false alarms come from.
      obsUniform = rng() < 0.35;
    }
    var obstructed = false;
    if (obsLeft > 0) {
      obstructed = true; obsLeft--;
      for (j = 0; j < cn0.length; j++) {
        var k = (((j * 7 + obsSeed * 31) % 10) / 10);
        cn0[j] -= obsDepth * (obsUniform ? (0.88 + k * 0.24) : (0.25 + k * 1.35));
      }
      gN += randn(rng) * 2.2; gE += randn(rng) * 2.2;
    }

    /* ---------- layer 4: the attacker (touches GNSS only) ---------- */
    var active = false;
    if (atkOn) {
      active = true;
      if (mode === 'teleport') {
        // A crude spoofer repositioning the fix every second.
        var mag = 300 + rng() * 600, ag = rng() * Math.PI * 2;
        teleN = Math.cos(ag) * mag; teleE = Math.sin(ag) * mag;
        gN += teleN; gE += teleE;
        for (j = 0; j < cn0.length; j++) cn0[j] = 46 + randn(rng) * 0.7;

      } else if (mode === 'time') {
        // Receiver time dragged further out every second, so the fix-to-fix
        // delta stays wrong rather than wrong once. C/N0 is left untouched, so
        // this isolates Rule 3 — it is also what a failing clock looks like.
        clkSpoof += 2 + rng() * 10;
        rxTime += clkSpoof;

      } else if (mode === 'jam') {
        // A jammer raises the noise floor, so every satellite loses the same
        // number of dB. The spread between satellites survives — which is
        // precisely how jamming is told apart from spoofing.
        for (j = 0; j < cn0.length; j++) cn0[j] -= jamDepth;

      } else if (mode === 'replay') {
        var lag = Math.min(histN.length - 1, 30);
        gN = histN[histN.length - 1 - lag] + biasN;
        gE = histE[histE.length - 1 - lag] + biasE;
        gvN = randn(rng) * 0.3; gvE = randn(rng) * 0.3;
        for (j = 0; j < cn0.length; j++) cn0[j] = 47 + randn(rng) * 0.6;

      } else if (mode === 'drift' || mode === 'stealth') {
        // Lock on at the true position, then walk the fix away.
        driftV = Math.min(driftRate, driftV + driftRamp * dt);
        driftOffN += driftDirN * driftV * dt;
        driftOffE += driftDirE * driftV * dt;
        gN += driftOffN; gE += driftOffE;
        gvN += driftDirN * driftV; gvE += driftDirE * driftV;
        if (mode === 'drift') {
          // Ordinary spoofer: one transmitter, so every channel arrives at
          // the same power and the spread across satellites collapses.
          for (j = 0; j < cn0.length; j++) cn0[j] = spoofPower + randn(rng) * 0.65;
        }
        // 'stealth' leaves cn0 untouched: per-satellite power is matched,
        // so Rule 5 has nothing to see. This is the attack we miss.
        if (driftV < 0.05) active = false;   // not yet a material error
      }
    }

    var lat = hs.lat + gN / M_PER_DEG_LAT;
    var lon = hs.lon + gE / mLon;
    var m0 = mean(cn0), sd = stdev(cn0);

    var fix = {
      t: t,
      truth: { n: truth.n, e: truth.e, vN: truth.vN, vE: truth.vE },
      gps: {
        n: gN, e: gE, vN: gvN, vE: gvE, lat: lat, lon: lon,
        rxTime: rxTime, cn0: cn0, cn0Mean: m0, cn0Sd: sd, nSats: cn0.length
      },
      imu: imu,
      attackActive: active,
      obstructed: obstructed,
      mode: mode,
      atkT: atkT,
      posError: hypot(gN - truth.n, gE - truth.e)
    };
    lastGpsN = gN; lastGpsE = gE;
    return fix;
  }

  return {
    step: step, setMode: armAttack, wps: wps, profile: prof, hotspot: hs,
    get time() { return t; }
  };
}

/* ========================== 6. THE DETECTOR ============================== */
/* Sees GNSS and IMU. Never sees truth. Identical object is used by the live
   HUD, the custom-fix modal and the benchmark — one implementation only.   */

function createDetector(prof) {
  var L = limits(prof);
  var CONFIRM = { pos: 1, spd: 1, clk: 1, sig: 2, spread: 2, vel: 2 };
  var ANCHOR_AGE = 8;          // seconds before the IMU reference is renewed
  var CLEAR_FIXES = 5;         // clean fixes needed to stand down

  var prev = null, cnt = { pos: 0, spd: 0, clk: 0, sig: 0, spread: 0, vel: 0 };
  var ivN = 0, ivE = 0, anchored = false, anchorAge = 0;
  var latched = false, cleanRun = 0;

  function reset() {
    prev = null; anchored = false; anchorAge = 0; latched = false; cleanRun = 0;
    cnt = { pos: 0, spd: 0, clk: 0, sig: 0, spread: 0, vel: 0 };
  }

  function evaluate(fix, dt) {
    var g = fix.gps, imu = fix.imu;

    /* ---- Tier 1 ---- */
    var posJump = prev ? haversineMeters(prev.lat, prev.lon, g.lat, g.lon) : 0;
    var speed   = posJump / dt;
    var clkDrift = prev ? Math.abs((g.rxTime - prev.rxTime) - dt) : 0;

    var rPos    = posJump > L.pos;
    var rSpd    = speed   > L.spd;
    var rClk    = clkDrift > L.clk;
    // A jammer raises the noise floor for every channel equally, so a genuine
    // jam shows a LOW mean with a NORMAL spread. Terrain or foliage takes the
    // satellites down unevenly, so the spread widens — not an alarm.
    var rJam    = (g.cn0Mean < L.cn0Lo) && (g.cn0Sd < L.jamSd);
    var rHot    = g.cn0Mean > L.cn0Hi;
    var rSig    = rJam || rHot;

    /* ---- Tier 2 ---- */
    // R5: one transmitter cannot imitate a sky full of different elevations.
    var rSpread = (g.cn0Sd < L.spread) && (g.cn0Mean > 20);

    // R6: GNSS velocity against velocity propagated from the IMU. The IMU is
    // re-anchored to GNSS while GNSS is trusted, so only disagreement that
    // builds up inside one anchor window counts.
    if (!anchored) { ivN = g.vN; ivE = g.vE; anchored = true; anchorAge = 0; }
    else { ivN += imu.aN * dt; ivE += imu.aE * dt; anchorAge += dt; }
    var velResid = hypot(g.vN - ivN, g.vE - ivE);
    var rVel = velResid > L.vel;

    /* ---- confirmation windows: one noisy fix must not raise an alarm ---- */
    function tick(k, hit) { cnt[k] = hit ? cnt[k] + 1 : 0; return cnt[k] >= CONFIRM[k]; }
    var cPos = tick('pos', rPos), cSpd = tick('spd', rSpd), cClk = tick('clk', rClk);
    var cSig = tick('sig', rSig), cSpr = tick('spread', rSpread), cVel = tick('vel', rVel);

    var hits = [];
    if (cPos) hits.push('POS_JUMP');
    if (cSpd) hits.push('IMPOSSIBLE_SPEED');
    if (cClk) hits.push('CLOCK_JUMP');
    if (cSig) hits.push(rJam ? 'LOW_CN0_JAM' : 'HIGH_CN0_POWER');
    if (cSpr) hits.push('CN0_SPREAD_COLLAPSE');
    if (cVel) hits.push('IMU_VELOCITY_MISMATCH');

    var raw = hits.length > 0;

    /* ---- latch with hysteresis so the verdict does not flicker ---- */
    if (raw) { latched = true; cleanRun = 0; }
    else if (latched) { cleanRun++; if (cleanRun >= CLEAR_FIXES) latched = false; }
    var alert = raw || latched;

    /* ---- classify ---- */
    var severity = 'nominal', label = 'GNSS NOMINAL',
        action = 'GPS TRUSTED', tier = 0;
    if (alert) {
      var jammingOnly = cSig && rJam && !cPos && !cClk && !cSpr && !cVel;
      if (jammingOnly) {
        severity = 'jam';   label = 'JAMMING DETECTED';
        action = 'HOLD · IMU/OPTICAL';
      } else {
        severity = 'spoof'; label = 'SPOOFING DETECTED';
        action = 'REJECT GPS · IMU HOLD · LAND';
      }
      tier = (cPos || cSpd || cClk || cSig) ? 1 : 2;
    }

    // The IMU reference is only renewed while GNSS is trusted — otherwise a
    // patient spoofer could drag the reference along with it.
    if (!alert && anchorAge >= ANCHOR_AGE) { anchored = false; }

    prev = { lat: g.lat, lon: g.lon, rxTime: g.rxTime };

    return {
      alert: alert, raw: raw, severity: severity, label: label, action: action,
      tier: tier, hits: hits,
      m: {
        pos: posJump, spd: speed, clk: clkDrift,
        cn0: g.cn0Mean, spread: g.cn0Sd, vel: velResid
      },
      hit: { pos: cPos, spd: cSpd, clk: cClk, sig: cSig, spread: cSpr, vel: cVel },
      lim: L
    };
  }

  return { evaluate: evaluate, reset: reset, limits: L };
}

/* ========================== 7. BENCHMARK ================================= */
/* A run is a whole 90-second flight. 25 % are clean, to measure false
   alarms honestly; the rest draw an attack type and a random onset.        */

var BENCH_TYPES = ['teleport', 'time', 'jam', 'replay', 'drift', 'stealth'];

function runBenchmark(nRuns, seed, profile) {
  var master = mulberry32(seed >>> 0);
  var dt = 1.0, DUR = 90;
  var per = {}, k;
  for (k = 0; k < BENCH_TYPES.length; k++) {
    per[BENCH_TYPES[k]] = { runs: 0, caught: 0, lat: [] };
  }
  var cleanRuns = 0, cleanFalse = 0;
  var TP = 0, FP = 0, TN = 0, FN = 0;
  var t0 = (typeof performance !== 'undefined' ? performance.now() : Date.now());

  for (var r = 0; r < nRuns; r++) {
    var rng = mulberry32((master() * 4294967296) >>> 0);
    var hs = HOTSPOTS[Math.floor(rng() * HOTSPOTS.length)];
    var isClean = (r % 4 === 0);
    var type = isClean ? 'normal' : BENCH_TYPES[Math.floor(rng() * BENCH_TYPES.length)];
    var onset = 25 + Math.floor(rng() * 25);          // attack starts 25–50 s in

    var sim = createSim({ profile: profile, hotspot: hs, rng: rng, mode: 'normal' });
    var det = createDetector(profile);
    var armed = false, firstHit = -1, falseAlarmed = false;

    for (var s = 0; s < DUR; s++) {
      if (!isClean && !armed && s >= onset) { sim.setMode(type); armed = true; }
      var fix = sim.step(dt);
      var v = det.evaluate(fix, dt);

      if (fix.attackActive) {
        if (v.alert) { TP++; if (firstHit < 0) firstHit = fix.atkT; } else FN++;
      } else {
        if (v.alert) { FP++; falseAlarmed = true; } else TN++;
      }
    }

    if (isClean) {
      // "Flights that false-alarmed" — the number an operator actually feels,
      // taken from the same pass as the confusion matrix so the two agree.
      cleanRuns++;
      if (falseAlarmed) cleanFalse++;
    } else {
      per[type].runs++;
      if (firstHit >= 0) { per[type].caught++; per[type].lat.push(firstHit); }
    }
  }

  var ms = (typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0;
  var prec = TP + FP > 0 ? TP / (TP + FP) : 0;
  var rec  = TP + FN > 0 ? TP / (TP + FN) : 0;
  var f1   = prec + rec > 0 ? 2 * prec * rec / (prec + rec) : 0;
  var allLat = [];
  for (k = 0; k < BENCH_TYPES.length; k++) allLat = allLat.concat(per[BENCH_TYPES[k]].lat);

  return {
    runs: nRuns, seed: seed, ms: ms, per: per,
    cleanRuns: cleanRuns, cleanFalse: cleanFalse,
    TP: TP, FP: FP, TN: TN, FN: FN,
    precision: prec, recall: rec, f1: f1, latency: median(allLat)
  };
}

/* ========================== 8. 3D SCENE ================================= */

// Local metres are exaggerated on the globe so the flight is visible from
// orbit at all. The 2D track panel is the one drawn to scale.
var EARTH_R = 5.5, GLOBE_SCALE = 3000;
var scene, camera, renderer, globeGroup, hotspotMarks = [], satellites = [];
var droneTrue, droneGhost, lieLine, trueTrail, gpsTrail, routeLine;
var sunGroup, cloudMesh, controls3d, three_ok = false;
var earthMat = null, earthShader = null, sunWorld = null;

function latLonToVec3(lat, lon, r) {
  var phi = (90 - lat) * Math.PI / 180, th = (lon + 180) * Math.PI / 180;
  return new THREE.Vector3(
    -r * Math.sin(phi) * Math.cos(th),
     r * Math.cos(phi),
     r * Math.sin(phi) * Math.sin(th));
}
function localToVec3(hs, n, e, alt) {
  var lat = hs.lat + (n * GLOBE_SCALE) / M_PER_DEG_LAT;
  var lon = hs.lon + (e * GLOBE_SCALE) / mPerDegLon(hs.lat);
  return latLonToVec3(lat, lon, EARTH_R + alt);
}

/* ---------------- real-world geometry decoding ---------------------------
   AG_LAND / AG_INDIA / AG_LIGHTS are built from Natural Earth coastlines and
   a settlement database, simplified and packed at build time. Decoding is a
   few lines and needs no library.                                          */
var GEO_CH = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
var GEO_IDX = (function () { var m = {}; for (var i = 0; i < 64; i++) m[GEO_CH.charCodeAt(i)] = i; return m; })();

function geoUnpack(s) {                       // zig-zag varint, 5 bits a char
  var out = [], i = 0, c, z, sh;
  while (i < s.length) {
    z = 0; sh = 0;
    do { c = GEO_IDX[s.charCodeAt(i++)]; z += (c & 31) * Math.pow(2, sh); sh += 5; } while (c & 32);
    out.push((z % 2) ? -((z + 1) / 2) : (z / 2));
  }
  return out;
}
function geoRings(packed) {                   // -> [[lon,lat,lon,lat,...], ...]
  if (!packed) return [];
  var parts = packed.split('|'), rings = [], p, d, i, x, y, r;
  for (p = 0; p < parts.length; p++) {
    d = geoUnpack(parts[p]); x = 0; y = 0; r = [];
    for (i = 0; i < d.length; i += 2) {
      x += d[i]; y += d[i + 1];
      r.push(x / 20, y / 20);                 // quantised at 0.05 deg
    }
    if (r.length >= 8) rings.push(r);
  }
  return rings;
}
function geoLights(packed) {                  // -> Uint8Array(360*180)
  var t = geoUnpack(packed), g = new Uint8Array(360 * 180), i = 0, p = 0, z, n, k;
  while (i < t.length) {
    z = t[i++]; p += z;
    n = t[i++];
    for (k = 0; k < n; k++) g[p++] = t[i++];
  }
  return g;
}

// deterministic value noise, for biome variation that is stable between loads
function vnoise(x, y) {
  var n = Math.sin(x * 127.1 + y * 311.7) * 43758.5453;
  return n - Math.floor(n);
}
function fbm(x, y) {
  return vnoise(x, y) * 0.5 + vnoise(x * 2.3, y * 2.3) * 0.3 + vnoise(x * 5.1, y * 5.1) * 0.2;
}

var LAND_RINGS = geoRings(typeof AG_LAND !== 'undefined' ? AG_LAND : '');
var INDIA_RINGS = geoRings(typeof AG_INDIA !== 'undefined' ? AG_INDIA : '');
var LIGHT_GRID = geoLights(typeof AG_LIGHTS !== 'undefined' ? AG_LIGHTS : '');

function earthTextures() {
  var W = 2048, H = 1024;
  function cv(w, h) { var c = document.createElement('canvas'); c.width = w; c.height = h; return c; }
  var col = cv(W, H), bmp = cv(W, H), emi = cv(W, H), msk = cv(W, H), tnt = cv(W, H);
  var cx = col.getContext('2d'), bx = bmp.getContext('2d'),
      ex = emi.getContext('2d'), mx = msk.getContext('2d'), tx = tnt.getContext('2d');

  var PX = function (lon) { return (lon + 180) / 360 * W; };
  var PY = function (lat) { return (90 - lat) / 180 * H; };

  // ---- ocean: shallow near coasts is faked with a simple latitude ramp ----
  var og = cx.createLinearGradient(0, 0, 0, H);
  og.addColorStop(0.00, '#0b2545');
  og.addColorStop(0.18, '#0d3b66');
  og.addColorStop(0.50, '#0a4a7a');
  og.addColorStop(0.82, '#0d3b66');
  og.addColorStop(1.00, '#0b2545');
  cx.fillStyle = og; cx.fillRect(0, 0, W, H);
  bx.fillStyle = '#000'; bx.fillRect(0, 0, W, H);
  ex.fillStyle = '#000'; ex.fillRect(0, 0, W, H);

  // ---- trace every coastline ring, three times, so the seam at +-180 joins
  function tracePath(ctx, rings, dx) {
    ctx.beginPath();
    for (var r = 0; r < rings.length; r++) {
      var ring = rings[r], lastLon = null, lon, lat, wrap = 0;
      for (var i = 0; i < ring.length; i += 2) {
        lon = ring[i]; lat = ring[i + 1];
        if (lastLon !== null) {                       // unroll antimeridian jumps
          if (lon - lastLon > 180) wrap -= 360;
          else if (lon - lastLon < -180) wrap += 360;
        }
        lastLon = lon;
        var px = PX(lon + wrap) + dx, py = PY(lat);
        if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
      }
      ctx.closePath();
    }
  }
  var OFFS = [-W, 0, W];

  // Land mask. It must be TRANSPARENT off the coast, not black: the tint is
  // clipped with source-in, which tests alpha, so an opaque black background
  // would keep the tint over the oceans too.
  mx.clearRect(0, 0, W, H);
  mx.fillStyle = '#fff';
  for (var o = 0; o < OFFS.length; o++) { tracePath(mx, LAND_RINGS, OFFS[o]); mx.fill('evenodd'); }

  // ---- biome tint: real latitude bands, broken up with noise -------------
  var band = tx.createLinearGradient(0, 0, 0, H);
  band.addColorStop(0.000, '#f2f7fb');   // Arctic ice
  band.addColorStop(0.085, '#e8eef2');
  band.addColorStop(0.150, '#8fa08b');   // tundra
  band.addColorStop(0.230, '#3f6b43');   // boreal forest
  band.addColorStop(0.320, '#4a7c45');   // temperate
  band.addColorStop(0.390, '#9c8b55');   // subtropical dry
  band.addColorStop(0.440, '#c2a86a');   // desert belt
  band.addColorStop(0.500, '#3f7a3c');   // tropics
  band.addColorStop(0.560, '#49803f');
  band.addColorStop(0.620, '#b09a60');   // southern desert belt
  band.addColorStop(0.700, '#5c7f4a');
  band.addColorStop(0.800, '#6b7f5a');
  band.addColorStop(0.880, '#cfd8d5');
  band.addColorStop(1.000, '#f4f8fb');   // Antarctic ice
  tx.fillStyle = band; tx.fillRect(0, 0, W, H);

  // noise overlay so continents are not flat colour fields
  var cell = 8, img = tx.getImageData(0, 0, W, H), d = img.data;
  for (var y = 0; y < H; y += 1) {
    for (var x = 0; x < W; x += 1) {
      var n = fbm(x / cell * 0.06, y / cell * 0.06) - 0.5;
      var k = (y * W + x) * 4;
      d[k]     = clamp(d[k]     + n * 46, 0, 255);
      d[k + 1] = clamp(d[k + 1] + n * 44, 0, 255);
      d[k + 2] = clamp(d[k + 2] + n * 36, 0, 255);
    }
  }
  tx.putImageData(img, 0, 0);

  // clip the tint to the land mask, then lay it over the ocean
  mx.globalCompositeOperation = 'source-in';
  mx.drawImage(tnt, 0, 0);
  mx.globalCompositeOperation = 'source-over';
  cx.drawImage(msk, 0, 0);

  // ---- coastlines -------------------------------------------------------
  cx.strokeStyle = 'rgba(176,222,255,0.55)'; cx.lineWidth = 1.6;
  for (o = 0; o < OFFS.length; o++) { tracePath(cx, LAND_RINGS, OFFS[o]); cx.stroke(); }

  // ---- India: the corridors this product is about, picked out softly ----
  for (o = 0; o < OFFS.length; o++) {
    tracePath(cx, INDIA_RINGS, OFFS[o]);
    cx.fillStyle = 'rgba(0,229,255,0.10)'; cx.fill('evenodd');
    cx.strokeStyle = 'rgba(0,229,255,0.75)'; cx.lineWidth = 2.2; cx.stroke();
  }

  // ---- graticule --------------------------------------------------------
  cx.strokeStyle = 'rgba(255,255,255,0.055)'; cx.lineWidth = 1;
  for (var g = -150; g <= 150; g += 30) {
    cx.beginPath(); cx.moveTo(PX(g), 0); cx.lineTo(PX(g), H); cx.stroke();
  }
  for (var gl = -60; gl <= 60; gl += 30) {
    cx.beginPath(); cx.moveTo(0, PY(gl)); cx.lineTo(W, PY(gl)); cx.stroke();
  }
  cx.strokeStyle = 'rgba(255,255,255,0.10)';
  cx.beginPath(); cx.moveTo(0, PY(0)); cx.lineTo(W, PY(0)); cx.stroke();

  // ---- bump: land raised, with noise standing in for relief -------------
  for (o = 0; o < OFFS.length; o++) {
    tracePath(bx, LAND_RINGS, OFFS[o]);
    bx.fillStyle = '#6a6a6a'; bx.fill('evenodd');
  }
  var bimg = bx.getImageData(0, 0, W, H), bd = bimg.data;
  for (var by = 0; by < H; by++) {
    for (var bxp = 0; bxp < W; bxp++) {
      var bk = (by * W + bxp) * 4;
      if (bd[bk] > 0) {
        var bn = fbm(bxp * 0.012, by * 0.012);
        var v = clamp(60 + bn * 190, 0, 255);
        bd[bk] = bd[bk + 1] = bd[bk + 2] = v;
      }
    }
  }
  bx.putImageData(bimg, 0, 0);

  // ---- night lights, from real settlement density -----------------------
  ex.globalCompositeOperation = 'lighter';
  for (var ly = 0; ly < 180; ly++) {
    for (var lx = 0; lx < 360; lx++) {
      var lv = LIGHT_GRID[ly * 360 + lx];
      if (!lv) continue;
      var lon2 = lx - 180 + 0.5, lat2 = 90 - ly - 0.5;
      var px2 = PX(lon2), py2 = PY(lat2);
      // Cells are ~6 px apart at this texture size, so glows must stay small:
      // drawn additively, a wide radius turns somewhere like the Gangetic
      // plain into one saturated blob instead of a field of cities.
      var rad = 1.6 + lv * 0.38, a = 0.035 + lv * 0.028;
      var rg = ex.createRadialGradient(px2, py2, 0, px2, py2, rad);
      rg.addColorStop(0, 'rgba(255,226,170,' + a.toFixed(3) + ')');
      rg.addColorStop(0.5, 'rgba(255,195,110,' + (a * 0.45).toFixed(3) + ')');
      rg.addColorStop(1, 'rgba(255,170,70,0)');
      ex.fillStyle = rg;
      ex.beginPath(); ex.arc(px2, py2, rad, 0, 6.2832); ex.fill();
      if (lv > 9) {
        ex.fillStyle = 'rgba(255,245,220,0.5)';
        ex.beginPath(); ex.arc(px2, py2, 0.9, 0, 6.2832); ex.fill();
      }
    }
  }
  ex.globalCompositeOperation = 'source-over';

  return { map: new THREE.CanvasTexture(col), bump: new THREE.CanvasTexture(bmp),
           emis: new THREE.CanvasTexture(emi) };
}

function cloudTexture() {
  // Cloud cover is not uniform: heavy at the equator and around 60 deg,
  // thin over the subtropical highs near 30 deg. Drawn that way.
  var W = 1024, H = 512;
  var c = document.createElement('canvas'); c.width = W; c.height = H;
  var x = c.getContext('2d');
  x.clearRect(0, 0, W, H);
  for (var i = 0; i < 2600; i++) {
    var lat = (Math.random() * 180 - 90);
    var band = Math.exp(-Math.pow(lat / 12, 2)) * 1.0            // ITCZ
             + Math.exp(-Math.pow((Math.abs(lat) - 58) / 14, 2)) * 0.85
             + 0.16;
    if (Math.random() > band) continue;
    var px = Math.random() * W, py = (90 - lat) / 180 * H;
    var rx = 12 + Math.random() * 42, ry = 5 + Math.random() * 13;
    x.fillStyle = 'rgba(255,255,255,' + (0.05 + Math.random() * 0.16) + ')';
    x.beginPath(); x.ellipse(px, py, rx, ry, Math.random() * 0.6 - 0.3, 0, 6.2832); x.fill();
  }
  return new THREE.CanvasTexture(c);
}

// A small, dependency-free orbit controller.
function makeControls(cam, dom, target) {
  var sph = new THREE.Spherical().setFromVector3(cam.position.clone().sub(target));
  var want = { r: sph.radius, th: sph.theta, ph: sph.phi };
  var drag = false, lx = 0, ly = 0;
  dom.addEventListener('pointerdown', function (e) {
    drag = true; lx = e.clientX; ly = e.clientY;
    if (dom.setPointerCapture) { try { dom.setPointerCapture(e.pointerId); } catch (x) {} }
  });
  dom.addEventListener('pointerup', function () { drag = false; });
  dom.addEventListener('pointerleave', function () { drag = false; });
  dom.addEventListener('pointermove', function (e) {
    if (!drag) return;
    want.th -= (e.clientX - lx) * 0.005;
    want.ph = clamp(want.ph - (e.clientY - ly) * 0.005, 0.14, Math.PI - 0.14);
    lx = e.clientX; ly = e.clientY;
  });
  dom.addEventListener('wheel', function (e) {
    e.preventDefault();
    want.r = clamp(want.r * (1 + (e.deltaY > 0 ? 0.11 : -0.11)), 7.2, 60);
  }, { passive: false });
  dom.addEventListener('contextmenu', function (e) { e.preventDefault(); });
  return {
    goTo: function (v) {
      var s = new THREE.Spherical().setFromVector3(v.clone().sub(target));
      want.r = clamp(s.radius, 7.2, 60); want.th = s.theta;
      want.ph = clamp(s.phi, 0.14, Math.PI - 0.14);
    },
    update: function () {
      sph.radius += (want.r - sph.radius) * 0.08;
      sph.theta  += (want.th - sph.theta) * 0.10;
      sph.phi    += (want.ph - sph.phi) * 0.10;
      cam.position.copy(target).add(new THREE.Vector3().setFromSpherical(sph));
      cam.lookAt(target);
    }
  };
}

function initScene() {
  if (typeof THREE === 'undefined') return false;
  var host = document.getElementById('gl');
  scene = new THREE.Scene();
  camera = new THREE.PerspectiveCamera(45, window.innerWidth / window.innerHeight, 0.1, 400);
  camera.position.set(0, 7, 21);

  try {
    renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance' });
  } catch (err) { return false; }
  if (!renderer) return false;
  renderer.setSize(window.innerWidth, window.innerHeight);
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.6));
  host.appendChild(renderer.domElement);

  scene.add(new THREE.AmbientLight(0x2a4568, 0.85));
  var sun = new THREE.DirectionalLight(0xfff5e4, 2.5);
  sun.position.set(58, 14, 28); scene.add(sun);
  sunGroup = new THREE.Group();
  sunGroup.add(new THREE.Mesh(new THREE.SphereGeometry(2.4, 20, 20),
    new THREE.MeshBasicMaterial({ color: 0xfff3b0 })));
  sunGroup.add(new THREE.Mesh(new THREE.SphereGeometry(3.3, 20, 20),
    new THREE.MeshBasicMaterial({ color: 0xffb703, transparent: true, opacity: .22 })));
  sunGroup.position.copy(sun.position); scene.add(sunGroup);
  sunWorld = sun.position.clone();

  // starfield
  var sg = new THREE.BufferGeometry(), sp = new Float32Array(1800 * 3);
  for (var i = 0; i < sp.length; i++) sp[i] = (Math.random() - .5) * 240;
  sg.setAttribute('position', new THREE.BufferAttribute(sp, 3));
  scene.add(new THREE.Points(sg, new THREE.PointsMaterial(
    { color: 0xa5d8ff, size: .2, transparent: true, opacity: .8 })));

  globeGroup = new THREE.Group(); scene.add(globeGroup);
  var tex = earthTextures();
  earthMat = new THREE.MeshPhongMaterial({
    map: tex.map, bumpMap: tex.bump, bumpScale: .035,
    emissiveMap: tex.emis, emissive: new THREE.Color(0xffce86), emissiveIntensity: 0.62,
    specular: 0x2a5a86, shininess: 26
  });
  // City lights belong on the night side only. An emissive map on its own
  // glows in daylight too, so the sun direction is handed to the shader and
  // the emissive term is faded out wherever the surface faces the sun.
  earthMat.onBeforeCompile = function (sh) {
    sh.uniforms.uSunDir = { value: new THREE.Vector3(1, 0, 0) };
    sh.fragmentShader = 'uniform vec3 uSunDir;\n' + sh.fragmentShader.replace(
      '#include <emissivemap_fragment>',
      '#include <emissivemap_fragment>\n' +
      '  float agNdL = dot( normalize( vNormal ), normalize( uSunDir ) );\n' +
      '  totalEmissiveRadiance *= smoothstep( 0.10, -0.22, agNdL );'
    );
    earthShader = sh;
  };
  globeGroup.add(new THREE.Mesh(new THREE.SphereGeometry(EARTH_R, 64, 64), earthMat));
  cloudMesh = new THREE.Mesh(new THREE.SphereGeometry(EARTH_R * 1.018, 40, 40),
    new THREE.MeshLambertMaterial({ map: cloudTexture(), transparent: true, opacity: .45 }));
  globeGroup.add(cloudMesh);
  globeGroup.add(new THREE.Mesh(new THREE.SphereGeometry(EARTH_R * 1.045, 40, 40),
    new THREE.MeshBasicMaterial({ color: 0x00e5ff, transparent: true, opacity: .12,
      side: THREE.BackSide })));

  // corridor markers
  for (var h = 0; h < HOTSPOTS.length; h++) {
    var hp = HOTSPOTS[h], pos = latLonToVec3(hp.lat, hp.lon, EARTH_R);
    var grp = new THREE.Group();
    grp.position.copy(pos);
    grp.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), pos.clone().normalize());
    globeGroup.add(grp);
    grp.add(new THREE.Mesh(new THREE.CylinderGeometry(.15, .19, .04, 14),
      new THREE.MeshStandardMaterial({ color: hp.india ? 0x0ea5e9 : 0x1d3557,
        metalness: .6, roughness: .3 })));
    var beacon = new THREE.Mesh(new THREE.SphereGeometry(.05, 8, 8),
      new THREE.MeshBasicMaterial({ color: 0x00ff9d }));
    beacon.position.y = .07; grp.add(beacon);
    var dome = new THREE.Mesh(
      new THREE.SphereGeometry(.42, 16, 10, 0, Math.PI * 2, 0, Math.PI / 2),
      new THREE.MeshBasicMaterial({ color: 0xff3b5c, transparent: true, opacity: 0, wireframe: true }));
    grp.add(dome);
    hotspotMarks.push({ grp: grp, beacon: beacon, dome: dome, ph: h * .9 });
  }

  // true drone
  droneTrue = new THREE.Group();
  var bodyMat = new THREE.MeshBasicMaterial({ color: 0x00ff9d });
  droneTrue.add(new THREE.Mesh(new THREE.BoxGeometry(.14, .045, .18), bodyMat));
  droneTrue.add(new THREE.Mesh(new THREE.BoxGeometry(.40, .018, .026),
    new THREE.MeshBasicMaterial({ color: 0xe2e8f0 })));
  droneTrue.add(new THREE.Mesh(new THREE.BoxGeometry(.026, .018, .40),
    new THREE.MeshBasicMaterial({ color: 0xe2e8f0 })));
  var rmat = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true,
    opacity: .75, side: THREE.DoubleSide });
  var offs = [[.18,.03,0],[-.18,.03,0],[0,.03,.18],[0,.03,-.18]];
  droneTrue.rotors = [];
  for (var ro = 0; ro < offs.length; ro++) {
    var rt = new THREE.Mesh(new THREE.RingGeometry(.028, .082, 10), rmat);
    rt.rotation.x = Math.PI / 2; rt.position.set(offs[ro][0], offs[ro][1], offs[ro][2]);
    droneTrue.add(rt); droneTrue.rotors.push(rt);
  }
  droneTrue.scale.setScalar(0.52);
  globeGroup.add(droneTrue);

  // ghost: where GNSS claims the drone is
  droneGhost = new THREE.Mesh(new THREE.OctahedronGeometry(.07, 0),
    new THREE.MeshBasicMaterial({ color: 0xff3b5c, wireframe: true, transparent: true, opacity: .9 }));
  droneGhost.visible = false; globeGroup.add(droneGhost);

  lieLine = new THREE.Line(new THREE.BufferGeometry().setFromPoints(
      [new THREE.Vector3(), new THREE.Vector3()]),
    new THREE.LineDashedMaterial({ color: 0xff3b5c, dashSize: .07, gapSize: .05,
      transparent: true, opacity: .9 }));
  lieLine.visible = false; globeGroup.add(lieLine);

  routeLine = new THREE.Line(new THREE.BufferGeometry(),
    new THREE.LineBasicMaterial({ color: 0x00e5ff, transparent: true, opacity: .4 }));
  globeGroup.add(routeLine);

  function mkTrail(color, len) {
    var g = new THREE.BufferGeometry();
    var arr = new Float32Array(len * 3);
    g.setAttribute('position', new THREE.BufferAttribute(arr, 3));
    var ln = new THREE.Line(g, new THREE.LineBasicMaterial(
      { color: color, transparent: true, opacity: .85 }));
    ln.arr = arr; ln.len = len; ln.filled = false;
    globeGroup.add(ln); return ln;
  }
  trueTrail = mkTrail(0x00ff9d, 90);
  gpsTrail  = mkTrail(0xff3b5c, 90);
  gpsTrail.visible = false;

  // GNSS constellation
  var planes = [{ inc: .9, lo: 0, r: 8.2 }, { inc: -.8, lo: 2.1, r: 8.8 },
                { inc: .3, lo: 4.2, r: 9.4 }];
  for (var pi = 0; pi < planes.length; pi++) {
    var pl = planes[pi];
    var ring = new THREE.Mesh(new THREE.TorusGeometry(pl.r, .01, 6, 80),
      new THREE.MeshBasicMaterial({ color: 0x00e5ff, transparent: true, opacity: .15 }));
    ring.rotation.x = Math.PI / 2 + pl.inc; ring.rotation.y = pl.lo; scene.add(ring);
    for (var si = 0; si < 3; si++) {
      var sgp = new THREE.Group();
      sgp.add(new THREE.Mesh(new THREE.BoxGeometry(.17, .11, .11),
        new THREE.MeshStandardMaterial({ color: 0xffc300, metalness: .8, roughness: .2 })));
      sgp.add(new THREE.Mesh(new THREE.BoxGeometry(.52, .018, .13),
        new THREE.MeshStandardMaterial({ color: 0x1d4ed8, metalness: .5 })));
      scene.add(sgp);
      var beam = new THREE.Line(new THREE.BufferGeometry().setFromPoints(
          [new THREE.Vector3(), new THREE.Vector3()]),
        new THREE.LineBasicMaterial({ color: 0x00ff9d, transparent: true, opacity: .4 }));
      scene.add(beam);
      satellites.push({ grp: sgp, beam: beam, pl: pl,
        ang: (si * Math.PI * 2) / 3 + pi * .5, sp: .2 + pi * .04,
        tgt: (pi * 3 + si) % HOTSPOTS.length });
    }
  }

  controls3d = makeControls(camera, renderer.domElement, new THREE.Vector3(0, 0, 0));
  window.addEventListener('resize', function () {
    camera.aspect = window.innerWidth / window.innerHeight;
    camera.updateProjectionMatrix();
    renderer.setSize(window.innerWidth, window.innerHeight);
  });
  three_ok = true;
  return true;
}

/* ============================ 9. APP STATE ============================== */

var profile = PROFILES[0];
var hotspot = HOTSPOTS[0];
var sim = null, det = null;
var fixNo = 0, lastFix = null, lastV = null;
var attackMode = 'normal';
var camPreset = 'global';
var autoDemo = false, autoT = 0;
var simClockT = 0;

var cn0Hist = [];                                  // [{mean, sats:[...]}]
var trackTrue = [], trackGps = [], trackDr = [];   // local ENU metres
var drN = 0, drE = 0, drVN = 0, drVE = 0, drAge = 0;

var metrics = { TP: 0, FP: 0, TN: 0, FN: 0, lat: [], pendingT0: -1 };
var dgca = null, dgcaTimer = 0;

function newWorld(keepLog) {
  sim = createSim({ profile: profile, hotspot: hotspot, rng: mulberry32((Math.random() * 4294967296) >>> 0), mode: attackMode });
  det = createDetector(profile);
  trackTrue = []; trackGps = []; trackDr = [];
  cn0Hist = []; simClockT = 0;
  drN = 0; drE = 0; drVN = 0; drVE = 0; drAge = 0;
  if (trueTrail) trueTrail.filled = false;
  if (gpsTrail) gpsTrail.filled = false;
  buildRouteLine();
  if (!keepLog) log('[INIT] ' + profile.name + ' over ' + hotspot.name + ' — thresholds re-derived.', 'c-info');
}

/* ============================ 10. HUD =================================== */

function $(id) { return document.getElementById(id); }
function txt(id, s) { var e = $(id); if (e) e.textContent = s; }

function log(msg, cls) {
  var el = $('console-log'); if (!el) return;
  var d = document.createElement('div');
  d.className = cls || 'c-dim';
  d.textContent = new Date().toISOString().substr(11, 8) + ' ' + msg;
  el.insertBefore(d, el.firstChild);
  while (el.children.length > 40) el.removeChild(el.lastChild);
}

var RULE_DEFS = [
  { k: 'pos',    t: 1, n: '1 · Position jump',      f: function (L) { return '≤ ' + L.pos.toFixed(0) + ' m  (v_max×2s + 6)'; },
    v: function (m) { return m.pos.toFixed(1) + ' m'; } },
  { k: 'spd',    t: 1, n: '2 · Impossible speed',   f: function (L) { return '≤ ' + L.spd.toFixed(0) + ' m/s  (v_max×1.5)'; },
    v: function (m) { return m.spd.toFixed(1) + ' m/s'; } },
  { k: 'clk',    t: 1, n: '3 · Clock jump',         f: function (L) { return '≤ ' + L.clk.toFixed(1) + ' s'; },
    v: function (m) { return m.clk.toFixed(2) + ' s'; } },
  { k: 'sig',    t: 1, n: '4 · Signal level',       f: function (L) { return L.cn0Lo + '–' + L.cn0Hi + ' dB-Hz · σ-guarded'; },
    v: function (m) { return m.cn0.toFixed(1) + ' dB'; } },
  { k: 'spread', t: 2, n: '5 · C/N₀ spread',        f: function (L) { return '≥ ' + L.spread.toFixed(1) + ' dB across sats'; },
    v: function (m) { return 'σ ' + m.spread.toFixed(2); } },
  { k: 'vel',    t: 2, n: '6 · IMU vs GNSS speed',  f: function (L) { return '≤ ' + L.vel.toFixed(2) + ' m/s'; },
    v: function (m) { return m.vel.toFixed(2) + ' m/s'; } }
];

function buildRuleRows() {
  var L = limits(profile);
  [1, 2].forEach(function (tier) {
    var host = $(tier === 1 ? 'rules-t1' : 'rules-t2');
    if (!host) return;
    host.innerHTML = '';
    RULE_DEFS.filter(function (r) { return r.t === tier; }).forEach(function (r) {
      var row = document.createElement('div');
      row.className = 'rule' + (tier === 2 ? ' t2' : '');
      row.id = 'row-' + r.k;
      row.innerHTML =
        '<div><div class="rn">' + r.n + '</div><div class="rl">' + r.f(L) + '</div></div>' +
        '<div class="rv"><div class="v" id="v-' + r.k + '">—</div>' +
        '<span class="s" id="s-' + r.k + '">PASS</span></div>';
      host.appendChild(row);
    });
  });
}

function paintRules(v) {
  for (var i = 0; i < RULE_DEFS.length; i++) {
    var r = RULE_DEFS[i], hit = v.hit[r.k];
    var row = $('row-' + r.k), vel = $('v-' + r.k), sel = $('s-' + r.k);
    if (vel) vel.textContent = r.v(v.m);
    if (sel) { sel.textContent = hit ? 'TRIPPED' : 'PASS'; sel.className = 's' + (hit ? ' hit' : ''); }
    if (row) row.className = 'rule' + (r.t === 2 ? ' t2' : '') + (hit ? ' hit' : '');
  }
}

function paintVerdict(v) {
  var col = v.severity === 'jam' ? '#fb7185' : v.severity === 'spoof' ? '#fbbf24' : '#4ade80';
  var b = $('verdict-badge');
  if (b) {
    // "HELD" means no rule is tripping on this exact fix, but the verdict is
    // still standing through its stand-down window — shown rather than hidden.
    b.textContent = v.label + (v.alert && !v.raw ? ' · HELD' : '');
    b.title = v.alert && !v.raw
      ? 'No rule tripped on this fix; the alarm is holding until 5 consecutive clean fixes.'
      : '';
    b.style.borderColor = col; b.style.color = col;
    b.style.background = v.severity === 'nominal' ? 'rgba(0,255,157,.1)' :
      (v.severity === 'jam' ? 'rgba(255,59,92,.14)' : 'rgba(255,179,0,.14)');
  }
  var d = $('status-dot');
  if (d) { d.style.background = col; d.style.boxShadow = '0 0 10px ' + col; }
  var a = $('drone-action');
  if (a) { a.textContent = v.action; a.style.color = col; }
}

function paintMetrics() {
  txt('m-tp', metrics.TP); txt('m-fp', metrics.FP);
  txt('m-fn', metrics.FN); txt('m-tn', metrics.TN);
  var p = metrics.TP + metrics.FP > 0 ? metrics.TP / (metrics.TP + metrics.FP) : NaN;
  var r = metrics.TP + metrics.FN > 0 ? metrics.TP / (metrics.TP + metrics.FN) : NaN;
  var f = (p > 0 && r > 0) ? 2 * p * r / (p + r) : NaN;
  var l = median(metrics.lat);
  txt('m-prec', isNaN(p) ? '—' : (p * 100).toFixed(0) + '%');
  txt('m-rec',  isNaN(r) ? '—' : (r * 100).toFixed(0) + '%');
  txt('m-f1',   isNaN(f) ? '—' : f.toFixed(2));
  txt('m-lat',  isNaN(l) ? '—' : l.toFixed(0) + 's');
}

/* ------------------------- DGCA incident report ------------------------- */

function raiseReport(fix, v) {
  dgca = {
    at: new Date(),
    corridor: hotspot.name,
    lat: fix.gps.lat, lon: fix.gps.lon,
    kind: v.severity === 'jam' ? 'GNSS JAMMING' : 'GNSS SPOOFING',
    rules: v.hits.join(', '),
    cn0: fix.gps.cn0Mean, sd: fix.gps.cn0Sd,
    profile: profile.name
  };
  dgcaTimer = 600;
  var card = $('dgca-card'); if (card) card.hidden = false;
  var body = $('dgca-body');
  if (body) {
    // The lines inside .dgca-more are folded away on short screens; the full
    // report is still what "Copy report" puts on the clipboard.
    body.innerHTML =
      'EVENT&nbsp;&nbsp;' + dgca.kind + '<br>' +
      'TIME&nbsp;&nbsp;&nbsp;' + dgca.at.toISOString().substr(11, 8) + 'Z · ' + dgca.corridor + '<br>' +
      'RULES&nbsp;&nbsp;' + dgca.rules +
      '<span class="dgca-more"><br>' +
      'FIX&nbsp;&nbsp;&nbsp;&nbsp;' + dgca.lat.toFixed(4) + '°, ' + dgca.lon.toFixed(4) + '°<br>' +
      'C/N₀&nbsp;&nbsp;&nbsp;' + dgca.cn0.toFixed(1) + ' dB-Hz, σ ' + dgca.sd.toFixed(2) +
      '</span>';
  }
  log('[DGCA] Interference report generated — 10-minute reporting clock started.', 'c-warn');
}
function clearReport() {
  dgca = null; var c = $('dgca-card'); if (c) c.hidden = true;
}

/* =========================== 11. 2D CANVASES ============================ */

function drawCn0() {
  var cv = $('cn0-canvas'); if (!cv) return;
  var x = cv.getContext('2d'), w = cv.width, h = cv.height;
  x.fillStyle = '#040912'; x.fillRect(0, 0, w, h);
  var LO = 5, HI = 60;
  function Y(db) { return h - ((clamp(db, LO, HI) - LO) / (HI - LO)) * (h - 14) - 7; }

  x.fillStyle = 'rgba(0,255,157,.05)';
  x.fillRect(0, Y(53), w, Y(26) - Y(53));
  x.setLineDash([5, 5]); x.lineWidth = 1.5;
  x.strokeStyle = 'rgba(255,59,92,.6)';
  x.beginPath(); x.moveTo(0, Y(26)); x.lineTo(w, Y(26)); x.stroke();
  x.strokeStyle = 'rgba(255,179,0,.5)';
  x.beginPath(); x.moveTo(0, Y(53)); x.lineTo(w, Y(53)); x.stroke();
  x.setLineDash([]);

  if (cn0Hist.length < 2) return;
  var n = cn0Hist.length, nsat = cn0Hist[0].sats.length;
  function X(i) { return (i / (n - 1)) * (w - 4) + 2; }

  x.strokeStyle = 'rgba(100,116,139,.55)'; x.lineWidth = 1;
  for (var s = 0; s < nsat; s++) {
    x.beginPath();
    for (var i = 0; i < n; i++) {
      var yy = Y(cn0Hist[i].sats[s]);
      if (i === 0) x.moveTo(X(i), yy); else x.lineTo(X(i), yy);
    }
    x.stroke();
  }
  var sev = lastV ? lastV.severity : 'nominal';
  x.strokeStyle = sev === 'jam' ? '#ff3b5c' : sev === 'spoof' ? '#ffb300' : '#00e5ff';
  x.lineWidth = 2.4; x.beginPath();
  for (var k = 0; k < n; k++) {
    var y2 = Y(cn0Hist[k].mean);
    if (k === 0) x.moveTo(X(k), y2); else x.lineTo(X(k), y2);
  }
  x.stroke();

  x.fillStyle = 'rgba(148,163,184,.75)'; x.font = '11px monospace';
  x.fillText('53', 4, Y(53) - 4); x.fillText('26', 4, Y(26) - 4);
}

function drawMap() {
  var cv = $('map-canvas'); if (!cv) return;
  var x = cv.getContext('2d'), w = cv.width, h = cv.height;
  x.fillStyle = '#040912'; x.fillRect(0, 0, w, h);

  var half = profile.field * 0.78;
  var i, p;
  for (i = 0; i < trackGps.length; i++) {
    p = trackGps[i];
    half = Math.max(half, Math.abs(p.n) * 1.12, Math.abs(p.e) * 1.12);
  }
  var pad = 10;
  var sc = Math.min((w - pad * 2) / (half * 2), (h - pad * 2) / (half * 2));
  function PX(e) { return w / 2 + e * sc; }
  function PY(n) { return h / 2 - n * sc; }

  // grid
  x.strokeStyle = 'rgba(148,163,184,.10)'; x.lineWidth = 1;
  var gstep = half / 3;
  for (i = -3; i <= 3; i++) {
    x.beginPath(); x.moveTo(PX(i * gstep), 0); x.lineTo(PX(i * gstep), h); x.stroke();
    x.beginPath(); x.moveTo(0, PY(i * gstep)); x.lineTo(w, PY(i * gstep)); x.stroke();
  }

  // planned mission
  if (sim && sim.wps) {
    x.strokeStyle = 'rgba(0,229,255,.32)'; x.lineWidth = 1.4; x.setLineDash([4, 4]);
    x.beginPath();
    for (i = 0; i < sim.wps.length; i++) {
      var wp = sim.wps[i];
      if (i === 0) x.moveTo(PX(wp.e), PY(wp.n)); else x.lineTo(PX(wp.e), PY(wp.n));
    }
    x.stroke(); x.setLineDash([]);
  }

  function poly(arr, col, lw) {
    if (arr.length < 2) return;
    x.strokeStyle = col; x.lineWidth = lw; x.beginPath();
    for (var i2 = 0; i2 < arr.length; i2++) {
      var q = arr[i2];
      if (i2 === 0) x.moveTo(PX(q.e), PY(q.n)); else x.lineTo(PX(q.e), PY(q.n));
    }
    x.stroke();
  }
  poly(trackDr, 'rgba(255,179,0,.85)', 1.6);
  poly(trackTrue, '#00ff9d', 2.2);
  poly(trackGps, '#ff3b5c', 2.2);

  // current positions + the lie
  if (trackTrue.length) {
    var T = trackTrue[trackTrue.length - 1];
    var G = trackGps.length ? trackGps[trackGps.length - 1] : T;
    var err = hypot(G.n - T.n, G.e - T.e);
    if (err > 2) {
      x.strokeStyle = 'rgba(255,59,92,.85)'; x.lineWidth = 1.4; x.setLineDash([3, 3]);
      x.beginPath(); x.moveTo(PX(T.e), PY(T.n)); x.lineTo(PX(G.e), PY(G.n)); x.stroke();
      x.setLineDash([]);
      var mx = (PX(T.e) + PX(G.e)) / 2, my = (PY(T.n) + PY(G.n)) / 2;
      x.fillStyle = '#ff8fa3'; x.font = 'bold 13px monospace';
      x.fillText(err.toFixed(0) + ' m lie', mx + 6, my - 5);
    }
    x.fillStyle = '#ff3b5c'; x.beginPath(); x.arc(PX(G.e), PY(G.n), 5, 0, 6.3); x.fill();
    x.fillStyle = '#00ff9d'; x.beginPath(); x.arc(PX(T.e), PY(T.n), 5, 0, 6.3); x.fill();
    var ee = $('map-err');
    if (ee) {
      ee.textContent = 'err ' + err.toFixed(1) + ' m';
      ee.style.color = err > 25 ? '#ff8fa3' : err > 8 ? '#ffd79a' : '#8296ad';
    }
  }

  // scale bar — this view IS to scale
  var barM = Math.pow(10, Math.round(Math.log10(half / 2)));
  var barPx = barM * sc;
  if (barPx > 20 && barPx < w * 0.6) {
    x.strokeStyle = '#94a3b8'; x.lineWidth = 2;
    x.beginPath(); x.moveTo(12, h - 12); x.lineTo(12 + barPx, h - 12); x.stroke();
    x.fillStyle = '#94a3b8'; x.font = '12px monospace';
    x.fillText(barM >= 1000 ? (barM / 1000) + ' km' : barM + ' m', 12, h - 18);
  }
  txt('map-scale', 'TO SCALE · ' + Math.round(half * 2) + ' m across');
}

/* ============================ 12. LIVE TICK ============================= */

function tick() {
  if (!sim || !det) return;
  var dt = 1.0;
  simClockT += dt;
  var fix = sim.step(dt);
  var v = det.evaluate(fix, dt);
  consume(fix, v, 'LIVE');
}

function consume(fix, v, tag) {
  lastFix = fix; lastV = v; fixNo++;

  /* dead reckoning shown on the map (the same idea Rule 6 uses) */
  if (!v.alert) { drN = fix.gps.n; drE = fix.gps.e; drVN = fix.gps.vN; drVE = fix.gps.vE; drAge = 0; }
  else {
    drVN += fix.imu.aN; drVE += fix.imu.aE;
    drN += drVN; drE += drVE; drAge++;
  }

  trackTrue.push({ n: fix.truth.n, e: fix.truth.e });
  trackGps.push({ n: fix.gps.n, e: fix.gps.e });
  trackDr.push({ n: drN, e: drE });
  while (trackTrue.length > 150) { trackTrue.shift(); trackGps.shift(); trackDr.shift(); }

  cn0Hist.push({ mean: fix.gps.cn0Mean, sats: fix.gps.cn0.slice() });
  while (cn0Hist.length > 56) cn0Hist.shift();

  /* scoring against ground truth */
  if (fix.attackActive) {
    if (v.alert) {
      metrics.TP++;
      if (metrics.pendingT0 >= 0) { metrics.lat.push(fix.atkT - metrics.pendingT0); metrics.pendingT0 = -1; }
    } else metrics.FN++;
  } else {
    if (v.alert) metrics.FP++; else metrics.TN++;
  }

  /* readouts */
  txt('pkt-seq', 'FIX #' + fixNo);
  txt('rx-lat', fix.gps.lat.toFixed(5) + '°');
  txt('rx-lon', fix.gps.lon.toFixed(5) + '°');
  txt('rx-cn0', fix.gps.cn0Mean.toFixed(1) + ' dB');
  txt('rx-spread', 'σ ' + fix.gps.cn0Sd.toFixed(2) + ' dB');
  txt('rx-sats', fix.gps.nSats + ' tracked');
  txt('rx-zone', hotspot.short);
  txt('cn0-now', fix.gps.cn0Mean.toFixed(1) + ' dB-Hz · σ ' + fix.gps.cn0Sd.toFixed(2));
  txt('sim-time', Math.round(simClockT) + 's');

  paintRules(v); paintVerdict(v); paintMetrics();

  /* console + report */
  var wasAlert = consume.prevAlert || false;
  if (v.alert && !wasAlert) {
    log('[' + tag + '] ' + v.label + ' — ' + v.hits.join(' + ') +
        '  (tier ' + v.tier + ')', v.severity === 'jam' ? 'c-err' : 'c-warn');
    log('       action: ' + v.action, 'c-dim');
    if (!fix.attackActive) {
      // Ground truth says nothing is attacking. Say so out loud.
      log('[FALSE ALARM] no attack is running. ' + (fix.obstructed
          ? 'Signal obstruction — terrain or foliage — read as interference.'
          : 'Receiver noise crossed a threshold.') +
          ' Scored against us.', 'c-vio');
    }
    raiseReport(fix, v);
  } else if (!v.alert && wasAlert) {
    log('[' + tag + '] cleared — GNSS consistent again.', 'c-ok');
  } else if (!v.alert && fixNo % 10 === 0) {
    log('[' + tag + '] clean · Δd ' + v.m.pos.toFixed(1) + ' m · C/N₀ ' +
        v.m.cn0.toFixed(1) + ' · σ ' + v.m.spread.toFixed(2) +
        ' · IMU Δv ' + v.m.vel.toFixed(2), 'c-ok');
  }
  /* the honest moment: attack running and nothing has fired */
  if (fix.attackActive && !v.alert && fix.atkT > 6 && fixNo % 6 === 0) {
    log('[MISS] ' + (ATTACKS[fix.mode] ? ATTACKS[fix.mode].label : fix.mode) +
        ' active for ' + Math.round(fix.atkT) + ' s · GPS off by ' +
        fix.posError.toFixed(0) + ' m · still undetected.', 'c-vio');
  }
  consume.prevAlert = v.alert;
}

/* ============================ 13. CONTROLS ============================== */

var AG = {};

AG.openModal = function (id) { var m = $(id); if (m) m.hidden = false; };
AG.closeModal = function (id) { var m = $(id); if (m) m.hidden = true; };

AG.setProfile = function (key) {
  for (var i = 0; i < PROFILES.length; i++) if (PROFILES[i].key === key) profile = PROFILES[i];
  var L = limits(profile);
  txt('profile-detail', profile.detail + '  ·  v_max ' + profile.vMax + ' m/s' +
      '\njump ≤ ' + L.pos.toFixed(0) + ' m · speed ≤ ' + L.spd.toFixed(0) +
      ' m/s · IMU Δv ≤ ' + L.vel.toFixed(2) + ' m/s');
  var hj = $('h-jump'); if (hj) hj.textContent = 'limit ' + L.pos.toFixed(0);
  buildRuleRows();
  newWorld(true);
  log('[PROFILE] ' + profile.name + ' — thresholds re-derived from the airframe.', 'c-info');
};

AG.setHotspot = function (idx) {
  hotspot = HOTSPOTS[parseInt(idx, 10)] || HOTSPOTS[0];
  newWorld(true);
  clearReport();
  log('[FOCUS] ' + hotspot.name + '  (' + hotspot.lat.toFixed(2) + '°N, ' +
      hotspot.lon.toFixed(2) + '°E)', 'c-info');
  AG.cam('sector');
};

AG.attack = function (mode) {
  attackMode = mode;
  if (sim) sim.setMode(mode);
  metrics.pendingT0 = (mode === 'normal') ? -1 : 0;
  var ids = ['normal','teleport','time','jam','replay','drift','stealth'];
  for (var i = 0; i < ids.length; i++) {
    var b = $('atk-' + ids[i]); if (b) b.classList.toggle('on', ids[i] === mode);
  }
  if (mode === 'normal') { clearReport(); log('[JUDGE] Clean telemetry restored.', 'c-ok'); }
  else log('[JUDGE] Injecting: ' + ATTACKS[mode].label + ' — detector not told.', 'c-info');
  if (mode === 'stealth') {
    hint('Stealth drift: power-matched and under ~1 m/s. Watch it NOT fire — that is our real limit.');
  } else if (mode === 'drift') {
    hint('Slow drift: Tier 1 stays green. Rules 5 and 6 catch it.');
  }
  tick();
};

AG.toggleAuto = function () {
  autoDemo = !autoDemo; autoT = 0;
  var b = $('auto-btn');
  if (b) { b.textContent = 'Auto: ' + (autoDemo ? 'ON' : 'OFF'); b.classList.toggle('on', autoDemo); }
};

AG.resetMetrics = function () {
  metrics = { TP: 0, FP: 0, TN: 0, FN: 0, lat: [], pendingT0: metrics.pendingT0 };
  paintMetrics();
};

AG.cam = function (preset, btn) {
  if (!three_ok) return;
  var btns = document.querySelectorAll('.btn.cam');
  for (var i = 0; i < btns.length; i++) btns[i].classList.toggle('on', btns[i] === btn);
  if (!btn) {
    for (var j = 0; j < btns.length; j++) btns[j].classList.toggle('on', btns[j].getAttribute('data-cam') === preset);
  }
  var v;
  if (preset === 'global') v = new THREE.Vector3(0, 7, 21);
  else if (preset === 'gnss') v = new THREE.Vector3(9, 11, 13);
  else {
    var wp = new THREE.Vector3();
    var idx = HOTSPOTS.indexOf(hotspot);
    if (hotspotMarks[idx]) hotspotMarks[idx].grp.getWorldPosition(wp);
    // Close enough that the true/claimed gap is obvious, far enough that the
    // corridor marker and the constellation still read as objects.
    v = wp.setLength(13.5);
  }
  camPreset = preset;
  controls3d.goTo(v);
};

AG.injectCustom = function () {
  var jump = parseFloat(($('inp-jump') || {}).value) || 0;
  var tj   = parseFloat(($('inp-time') || {}).value) || 0;
  var cm   = parseFloat(($('inp-cn0')  || {}).value);
  var sd   = parseFloat(($('inp-spread') || {}).value);
  if (isNaN(cm)) cm = 44; if (isNaN(sd)) sd = 4;

  var base = lastFix;
  if (!base) { tick(); base = lastFix; }
  if (!base) return;

  // Build a synthetic set of 9 satellites with exactly the requested mean and σ.
  var rng = mulberry32((Math.random() * 4294967296) >>> 0);
  var raw = [], i;
  for (i = 0; i < 9; i++) raw.push(randn(rng));
  var rm = mean(raw), rs = stdev(raw) || 1;
  var cn0 = [];
  for (i = 0; i < 9; i++) cn0.push(cm + (raw[i] - rm) / rs * sd);

  var ang = Math.random() * Math.PI * 2;
  var fix = {
    t: base.t + 1,
    truth: base.truth,
    gps: {
      n: base.gps.n + Math.cos(ang) * jump, e: base.gps.e + Math.sin(ang) * jump,
      vN: base.gps.vN, vE: base.gps.vE,
      lat: base.gps.lat + (Math.cos(ang) * jump) / M_PER_DEG_LAT,
      lon: base.gps.lon + (Math.sin(ang) * jump) / mPerDegLon(hotspot.lat),
      rxTime: base.gps.rxTime + 1 + tj,
      cn0: cn0, cn0Mean: mean(cn0), cn0Sd: stdev(cn0), nSats: 9
    },
    imu: { aN: 0, aE: 0 },
    attackActive: false, mode: 'custom', atkT: 0,
    posError: jump
  };

  // A throwaway detector, primed on the current fix, so feeding a custom packet
  // can never disturb the live detector's history or the session scoreboard.
  var probe = createDetector(profile);
  probe.evaluate(base, 1.0);
  var v = probe.evaluate(fix, 1.0);
  paintRules(v);
  log('[CUSTOM] Δd ' + jump.toFixed(0) + ' m · Δt ' + tj.toFixed(1) + ' s · C/N₀ ' +
      cm.toFixed(1) + ' · σ ' + sd.toFixed(2) + ' → ' +
      (v.alert ? v.label + ' [' + v.hits.join(', ') + ']' : 'no alarm'),
      v.alert ? 'c-warn' : 'c-ok');

  var fb = $('custom-feedback');
  if (fb) {
    fb.hidden = false;
    fb.className = v.alert ? 'errbox' : 'okbox';
    fb.textContent = v.alert
      ? 'ALARM · ' + v.label + '  [' + v.hits.join(', ') + ']  → ' + v.action +
        '   (tier ' + v.tier + ' caught it)'
      : 'NO ALARM · every rule passed. Δd ' + v.m.pos.toFixed(1) + ' m · Δt ' +
        v.m.clk.toFixed(2) + ' s · C/N₀ ' + v.m.cn0.toFixed(1) + ' · σ ' +
        v.m.spread.toFixed(2) + ' · IMU Δv ' + v.m.vel.toFixed(2) + ' m/s';
  }
};

AG.openBench = function () { AG.openModal('bench-modal'); };

AG.runBench = function () {
  var runs = clamp(parseInt(($('bench-runs') || {}).value, 10) || 300, 20, 2000);
  var seed = parseInt(($('bench-seed') || {}).value, 10) || 20261215;
  var body = $('bench-body');
  if (body) body.innerHTML = '<div class="note">Running ' + runs + ' flights…</div>';
  setTimeout(function () {
    var R = runBenchmark(runs, seed, profile);
    if (!body) return;
    var rows = '';
    for (var i = 0; i < BENCH_TYPES.length; i++) {
      var k = BENCH_TYPES[i], p = R.per[k];
      var pct = p.runs ? (p.caught / p.runs * 100) : 0;
      var miss = p.runs && pct < 60;
      rows += '<tr' + (miss ? ' class="tr-miss"' : '') + '><td>' + ATTACKS[k].label +
        '</td><td class="n">' + p.runs + '</td><td class="n">' + p.caught +
        '</td><td class="n">' + pct.toFixed(0) + '%</td><td class="n">' +
        (p.lat.length ? median(p.lat).toFixed(0) + ' s' : '—') + '</td></tr>';
    }
    var fa = R.cleanRuns ? (R.cleanFalse / R.cleanRuns * 100) : 0;
    body.innerHTML =
      '<div class="mg" style="grid-template-columns:repeat(5,1fr)">' +
        '<div class="mc good"><div class="k">RECALL</div><div class="n">' + (R.recall * 100).toFixed(1) + '%</div></div>' +
        '<div class="mc good"><div class="k">PRECISION</div><div class="n">' + (R.precision * 100).toFixed(1) + '%</div></div>' +
        '<div class="mc"><div class="k">F1</div><div class="n">' + R.f1.toFixed(3) + '</div></div>' +
        '<div class="mc warn"><div class="k">MEDIAN DETECT</div><div class="n">' +
          (isNaN(R.latency) ? '—' : R.latency.toFixed(0) + ' s') + '</div></div>' +
        '<div class="mc ' + (fa > 5 ? 'bad' : 'good') + '"><div class="k">FALSE-ALARM RUNS</div><div class="n">' +
          fa.toFixed(1) + '%</div></div>' +
      '</div>' +
      '<table><tr><th>Attack</th><th>Runs</th><th>Caught</th><th>Rate</th><th>Median detect</th></tr>' +
      rows + '</table>' +
      '<div class="warnstrip">' + runs + ' flights · ' + (R.runs * 90).toLocaleString() +
        ' simulated fixes · ' + R.ms.toFixed(0) + ' ms · seed ' + R.seed +
        '. Rerun with the same seed for the same table.<br>' +
        'The ' + R.cleanRuns + ' clean flights are not quiet: they include terrain and foliage ' +
        'obstruction episodes that drop C/N₀ the way light jamming does. Rule 4 tells them apart ' +
        'by spread, which is why the false-alarm rate is low rather than assumed to be zero.' +
        '<br><b>Stealth drift is the row that matters.</b> ' +
        'It is power-matched and ramps below the IMU noise floor, so it defeats all six rules more often ' +
        'than not — which is why EKF fusion and multi-antenna AoA are on the roadmap rather than on this slide.' +
      '</div>' +
      '<div class="note" style="color:#5b6b80">Per-fix confusion matrix across all runs: TP ' + R.TP +
        ' · FP ' + R.FP + ' · TN ' + R.TN + ' · FN ' + R.FN +
        '. Misses in the seconds right after onset are detection latency, counted here as FN.</div>';
    log('[BENCH] ' + runs + ' flights · recall ' + (R.recall * 100).toFixed(1) +
        '% · precision ' + (R.precision * 100).toFixed(1) + '% · ' + R.ms.toFixed(0) + ' ms', 'c-info');
  }, 30);
};

AG.copyReport = function () {
  if (!dgca) return;
  var t = 'DGCA GNSS INTERFERENCE REPORT (simulated)\n' +
    'Event    : ' + dgca.kind + '\n' +
    'Time UTC : ' + dgca.at.toISOString() + '\n' +
    'Corridor : ' + dgca.corridor + '\n' +
    'Position : ' + dgca.lat.toFixed(5) + ', ' + dgca.lon.toFixed(5) + '\n' +
    'Airframe : ' + dgca.profile + '\n' +
    'Rules    : ' + dgca.rules + '\n' +
    'C/N0     : ' + dgca.cn0.toFixed(1) + ' dB-Hz (sigma ' + dgca.sd.toFixed(2) + ')\n' +
    'Source   : AstroGurdian AG - simulated telemetry, no RF received or transmitted.\n';
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(t).then(function () { hint('Report copied to clipboard.'); },
      function () { hint('Copy blocked by the browser — report shown in console.'); console.log(t); });
  } else { console.log(t); hint('Report written to the browser console.'); }
};

var hintT = 0;
function hint(msg) {
  var e = $('hint'); if (!e) return;
  e.textContent = msg; e.classList.add('show'); hintT = 5.5;
}

window.AG = AG;

/* ======================= 14. BUILD ROUTE ON GLOBE ======================= */

function buildRouteLine() {
  if (!three_ok || !sim || !routeLine) return;
  var pts = [];
  for (var i = 0; i <= sim.wps.length; i++) {
    var wp = sim.wps[i % sim.wps.length];
    pts.push(localToVec3(hotspot, wp.n, wp.e, 0.14));
  }
  routeLine.geometry.dispose();
  routeLine.geometry = new THREE.BufferGeometry().setFromPoints(pts);
}
function pushTrail(trail, v) {
  if (!trail) return;
  var a = trail.arr, L = trail.len, i;
  if (!trail.filled) {
    for (i = 0; i < L; i++) { a[i * 3] = v.x; a[i * 3 + 1] = v.y; a[i * 3 + 2] = v.z; }
    trail.filled = true;
  } else {
    for (i = L - 1; i > 0; i--) {
      a[i * 3] = a[(i - 1) * 3]; a[i * 3 + 1] = a[(i - 1) * 3 + 1]; a[i * 3 + 2] = a[(i - 1) * 3 + 2];
    }
    a[0] = v.x; a[1] = v.y; a[2] = v.z;
  }
  trail.geometry.attributes.position.needsUpdate = true;
}

/* =========================== 15. RENDER LOOP ============================ */

var clock = null, frames = 0, fpsT = 0, trailT = 0, draw2dT = 0;

function animate() {
  requestAnimationFrame(animate);
  if (!three_ok) return;
  var dt = Math.min(clock.getDelta(), 0.05), el = clock.getElapsedTime();

  frames++; fpsT += dt;
  if (fpsT >= 0.5) {
    txt('fps-val', Math.round(frames / fpsT));
    txt('utc-clock', new Date().toISOString().substr(11, 8));
    frames = 0; fpsT = 0;
  }
  if (hintT > 0) { hintT -= dt; if (hintT <= 0) { var hh = $('hint'); if (hh) hh.classList.remove('show'); } }

  if (dgca && dgcaTimer > 0) {
    dgcaTimer -= dt;
    var m = Math.max(0, Math.floor(dgcaTimer / 60)), s = Math.max(0, Math.floor(dgcaTimer % 60));
    txt('dgca-countdown', m + ':' + (s < 10 ? '0' : '') + s);
  }

  if (autoDemo) {
    autoT += dt;
    if (autoT >= 7) {
      autoT = 0;
      var seq = ['normal', 'teleport', 'jam', 'drift', 'stealth', 'replay'];
      AG.attack(seq[(seq.indexOf(attackMode) + 1) % seq.length]);
    }
  }

  // keep the terminator in step with where the sun actually is
  if (earthShader && sunWorld && earthShader.uniforms.uSunDir) {
    earthShader.uniforms.uSunDir.value
      .copy(sunWorld).normalize().transformDirection(camera.matrixWorldInverse);
  }

  sunGroup.rotation.y += dt * 0.04;
  // The globe turns for the wide views. In the corridor close-up it is held
  // still, otherwise the flight would simply rotate out of frame.
  globeGroup.rotation.y += dt * (camPreset === 'sector' ? 0 : 0.018);
  cloudMesh.rotation.y += dt * 0.008;

  var sev = lastV ? lastV.severity : 'nominal';
  var col = sev === 'jam' ? 0xff3b5c : sev === 'spoof' ? 0xffb300 : 0x00ff9d;
  var hidx = HOTSPOTS.indexOf(hotspot);
  for (var i = 0; i < hotspotMarks.length; i++) {
    var hm = hotspotMarks[i], on = (i === hidx);
    var tgt = (on && sev !== 'nominal') ? 0.42 : 0;
    hm.dome.material.opacity += (tgt - hm.dome.material.opacity) * 0.12;
    hm.dome.material.color.setHex(col);
    hm.dome.scale.setScalar(1 + Math.sin(el * 4 + hm.ph) * 0.06);
    hm.beacon.material.color.setHex(on ? col : 0x00ff9d);
  }

  // drone + ghost from the live simulation
  if (lastFix) {
    var tp = localToVec3(hotspot, lastFix.truth.n, lastFix.truth.e, 0.26);
    var gp = localToVec3(hotspot, lastFix.gps.n, lastFix.gps.e, 0.26);
    droneTrue.position.copy(tp);
    var up = tp.clone().normalize();
    var fv = new THREE.Vector3(lastFix.truth.vE, 0, 0);
    var ahead = localToVec3(hotspot,
      lastFix.truth.n + lastFix.truth.vN * 2, lastFix.truth.e + lastFix.truth.vE * 2, 0.26);
    fv = ahead.sub(tp);
    if (fv.lengthSq() > 1e-8) {
      fv.normalize();
      var rt = new THREE.Vector3().crossVectors(up, fv).normalize();
      var fo = new THREE.Vector3().crossVectors(rt, up).normalize();
      droneTrue.quaternion.setFromRotationMatrix(new THREE.Matrix4().makeBasis(rt, up, fo));
    }
    for (var r2 = 0; r2 < droneTrue.rotors.length; r2++) {
      droneTrue.rotors[r2].rotation.z += dt * (r2 % 2 ? -20 : 20);
    }

    var lying = lastFix.posError > 15;
    droneGhost.visible = lying; lieLine.visible = lying; gpsTrail.visible = lying;
    if (lying) {
      droneGhost.position.copy(gp);
      droneGhost.rotation.y += dt * 1.6; droneGhost.rotation.x += dt * 1.1;
      var pa = lieLine.geometry.attributes.position.array;
      pa[0] = tp.x; pa[1] = tp.y; pa[2] = tp.z;
      pa[3] = gp.x; pa[4] = gp.y; pa[5] = gp.z;
      lieLine.geometry.attributes.position.needsUpdate = true;
      if (lieLine.computeLineDistances) lieLine.computeLineDistances();
    }

    trailT += dt;
    if (trailT >= 0.08) {
      trailT = 0;
      pushTrail(trueTrail, tp);
      pushTrail(gpsTrail, gp);
    }
  }

  // constellation
  var hw = [];
  for (var q = 0; q < hotspotMarks.length; q++) {
    var vv = new THREE.Vector3(); hotspotMarks[q].grp.getWorldPosition(vv); hw.push(vv);
  }
  for (var s2 = 0; s2 < satellites.length; s2++) {
    var st = satellites[s2];
    st.ang += st.sp * dt;
    var pos = new THREE.Vector3(Math.cos(st.ang) * st.pl.r, 0, Math.sin(st.ang) * st.pl.r);
    pos.applyAxisAngle(new THREE.Vector3(1, 0, 0), st.pl.inc);
    pos.applyAxisAngle(new THREE.Vector3(0, 1, 0), st.pl.lo);
    st.grp.position.copy(pos); st.grp.lookAt(0, 0, 0);
    var tgt2 = hw[st.tgt], pb = st.beam.geometry.attributes.position.array;
    pb[0] = pos.x; pb[1] = pos.y; pb[2] = pos.z;
    pb[3] = tgt2.x; pb[4] = tgt2.y; pb[5] = tgt2.z;
    st.beam.geometry.attributes.position.needsUpdate = true;
    st.beam.material.color.setHex(st.tgt === hidx ? col : 0x00ff9d);
  }

  // The simulation advances at 1 Hz, so redrawing the 2D panels every frame is
  // wasted work. 12 Hz still looks live and leaves the GPU to the globe.
  draw2dT += dt;
  if (draw2dT >= 0.08) { draw2dT = 0; drawMap(); drawCn0(); }

  controls3d.update();
  renderer.render(scene, camera);
}

/* ============================== 16. BOOT ================================ */

function boot() {
  // populate selects
  var ps = $('profile-select');
  if (ps) {
    for (var i = 0; i < PROFILES.length; i++) {
      var o = document.createElement('option');
      o.value = PROFILES[i].key; o.textContent = PROFILES[i].name + ' — ' + PROFILES[i].detail;
      ps.appendChild(o);
    }
    ps.addEventListener('change', function () { AG.setProfile(this.value); });
  }
  var hsel = $('hotspot-select');
  if (hsel) {
    for (var j = 0; j < HOTSPOTS.length; j++) {
      var o2 = document.createElement('option');
      o2.value = j;
      o2.textContent = (j + 1) + '. ' + HOTSPOTS[j].short +
        (HOTSPOTS[j].india ? ' [IN]' : ' [Phase 2]');
      hsel.appendChild(o2);
    }
  }

  var ok = false;
  try { ok = initScene(); } catch (e) { ok = false; console.error('3D init failed:', e); }
  if (!ok) {
    var g = document.getElementById('gl');
    if (g) g.innerHTML = '<div style="position:absolute;inset:0;display:flex;align-items:center;' +
      'justify-content:center;color:#5b6b80;font-family:monospace;font-size:12px;text-align:center">' +
      'WebGL unavailable — detector, map and benchmark still run.</div>';
  } else {
    clock = new THREE.Clock();
  }

  AG.setProfile(PROFILES[0].key);
  newWorld(false);
  buildRuleRows();
  log('[READY] Six rules armed. Nothing is pre-scripted — press an attack button.', 'c-ok');

  tick();
  setInterval(tick, 1000);

  if (ok) { animate(); setTimeout(function () { AG.cam('sector'); }, 400); }
  else { setInterval(function () { drawMap(); drawCn0(); }, 250); }

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
      ['custom-modal', 'bench-modal', 'how-modal', 'pitch-modal'].forEach(function (m) { AG.closeModal(m); });
    }
  });
  // click the dimmed backdrop to close
  ['custom-modal', 'bench-modal', 'how-modal', 'pitch-modal'].forEach(function (id) {
    var m = $(id);
    if (m) m.addEventListener('click', function (ev) { if (ev.target === m) m.hidden = true; });
  });
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
else boot();

})();
