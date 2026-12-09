# AstroGurdian (AG)

A low-cost GNSS integrity monitor for drone operators: it reads the telemetry a
flight controller already produces and tells the operator when the satellite fix
has stopped being trustworthy.

This repository holds the working prototype — a single HTML file that simulates
a flight, a GNSS receiver, an IMU and an attacker, then runs a real detector
against them and scores itself against ground truth.

> **No radio is involved.** The page generates its own telemetry in software. It
> never transmits, receives or records a radio signal. Transmitting jamming or
> spoofing signals is illegal, and nothing here does it.

---

## Run it

Open `astrogurdian_ag_simulation.html` in any modern browser. Double-clicking the
file works. There is no build step, no server and no installation.

It makes **zero network requests** — Three.js is inlined — so it runs with the
Wi-Fi switched off. That is deliberate: it has to work in an auditorium.

Press the attack buttons along the bottom. Nothing is pre-scripted; each one
changes the telemetry and the detector reacts to what it is given.

---

## What it actually does

Most detector demos check numbers that were written to fail the check. This one
separates **ground truth from measurement**, so the accuracy figures mean
something:

| Layer | What it produces | Can the detector see it? |
| :-- | :-- | :-- |
| Flight model | A lawnmower survey pattern in a local ENU frame, with acceleration limits and wind — where the drone really is | **No** |
| GNSS receiver | 9 satellites each with their own elevation and C/N₀; position as a correlated noise walk; Doppler velocity | Yes |
| IMU | True acceleration plus a random-walk bias | Yes |
| Attacker | Modifies **only** the receiver layer | — |
| Detector | Six rules, two tiers | — |
| Scorer | Compares the verdict against the flight model | — |

The detector never sees the flight model. That is the whole point: it is what
makes true positives and false alarms real measurements rather than assertions.

### The six rules

Thresholds are **derived from the airframe**, not hard-coded. Switching between
the agricultural, survey and BVLOS profiles recomputes all six.

**Tier 1 — physical sanity**

| # | Rule | Limit |
| :-- | :-- | :-- |
| 1 | Position jump | `v_max × 2 s + 6 m` (30 m agri, 46 m survey, 78 m BVLOS) |
| 2 | Impossible speed | `v_max × 1.5` |
| 3 | Clock jump | `abs(Δt_rx − Δt) ≤ 1.5 s` |
| 4 | Signal level | 26–53 dB-Hz, guarded by spread |

**Tier 2 — cross-checks**

| # | Rule | Limit | Why it exists |
| :-- | :-- | :-- | :-- |
| 5 | C/N₀ spread across satellites | `σ ≥ 1.8 dB` | One spoofer transmits every channel from one antenna, so the spread between satellites collapses. A real sky, with satellites at different elevations, never looks that uniform. |
| 6 | GNSS velocity vs IMU | `≤ 0.9–1.4 m/s` | A fix that starts walking away implies an acceleration the IMU never felt. |

Tier 1 alone cannot see a spoofer that drifts slowly. Tier 2 is what catches it.

Rule 4 is guarded by spread because a **jammer** raises the noise floor evenly —
every satellite loses the same number of dB — while **terrain or foliage** takes
them down unevenly. Without that guard, an obstructed flight reads as jamming.

### Attacks

| Attack | What it does | Caught by |
| :-- | :-- | :-- |
| Teleport | Repositions the fix 300–900 m | R1, R2 |
| Clock spoof | Drags receiver time 2–12 s further out each second | R3 |
| Jamming | Noise floor rises, C/N₀ collapses evenly | R4 |
| Replay / meaconing | Re-broadcasts a fix from 30 s ago | R1 at onset, R6 sustained |
| Slow drift | Locks on, then walks the fix away | R5, R6 |
| **Stealth drift** | Slow drift **and** per-satellite power matched | **Mostly nothing. See below.** |

### The limitation we do not hide

A patient spoofer that matches per-satellite power and ramps below roughly
0.1 m/s² defeats all six rules. In a 400-flight benchmark it is caught about 2%
of the time. Press **Stealth ⚠** and watch the console report its own misses
while the fix drifts tens of metres off truth.

This is a real limit of any detector that only has one antenna and one receiver
to work with, and it is why EKF/IMU fusion, RAIM and multi-antenna
angle-of-arrival sit on the roadmap rather than in the claims.

---

## Benchmark

`Run Benchmark` plays 400 independent 90-second flights. A quarter are clean, so
the false-alarm rate is measured rather than assumed, and the clean flights are
not quiet — they include terrain and foliage obstruction episodes that drop C/N₀
the way light jamming does.

It is seeded: the same seed always produces the same table.

Representative result (agricultural profile, seed 20261215):

| Metric | Value |
| :-- | :-- |
| Recall | 84.7% |
| Precision | 99.5% |
| F1 | 0.915 |
| Median time to detect | 1 s |
| Clean flights that false-alarmed | 4.0% |

Per attack: teleport, clock, jamming, replay and slow drift all 100%; stealth
drift 2%. Recall sits below 100% mostly because the seconds between an attack
starting and the detector confirming it are counted as misses.

---

## Fail-safe policy

| Verdict | Meaning | Commanded action |
| :-- | :-- | :-- |
| NOMINAL | Fix consistent with physics and signal | GPS trusted |
| JAMMING | Signal lost; position unknown, not wrong | Hold on IMU/optical, no GPS navigation |
| SPOOFING | The fix is lying | Reject GPS, hold on inertial, descend and land |

**A spoofed drone is never sent home.** Return-to-home needs a trusted position
and under a spoof there isn't one, so the aircraft lands where it is.

When an alarm confirms, the page drafts a DGCA interference report and starts a
ten-minute countdown against the reporting requirement.

---

## Repository layout

```
astrogurdian_ag_simulation.html   the deliverable — open this
src/ui.html                       markup and CSS (ends on an open <script>)
src/app.js                        simulation, detector, benchmark, rendering
src/vendor/three.min.js           Three.js r160, MIT, inlined at build time
src/build.sh                      concatenates the above into the deliverable
docs/JUDGE_QA.md                  anticipated questions and honest answers
```

To change the page, edit `src/` and run:

```bash
./src/build.sh
```

The script syntax-checks `app.js` and fails the build if anything that loads
over the network creeps in.

---

## Built here vs. roadmap

**Running in this repository**

- Six-rule detector with airframe-derived thresholds
- Flight, GNSS receiver and IMU models
- Six attack models, including one that defeats the detector
- Seeded Monte-Carlo scoring against ground truth
- DGCA report with a ten-minute clock

**Not built — roadmap, and labelled as such everywhere**

- Live MAVLink / PX4 / ArduPilot integration
- EKF and Kalman GPS-IMU fusion
- RAIM and multi-antenna angle-of-arrival
- LEO satellite monitoring partnership
- Crowd-sourced national interference map

---

## Credits

Three.js r160 (MIT) is vendored in `src/vendor/`, licence alongside it.
Everything else in this repository was written for this project.
