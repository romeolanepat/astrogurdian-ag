# Anticipated questions

Answers that hold up. Where the honest answer is "we can't", it says so — that
is more durable under questioning than a claim that collapses.

---

**Doesn't ArduPilot or PX4 already do this?**

Partly. The EKF rejects glitches and a u-blox receiver raises its own jamming and
spoofing flags. Those protect one aircraft in the moment and then the event is
gone. What is missing is the fleet view, the log, and the DGCA report inside ten
minutes. We also add two checks a stock flight controller does not run:
per-satellite C/N₀ spread, and a GNSS-versus-IMU velocity residual.

**Why those thresholds? Why 120 m, or 30 m?**

They are not chosen, they are derived. Position jump is two seconds of travel at
the airframe's own maximum speed plus six metres for receiver noise. Change the
airframe in the dropdown and every threshold recomputes. The old fixed 120 m was
wrong for an agricultural drone — it would have let a 100 m spoof through.

**What if the spoofer moves the drone slowly?**

Then Tier 1 misses it, which is why Tier 2 exists. Press Slow Drift: position,
speed, clock and signal all stay green and rules 5 and 6 fire.

If the spoofer *also* matches per-satellite power and ramps under about
0.1 m/s², it beats all six. Press Stealth. We catch it about 2% of the time.
That is a genuine limit of a single-antenna, single-receiver detector and it is
why fusion and angle-of-arrival are on the roadmap, not on this slide.

**Your benchmark says 84.7%, not 100%. Why so low?**

Because it is measured rather than asserted. Most of the gap is the one or two
seconds between an attack starting and the detector confirming it, which the
scorer counts as misses. The rest is stealth drift. A detector that scores 100%
against its own test set has told you about its test set, not its detector.

**You claim a 4% false-alarm rate. Where does it come from?**

Clean flights include terrain and foliage obstruction. Most obstruction takes
satellites down unevenly, so the spread widens and rule 4 correctly stays quiet.
But roughly a third of the time the loss is even — the airframe banks and masks
the antenna against the whole sky — and those episodes are genuinely
indistinguishable from light jamming. That is exactly why a jamming verdict
commands hold and not land: the cost of being wrong is a hover, not a landing in
a field.

**What happens after you reject GPS? How does it get home?**

It doesn't. Return-to-home needs a trusted position and under a spoof there is
none. The aircraft holds on inertial and lands where it is. Dead reckoning from
a MEMS IMU is good for seconds and useless for minutes, which is why we use it
as a cross-check and never as a navigation fallback.

**Is the cloud fast enough for a fail-safe?**

The decision does not go to the cloud. The detector is small enough to run on
the ground-control station beside the drone. The cloud carries the fleet view,
the alert relay and the DGCA report.

**Where does real data come from, and is any of this legal?**

Recorded MAVLink and flight-controller logs, replayed. No radio is transmitted,
received or recorded, in this prototype or in the product. Transmitting jamming
or spoofing signals is illegal and we do not do it.

**Is the 3D globe to scale?**

No, and the page says so: the badge reads `3D ×3000 · 2D TO SCALE`. A 320-metre
survey pattern would be smaller than a pixel from orbit, so the globe exaggerates
it. The 2D track panel on the right is to scale and carries a scale bar.

**Who wrote the code?**

We did, with AI assistance for the WebGL scaffolding, disclosed in the concept
note. Be ready to open `src/app.js` and walk through `evaluatePacket` and
`createDetector` line by line.

**How many drones are in India, and how do you reach them?**

Know this number before the pitch. The unit economics assume ₹1,499 per drone
per month against ₹320 of variable cost. Be ready on customer acquisition cost,
churn, and the fact that the margin figure excludes GST and founder salaries.
