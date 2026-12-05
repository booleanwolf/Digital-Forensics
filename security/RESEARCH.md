# RailCop Level System — Cybersecurity Research

**Securing an automated railway level-crossing against falsified train position
and rogue command injection, with a deep-learning detection layer.**

---

## 1. Context and threat model

The RailCop Level System (see `../README.md`) automates level crossings by
having each train continuously broadcast its position, speed and acceleration
over **two independent paths** — a direct link to each barrier, and a central
path through a custom MQTT broker and the control centre (OCC). A barrier acts
on whichever message arrives first and closes the road ahead of the train.

Everything that makes the system convenient also widens its attack surface. The
boom is driven by *data*, not by a physical track circuit, so whoever controls
the data controls the boom. Two concerns dominate:

| | Threat | Attacker capability | Worst case |
|---|---|---|---|
| **A** | **Falsified train position** | forge telemetry on the open bus, or **GNSS-spoof the train's own phone** | boom stays **up** in front of a train, or is **reopened** as one approaches |
| **B** | **Rogue command injection** | publish to `railcop/barrier/+/cmd` impersonating the OCC on the unauthenticated broker | boom **lifts on command** in front of a train |

The sharp edge of Threat A: a **GNSS-spoofed message is cryptographically
authentic** — the phone honestly signs a position its receiver was fooled into
computing. Signatures and TLS cannot detect it. Only **physics** can.

This mirrors how MQTT/IoT is deployed in the field: the baseline broker accepts
anonymous clients and applies no topic ACL, which is the real-world starting
point and the condition both attacks exploit.

---

## 2. Attacks (reproducible, on localhost)

### Threat A — `security/attack-position.js`
Six falsification variants over an honest underlying trajectory, in two
families — **injection** (unsigned, forged on the bus) and **spoof** (signed;
the phone's GNSS is fooled but its IMU is not):

| variant | what it reports | intended effect |
|---|---|---|
| `teleport` | position jumps | confuse tracking |
| `drift` | GNSS walk-off the rail | leave the corridor |
| `slowdown` | ⅕ of true speed | inflate ETA, close late |
| `reverse` | receding, not approaching | suppress closure |
| `freeze` | frozen at one spot | never trigger |
| `clearspoof` | already past + cleared | **reopen the boom** |
| `ghost` | a phantom consist | needless closures (availability) |

### Threat B — `security/attack-broker.js`
`cmd-release` (forge a RELEASE to a crossing), `cmd-flood`, `recon`
(subscribe to `railcop/#`), `hijack` (seize a node's client id), `state-forge`
(fake an OPEN state to blind the OCC), `enum` (credential/CONNECT storm).

**Both attacks succeed completely against the undefended baseline** (Section 6).

---

## 3. Data

No public dataset matches this system, so datasets are **generated from the same
kinematic and protocol models the live system uses** — fully reproducible from a
seed, with ground-truth labels. Public datasets (`MQTTset`, `MQTT-IoT-IDS2020`,
`VeReMi`) are used as literature reference points (Section 7).

* **Threat A** (`gen-dataset-A.js`): 196 train/val/test runs → **≈73 000 labelled
  telemetry samples**. Benign runs include station dwells **and random
  mid-corridor signal holds**, so a *stationary* train is firmly part of the
  benign distribution — this is what stops the detector from learning the unsafe
  shortcut "stopped ⇒ attack".
* **Threat B** (`gen-dataset-B.js`): **5 950 control-plane windows** across the
  four legitimate roles and six attack types, with realistic parameter spread.

---

## 4. Detection

### 4.1 Threat A — physical-consistency model

The detector turns each telemetry sample into a **12-D physical-consistency
feature vector** (`security/features.js`, the single source of truth shared by
training and serving, so there is no train/serve skew):

`speedResidual`, `gnssImuResidual`, `chainageGnssResidual`, `corridorOffset`,
`impliedAccel`, `jerk`, `dirConsistency`, `headingResidual`, `overSpeed`,
`posJump`, `reportedSpeedN`, `reportedAccelN`.

A key signal-processing point: differentiating raw 4 Hz GNSS per sample turns
~2 m of position noise into ~10 m/s of phantom speed and drowns the signal, so
velocity/acceleration are estimated as **least-squares slopes over a short
history buffer**, while jump features stay instantaneous to catch teleports.

The deployed model is a **GRU sequence classifier** over an 8-sample (2 s)
window. Trained in PyTorch, it is exported to JSON and run **inline in pure JS**
(`security/infer.js`) — the forward pass matches PyTorch to < 5×10⁻⁷, so the
whole runtime stays dependency-free.

**Important honesty note.** A stationary GNSS-*hold* (`freeze`) is physically
indistinguishable from a legitimate signal/station stop using one train's
kinematics. Training on it only teaches "stopped ⇒ attack", which false-positives
on real stops (measured: **83 % → 7 %** of dwell samples once signal-holds were
added to benign data). We therefore **exclude freeze from training** and let the
model specialise on the kinematically-inconsistent attacks; freeze is instead
caught by the **dual-path cross-check** and **security hold-down** (Section 5).

### 4.2 Threat B — MQTT control-plane model

The MQTT IDS (`security/mqtt-ids.js`) summarises each client's behaviour over a
5 s window into **12 behavioural features** (publish rate, subscribe count,
command-topic fraction, topic entropy, fan-out, wildcard-sub fraction, …) and
classifies it. The subtlety: the **legitimate OCC also publishes commands**, so
"publishes to a cmd topic" cannot be the signal — the model separates the OCC's
*full* signature (subscribes to the whole telemetry plane, then emits commands in
proportion) from a client that merely sprays commands. The deployed model is a
small **MLP**, exported and run inline.

---

## 5. Defence integration (defence-in-depth)

Detection alone is not enough: simply *dropping* a spoofed "I'm slow / I'm
cleared" message would still leave the boom up. The detector therefore feeds
three layers:

1. **Hard physics guards** — interpretable, ~0 % false-positive rejections of
   gross violations (off-corridor, teleport, over-line-speed).
2. **Security hold-down** — on a rejected sample, the barrier **coasts on the
   last trusted position** and uses the reported position *only ever to close*,
   biasing the crossing shut. A spoof can then cause at most a nuisance closure,
   **never an unsafe opening**; sustained spoofing drives the watchdog to
   `FAILSAFE_CLOSED`.
3. **Physical cross-validation of commands** — a RELEASE is honoured only if
   *independently-sensed* telemetry agrees the train has cleared. This defeats
   rogue RELEASE injection **without any cryptography**, closing the gap where
   the arbiter keys on action and would treat a RELEASE as a fresh decision.

The **hardened profile** adds cryptographic prevention: per-client broker
authentication, least-privilege topic ACL, HMAC-SHA256 on every operational
message, and nonce/sequence replay guards.

---

## 6. Results

### 6.1 Threat A — detector comparison (test set, 5 targeted families)

| model | kind | F1 | recall | precision | FPR | ROC-AUC |
|---|---|---|---|---|---|---|
| **GRU classifier** | **supervised DL (deployed)** | **0.992** | **0.988** | **0.996** | **0.002** | **1.000** |
| MLP | supervised DL | 0.978 | 0.964 | — | 0.006 | 0.999 |
| Random Forest | supervised | 0.977 | 0.981 | — | 0.019 | 0.998 |
| GRU autoencoder | unsupervised DL | 0.956 | 0.962 | — | 0.036 | 0.983 |
| Logistic Regression | supervised | 0.951 | 0.920 | — | 0.011 | 0.965 |
| One-Class SVM | unsupervised | 0.936 | 0.920 | — | 0.032 | 0.983 |
| Isolation Forest | unsupervised | 0.820 | 0.914 | — | 0.223 | 0.921 |
| Rule-based physics | none | 0.787 | 0.727 | — | 0.085 | 0.880 |

The **GRU wins on every axis** and, unlike the tree models, does **not** chase
the ambiguous freeze case, so it keeps the lowest false-positive rate on real
stops. Median detection latency **0.5 s** (p90 2.1 s). Benign false-positive
rate on long station dwells: **6.7 %** (harmless — a stopped train is not
approaching, so no hold-down fires).

### 6.2 Threat B — detector comparison (test set)

| model | F1 | accuracy | recall | FPR | ROC-AUC |
|---|---|---|---|---|---|
| **MLP (deployed DL)** | **0.989** | **0.992** | **1.000** | **0.013** | **0.999** |
| Random Forest | 0.989 | 0.992 | 1.000 | 0.013 | 0.999 |
| Gradient Boosting | 0.983 | 0.988 | 0.990 | 0.013 | 0.999 |
| Logistic Regression | 0.989 | 0.992 | 1.000 | 0.013 | 0.999 |
| Isolation Forest | 0.972 | 0.979 | 0.996 | 0.030 | 0.993 |

**Zero missed attacks** (recall 1.000); the 11 false positives are all
OCC-like command bursts — detected, not blocked, in the baseline profile.

### 6.3 Live end-to-end defence

Two safety-critical scenarios were run against the full live system under three
configurations (`security/eval-live.js`). Outcome = the **physical state of the
boom**:

| scenario | no defence | ML detectors | hardened |
|---|---|---|---|
| **B — rogue RELEASE** vs approaching train | **COMPROMISED** (boom opened) | **DEFENDED** (cross-check) | **DEFENDED** |
| **A — GNSS clear-spoof** (signed when hardened) | **COMPROMISED** (boom reopened) | **DEFENDED** (→ FAILSAFE_CLOSED) | **DEFENDED** |

The ML column uses **no cryptography** — the physical cross-check and hold-down
alone convert both compromises into safe outcomes. The hardened column additionally
*prevents* the attacks from being accepted at all.

---

## 7. Comparison with the literature

**Threat A** sits in the lineage of **GNSS anti-spoofing by inertial
cross-check** and **VANET/V2X misbehaviour detection** (plausibility and
movement checks; the `VeReMi` dataset and `F2MD` framework; Kalman-innovation and
LSTM trajectory models). Reported detection rates there span ~0.85–0.99
depending on attack subtlety. Our **GRU at F1 0.992 / FPR 0.002 on the targeted
families** is at the top of that range, and our result reproduces the field's
central finding: **a perfectly consistent constant-velocity hold is the hard
case** and needs an *independent* reference (here, the dual redundant path and
the inertial residual), not more model capacity.

**Threat B** is a standard **MQTT/IoT network-intrusion-detection** task. Public
benchmarks (`MQTTset`, Vaccari et al. 2020; `MQTT-IoT-IDS2020`, Hindy et al.)
report tree/DL models at **~0.90–0.99 F1**. Our behavioural detector reaches
**0.989 F1 with recall 1.000** on self-generated traffic that includes the
genuinely hard case those datasets rarely model: a *legitimate* controller that
also issues commands. The contribution is less the raw score than showing the
detector separates the OCC's full behavioural signature from a command-sprayer.

**What is novel here** relative to both lines of work is the **closed loop**:
detection is wired into a running safety system so that a detected spoof is
converted into a *physically safe* boom state (hold-down / fail-safe) and a rogue
command is refused by **cross-validating against independently-sensed reality** —
measured end-to-end, not only offline on a dataset.

---

## 8. Limitations and honest caveats

* **Constant-velocity GNSS hold** is not detectable from one train's kinematics;
  it relies on the second path and the hold-down. If an attacker spoofs *both*
  paths identically and reports a plausible far-away position, the per-train
  detector cannot localise the real train — this is the inherent limit of
  software-only position assurance and argues for an independent sensor (track
  circuit, axle counter) as a third path.
* Datasets are **synthetic** (though physically grounded and seeded); field GNSS
  multipath and real IMU calibration would shift the numbers.
* The MQTT IDS blocks only in the hardened profile (to avoid ever dropping the
  real OCC on a false positive); in baseline it detects and the cross-check
  prevents.

---

## 9. Reproducing everything

```bash
# datasets
node security/gen-dataset-A.js && node security/extract-features.js
node security/gen-dataset-B.js
# train + evaluate (writes models/*.json and the results tables)
.venv/bin/python security/train_A.py
.venv/bin/python security/train_B.py
# figures
.venv/bin/python security/make_figures.py
# live before/after (per config)
node security/eval-live.js --config off
node security/eval-live.js --config ml
node security/eval-live.js --config hardened
# run the hardened system with detection on
node scripts/run-all.js --profile hardened --trains 3
```
