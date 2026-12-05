# RailCop Level System

An automated level-crossing control system built end to end on one machine:
a trainborne app, a custom MQTT broker, a central control server, and one
barrier controller per level crossing — with **two independent command paths
running in parallel** so that the failure of either one is invisible to the
road user.

---

## 1. The idea

Every train carries a phone running the **trainborne unit (TBU)**. Four times a
second it samples position, speed, acceleration and heading, and sends that
sample **twice**:

```
                            ┌──────────────────────────────┐
                            │        PATH A — DIRECT       │
     ┌───────────┐          │  one hop, point to point     │          ┌─────────────┐
     │  TRAIN    │──────────┴──────────────────────────────┴─────────▶│   BARRIER   │
     │  (phone)  │                                                    │  CONTROLLER │
     └─────┬─────┘                                                    └──────▲──────┘
           │                                                                 │
           │   ┌──────────────────────────────────────────────────────────┐   │
           └──▶│  PATH B — CENTRAL                                        │───┘
               │  broker ──▶ OCC server ──▶ broker ──▶ barrier            │
               │  four hops, but it sees the whole corridor               │
               └──────────────────────────────────────────────────────────┘
```

The barrier controller receives the **same operational intent twice** and acts
on **whichever arrives first**. The later copy becomes a corroboration and
contributes a latency measurement. If the two copies *disagree*, that is itself
an alarm, and the most restrictive outcome wins.

This is not a primary with a hot standby that has to be switched in. Both paths
are always live, so there is no failover delay and no failover logic to get
wrong.

---

## 2. Components

| Component | File | What it is |
|---|---|---|
| MQTT broker | `broker/broker.js` | MQTT 3.1.1 broker written from scratch — TCP + WebSocket, QoS 0/1, retained messages, wills, subscription trie, role ACL, rate limiting, `$SYS` metrics |
| Barrier controller | `barrier/barrier.js` | One per crossing. Direct WebSocket + UDP listener, MQTT command subscriber, dual-path arbiter, boom state machine with fail-safe |
| Decision logic | `barrier/decision.js` | Pure, unit-testable: earliest-arrival model, arbiter, actuator |
| Central server (OCC) | `server/server.js` | Corridor picture, command issue, dashboard/train-app hosting, REST + live WebSocket |
| Trainborne unit | `train-app/` | PWA. Real GNSS + IMU on a phone; kinematic simulation in a desktop browser |
| Dashboard | `dashboard/` | Operations wall display: corridor map, crossing detail, redundancy analytics, security feed |
| Headless train | `scripts/train-sim.js` | The TBU without a browser — for tests, load, and dataset recording |

Shared libraries in `common/` — all written from scratch, **no third-party
runtime dependencies**:

* `mqtt-packet.js` — MQTT 3.1.1 wire codec, portable Node ↔ browser
* `mqtt-client.js` — MQTT client over TCP or WebSocket, with reconnect
* `websocket.js` — RFC 6455 server and client
* `geo.js` — geodesy and the rail corridor as a 1-D chainage model
* `envelope.js` — canonical message form, HMAC-SHA256, replay guard
* `config.js` — topology, timings, security profile

---

## 3. Running it

```bash
node scripts/run-all.js --trains 3        # broker + 10 crossings + OCC + 3 trains
./scripts/stop-all.sh                      # stop everything
```

Then open:

* **Dashboard** — <http://localhost:8080/>
* **Train app** — <http://localhost:8080/train/>
  (open it on a phone on the same network at `http://<pc-ip>:8080/train/` to use
  real GNSS; on a desktop it simulates)

Individual nodes:

```bash
node broker/broker.js
node barrier/barrier.js --id LC-03
node server/server.js
node scripts/train-sim.js --id T-7001 --speed 70 --start 0 --dir 1
```

Per-crossing HTTP: `http://localhost:700<n>/status`, `/metrics`, `/history`.

---

## 4. The corridor

A 20.3 km model of the Dhaka–Tongi line with **10 level crossings**. Crossing
coordinates are projected onto the corridor polyline at boot, so the geographic
and 1-D views can never drift apart.

| | Crossing | Chainage |
|---|---|---|
| LC-01 | Mouchak | 835 m |
| LC-02 | Khilgaon | 2 130 m |
| LC-03 | Malibagh | 3 480 m |
| LC-04 | Moghbazar | 4 634 m |
| LC-05 | Tejgaon | 6 304 m |
| LC-06 | Mohakhali | 8 069 m |
| LC-07 | Banani | 9 636 m |
| LC-08 | Khilkhet | 13 014 m |
| LC-09 | Airport | 16 136 m |
| LC-10 | Uttara | 18 254 m |

---

## 5. When does the boom come down?

A crossing protects against the **earliest arrival the traction envelope
allows**, not against the arrival implied by current speed:

```
earliestArrival(d, v₀, a, v_max)      accelerate at a from v₀ to v_max, then cruise
```

`d/v` alone is wrong twice over. It says a *stationary* train will never
arrive — so a train waiting 50 m short of a crossing would leave the road
open — and it ignores that an accelerating train arrives sooner than its
present speed suggests.

* **CLOSE** when earliest arrival ≤ 32 s (25 s road clearance + 8 s boom travel)
* **CLOSE** while any part of the consist is on the crossing
* **RELEASE** once the *tail* is 180 m clear
* **FAILSAFE_CLOSED** when a reservation is live but all input has been silent
  for 4 s — in railway signalling the safe side is a closed road, never an open one

---

## 6. Security profiles

`RAILCOP_SEC_PROFILE` selects one of two postures, so the same system can be
measured before and after hardening:

* **`baseline`** — anonymous MQTT, no topic ACL, unsigned messages. This is how
  field MQTT deployments are actually found, and it is the attack surface
  studied in the security phase.
* **`hardened`** — credentials and least-privilege ACL at the broker,
  HMAC-SHA256 on every operational message, nonce and sequence replay guards,
  plus any detection model dropped into `security/detector.js`.

```bash
node scripts/run-all.js --profile hardened --trains 3
```

Both the barrier controller and the OCC server will load
`security/detector.js` if it exists and run it inline on every sample, so a
detection model can reject or flag a message before it reaches the decision
logic.
