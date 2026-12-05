/*
 * RailCop Level System -- single source of truth for topology and parameters.
 * Shared by broker, central server, barrier controllers, train app, dashboard.
 */
'use strict';

(function (root, factory) {
  const mod = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = mod;
  else root.RailConfig = mod;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {

  /* ------------------------------------------------------------------ net */
  const NET = {
    host: '0.0.0.0',
    broker: { tcpPort: 1883, wsPort: 9001, wsPath: '/mqtt' },
    central: { httpPort: 8080 },                 // dashboard + train app + REST
    barrierBasePort: 7000,                       // barrier n listens on 7000+n
    barrierDirectPath: '/direct',                // train -> barrier WS endpoint
    barrierUdpBasePort: 7300                     // train -> barrier UDP (native clients)
  };

  /* ------------------------------------------------- rail corridor geometry */
  // Dhaka -- Tongi corridor (approximate real alignment), 12 waypoints.
  const TRACK_WAYPOINTS = [
    [23.7320, 90.4265],  [23.7395, 90.4290],  [23.7510, 90.4295],
    [23.7545, 90.4165],  [23.7520, 90.4055],  [23.7640, 90.3960],
    [23.7790, 90.4015],  [23.7930, 90.4030],  [23.8230, 90.4005],
    [23.8510, 90.4010],  [23.8700, 90.3995],  [23.8930, 90.4050]
  ];

  // Level crossings. `chainage` is derived at load time by projecting onto the
  // corridor, so coordinates and 1-D positions can never drift apart.
  const CROSSINGS = [
    { id: 'LC-01', name: 'Mouchak',   lat: 23.7392, lon: 90.4288, roadClass: 'arterial'  },
    { id: 'LC-02', name: 'Khilgaon',  lat: 23.7508, lon: 90.4294, roadClass: 'arterial'  },
    { id: 'LC-03', name: 'Malibagh',  lat: 23.7544, lon: 90.4170, roadClass: 'primary'   },
    { id: 'LC-04', name: 'Moghbazar', lat: 23.7521, lon: 90.4060, roadClass: 'primary'   },
    { id: 'LC-05', name: 'Tejgaon',   lat: 23.7638, lon: 90.3962, roadClass: 'arterial'  },
    { id: 'LC-06', name: 'Mohakhali', lat: 23.7788, lon: 90.4014, roadClass: 'primary'   },
    { id: 'LC-07', name: 'Banani',    lat: 23.7928, lon: 90.4031, roadClass: 'arterial'  },
    { id: 'LC-08', name: 'Khilkhet',  lat: 23.8228, lon: 90.4006, roadClass: 'secondary' },
    { id: 'LC-09', name: 'Airport',   lat: 23.8508, lon: 90.4010, roadClass: 'arterial'  },
    { id: 'LC-10', name: 'Uttara',    lat: 23.8698, lon: 90.3996, roadClass: 'primary'   }
  ];

  /* ----------------------------------------------------- rolling stock */
  const TRAINS = [
    { id: 'T-7001', name: 'Turag Commuter',   maxSpeedMps: 19, lengthM: 180 },
    { id: 'T-7002', name: 'Jamuna Express',   maxSpeedMps: 22, lengthM: 260 },
    { id: 'T-7003', name: 'Tongi Local',      maxSpeedMps: 16, lengthM: 140 }
  ];

  /* --------------------------------------------------------- MQTT topics */
  const TOPIC = {
    trainTelemetry: (t) => `railcop/train/${t}/telemetry`,
    trainTelemetryAny: 'railcop/train/+/telemetry',
    trainStatus: (t) => `railcop/train/${t}/status`,
    barrierCmd: (b) => `railcop/barrier/${b}/cmd`,
    barrierCmdAny: 'railcop/barrier/+/cmd',
    barrierState: (b) => `railcop/barrier/${b}/state`,
    barrierStateAny: 'railcop/barrier/+/state',
    systemAlert: 'railcop/system/alert',
    securityEvent: 'railcop/security/event'
  };

  /* ------------------------------------------------- operational timings */
  const TIMING = {
    telemetryHz: 4,                 // train publishes 4 messages/second
    barrierTravelMs: 8000,          // boom motor travel time, open<->closed
    requiredClearanceSec: 25,       // road must be clear this long before arrival
    closeTriggerEtaSec: 32,         // start closing at this ETA (clearance + travel)
    approachZoneM: 3000,            // train enters a crossing's awareness zone
    passedClearanceM: 180,          // reopen once the tail is this far beyond
    watchdogMs: 4000,               // no telemetry while armed -> fail-safe closed
    staleTelemetryMs: 2500,         // telemetry older than this is not actionable
    maxClockSkewMs: 1500,           // accepted timestamp window
    reopenHoldMs: 2000,             // dwell before reopening, avoids boom chatter
    lineSpeedMps: 23,               // corridor line speed, worst-case approach
    assumedTractionMps2: 0.8        // worst-case acceleration a consist can make
  };

  /* ------------------------------------------------------ security profile */
  // `baseline`  -- the as-deployed system: no message authentication.
  // `hardened`  -- authentication + the detection layer from the security phase.
  const SECURITY = {
    profile: (typeof process !== 'undefined' && process.env && process.env.RAILCOP_SEC_PROFILE) || 'baseline',
    // Pre-shared keys per train, for the hardened profile. In a real deployment
    // these live in the phone's hardware keystore and are rotated by the OCC.
    psk: {
      'T-7001': 'b1f3c0a9e7d24a5c8f6b0d1e2a3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e',
      'T-7002': '9a8b7c6d5e4f30211f2e3d4c5b6a79887766554433221100ffeeddccbbaa9988',
      'T-7003': '0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0'
    },
    serverKey: 'c0ffee00deadbeefc0ffee00deadbeefc0ffee00deadbeefc0ffee00deadbeef',
    replayWindowMs: 5000,
    nonceCacheSize: 4096
  };

  const LIMITS = {
    maxMqttPacketBytes: 1 << 20,
    maxConnectionsPerIp: 64,
    connectRatePerMin: 120,
    publishRatePerSec: 200
  };

  return { NET, TRACK_WAYPOINTS, CROSSINGS, TRAINS, TOPIC, TIMING, SECURITY, LIMITS };
});
