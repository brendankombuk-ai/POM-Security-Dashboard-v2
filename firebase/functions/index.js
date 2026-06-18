/**
 * POM Security — Firebase Cloud Functions
 * Nitro Technologies
 *
 * DEPLOY:
 *   cd firebase/functions
 *   npm install
 *   firebase deploy --only functions
 *
 * REQUIRES: Firebase Blaze plan (pay-as-you-go) for Cloud Functions.
 */

const functions  = require('firebase-functions');
const admin      = require('firebase-admin');

admin.initializeApp();
const db = admin.firestore();

// ─── SECRET KEY FOR GPS WEBHOOKS ─────────────────────────────────────────────
// Set in Firebase environment:
//   firebase functions:config:set gps.secret="YOUR_SECRET_KEY"
// Then access as: functions.config().gps.secret
// Trackers must send this key as ?key=YOUR_SECRET_KEY in the URL.

// ─── GPS WEBHOOK ─────────────────────────────────────────────────────────────
/**
 * HTTP endpoint that GPS trackers POST/GET their position to.
 *
 * Supported query params:
 *   id       = Firestore vehicle document ID
 *   lat      = latitude  (decimal degrees)
 *   lng      = longitude (decimal degrees)
 *   speed    = speed in km/h
 *   heading  = bearing in degrees (0–360)
 *   altitude = altitude in metres (optional)
 *   key      = shared secret (must match gps.secret config)
 *
 * Tracker URL example:
 *   https://us-central1-YOUR_PROJECT.cloudfunctions.net/gpsWebhook
 *   ?id=abc123&lat=-9.4438&lng=147.1803&speed=45&heading=180&key=SECRET
 *
 * Compatible tracker brands:
 *   Concox (GT06 / AT4 / GV20), Sinotrack ST-901, Teltonika FMB920,
 *   Coban GPS303, and any tracker that supports HTTP reporting URL.
 */
exports.gpsWebhook = functions.https.onRequest(async (req, res) => {
  res.set('Access-Control-Allow-Origin', '*');
  if (req.method === 'OPTIONS') { res.status(204).send(''); return; }

  try {
    const secret = functions.config().gps ? functions.config().gps.secret : null;

    // Validate secret key if configured
    if (secret) {
      const provided = req.query.key || req.body.key;
      if (provided !== secret) {
        console.warn('[GPS] Invalid key from IP:', req.ip);
        return res.status(403).json({ error: 'Invalid key' });
      }
    }

    // Parse params from query string (GET) or body (POST)
    const p = { ...req.query, ...req.body };

    const vehicleId = p.id || p.device_id || p.imei;
    const lat       = parseFloat(p.lat || p.latitude);
    const lng       = parseFloat(p.lng || p.lon || p.longitude);
    const speed     = parseFloat(p.speed   || 0);
    const heading   = parseFloat(p.heading || p.course || p.direction || 0);
    const altitude  = p.altitude ? parseFloat(p.altitude) : null;

    if (!vehicleId || isNaN(lat) || isNaN(lng)) {
      return res.status(400).json({ error: 'Missing: id, lat, lng' });
    }

    // Look up vehicle (also supports lookup by IMEI in vehicle.imei field)
    let vehicleRef = db.collection('vehicles').doc(vehicleId);
    let vehicleSnap = await vehicleRef.get();

    if (!vehicleSnap.exists) {
      // Try IMEI lookup
      const q = await db.collection('vehicles').where('imei', '==', vehicleId).limit(1).get();
      if (!q.empty) {
        vehicleRef = q.docs[0].ref;
        vehicleSnap = q.docs[0];
      } else {
        console.warn('[GPS] Vehicle not found:', vehicleId);
        return res.status(404).json({ error: 'Vehicle not found: ' + vehicleId });
      }
    }

    const now = admin.firestore.FieldValue.serverTimestamp();

    // Update live position
    await vehicleRef.update({ lat, lng, speed, heading, altitude, lastSeen: now, updatedAt: now });

    // Write to history (for trail/breadcrumb view)
    await vehicleRef.collection('positionHistory').add({
      lat, lng, speed, heading, altitude, timestamp: now,
    });

    // If vehicle is marked stolen — log alert
    if (vehicleSnap.data().status === 'stolen') {
      await db.collection('alerts').add({
        type:    'stolen_vehicle_ping',
        vehicleId: vehicleRef.id,
        plate:   vehicleSnap.data().plate || 'Unknown',
        lat, lng, speed,
        timestamp: now,
      });
    }

    res.json({ ok: true, vehicleId: vehicleRef.id, lat, lng, speed, heading });

  } catch (err) {
    console.error('[GPS Webhook Error]', err);
    res.status(500).json({ error: err.message });
  }
});


// ─── CREATE FIRST ADMIN USER ──────────────────────────────────────────────────
/**
 * Called once via HTTP to bootstrap the first admin account.
 * Disable this function after first use by commenting it out and redeploying.
 *
 * Usage:
 *   POST https://us-central1-YOUR_PROJECT.cloudfunctions.net/createAdminUser
 *   Body: { "email": "admin@nitrotech.com.pg", "password": "YourPassword123!", "setupKey": "NITRO_SETUP_KEY" }
 */
exports.createAdminUser = functions.https.onRequest(async (req, res) => {
  if (req.method !== 'POST') return res.status(405).send('POST only');

  const SETUP_KEY = 'NITRO_SETUP_2024';  // Change this before deploying
  if (req.body.setupKey !== SETUP_KEY) return res.status(403).json({ error: 'Invalid setup key' });

  const { email, password, displayName } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'email and password required' });

  try {
    // Create Firebase Auth user
    const userRecord = await admin.auth().createUser({
      email, password,
      displayName: displayName || 'Nitro Admin',
      emailVerified: true,
    });

    // Create Firestore profile with admin role
    await db.collection('users').doc(userRecord.uid).set({
      uid:         userRecord.uid,
      email,
      displayName: displayName || 'Nitro Admin',
      role:        'admin',
      active:      true,
      createdAt:   admin.firestore.FieldValue.serverTimestamp(),
      updatedAt:   admin.firestore.FieldValue.serverTimestamp(),
    });

    res.json({ ok: true, uid: userRecord.uid, message: 'Admin user created. DISABLE this function now.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});


// ─── CLEANUP OLD GPS HISTORY (runs daily) ────────────────────────────────────
/**
 * Deletes GPS position history older than 30 days to control storage costs.
 */
exports.cleanupGpsHistory = functions.pubsub
  .schedule('every 24 hours')
  .onRun(async () => {
    const cutoff = new Date();
    cutoff.setDate(cutoff.getDate() - 30);

    const vehiclesSnap = await db.collection('vehicles').get();
    let deleted = 0;

    for (const vehicleDoc of vehiclesSnap.docs) {
      const historySnap = await vehicleDoc.ref
        .collection('positionHistory')
        .where('timestamp', '<', cutoff)
        .limit(500)
        .get();

      const batch = db.batch();
      historySnap.docs.forEach(d => batch.delete(d.ref));
      await batch.commit();
      deleted += historySnap.size;
    }

    console.log(`[Cleanup] Deleted ${deleted} old GPS history records`);
    return null;
  });
