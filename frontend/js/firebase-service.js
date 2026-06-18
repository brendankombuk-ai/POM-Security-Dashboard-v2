/**
 * POM Security — Firebase Service Layer
 * Handles all Firestore reads/writes and Auth operations.
 * Imported after firebase-config.js and the Firebase SDK scripts.
 */

/* global firebase, FIREBASE_CONFIG, ROLES, PERMISSIONS */

// ─── INIT ─────────────────────────────────────────────────────────────────────
let _app, _auth, _db;

function initFirebase() {
  if (_app) return;
  _app  = firebase.initializeApp(FIREBASE_CONFIG);
  _auth = firebase.auth();
  _db   = firebase.firestore();

  // Enable offline persistence (works offline, syncs when reconnected)
  _db.enablePersistence({ synchronizeTabs: true }).catch(() => {});

  console.log('[Firebase] Initialised — project:', FIREBASE_CONFIG.projectId);
}

// ─── AUTH ─────────────────────────────────────────────────────────────────────
const Auth = {
  /** Sign in with email + password. Returns Firebase user. */
  async signIn(email, password) {
    const cred = await _auth.signInWithEmailAndPassword(email, password);
    return cred.user;
  },

  /** Send password reset email */
  async resetPassword(email) {
    await _auth.sendPasswordResetEmail(email);
  },

  /** Sign out */
  async signOut() {
    await _auth.signOut();
  },

  /** Listen for auth state changes. cb(user|null) */
  onAuthStateChanged(cb) {
    return _auth.onAuthStateChanged(cb);
  },

  get currentUser() { return _auth.currentUser; },
};

// ─── USER PROFILES (Firestore: users/{uid}) ───────────────────────────────────
const UserService = {
  /** Get a user profile by UID */
  async getProfile(uid) {
    const snap = await _db.collection('users').doc(uid).get();
    return snap.exists ? { uid, ...snap.data() } : null;
  },

  /** Create or update a user profile */
  async setProfile(uid, data) {
    await _db.collection('users').doc(uid).set(
      { ...data, updatedAt: firebase.firestore.FieldValue.serverTimestamp() },
      { merge: true }
    );
  },

  /** Get all users (admin only) */
  async getAllUsers() {
    const snap = await _db.collection('users').orderBy('createdAt', 'desc').get();
    return snap.docs.map(d => ({ uid: d.id, ...d.data() }));
  },

  /** Update role (admin only) */
  async updateRole(uid, role) {
    await _db.collection('users').doc(uid).update({
      role,
      updatedAt: firebase.firestore.FieldValue.serverTimestamp(),
    });
  },

  /** Disable/enable user account (admin only) */
  async setStatus(uid, active) {
    await _db.collection('users').doc(uid).update({
      active,
      updatedAt: firebase.firestore.FieldValue.serverTimestamp(),
    });
  },

  /** Delete user profile doc (admin only) */
  async deleteProfile(uid) {
    await _db.collection('users').doc(uid).delete();
  },

  /** Check if current user has a given permission */
  can(userProfile, permission) {
    if (!userProfile) return false;
    const role = userProfile.role || ROLES.USER;
    return !!(PERMISSIONS[role] && PERMISSIONS[role][permission]);
  },
};

// ─── INCIDENTS (Firestore: incidents/{id}) ────────────────────────────────────
const IncidentService = {
  /** Add a new incident */
  async add(data) {
    const uid = Auth.currentUser ? Auth.currentUser.uid : 'system';
    return await _db.collection('incidents').add({
      ...data,
      createdBy: uid,
      createdAt: firebase.firestore.FieldValue.serverTimestamp(),
      updatedAt: firebase.firestore.FieldValue.serverTimestamp(),
    });
  },

  /** Update an incident */
  async update(id, data) {
    await _db.collection('incidents').doc(id).update({
      ...data,
      updatedAt: firebase.firestore.FieldValue.serverTimestamp(),
    });
  },

  /** Delete an incident (admin only) */
  async delete(id) {
    await _db.collection('incidents').doc(id).delete();
  },

  /** Get all incidents (with optional filters) */
  async getAll({ type, suburb, days, source, limit = 500 } = {}) {
    let q = _db.collection('incidents').orderBy('date', 'desc');

    if (type)   q = q.where('type',   '==', type);
    if (suburb) q = q.where('suburb', '==', suburb);
    if (source) q = q.where('source', '==', source);
    if (days) {
      const cutoff = new Date();
      cutoff.setDate(cutoff.getDate() - parseInt(days));
      q = q.where('date', '>=', cutoff.toISOString().slice(0, 10));
    }

    q = q.limit(limit);
    const snap = await q.get();
    return snap.docs.map(d => ({ id: d.id, ...d.data() }));
  },

  /** Real-time listener for recent incidents */
  onRecentIncidents(limitN, cb) {
    return _db.collection('incidents')
      .orderBy('createdAt', 'desc')
      .limit(limitN)
      .onSnapshot(snap => {
        cb(snap.docs.map(d => ({ id: d.id, ...d.data() })));
      });
  },
};

// ─── VEHICLES / GPS TRACKERS (Firestore: vehicles/{id}) ──────────────────────
const VehicleService = {
  /** Register a tracked vehicle */
  async add(data) {
    return await _db.collection('vehicles').add({
      ...data,
      status:    data.status    || 'active',
      lat:       data.lat       || null,
      lng:       data.lng       || null,
      speed:     data.speed     || 0,
      heading:   data.heading   || 0,
      lastSeen:  null,
      createdAt: firebase.firestore.FieldValue.serverTimestamp(),
    });
  },

  /** Update GPS position for a vehicle (called by tracker device / API) */
  async updatePosition(id, { lat, lng, speed = 0, heading = 0, altitude = null }) {
    await _db.collection('vehicles').doc(id).update({
      lat, lng, speed, heading, altitude,
      lastSeen:  firebase.firestore.FieldValue.serverTimestamp(),
      updatedAt: firebase.firestore.FieldValue.serverTimestamp(),
    });

    // Also write to positionHistory subcollection (30-day retention)
    await _db.collection('vehicles').doc(id)
      .collection('positionHistory').add({
        lat, lng, speed, heading,
        timestamp: firebase.firestore.FieldValue.serverTimestamp(),
      });
  },

  /** Mark vehicle as stolen */
  async markStolen(id, details = '') {
    await _db.collection('vehicles').doc(id).update({
      status: 'stolen',
      stolenAt: firebase.firestore.FieldValue.serverTimestamp(),
      stolenDetails: details,
    });
  },

  /** Get all vehicles */
  async getAll() {
    const snap = await _db.collection('vehicles').orderBy('createdAt', 'desc').get();
    return snap.docs.map(d => ({ id: d.id, ...d.data() }));
  },

  /** Real-time listener — updates as GPS pings arrive */
  onLiveVehicles(cb) {
    return _db.collection('vehicles')
      .where('status', 'in', ['active', 'stolen'])
      .onSnapshot(snap => {
        cb(snap.docs.map(d => ({ id: d.id, ...d.data() })));
      });
  },

  /** Get position history for one vehicle */
  async getHistory(vehicleId, limitN = 100) {
    const snap = await _db.collection('vehicles').doc(vehicleId)
      .collection('positionHistory')
      .orderBy('timestamp', 'desc')
      .limit(limitN)
      .get();
    return snap.docs.map(d => d.data());
  },

  /** Update vehicle details */
  async update(id, data) {
    await _db.collection('vehicles').doc(id).update({
      ...data,
      updatedAt: firebase.firestore.FieldValue.serverTimestamp(),
    });
  },

  /** Delete a vehicle record (admin only) */
  async delete(id) {
    await _db.collection('vehicles').doc(id).delete();
  },
};

// ─── AUDIT LOG (Firestore: audit/{id}) ───────────────────────────────────────
const AuditService = {
  async log(action, details = {}) {
    const user = Auth.currentUser;
    await _db.collection('audit').add({
      action,
      details,
      uid:       user ? user.uid : 'system',
      email:     user ? user.email : 'system',
      timestamp: firebase.firestore.FieldValue.serverTimestamp(),
    });
  },

  async getRecent(limitN = 50) {
    const snap = await _db.collection('audit')
      .orderBy('timestamp', 'desc')
      .limit(limitN)
      .get();
    return snap.docs.map(d => ({ id: d.id, ...d.data() }));
  },
};

// ─── GPS WEBHOOK RECEIVER ─────────────────────────────────────────────────────
// GPS trackers (e.g. Concox, Teltonika, Sinotrack) POST position data
// to a Firebase Cloud Function endpoint (see firebase/functions/index.js).
// The Cloud Function calls VehicleService.updatePosition() server-side.
//
// Supported tracker protocols (via the Cloud Function):
//   - HTTP GET/POST (most modern trackers)
//   - MQTT bridge (advanced setups)
//
// Tracker setup URL format:
//   https://us-central1-YOUR_PROJECT_ID.cloudfunctions.net/gpsWebhook
//   ?id=VEHICLE_DOC_ID&lat=LAT&lng=LNG&speed=SPEED&heading=HEADING&key=SECRET_KEY

// ─── EXPORTS ──────────────────────────────────────────────────────────────────
window.FirebaseService = {
  init:    initFirebase,
  auth:    Auth,
  users:   UserService,
  incidents: IncidentService,
  vehicles:  VehicleService,
  audit:     AuditService,
};
