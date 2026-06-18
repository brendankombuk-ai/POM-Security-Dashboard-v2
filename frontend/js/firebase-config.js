/**
 * POM Security Intelligence — Firebase Configuration
 * Nitro Technologies
 *
 * HOW TO SET UP YOUR FIREBASE PROJECT:
 * ─────────────────────────────────────────────────────────────────
 * 1. Go to https://console.firebase.google.com
 * 2. Click "Add project" → name it "pom-security-dashboard"
 * 3. Enable Google Analytics if desired → Create project
 *
 * 4. Add a Web App:
 *    Project Settings (gear icon) → Your apps → </> Web
 *    App nickname: "POM Dashboard" → Register app
 *    Copy the firebaseConfig object below and replace the values.
 *
 * 5. Enable Authentication:
 *    Build → Authentication → Get started
 *    Sign-in method → Enable: Email/Password
 *
 * 6. Create Firestore Database:
 *    Build → Firestore Database → Create database
 *    Start in Production mode → Choose region: asia-southeast1 (Singapore)
 *    (closest to PNG)
 *
 * 7. Deploy Security Rules:
 *    Copy firebase/firestore.rules → paste into Firestore Rules tab → Publish
 *
 * 8. Replace the config values below with YOUR project values.
 * ─────────────────────────────────────────────────────────────────
 */

// ▼▼▼  REPLACE THESE VALUES WITH YOUR FIREBASE PROJECT CONFIG  ▼▼▼
const FIREBASE_CONFIG = {
  apiKey:            "YOUR_API_KEY",
  authDomain:        "YOUR_PROJECT_ID.firebaseapp.com",
  projectId:         "YOUR_PROJECT_ID",
  storageBucket:     "YOUR_PROJECT_ID.appspot.com",
  messagingSenderId: "YOUR_MESSAGING_SENDER_ID",
  appId:             "YOUR_APP_ID",
};
// ▲▲▲  REPLACE ABOVE  ▲▲▲

// ─── USER ROLES ──────────────────────────────────────────────────────────────
// Role hierarchy:  admin > power_user > user
// Stored in Firestore: users/{uid}.role
const ROLES = {
  ADMIN:      'admin',       // Full access: manage users, delete incidents, config
  POWER_USER: 'power_user',  // Add/edit incidents, manage vehicles, view all
  USER:       'user',        // Read-only: view dashboard, download CSV
};

const ROLE_LABELS = {
  admin:      'Administrator',
  power_user: 'Power User',
  user:       'Viewer',
};

const ROLE_COLORS = {
  admin:      '#D0021B',
  power_user: '#E8731A',
  user:       '#2E7D32',
};

// What each role can do
const PERMISSIONS = {
  admin: {
    viewDashboard:    true,
    addIncident:      true,
    editIncident:     true,
    deleteIncident:   true,
    manageUsers:      true,
    manageVehicles:   true,
    viewGPS:          true,
    exportData:       true,
    viewSettings:     true,
  },
  power_user: {
    viewDashboard:    true,
    addIncident:      true,
    editIncident:     true,
    deleteIncident:   false,
    manageUsers:      false,
    manageVehicles:   true,
    viewGPS:          true,
    exportData:       true,
    viewSettings:     false,
  },
  user: {
    viewDashboard:    true,
    addIncident:      false,
    editIncident:     false,
    deleteIncident:   false,
    manageUsers:      false,
    manageVehicles:   false,
    viewGPS:          true,
    exportData:       true,
    viewSettings:     false,
  },
};

// ─── FIREBASE SDK IMPORTS (loaded via CDN in HTML) ───────────────────────────
// The app.js, auth.js, firestore.js modules are loaded in index.html
// This file just exports the config constants.

window.FIREBASE_CONFIG  = FIREBASE_CONFIG;
window.ROLES            = ROLES;
window.ROLE_LABELS      = ROLE_LABELS;
window.ROLE_COLORS      = ROLE_COLORS;
window.PERMISSIONS      = PERMISSIONS;
