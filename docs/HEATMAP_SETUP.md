# POM Security — Live Heatmap Setup
Nitro Technologies

## API Keys needed

### 1. OpenWeatherMap (FREE — 1,000 calls/day)
1. Go to https://openweathermap.org/api
2. Sign up → "API keys" tab → copy your Default key
3. Open `frontend/pages/heatmap.html`
4. Replace `YOUR_OPENWEATHERMAP_API_KEY` with your key
5. Save and refresh

Without the key the map runs in demo mode (shows realistic sample weather for POM).

### 2. Firebase (for live GPS & incidents)
See `docs/README.md` — Firebase setup section.
Replace `YOUR_API_KEY` values in `frontend/js/firebase-config.js`.

---

## Map layer toggles

| Toggle | What it shows | Keyboard shortcut |
|---|---|---|
| Crime heatmap | Red glow over high-incident areas | `H` |
| Incident pins | Emoji pin per incident, click for details | `P` |
| GPS vehicles | Live vehicle positions (blue=active, red=stolen) | — |
| Suburb zones | Semi-transparent suburb boundary polygons | — |
| Weather panel | Current conditions card | `W` |
| Cloud layer | OWM cloud coverage overlay | — |
| Temp overlay | OWM temperature gradient overlay | — |
| Wind layer | OWM wind speed overlay | — |

## Map styles

| Button | Base map | Shortcut |
|---|---|---|
| 🛰 Satellite | Esri World Imagery (high resolution) | `1` |
| 🗺 Street | OpenStreetMap | `2` |
| 🌑 Dark | CARTO Dark Matter | `3` |
| ⛰ Terrain | OpenTopoMap | `4` |

---

## GPS Tracker Setup (hardware)

Any tracker that supports an HTTP reporting URL can send positions to the dashboard.

**Webhook URL format:**
```
https://us-central1-YOUR_PROJECT.cloudfunctions.net/gpsWebhook
?id=VEHICLE_FIRESTORE_DOC_ID
&lat=-9.4438
&lng=147.1803
&speed=45
&heading=180
&key=YOUR_SECRET_KEY
```

**Compatible tracker brands:**
- Concox GT06N / AT4 / GV20
- Sinotrack ST-901 / ST-907
- Teltonika FMB920 / FMB140
- Coban GPS303G
- Any tracker with "HTTP/GPRS URL" reporting setting

**Tracker configuration (general steps):**
1. Insert SIM card with data plan (Digicel or bmobile PNG)
2. Set APN to carrier APN (Digicel: `www.digicel.com.pg`)
3. Set Server URL to the webhook URL above
4. Set reporting interval (recommended: 30 seconds when moving, 5 min when stationary)

---

*Nitro Technologies — Port Moresby, Papua New Guinea*
