# AEGIS TRUST — Chrome Extension Companion (MV3)

Lightweight browser co-pilot that inspects the active tab URL or any right-clicked text/link against your local AEGIS TRUST gateway (`http://127.0.0.1:3001/trust/analyze`).

## Load in Chrome / Edge / Brave

1. Open `chrome://extensions`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked** and select this `extension/` folder

## Usage

- Click the extension icon to scan the active tab URL or paste a message.
- Right-click any selected text or link on a webpage and choose **Inspect with AEGIS TRUST**.
- If the local backend is offline, the popup falls back to lightweight offline URL/phrase checks.
