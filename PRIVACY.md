# Privacy Policy — scrcpy-shield

**Effective Date:** January 2, 2027  
**Maintainer:** JoeyZhou (`https://github.com/joey-zhou/scrcpy-shield`)

## 1. Local-First Execution & Zero Telemetry

`scrcpy-shield` is an open-source, locally executed Android screen-control security firewall, WebCodecs HUD, and MCP server distributed under the Apache-2.0 license.

- **No telemetry or analytics:** `scrcpy-shield` does not collect, transmit, sell, or share screen frames, device serial numbers, ADB logs, touch events, or personal data with the maintainer or any third party.
- **Localhost binding by default:** The local HUD and control API bind to `127.0.0.1` with bearer-token protection and keep all device streams strictly on your machine.

## 2. Data Processed Locally

When connected to an Android device over ADB/scrcpy, `scrcpy-shield` processes device metadata, screen frames, foreground package names (for sensitive-app black-screen protection), and touch approval events strictly in local memory, plus optional local audit logs stored on your disk.

## 3. Data Retention & Deletion

All configuration files, device allowlists, and local audit logs remain on your machine and can be deleted by you at any time.

## 4. Contact

For privacy questions or security reports, open an issue at:  
https://github.com/joey-zhou/scrcpy-shield/issues
