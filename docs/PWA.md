# PWA Guide — Sentinel Atlas

Version: 1.17.8
Date: 2026-12-31

## Overview

Sentinel Atlas is a Progressive Web App. It works offline for cached assets, installs on home screen, and runs full-screen.

## Manifest

File: sentinel-characters/manifest.json. Declares name, icons (192 and 512), theme color, display standalone, start URL and scope.

## Service worker

File: sentinel-characters/sw.js. Cache name: sentinel-v104.

Behaviour:
- Install: pre-caches core assets.
- Activate: removes old caches, claims clients.
- Fetch: stale-while-revalidate for same-origin GET; network bypass for /api/.
- Messages: CACHE_STATS, PRUNE_CACHE.

## Install

- Chrome/Edge/Chromium: install icon in address bar or menu -> Apps -> Install.
- Android: menu -> Add to Home screen -> Install.
- iOS/iPadOS: Share -> Add to Home Screen.
- Firefox: menu -> Install (Android) or Apps -> Install this site (desktop).

HTTPS is required for install.

## Offline behaviour

- Cached UI and assets load offline.
- Live feeds, backend calls and OSINT require connectivity; failures shown as real errors or honest empty states.
- Offline banner appears when navigator.onLine is false.

## Cache management

- Bump CACHE in sw.js when shipping new assets.
- Update script query strings in index.html (?v=N) to bust caches.
- Users can clear cache from Settings -> CLEAR CACHE.

## Icons

- icon-192.png and icon-512.png in sentinel-characters/.

## Testing

- Open the app, check service worker in DevTools -> Application.
- Toggle offline in DevTools and reload; cached shell should render.
- Install on a mobile device and run a smoke test on all views.
