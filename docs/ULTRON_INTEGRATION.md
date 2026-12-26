# Ultron / Jarvis integration notes

Reference repositories (links only, no vendored code):
- https://github.com/codeWithNitish01/OpenUltron (Apache-2.0)
- https://github.com/pixels-ux/OpenUltron

Visual idea:
- A single animated orb on the dashboard that reflects app state.

Jarvis/Ultron state mapping:
- idle: no active task.
- listening: voice input active.
- thinking: backend request in progress.
- speaking: TTS output active.
- error: backend unreachable or failed request.
