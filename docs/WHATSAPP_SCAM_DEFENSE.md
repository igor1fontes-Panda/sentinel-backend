# WhatsApp scam defense — Sentinel Atlas

This document explains the new scam-message defense, the real public sources it
uses, and the hard limits. Every value in a report comes from a real check or is
marked as not checked. No person is identified.

## 1. What the app now does

The backend exposes a scam analyzer for text the user chooses to paste from a
WhatsApp message:

```http
POST /api/whatsapp/analyze
Authorization: Bearer <admin, analyst or viewer JWT>
Content-Type: application/json

{ "text": "URGENT: your account is blocked. Send the OTP at http://...", "consent": true }
```

The answer has:

- a 0–100 risk score and a verdict: `low`, `suspicious` or `high`;
- the reasons, in plain language;
- the links, phone numbers, email addresses and crypto wallets it found;
- a trace for each link (up to 5): RDAP registration data, DNS addresses, IP
  geolocation and ASN, OpenPhish match, and URLhaus when a free key is set;
- safety actions;
- an attribution limit and a legal disclaimer.

The user must set `consent: true`. The service does not read WhatsApp, does not
contact a sender, and does not open a link on the user device.

Other routes:

- `GET /api/whatsapp/help` — sources and limits (public).
- `GET /api/whatsapp/challenge` — self-check (public, no network).

## 2. Research: tools and repositories

These are real public projects. They were read as design input. No code was
copied. Check each license before reuse.

| Project | What it does | Why it matters here |
|---|---|---|
| [Drakeion2532/phishing-url-detector](https://github.com/Drakeion2532/phishing-url-detector) | Scores a whole SMS, WhatsApp or email message and each link from text alone; REST API, web app and Chrome extension. | The "check the text, do not open the link" model. |
| [akashgoudsidduluri/whatsapp-scam-guard](https://github.com/akashgoudsidduluri/whatsapp-scam-guard) | Client-side, rule-based detection on WhatsApp Web. | Shows that a local rule engine can work without a cloud key. |
| [robeertm/linkwache](https://github.com/robeertm/linkwache) | Checks a link without opening it; domain age, owner, Cloudflare, certificates, shorteners, brand copies, Safe Browsing, URLhaus, PhishTank and urlscan.io. | The trace list we use (RDAP, DNS, redirect and reputation) follows this model. |
| [TopTeam4/ScamGuard](https://github.com/TopTeam4/ScamGuard) | On-device ML and rules for SMS, WhatsApp, email and QR codes, with a risk score and reasons. | The score plus reason format. |
| [CODER7657/raksha-ai](https://github.com/CODER7657/raksha-ai) | Rules first, retrieval second, an LLM last; 56 rules in 11 language tables; 16,097 URLhaus and 300 OpenPhish URLs. | The layered design: rules first, public feeds next, language model last. |
| [alzh0/fatin](https://github.com/alzh0/fatin) | Offline Arabic and English scam detector for SMS, WhatsApp and email. | Offline-first privacy model. |
| [anirudhhhhdev/scamshield](https://github.com/anirudhhhhdev/scamshield) | Calibrated text classifier, rule engine and community reports. | The "insufficient confidence" idea, so a weak signal does not pretend to be a verdict. |
| [pavan-dangeti/ScamShield-AI](https://github.com/pavan-dangeti/ScamShield-AI) | Multilingual scam detection with tactic-level explanations. | Tactic labels, not just a score. |
| [shakehandco/WhatsGuard](https://github.com/shakehandco/WhatsGuard) | Desktop app that links WhatsApp and runs a local LLM. | Shows the cost of automatic reading: it needs a linked device and a local model. |

## 3. Real public sources used

| Source | Key needed | What it gives | Limit |
|---|---|---|---|
| Local rule engine | No | Scam wording, urgency, OTP/password requests, payment, crypto, remote access, brand and link tricks. | Rules can miss new wording. |
| RDAP via `rdap.org` | No | Domain registration date and registrar. | Some registries redact data or have no RDAP. |
| `node:dns` | No | IPv4 and IPv6 addresses. | A domain can change address at any time. |
| `get.geojs.io` | No | Country, city, organization and ASN for an IP. | It locates the host, not the person. |
| OpenPhish public feed | No | A public list of current phishing URLs. | It is a feed, not a full history; it can lag. |
| URLhaus (abuse.ch) | Free `ABUSECH_AUTH_KEY` | Known malware URLs. | The keyless tier was removed; without a key the report says `not_checked`. |
| Google Safe Browsing | Yes | Browser-grade blocklist. | Not used; it needs a key. |
| VirusTotal | Yes | Multi-engine reputation. | Not used; it needs a key. |

The app does not use a paid key. If you want URLhaus, make a free key at
`auth.abuse.ch` and set `ABUSECH_AUTH_KEY` on the backend host. Keep the key out
of the repo, logs and chat.

## 4. The trace ("retrace to the source")

For each link, the report shows:

1. the exact URL and host;
2. RDAP registration date, age in days and registrar;
3. DNS addresses;
4. IP country, city, organization and ASN;
5. OpenPhish match: `match`, `no_match` or `error`;
6. URLhaus match: `match`, `no_match`, `not_checked` (no key) or `error`.

This is an infrastructure trace. It can show where a domain is registered and
where it is hosted. It cannot show who owns the phone, who sent the message, or
who controls the domain when the registrar hides the owner. Only a lawful
investigation with a court order can attribute a crime to a person.

## 5. Why the app does not link to WhatsApp automatically

- WhatsApp has no official API for reading a personal account's messages.
  Business API access is for approved businesses, not for scanning a user's chats.
- WhatsApp Web automation uses a linked-device session. That is a full account
  session. A bug or a stolen session gives an attacker the account.
- The WhatsApp Terms of Service do not allow unofficial automation.
- A browser extension that reads the DOM is fragile and can leak message text.

The safe design is user-initiated: the user pastes the suspicious text. The app
scores it, traces public infrastructure, and tells the user what to do.

## 6. Guardrails for the assistant

`Sentinel` is the guardian persona. `ScamBot` is the team bot. Their rules:

- ask for consent before the text leaves the browser;
- never contact a sender, phone number or link;
- never claim to identify a person;
- report a blocked source as blocked, never as a fake result;
- refuse to open a suspicious link or run an exploit;
- tell the user to use the official app, bank or police channel;
- keep the report and the disclaimer together.

The agent policy file `config/agent-policy.json` registers
`whatsapp-guardian` and `scam-bot` with tool lists, budgets and approval rules.
The policy validator and the Backdoor Guardian check the file in CI.

## 7. Challenge of this change

These are the weak points. Read them before you trust a score.

1. **No official personal WhatsApp API.** The app cannot see chats by itself.
   Any claim of "real-time WhatsApp protection" without user action is false.
2. **A score is not proof.** Rules and public feeds miss new campaigns. A low
   score does not mean safe.
3. **Public feeds lag.** OpenPhish is a snapshot. URLhaus needs a key now.
   RDAP can be redacted.
4. **Infrastructure is not a person.** A hosting provider or a registrar is not
   the scammer. Do not name a person from this report.
5. **Privacy cost.** The pasted text goes to the analyzer and public services.
   Do not paste medical, banking or ID data. The consent flag makes this explicit.
6. **False positives.** A real bank message may use urgent words. The report
   says "verify through the official channel", not "this is a crime".
7. **Legal cost.** Recording and sharing a report must follow local law. The
   app keeps a disclaimer and does not publish reports.
8. **Scope.** The app cannot recover money, freeze an account or trace a phone
   to a person. Those need the bank and the police.

## 8. How to test

```bash
npm run typecheck
npm test
npm run build
```

Local API test (needs a backend and a JWT):

```bash
curl -s -X POST http://127.0.0.1:3000/api/whatsapp/analyze \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"text":"URGENT: your account is blocked. Send the OTP at http://192.0.2.10/login","consent":true}'
```

The self-check has no network:

```bash
curl -s http://127.0.0.1:3000/api/whatsapp/challenge
```
