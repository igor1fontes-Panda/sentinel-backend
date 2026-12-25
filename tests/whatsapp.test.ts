import { test } from "node:test";
import assert from "node:assert/strict";
import { collectRouterRoutes } from "../src/services/backdoorGuardian.js";
import { whatsappRouter } from "../src/routes/whatsapp.js";
import {
  analyzeTextOnly,
  extractIndicators,
  scoreMessage,
  urlHeuristics,
  whatsappGuardChallenge,
} from "../src/services/whatsappGuard.js";

test("the WhatsApp analyzer extracts links, phone numbers and email addresses", () => {
  const text = "Pay now at https://pay.example/login or call +1 555 0100. Mail me at a@example.com.";
  const indicators = extractIndicators(text);
  assert.equal(indicators.some((i) => i.type === "url" && i.host === "pay.example"), true);
  assert.equal(indicators.some((i) => i.type === "phone"), true);
  assert.equal(indicators.some((i) => i.type === "email"), true);
});

test("the WhatsApp analyzer scores an OTP and blocked-account message as high risk", () => {
  const text = "URGENT: your bank account is blocked. Send the OTP now at http://192.0.2.10/login";
  const { score } = analyzeTextOnly(text);
  assert.equal(score.verdict, "high");
  assert.ok(score.score >= 70, `score was ${score.score}`);
  assert.equal(score.reasons.some((r) => r.id === "asks-otp"), true);
  assert.equal(score.reasons.some((r) => r.id === "url-ip-host"), true);
});

test("a normal message stays below the suspicious threshold", () => {
  const score = scoreMessage("See you at 18:00 for dinner. Bring the book.", extractIndicators("See you at 18:00 for dinner. Bring the book."));
  assert.equal(score.verdict, "low");
  assert.ok(score.score < 40, `score was ${score.score}`);
});

test("link heuristics catch a risky TLD and a brand look-alike", () => {
  const reasons = urlHeuristics("http://paypal-secure-login.xyz/verify", "paypal-secure-login.xyz");
  assert.equal(reasons.some((r) => r.id === "url-risky-tld"), true);
  assert.equal(reasons.some((r) => r.id === "url-brand-impersonation"), true);
});

test("the WhatsApp guard self-check passes with no network call", () => {
  const report = whatsappGuardChallenge();
  assert.equal(report.ok, true, JSON.stringify(report.checks));
});

test("the WhatsApp analysis route needs auth and a role; help stays public", () => {
  const routes = collectRouterRoutes([{ prefix: "/api", router: whatsappRouter }]);
  const analyze = routes.find((r) => r.path === "/api/whatsapp/analyze");
  assert.ok(analyze, "analyze route registered");
  assert.equal(analyze.method, "POST");
  assert.equal(analyze.hasAuth, true);
  assert.equal(analyze.hasRole, true);
  const help = routes.find((r) => r.path === "/api/whatsapp/help");
  assert.ok(help, "help route registered");
  assert.equal(help.hasAuth, false);
});
