import { test } from "node:test";
import assert from "node:assert/strict";
import { sha256, dedupHash } from "../src/utils/hash.js";
import { isPrivateIp } from "../src/utils/ssrf.js";
import {
  validateScanTarget,
  buildNmapArgs,
  safeFileName,
  parseNmapXml,
} from "../src/services/securityTools.js";
import { runCyberChefRecipe, validateCyberChefRecipe } from "../src/services/cyberchef.js";
import {
  evaluateBackdoorGuard,
  isPublicWriteRoute,
  type BackdoorGuardianInput,
} from "../src/services/backdoorGuardian.js";
import { describeDbError, envReport } from "../src/configCheck.js";
import { challengeReport, runCodec, listLanguages } from "../src/services/programmingLanguages.js";
import { challengeAssistants } from "../src/services/assistants.js";
import { programmingRouter } from "../src/routes/programming.js";
import { mcpConnect } from "../src/services/mcpClient.js";
import { requireRole } from "../src/middleware/auth.js";
import { collectRouterRoutes } from "../src/services/backdoorGuardian.js";
import { systemRouter } from "../src/routes/system.js";

test("sha256 produces hex digest", () => {
  assert.equal(sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("dedupHash is deterministic", () => {
  assert.equal(dedupHash(["a", 1, null]), dedupHash(["a", 1, null]));
  assert.notEqual(dedupHash(["a", 1]), dedupHash(["b", 1]));
});

test("isPrivateIp detects private ranges", () => {
  assert.equal(isPrivateIp("127.0.0.1"), true);
  assert.equal(isPrivateIp("10.0.0.1"), true);
  assert.equal(isPrivateIp("192.168.1.1"), true);
  assert.equal(isPrivateIp("172.16.0.1"), true);
  assert.equal(isPrivateIp("8.8.8.8"), false);
  assert.equal(isPrivateIp("::1"), true);
});

test("security tools allow only allowlisted scan targets", () => {
  assert.equal(validateScanTarget("127.0.0.1", ["127.0.0.1"]).ok, true);
  assert.equal(validateScanTarget("8.8.8.8", ["127.0.0.1"]).ok, false);
  assert.equal(validateScanTarget("-iL /etc/passwd", ["127.0.0.1"]).ok, false);
  assert.equal(validateScanTarget("127.0.0.1; id", ["127.0.0.1"]).ok, false);
});

test("nmap args stay in safe scan modes", () => {
  assert.deepEqual(buildNmapArgs("127.0.0.1", "inventory"), ["-sT", "-sV", "--version-light", "-oX", "-", "127.0.0.1"]);
  const safe = buildNmapArgs("127.0.0.1", "safe_scripts");
  assert.equal(safe.includes("--script"), true);
  assert.equal(safe.includes("safe and not external"), true);
  assert.equal(safe.some((a) => a === "-A" || a === "--script=all"), false);
});

test("upload file names cannot use paths", () => {
  assert.equal(safeFileName("own.pcapng", /\.(pcap|pcapng|cap)$/i).ok, true);
  assert.equal(safeFileName("../etc/own.pcap", /\.(pcap|pcapng|cap)$/i).ok, false);
  assert.equal(safeFileName("-own.pcap", /\.(pcap|pcapng|cap)$/i).ok, false);
  assert.equal(safeFileName("own.txt", /\.(pcap|pcapng|cap)$/i).ok, false);
});

test("nmap xml parser reads hosts and ports", () => {
  const xml = `<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><hostnames><hostname name="localhost"/></hostnames><ports><port protocol="tcp" portid="3000"><state state="open"/><service name="http" product="Node" version="22"/></port></ports></host></nmaprun>`;
  const hosts = parseNmapXml(xml);
  assert.equal(hosts.length, 1);
  assert.equal(hosts[0].address, "127.0.0.1");
  assert.equal(hosts[0].hostname, "localhost");
  assert.equal(hosts[0].ports[0].port, 3000);
  assert.equal(hosts[0].ports[0].state, "open");
  assert.equal(hosts[0].ports[0].service, "http");
});

test("cyberchef recipe accepts only listed operations and limited steps", () => {
  assert.equal(validateCyberChefRecipe(["from_base64", { op: "parse_json" }]).ok, true);
  assert.equal(validateCyberChefRecipe(["eval"]).ok, false);
  assert.equal(validateCyberChefRecipe(["magic"]).ok, false);
  assert.equal(validateCyberChefRecipe([]).ok, false);
  const nine = Array(9).fill("to_base64");
  assert.equal(validateCyberChefRecipe(nine).ok, false);
});

test("cyberchef operations decode, hash and respect size limits", () => {
  const limits = { maxInputBytes: 1024, maxOutputBytes: 1024, maxSteps: 8 };
  assert.equal(runCyberChefRecipe("aGVsbG8=", ["from_base64"], limits).output, "hello");
  assert.equal(runCyberChefRecipe("hello", ["to_base64"], limits).output, "aGVsbG8=");
  assert.equal(runCyberChefRecipe("abc", ["sha256"], limits).output, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(runCyberChefRecipe("a%20b", ["url_decode"], limits).output, "a b");
  assert.equal(runCyberChefRecipe("hello", ["to_base64", "from_base64"], limits).output, "hello");
  const dump = runCyberChefRecipe("hello", ["to_hexdump"], limits).output;
  assert.equal(runCyberChefRecipe(dump, ["from_hexdump"], limits).output, "hello");
  assert.throws(() => runCyberChefRecipe("x".repeat(2000), ["to_base64"], limits));
  assert.throws(() => runCyberChefRecipe("not base64!", ["from_base64"], limits));
});

test("backdoor guardian passes a closed setup and catches open backdoors", () => {
  const base = (): BackdoorGuardianInput => ({
    routes: [
      { method: "GET", path: "/api/health", hasAuth: false, hasRole: false },
      { method: "POST", path: "/api/auth/login", hasAuth: false, hasRole: false },
      { method: "POST", path: "/api/security-tools/cyberchef/run", hasAuth: true, hasRole: true },
    ],
    env: {},
    jwtSecret: "s".repeat(48),
    corsOrigins: ["https://sentinel-atlas-if.freebuff.site"],
    nodeEnv: "production",
    allowedTargets: ["127.0.0.1", "::1"],
    guardianEnabled: true,
    intervalMin: 30,
    port: 3000,
  });
  assert.equal(isPublicWriteRoute("POST", "/api/auth/login"), true);
  assert.equal(isPublicWriteRoute("POST", "/api/evidence"), false);
  const ok = evaluateBackdoorGuard(base());
  assert.equal(ok.locked, false);
  assert.equal(ok.summary.critical, 0);
  assert.equal(ok.checks.every((c) => /^A\d\d$/.test(c.owasp)), true);
  assert.equal(ok.owasp.A01.includes("open-write-routes"), true);
  assert.equal(ok.owasp.A07.includes("jwt-secret"), true);
  assert.equal(ok.owasp.A03.includes("cyberchef-allowlist"), true);
  assert.equal(ok.owasp.A02.includes("scan-targets"), true);
  assert.equal(ok.owasp.A10.includes("guardian-enabled"), true);

  const weak = evaluateBackdoorGuard({ ...base(), jwtSecret: "change-me-in-production" });
  assert.equal(weak.locked, true);
  assert.equal(weak.checks.find((c) => c.id === "jwt-secret")?.state, "critical");

  const env = evaluateBackdoorGuard({ ...base(), env: { ENABLE_DEV_BACKDOOR: "1" } });
  assert.equal(env.locked, true);
  assert.equal(env.checks.find((c) => c.id === "dangerous-env")?.state, "critical");

  const openWrite = evaluateBackdoorGuard({
    ...base(),
    routes: [...base().routes, { method: "POST", path: "/api/test/open", hasAuth: false, hasRole: false }],
  });
  assert.equal(openWrite.locked, true);
  assert.equal(openWrite.checks.find((c) => c.id === "open-write-routes")?.state, "critical");

  const forbidden = evaluateBackdoorGuard({
    ...base(),
    routes: [...base().routes, { method: "POST", path: "/api/metasploit/exploit", hasAuth: true, hasRole: true }],
  });
  assert.equal(forbidden.locked, true);
  assert.equal(forbidden.checks.find((c) => c.id === "forbidden-routes")?.state, "critical");

  const wide = evaluateBackdoorGuard({ ...base(), allowedTargets: ["*"] });
  assert.equal(wide.locked, true);

  const wildcard = evaluateBackdoorGuard({ ...base(), corsOrigins: ["*"] });
  assert.equal(wildcard.locked, true);
});

test("db errors map to a plain reason", () => {
  assert.match(describeDbError({ code: "28P01" }), /Wrong password/);
  assert.match(describeDbError({ code: "ECONNREFUSED" }), /empty or points at this host/);
  assert.match(describeDbError({ code: "ENOTFOUND" }), /does not resolve/);
  assert.match(describeDbError({ code: "XX000" }), /XX000/);
});

test("env report lists names only", () => {
  const report = envReport();
  assert.equal(Array.isArray(report.missing), true);
  assert.equal(typeof report.databaseUrlConfigured, "boolean");
  assert.equal(typeof report.jwtSecretConfigured, "boolean");
});

test("programming languages module registers many languages and codecs round-trip", () => {
  assert.ok(listLanguages().length >= 50);
  assert.equal(runCodec(runCodec("hello", "base64_encode"), "base64_decode"), "hello");
  assert.equal(runCodec("a b", "url_encode"), "a%20b");
  assert.equal(challengeReport().ok, true);
  assert.equal(challengeAssistants().ok, true);
});

test("codec endpoint requires auth and admin or analyst role", () => {
  const routes = collectRouterRoutes([{ prefix: "/api", router: programmingRouter }]);
  const codec = routes.find((r: any) => r.path === "/api/programming/codec");
  assert.ok(codec, "codec route registered");
  assert.equal(codec.hasAuth, true);
  assert.equal(codec.hasRole, true);
});

test("mcp routes require auth and admin or analyst role", () => {
  const routes = collectRouterRoutes([{ prefix: "/api", router: programmingRouter }]);
  const connect = routes.find((r: any) => r.path === "/api/programming/mcp/connect");
  const call = routes.find((r: any) => r.path === "/api/programming/mcp/call");
  assert.ok(connect, "mcp connect route registered");
  assert.equal(connect.hasAuth, true);
  assert.equal(connect.hasRole, true);
  assert.ok(call, "mcp call route registered");
  assert.equal(call.hasAuth, true);
  assert.equal(call.hasRole, true);
});

test("mcp client rejects non-https endpoints", async () => {
  await assert.rejects(() => mcpConnect("http://example.com"), /HTTPS/);
});

test("requireRole allows admin and analyst and blocks viewer and guests", () => {
  const handler = requireRole("admin", "analyst");
  const makeRes = () => {
    const res: any = { statusCode: 200, body: null };
    res.status = (code: number) => { res.statusCode = code; return res; };
    res.json = (b: any) => { res.body = b; return res; };
    return res;
  };
  let nextCalled = false;
  handler({ user: { id: "1", email: "a@b", role: "admin" } } as any, makeRes(), () => { nextCalled = true; });
  assert.equal(nextCalled, true);
  let next2 = false;
  handler({ user: { id: "2", email: "c@d", role: "analyst" } } as any, makeRes(), () => { next2 = true; });
  assert.equal(next2, true);
  const resV = makeRes();
  let next3 = false;
  handler({ user: { id: "3", email: "e@f", role: "viewer" } } as any, resV, () => { next3 = true; });
  assert.equal(next3, false);
  assert.equal(resV.statusCode, 403);
  const resN = makeRes();
  let next4 = false;
  handler({ user: { id: "4", email: "g@h", role: undefined } } as any, resN, () => { next4 = true; });
  assert.equal(next4, false);
  assert.equal(resN.statusCode, 401);
});


test("system topology route requires auth and admin or analyst role", () => {
  const routes = collectRouterRoutes([{ prefix: "/api/system", router: systemRouter }]);
  const topology = routes.find((r: any) => r.path === "/api/system/topology");
  assert.ok(topology, "topology route registered");
  assert.equal(topology.hasAuth, true);
  assert.equal(topology.hasRole, true);
});
