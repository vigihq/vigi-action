const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const PROD_BASE_URL = "https://check.vigihq.com";
const PROD_ROOT_KID = "root-2026-1";
const PROD_ROOT_PUB_B64 = "Z0ng2sNg21+9WZTchcYkvl5InnwzC64iHQ/M4Bvbvus=";
const CONTROL_KEEP_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_JSON_BYTES = 2 * 1024 * 1024;
const MAX_BIN_BYTES = 64 * 1024 * 1024;

// Pure RFC 8032 Ed25519 / Ed25519ph verifier using BigInt (zero native deps).
const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const mod = (a, m = P) => ((a % m) + m) % m;
function modInv(a, m = P) {
  let [t, nt, r, nr] = [0n, 1n, m, mod(a, m)];
  while (nr !== 0n) {
    const q = r / nr;
    [t, nt] = [nt, t - q * nt];
    [r, nr] = [nr, r - q * nr];
  }
  if (r > 1n) throw new Error("modular inverse does not exist");
  return mod(t, m);
}
const D = mod(-121665n * modInv(121666n));
const I = (() => {
  let b = 2n, e = (P - 1n) >> 2n, r = 1n;
  while (e > 0n) { if (e & 1n) r = mod(r * b); b = mod(b * b); e >>= 1n; }
  return r;
})();
const ptAdd = (A, B) => {
  const [x1, y1, z1, t1] = A, [x2, y2, z2, t2] = B;
  const a = mod((y1 - x1) * (y2 - x2)), b = mod((y1 + x1) * (y2 + x2));
  const c = mod(2n * D * t1 * t2), d = mod(2n * z1 * z2);
  const e = mod(b - a), f = mod(d - c), g = mod(d + c), h = mod(b + a);
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
};
const ptMul = (s, pt) => {
  let q = [0n, 1n, 1n, 0n], p = pt;
  for (; s > 0n; s >>= 1n, p = ptAdd(p, p)) if (s & 1n) q = ptAdd(q, p);
  return q;
};
const ptEq = (A, B) => mod(A[0] * B[2]) === mod(B[0] * A[2]) && mod(A[1] * B[2]) === mod(B[1] * A[2]);
const leInt = (buf) => buf.reduceRight((acc, b) => (acc << 8n) + BigInt(b), 0n);
const ptDecode = (buf) => {
  if (buf.length !== 32) return null;
  const y = leInt(buf) & ((1n << 255n) - 1n);
  const sign = (buf[31] & 0x80) !== 0;
  if (y >= P) return null;
  const y2 = mod(y * y), u = mod(y2 - 1n), v = mod(D * y2 + 1n);
  const v3 = mod(v * v * v), v7 = mod(v3 * v3 * v);
  let b = mod(u * v7), e = (P - 5n) >> 3n, pow = 1n;
  while (e > 0n) { if (e & 1n) pow = mod(pow * b); b = mod(b * b); e >>= 1n; }
  let x = mod(u * v3 * pow);
  if (mod(v * x * x) !== u) x = mod(x * I);
  if (mod(v * x * x) !== u) return null;
  if (x === 0n && sign) return null;
  if (((x & 1n) === 1n) !== sign) x = mod(P - x);
  return [x, y, 1n, mod(x * y)];
};
const G = ptDecode(Buffer.from("5866666666666666666666666666666666666666666666666666666666666666", "hex"));
const sha512 = (buf) => crypto.createHash("sha512").update(buf).digest();
const sha256Hex = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

function verifyEd25519(pubRaw, payload, sigRaw) {
  if (pubRaw.length !== 32 || sigRaw.length !== 64) return false;
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), pubRaw]);
  return crypto.verify(null, payload, { key: spki, format: "der", type: "spki" }, sigRaw);
}

// AWS KMS ED25519_PH_SHA_512 signs over M = SHA512(payload) per contract/envelope.go.
function verifyEd25519phKms(pubRaw, payload, sigRaw) {
  if (pubRaw.length !== 32 || sigRaw.length !== 64) return false;
  const A = ptDecode(pubRaw), R = ptDecode(sigRaw.subarray(0, 32));
  const S = leInt(sigRaw.subarray(32, 64));
  if (!A || !R || S >= L) return false;
  const dom2 = Buffer.concat([Buffer.from("SigEd25519 no Ed25519 collisions", "ascii"), Buffer.from([1, 0])]);
  const msg = sha512(payload);
  const ph = sha512(msg);
  const k = mod(leInt(sha512(Buffer.concat([dom2, sigRaw.subarray(0, 32), pubRaw, ph]))), L);
  return ptEq(ptMul(S, G), ptAdd(R, ptMul(k, A)));
}

function decodeCanonicalBase64(b64, field) {
  if (typeof b64 !== "string" || !b64) throw new Error(`missing envelope field: ${field}`);
  const buf = Buffer.from(b64, "base64");
  if (buf.toString("base64") !== b64) throw new Error(`non-canonical base64 in ${field}`);
  return buf;
}

function openEnvelope(rawBytes, keyLookup, expectedRole, expectedAlg) {
  const env = JSON.parse(rawBytes.toString("utf8"));
  const payload = decodeCanonicalBase64(env.payload, "payload");
  const sig = decodeCanonicalBase64(env.sig, "sig");
  const alg = env.alg || "ed25519";
  if (alg !== expectedAlg) throw new Error(`unexpected envelope alg ${alg}, want ${expectedAlg}`);
  const key = keyLookup(env.kid);
  if (!key) throw new Error(`unknown signing kid: ${env.kid}`);
  if (key.role !== expectedRole) throw new Error(`kid ${env.kid} has role ${key.role}, want ${expectedRole}`);
  if (key.alg !== alg) throw new Error(`key alg ${key.alg} mismatch for ${env.kid}`);
  const pub = Buffer.from(key.pub, "base64");
  const ok = alg === "ed25519ph" ? verifyEd25519phKms(pub, payload, sig) : verifyEd25519(pub, payload, sig);
  if (!ok) throw new Error(`invalid ${alg} signature for kid ${env.kid}`);
  const data = JSON.parse(payload.toString("utf8"));
  return { data, key };
}

function assertInKeyWindow(key, signedIso, nowMs) {
  const signedMs = Date.parse(signedIso);
  if (!Number.isFinite(signedMs)) throw new Error(`invalid signed timestamp: ${signedIso}`);
  if (signedMs > nowMs + 24 * 60 * 60 * 1000) throw new Error(`record signed too far in future: ${signedIso}`);
  if (key.not_before) {
    const nb = Date.parse(key.not_before);
    if (!Number.isFinite(nb) || signedMs < nb) throw new Error(`record signed before ${key.kid} valid window`);
  }
  if (key.not_after) {
    const na = Date.parse(key.not_after);
    if (!Number.isFinite(na) || signedMs > na) throw new Error(`record signed after ${key.kid} expiry`);
  }
}

function compareSemver(a, b) {
  const parse = (v) => {
    const [core, pre = ""] = String(v).split("-", 2);
    const nums = core.split(".").map((n) => Number.parseInt(n, 10));
    return { nums: [nums[0] || 0, nums[1] || 0, nums[2] || 0], pre };
  };
  const pa = parse(a), pb = parse(b);
  for (let i = 0; i < 3; i++) {
    if (pa.nums[i] !== pb.nums[i]) return pa.nums[i] < pb.nums[i] ? -1 : 1;
  }
  if (pa.pre === pb.pre) return 0;
  if (!pa.pre) return 1;
  if (!pb.pre) return -1;
  return pa.pre < pb.pre ? -1 : 1;
}

async function defaultFetchBytes(urlStr, maxBytes) {
  const u = new URL(urlStr);
  if (u.protocol !== "https:") throw new Error(`refusing non-HTTPS URL: ${urlStr}`);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 30000);
  try {
    const res = await fetch(u.toString(), { redirect: "error", signal: ctrl.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${u.pathname}`);
    const arr = await res.arrayBuffer();
    if (arr.byteLength > maxBytes) throw new Error(`response exceeded byte limit (${arr.byteLength} > ${maxBytes})`);
    return Buffer.from(arr);
  } finally {
    clearTimeout(timer);
  }
}

function hostTarget(platform = process.platform, arch = process.arch) {
  const osName = platform === "darwin" ? "darwin" : "linux";
  const goArch = arch === "arm64" ? "arm64" : arch === "x64" ? "amd64" : null;
  if (!goArch) throw new Error(`unsupported runner architecture: ${platform}/${arch}`);
  return `${osName}/${goArch}`;
}

async function fetchAndVerifySeat({
  destDir,
  version = "latest",
  baseUrl = PROD_BASE_URL,
  rootKeys = [{ kid: PROD_ROOT_KID, role: "root", alg: "ed25519", pub: PROD_ROOT_PUB_B64 }],
  fetchBytes = defaultFetchBytes,
  nowMs = Date.now(),
  target = hostTarget()
}) {
  const rootMap = new Map(rootKeys.map((k) => [k.kid, k]));
  const keysRaw = await fetchBytes(`${baseUrl}/v1/keys`, MAX_JSON_BYTES);
  const { data: keyset } = openEnvelope(keysRaw, (kid) => rootMap.get(kid), "root", "ed25519");
  if (keyset.schema !== "vigi.keyset/1" || !Array.isArray(keyset.keys)) throw new Error("invalid keyset schema");
  const keysetExpMs = Date.parse(keyset.expires_at);
  if (!Number.isFinite(keysetExpMs) || keysetExpMs <= nowMs) {
    throw new Error("signed keyset expired or missing expiry");
  }

  const keyMap = new Map(keyset.keys.map((k) => [k.kid, k]));
  const ctrlRaw = await fetchBytes(`${baseUrl}/v1/control`, MAX_JSON_BYTES);
  const { data: ctrl, key: libKey } = openEnvelope(ctrlRaw, (kid) => keyMap.get(kid), "lib", "ed25519ph");
  if (ctrl.schema !== "vigi.control/1") throw new Error("invalid control schema");
  if (ctrl.kill) throw new Error("control kill-flag active; refusing execution");
  assertInKeyWindow(libKey, ctrl.issued_at, nowMs);
  const ctrlExpMs = Date.parse(ctrl.expires_at);
  if (!Number.isFinite(ctrlExpMs) || nowMs - ctrlExpMs > CONTROL_KEEP_MS) {
    throw new Error("control file expired beyond keep window or missing expiry");
  }

  const semverRe = /^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-[0-9A-Za-z.-]+)?$/;
  const stable = ctrl.client?.stable || {};
  const targetVer = version && version !== "latest" ? version : (stable.pin || stable.latest);
  if (!semverRe.test(targetVer || "")) {
    throw new Error(`invalid target seat version: ${targetVer}`);
  }
  const minVer = ctrl.client?.min || "";
  if (minVer && semverRe.test(minVer) && compareSemver(targetVer, minVer) < 0) {
    throw new Error(`target seat version ${targetVer} is below control client.min ${minVer}`);
  }
  const wantManifestSha = (targetVer === stable.latest) ? (stable.latest_manifest_sha256 || "") : "";

  const manRaw = await fetchBytes(`${baseUrl}/dl/seat/${targetVer}/manifest.json`, MAX_JSON_BYTES);
  if (wantManifestSha && sha256Hex(manRaw) !== wantManifestSha) {
    throw new Error("manifest.json SHA-256 mismatch against signed control digest");
  }
  const { data: manifest, key: relKey } = openEnvelope(manRaw, (kid) => keyMap.get(kid), "seatrel", "ed25519");
  if (manifest.schema !== "vigi.release/1" || manifest.product !== "vigi-seat" || manifest.version !== targetVer) {
    throw new Error("release manifest product/version mismatch");
  }
  assertInKeyWindow(relKey, manifest.released_at, nowMs);

  const asset = (manifest.assets || []).find((a) => a.target === target && (!a.tier || a.tier === "free"));
  if (!asset) throw new Error(`no release asset for target ${target}`);
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(asset.name || "")) {
    throw new Error(`unsafe manifest asset name: ${asset.name}`);
  }
  if (!/^[0-9a-f]{64}$/.test(asset.sha256 || "")) throw new Error("invalid manifest asset sha256");

  const binBytes = await fetchBytes(`${baseUrl}/dl/seat/${targetVer}/${asset.name}`, MAX_BIN_BYTES);
  const gotBinSha = sha256Hex(binBytes);
  if (gotBinSha !== asset.sha256) {
    throw new Error(`binary SHA-256 mismatch: got ${gotBinSha}, want ${asset.sha256}`);
  }

  fs.mkdirSync(destDir, { recursive: true });
  const binPath = path.join(destDir, asset.name);
  fs.writeFileSync(binPath, binBytes, { mode: 0o755 });
  return { binPath, version: targetVer, sha256: gotBinSha, target };
}

module.exports = {
  PROD_BASE_URL,
  PROD_ROOT_KID,
  PROD_ROOT_PUB_B64,
  verifyEd25519,
  verifyEd25519phKms,
  openEnvelope,
  sha256Hex,
  hostTarget,
  fetchAndVerifySeat
};
