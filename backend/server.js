const express = require("express");
const dns = require("node:dns").promises;
const net = require("node:net");
const { parsePhoneNumberFromString } = require("libphonenumber-js/max");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const TIMEOUT_MS = Math.min(Math.max(Number(process.env.PROVIDER_TIMEOUT_MS || 9000), 2000), 20000);
const MAX_REQUESTS = Number(process.env.RATE_LIMIT_MAX || 30);
const WINDOW_MS = Number(process.env.RATE_LIMIT_WINDOW_MS || 60000);

app.disable("x-powered-by");
app.use(express.json({ limit: "20kb" }));

const allowedOrigins = new Set([
  "http://localhost:8080",
  "http://127.0.0.1:8080",
  "https://lec-global.onrender.com",
  ...(process.env.FRONTEND_ORIGINS || "").split(",").map(x => x.trim()).filter(Boolean)
]);

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && allowedOrigins.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const buckets = new Map();
app.use((req, res, next) => {
  if (!req.path.startsWith("/api/")) return next();
  const now = Date.now();
  const key = req.ip || req.socket.remoteAddress || "unknown";
  let item = buckets.get(key);
  if (!item || now - item.start >= WINDOW_MS) item = { start: now, count: 0 };
  item.count += 1;
  buckets.set(key, item);
  if (buckets.size > 5000) {
    for (const [k, v] of buckets) if (now - v.start >= WINDOW_MS) buckets.delete(k);
  }
  if (item.count > MAX_REQUESTS) {
    res.setHeader("Retry-After", String(Math.ceil((WINDOW_MS - (now - item.start)) / 1000)));
    return res.status(429).json({ ok: false, error: "Demasiadas consultas. Esperá un minuto e intentá nuevamente." });
  }
  next();
});

function getValue(req) {
  return String(req.body?.valor ?? req.body?.value ?? req.query?.valor ?? "").trim();
}
function httpError(message, status = 400) {
  const e = new Error(message);
  e.status = status;
  return e;
}
async function fetchJson(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: { "Accept": "application/json", ...(options.headers || {}) }
    });
    const text = await response.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = { message: text.slice(0, 300) }; }
    if (!response.ok) {
      const message = data?.error?.message || data?.message || data?.error || `HTTP ${response.status}`;
      throw httpError(String(message), response.status);
    }
    return data;
  } catch (e) {
    if (e.name === "AbortError") throw httpError("El proveedor agotó el tiempo de espera.", 504);
    throw e;
  } finally {
    clearTimeout(timer);
  }
}
function source(name, status, data = null, note = null) {
  return { name, status, data, note, checkedAt: new Date().toISOString() };
}
async function abstractLookup(url, param, value, key) {
  if (!key) throw httpError("Proveedor no configurado en Render.", 503);
  const u = new URL(url);
  u.searchParams.set("api_key", key);
  u.searchParams.set(param, value);
  return fetchJson(u.toString());
}
async function safeSource(name, task, noteWhenMissing = "No configurado o no disponible") {
  try {
    return source(name, "ok", await task());
  } catch (e) {
    return source(name, "unavailable", null, e.message || noteWhenMissing);
  }
}
function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value) && value.length <= 254;
}
function isPublicIp(ip) {
  if (net.isIP(ip) === 4) {
    const p = ip.split(".").map(Number);
    return !(p[0] === 10 || p[0] === 127 || p[0] === 0 ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) || p[0] >= 224);
  }
  if (net.isIP(ip) === 6) {
    const s = ip.toLowerCase();
    return !(s === "::" || s === "::1" || s.startsWith("fc") || s.startsWith("fd") ||
      s.startsWith("fe8") || s.startsWith("fe9") || s.startsWith("fea") || s.startsWith("feb") ||
      s.startsWith("ff"));
  }
  return false;
}
async function emailTechnical(email) {
  const domain = email.split("@").pop().toLowerCase();
  const [mx, txt, dmarc] = await Promise.allSettled([
    dns.resolveMx(domain),
    dns.resolveTxt(domain),
    dns.resolveTxt(`_dmarc.${domain}`)
  ]);
  const txtRows = txt.status === "fulfilled" ? txt.value.map(x => x.join("")) : [];
  const dmarcRows = dmarc.status === "fulfilled" ? dmarc.value.map(x => x.join("")) : [];
  return {
    domain,
    mx: mx.status === "fulfilled" ? mx.value : [],
    mxFound: mx.status === "fulfilled" && mx.value.length > 0,
    spf: txtRows.filter(x => x.toLowerCase().startsWith("v=spf1")),
    dmarc: dmarcRows.filter(x => x.toLowerCase().startsWith("v=dmarc1")),
    dnsWarnings: [
      ...(mx.status === "rejected" ? ["No se pudieron obtener registros MX."] : []),
      ...(txt.status === "rejected" ? ["No se pudieron obtener registros TXT del dominio."] : []),
      ...(dmarc.status === "rejected" ? ["No se encontró o no se pudo consultar DMARC."] : [])
    ],
    limitation: "Esto evalúa configuración pública del dominio; no confirma que el buzón exista ni que una persona controle la cuenta."
  };
}
async function domainRdap(domain) {
  return fetchJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`);
}
async function ipRdap(ip) {
  return fetchJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`);
}
async function ipInfo(ip) {
  const token = process.env.IPINFO_TOKEN;
  if (!token) throw httpError("IPINFO_TOKEN no configurado.", 503);
  return fetchJson(`https://api.ipinfo.io/lite/${encodeURIComponent(ip)}?token=${encodeURIComponent(token)}`);
}
async function abuseIpDb(ip) {
  const key = process.env.ABUSEIPDB_API_KEY;
  if (!key) throw httpError("ABUSEIPDB_API_KEY no configurado.", 503);
  return fetchJson(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`, {
    headers: { Key: key, Accept: "application/json" }
  });
}
async function virusTotalIp(ip) {
  const key = process.env.VIRUSTOTAL_API_KEY;
  if (!key) throw httpError("VIRUSTOTAL_API_KEY no configurado.", 503);
  return fetchJson(`https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`, {
    headers: { "x-apikey": key }
  });
}
async function certificateTransparency(domain) {
  return fetchJson(`https://crt.sh/?q=${encodeURIComponent("%." + domain)}&output=json`);
}

app.get("/", (_req, res) => res.json({ ok: true, service: "lec-global", message: "Servidor LEC activo." }));
app.get("/health", (_req, res) => res.json({ ok: true, service: "lec-global", timestamp: new Date().toISOString() }));
app.get("/api/integrations/status", (_req, res) => {
  res.json({
    ok: true,
    providers: {
      abstractPhone: Boolean(process.env.PHONE_API_KEY),
      abstractEmail: Boolean(process.env.EMAIL_API_KEY),
      abstractIp: Boolean(process.env.IP_API_KEY),
      ipinfoLite: Boolean(process.env.IPINFO_TOKEN),
      abuseIpDb: Boolean(process.env.ABUSEIPDB_API_KEY),
      virusTotal: Boolean(process.env.VIRUSTOTAL_API_KEY)
    },
    builtIn: ["phone-format-validation", "email-domain-dns", "ip-rdap"],
    note: "Las credenciales solo se leen desde variables de entorno del servidor."
  });
});

app.post("/api/phone", async (req, res) => {
  const value = getValue(req);
  if (!value) return res.status(400).json({ ok: false, error: "Falta indicar el número de teléfono." });
  const parsed = parsePhoneNumberFromString(value);
  if (!parsed) return res.status(400).json({ ok: false, error: "No se pudo interpretar el número. Incluí el código internacional, por ejemplo +54." });
  const localValidation = {
    internationalFormat: parsed.formatInternational(),
    nationalFormat: parsed.formatNational(),
    country: parsed.country || null,
    countryCallingCode: parsed.countryCallingCode,
    numberType: parsed.getType() || "unknown",
    isPossible: parsed.isPossible(),
    isValid: parsed.isValid(),
    note: "La validez del formato no confirma que la línea esté activa, quién la utiliza ni su ubicación."
  };
  const provider = await safeSource("Abstract Phone Validation",
    () => abstractLookup("https://phonevalidation.abstractapi.com/v1/", "phone", value, process.env.PHONE_API_KEY));
  res.json({
    ok: true, type: "phone", input: value, generatedAt: new Date().toISOString(),
    localValidation, sources: [provider],
    assessment: { confidence: parsed.isValid() ? "formato válido según libphonenumber" : "formato no confirmado", identityLookup: false }
  });
});

app.post("/api/email", async (req, res) => {
  const value = getValue(req);
  if (!value || !validEmail(value)) return res.status(400).json({ ok: false, error: "Ingresá una dirección de correo con formato válido." });
  const domain = value.split("@").pop().toLowerCase();
  const [provider, technical, rdap, certs] = await Promise.all([
    safeSource("Abstract Email Reputation",
      () => abstractLookup("https://emailreputation.abstractapi.com/v1/", "email", value, process.env.EMAIL_API_KEY)),
    safeSource("DNS del dominio", () => emailTechnical(value)),
    safeSource("RDAP del dominio", () => domainRdap(domain)),
    safeSource("Certificate Transparency (crt.sh)", () => certificateTransparency(domain),
      "No se pudo consultar crt.sh")
  ]);
  res.json({
    ok: true, type: "email", input: value, generatedAt: new Date().toISOString(),
    sources: [provider, technical, rdap, certs],
    assessment: {
      domain,
      scope: "Reputación de la dirección y señales técnicas públicas del dominio.",
      limitations: ["No se intenta acceder al buzón.", "No se buscan cuentas privadas ni perfiles personales.", "DNS/MX/SPF/DMARC no prueban que el buzón exista."]
    }
  });
});

app.post("/api/ip", async (req, res) => {
  const value = getValue(req);
  if (!value || net.isIP(value) === 0) return res.status(400).json({ ok: false, error: "Ingresá una dirección IPv4 o IPv6 válida." });
  if (!isPublicIp(value)) return res.status(400).json({ ok: false, error: "Por seguridad, el análisis externo solo admite direcciones IP públicas." });
  const [abstract, rdap, info, abuse, vt] = await Promise.all([
    safeSource("Abstract IP Intelligence",
      () => abstractLookup("https://ip-intelligence.abstractapi.com/v1/", "ip_address", value, process.env.IP_API_KEY)),
    safeSource("RDAP", () => ipRdap(value)),
    safeSource("IPinfo Lite", () => ipInfo(value)),
    safeSource("AbuseIPDB", () => abuseIpDb(value)),
    safeSource("VirusTotal", () => virusTotalIp(value))
  ]);
  res.json({
    ok: true, type: "ip", input: value, generatedAt: new Date().toISOString(),
    sources: [abstract, rdap, info, abuse, vt],
    assessment: {
      scope: "Inteligencia técnica pasiva sobre una IP pública.",
      limitations: ["La geolocalización IP es aproximada y no identifica una dirección física.", "No se realizan escaneos de puertos ni intentos de acceso.", "Una IP puede ser compartida, dinámica, VPN, proxy o infraestructura de nube."]
    }
  });
});

app.use((err, _req, res, _next) => {
  const status = Number(err.status) || 500;
  res.status(status).json({ ok: false, error: status >= 500 ? (err.message || "Error interno.") : err.message });
});
app.use((_req, res) => res.status(404).json({ ok: false, error: "Ruta no encontrada." }));

app.listen(PORT, () => console.log(`Servidor LEC activo en el puerto ${PORT}`));

