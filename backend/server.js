const express = require("express");
const dns = require("node:dns").promises;
const net = require("node:net");
const { parsePhoneNumberFromString } = require("libphonenumber-js/max");
const ipaddr = require("ipaddr.js");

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
  "null",
  ...(process.env.FRONTEND_ORIGINS || "").split(",").map(x => x.trim()).filter(Boolean)
]);

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && allowedOrigins.has(origin)) res.setHeader("Access-Control-Allow-Origin", origin);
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
  item.count++;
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
  const error = new Error(message);
  error.status = status;
  return error;
}

async function fetchJson(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: { Accept: "application/json", ...(options.headers || {}) }
    });
    const body = await response.text();
    let data;
    try {
      data = body ? JSON.parse(body) : null;
    } catch {
      throw httpError(`El proveedor respondió con un formato no válido (HTTP ${response.status}).`, 502);
    }
    if (!response.ok) {
      const message = data?.error?.message || data?.message || data?.error || `HTTP ${response.status}`;
      throw httpError(String(message), response.status);
    }
    return data;
  } catch (error) {
    if (error.name === "AbortError") throw httpError("El proveedor agotó el tiempo de espera.", 504);
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function source(name, status, data = null, note = null) {
  return { name, status, data, note, checkedAt: new Date().toISOString() };
}

async function safeSource(name, task) {
  try {
    return source(name, "ok", await task());
  } catch (error) {
    return source(name, "unavailable", null, error.message || "Proveedor no disponible.");
  }
}

async function abstractLookup(url, parameter, value, key) {
  if (!key) throw httpError("API key no configurada en Render.", 503);
  const target = new URL(url);
  target.searchParams.set("api_key", key);
  target.searchParams.set(parameter, value);
  return fetchJson(target.toString());
}

function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value) && value.length <= 254;
}

function isPublicIp(value) {
  if (!net.isIP(value)) return false;
  try {
    return ipaddr.parse(value).range() === "unicast";
  } catch {
    return false;
  }
}

async function emailTechnical(email) {
  const domain = email.split("@").pop().toLowerCase();
  const [mx, txt, dmarc] = await Promise.allSettled([
    dns.resolveMx(domain),
    dns.resolveTxt(domain),
    dns.resolveTxt(`_dmarc.${domain}`)
  ]);

  const txtRows = txt.status === "fulfilled" ? txt.value.map(row => row.join("")) : [];
  const dmarcRows = dmarc.status === "fulfilled" ? dmarc.value.map(row => row.join("")) : [];

  return {
    domain,
    mx: mx.status === "fulfilled" ? mx.value : [],
    mxFound: mx.status === "fulfilled" && mx.value.length > 0,
    spf: txtRows.filter(row => row.toLowerCase().startsWith("v=spf1")),
    dmarc: dmarcRows.filter(row => row.toLowerCase().startsWith("v=dmarc1")),
    dmarcPolicy: dmarcRows.find(row => row.toLowerCase().startsWith("v=dmarc1"))?.match(/(?:^|;)\s*p\s*=\s*([^;]+)/i)?.[1] || null,
    dnsWarnings: [
      ...(mx.status === "rejected" ? ["No se pudieron obtener registros MX."] : []),
      ...(txt.status === "rejected" ? ["No se pudieron obtener registros TXT del dominio."] : []),
      ...(dmarc.status === "rejected" ? ["No se encontró o no se pudo consultar DMARC."] : [])
    ],
    limitation: "La configuración DNS no confirma que el buzón exista ni quién controla la cuenta."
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
    headers: { Key: key }
  });
}

async function virusTotalIp(ip) {
  const key = process.env.VIRUSTOTAL_API_KEY;
  if (!key) throw httpError("VIRUSTOTAL_API_KEY no configurado.", 503);
  return fetchJson(`https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`, {
    headers: { "x-apikey": key }
  });
}

async function ipAtlas(ip) {
  const headers = process.env.IP_ATLAS_API_KEY ? { "X-API-Key": process.env.IP_ATLAS_API_KEY } : {};
  return fetchJson(`https://api.ip-atlas.io/json/${encodeURIComponent(ip)}`, { headers });
}

async function ipDb(ip) {
  const key = process.env.IP_DB_API_KEY;
  if (!key) throw httpError("IP_DB_API_KEY no configurado.", 503);
  return fetchJson(`https://api.ip-db.com/v1/check/${encodeURIComponent(ip)}`, {
    headers: { Key: key }
  });
}

async function couryoVerify(email) {
  const headers = process.env.COURYO_API_KEY ? { Authorization: `Bearer ${process.env.COURYO_API_KEY}` } : {};
  return fetchJson(`https://api.couryo.com/v1/tools/verify-email?email=${encodeURIComponent(email)}`, { headers });
}

async function couryoDomain(domain) {
  const headers = process.env.COURYO_API_KEY ? { Authorization: `Bearer ${process.env.COURYO_API_KEY}` } : {};
  return fetchJson(`https://api.couryo.com/v1/tools/check-domain?domain=${encodeURIComponent(domain)}`, { headers });
}

async function certificateTransparency(domain) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(`https://crt.sh/?q=${encodeURIComponent("%." + domain)}&output=json`, {
      signal: controller.signal
    });
    if (!response.ok) throw httpError(`crt.sh respondió HTTP ${response.status}.`, 502);
    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

app.get("/", (_req, res) => {
  res.json({ ok: true, service: "lec-global", version: "1.2.0", message: "Servidor LEC activo." });
});

app.get("/health", (_req, res) => {
  res.json({ ok: true, service: "lec-global", version: "1.2.0", timestamp: new Date().toISOString() });
});

app.get("/api/integrations/status", (_req, res) => {
  res.json({
    ok: true,
    version: "1.2.0",
    providers: {
      abstractPhone: Boolean(process.env.PHONE_API_KEY),
      abstractEmail: Boolean(process.env.EMAIL_API_KEY),
      abstractIp: Boolean(process.env.IP_API_KEY),
      ipinfoLite: Boolean(process.env.IPINFO_TOKEN),
      abuseIpDb: Boolean(process.env.ABUSEIPDB_API_KEY),
      virusTotal: Boolean(process.env.VIRUSTOTAL_API_KEY),
      ipAtlas: true,
      ipAtlasKey: Boolean(process.env.IP_ATLAS_API_KEY),
      ipDb: Boolean(process.env.IP_DB_API_KEY),
      couryo: true,
      couryoKey: Boolean(process.env.COURYO_API_KEY)
    },
    builtIn: ["phone-format-validation", "email-domain-dns", "ip-rdap"],
    note: "Las credenciales solo se leen desde variables de entorno del servidor. Los indicadores se analizan mediante señales técnicas públicas."
  });
});

app.post("/api/phone", async (req, res) => {
  const value = getValue(req);

  if (!value) {
    return res.status(400).json({ ok: false, error: "Falta indicar el número de teléfono." });
  }

  const parsed = parsePhoneNumberFromString(value);

  if (!parsed) {
    return res.status(400).json({
      ok: false,
      error: "No se pudo interpretar el número. Incluí el código internacional, por ejemplo +54."
    });
  }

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

  const provider = await safeSource("Abstract Phone Validation", () =>
    abstractLookup("https://phonevalidation.abstractapi.com/v1/", "phone", value, process.env.PHONE_API_KEY)
  );

  res.json({
    ok: true,
    type: "phone",
    input: value,
    generatedAt: new Date().toISOString(),
    localValidation,
    sources: [provider],
    assessment: {
      confidence: parsed.isValid() ? "formato válido según libphonenumber" : "formato no confirmado",
      identityLookup: false
    }
  });
});

app.post("/api/email", async (req, res) => {
  const value = getValue(req);

  if (!validEmail(value)) {
    return res.status(400).json({ ok: false, error: "Ingresá una dirección de correo con formato válido." });
  }

  const domain = value.split("@").pop().toLowerCase();

  const [abstract, couryo, domainCheck, technical, rdap, certs] = await Promise.all([
    safeSource("Abstract Email Reputation", () =>
      abstractLookup("https://emailreputation.abstractapi.com/v1/", "email", value, process.env.EMAIL_API_KEY)
    ),
    safeSource("Couryo Email Verification", () => couryoVerify(value)),
    safeSource("Couryo Domain Check", () => couryoDomain(domain)),
    safeSource("DNS del dominio", () => emailTechnical(value)),
    safeSource("RDAP del dominio", () => domainRdap(domain)),
    safeSource("Certificate Transparency (crt.sh)", () => certificateTransparency(domain))
  ]);

  res.json({
    ok: true,
    type: "email",
    input: value,
    generatedAt: new Date().toISOString(),
    sources: [abstract, couryo, domainCheck, technical, rdap, certs],
    assessment: {
      domain,
      scope: "Reputación de la dirección y señales técnicas públicas del dominio.",
      limitations: [
        "No se accede al buzón.",
        "No se buscan cuentas privadas ni perfiles personales.",
        "DNS/MX/SPF/DMARC no prueban por sí solos que el buzón exista o quién lo controla."
      ]
    }
  });
});

app.post("/api/ip", async (req, res) => {
  const value = getValue(req);

  if (!value || net.isIP(value) === 0) {
    return res.status(400).json({ ok: false, error: "Ingresá una dirección IPv4 o IPv6 válida." });
  }

  if (!isPublicIp(value)) {
    return res.status(400).json({ ok: false, error: "El análisis externo solo admite direcciones IP públicas." });
  }

  const [abstract, atlas, ipdb, rdap, info, abuse, vt] = await Promise.all([
    safeSource("Abstract IP Intelligence", () =>
      abstractLookup("https://ip-intelligence.abstractapi.com/v1/", "ip_address", value, process.env.IP_API_KEY)
    ),
    safeSource("IP-Atlas", () => ipAtlas(value)),
    safeSource("IP-DB Reputation", () => ipDb(value)),
    safeSource("RDAP", () => ipRdap(value)),
    safeSource("IPinfo Lite", () => ipInfo(value)),
    safeSource("AbuseIPDB", () => abuseIpDb(value)),
    safeSource("VirusTotal", () => virusTotalIp(value))
  ]);

  res.json({
    ok: true,
    type: "ip",
    input: value,
    generatedAt: new Date().toISOString(),
    sources: [abstract, atlas, ipdb, rdap, info, abuse, vt],
    assessment: {
      scope: "Inteligencia técnica pasiva sobre una IP pública.",
      limitations: [
        "La geolocalización IP es aproximada y no identifica una dirección física.",
        "No se realizan escaneos de puertos ni intentos de acceso.",
        "Una IP puede ser compartida, dinámica, VPN, proxy o infraestructura de nube."
      ]
    }
  });
});

app.use((err, _req, res, _next) => {
  const status = Number(err.status) || 500;
  res.status(status).json({
    ok: false,
    error: status >= 500 ? (err.message || "Error interno del servidor.") : err.message
  });
});

app.use((_req, res) => res.status(404).json({ ok: false, error: "Ruta no encontrada." }));

app.listen(PORT, () => console.log(`Servidor LEC Global 1.2.0 activo en el puerto ${PORT}`));

