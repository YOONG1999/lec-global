const express = require("express");
const dns = require("node:dns").promises;
const net = require("node:net");
const crypto = require("node:crypto");
const { parsePhoneNumberFromString } = require("libphonenumber-js/max");
const ipaddr = require("ipaddr.js");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const TIMEOUT = Number(process.env.PROVIDER_TIMEOUT_MS || 9000);
const RATE_LIMIT = Number(process.env.RATE_LIMIT_PER_MINUTE || 30);
const CACHE_TTL = Number(process.env.CACHE_TTL_SECONDS || 300) * 1000;

app.set("trust proxy", 1);
app.use(express.json({ limit: "20kb" }));

const allowedOrigins = new Set(
  (process.env.FRONTEND_ORIGINS || "https://lec-global.onrender.com,http://localhost:8080")
    .split(",")
    .map(value => value.trim())
    .filter(Boolean)
);

const requests = new Map();
const cache = new Map();

app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (origin && allowedOrigins.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }

  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

  if (req.method === "OPTIONS") return res.sendStatus(204);

  const now = Date.now();
  const key = req.ip || req.socket.remoteAddress || "unknown";
  const entry = requests.get(key) || { count: 0, reset: now + 60000 };

  if (now > entry.reset) {
    entry.count = 0;
    entry.reset = now + 60000;
  }

  entry.count++;
  requests.set(key, entry);

  if (entry.count > RATE_LIMIT) {
    return res.status(429).json({
      error: "rate_limit",
      message: "Demasiadas consultas. Esperá un minuto."
    });
  }

  next();
});

function getValue(req, ...names) {
  for (const name of names) {
    const value = req.body?.[name] ?? req.query?.[name];
    if (typeof value === "string" && value.trim()) return value.trim();
  }
  return "";
}

function cacheGet(key) {
  const item = cache.get(key);
  if (!item) return null;
  if (Date.now() > item.expires) {
    cache.delete(key);
    return null;
  }
  return item.value;
}

function cacheSet(key, value) {
  cache.set(key, { value, expires: Date.now() + CACHE_TTL });
  if (cache.size > 1000) {
    const first = cache.keys().next().value;
    if (first) cache.delete(first);
  }
}

async function fetchJson(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT);

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        "User-Agent": "LEC-Global/2.0",
        ...(options.headers || {})
      }
    });

    const text = await response.text();
    let data = {};

    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text.slice(0, 1000) };
    }

    if (!response.ok) {
      const error = new Error(`HTTP ${response.status}`);
      error.status = response.status;
      error.data = data;
      throw error;
    }

    return { data, headers: response.headers };
  } finally {
    clearTimeout(timer);
  }
}

async function safeSource(name, callback) {
  try {
    const result = await callback();

    if (result === null || result === undefined) {
      return {
        name,
        status: "no_data",
        data: null,
        checkedAt: new Date().toISOString()
      };
    }

    return {
      name,
      status: "ok",
      data: result,
      checkedAt: new Date().toISOString()
    };
  } catch (error) {
    return {
      name,
      status: "unavailable",
      data: null,
      message: error.name === "AbortError"
        ? "Tiempo de espera agotado"
        : error.status
          ? `Proveedor respondió HTTP ${error.status}`
          : "No se pudo consultar el proveedor",
      checkedAt: new Date().toISOString()
    };
  }
}

function notConfigured(name) {
  return {
    name,
    status: "not_configured",
    data: null,
    message: "Proveedor sin credenciales configuradas",
    checkedAt: new Date().toISOString()
  };
}

async function cachedSource(key, name, callback) {
  const existing = cacheGet(key);
  if (existing) return { ...existing, cached: true };

  const result = await safeSource(name, callback);
  if (result.status === "ok" || result.status === "no_data") {
    cacheSet(key, result);
  }
  return result;
}

function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value);
}

function validDomain(value) {
  const domain = value.toLowerCase().replace(/\.$/, "");
  if (domain.length > 253 || domain.includes("://") || domain.includes("/")) return false;
  return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain);
}

function publicIp(value) {
  if (net.isIP(value) === 0) return false;

  try {
    let address = ipaddr.parse(value);
    if (address.kind() === "ipv6" && address.isIPv4MappedAddress()) {
      address = address.toIPv4Address();
    }
    return address.range() === "unicast";
  } catch {
    return false;
  }
}

function normalizeDomain(value) {
  let input = value.trim().toLowerCase();
  try {
    if (input.includes("://")) input = new URL(input).hostname;
  } catch {
    return "";
  }
  return input.replace(/^www\./, "").replace(/\.$/, "");
}

async function abstractLookup(type, value, key) {
  if (!key) return null;

  const endpoints = {
    phone: "https://phonevalidation.abstractapi.com/v1/",
    email: "https://emailvalidation.abstractapi.com/v1/",
    ip: "https://ipgeolocation.abstractapi.com/v1/"
  };

  const parameter = {
    phone: "phone",
    email: "email",
    ip: "ip_address"
  }[type];

  const url = new URL(endpoints[type]);
  url.searchParams.set("api_key", key);
  url.searchParams.set(parameter, value);

  const result = await fetchJson(url.toString());
  return result.data;
}

async function dnsRecords(domain) {
  const tasks = [
    ["A", () => dns.resolve4(domain)],
    ["AAAA", () => dns.resolve6(domain)],
    ["MX", () => dns.resolveMx(domain)],
    ["NS", () => dns.resolveNs(domain)],
    ["TXT", () => dns.resolveTxt(domain)],
    ["CAA", () => dns.resolveCaa(domain)]
  ];

  const output = {};

  await Promise.all(tasks.map(async ([name, fn]) => {
    try {
      output[name] = await fn();
    } catch (error) {
      output[name] = [];
      output[`${name}_error`] = error.code || "DNS_ERROR";
    }
  }));

  const txt = (output.TXT || []).flat().join(" ");
  const dmarc = await safeDnsTxt(`_dmarc.${domain}`);

  return {
    ...output,
    SPF: txt.includes("v=spf1") ? txt.match(/v=spf1[^"]*/)?.[0] || "Encontrado" : null,
    DMARC: dmarc
  };
}

async function safeDnsTxt(host) {
  try {
    const records = await dns.resolveTxt(host);
    return records.map(record => record.join(""));
  } catch {
    return [];
  }
}

async function rdapLookup(type, value) {
  const endpoint = type === "ip"
    ? `https://rdap.org/ip/${encodeURIComponent(value)}`
    : `https://rdap.org/domain/${encodeURIComponent(value)}`;

  const result = await fetchJson(endpoint);
  const data = result.data;

  return {
    handle: data.handle || null,
    name: data.name || null,
    type: data.objectClassName || null,
    country: data.country || null,
    startAddress: data.startAddress || null,
    endAddress: data.endAddress || null,
    events: data.events || [],
    entities: (data.entities || []).map(entity => ({
      roles: entity.roles || [],
      handle: entity.handle || null
    }))
  };
}

async function ipAtlas(ip) {
  const headers = {};
  if (process.env.IP_ATLAS_API_KEY) {
    headers["X-API-Key"] = process.env.IP_ATLAS_API_KEY;
  }
  const result = await fetchJson(`https://api.ip-atlas.io/json/${encodeURIComponent(ip)}`, { headers });
  return result.data;
}

async function ipDb(ip) {
  if (!process.env.IP_DB_API_KEY) return null;
  const result = await fetchJson(`https://api.ip-db.com/v1/check/${encodeURIComponent(ip)}`, {
    headers: { Key: process.env.IP_DB_API_KEY }
  });
  return result.data;
}

async function ipInfo(ip) {
  if (!process.env.IPINFO_TOKEN) return null;
  const url = `https://api.ipinfo.io/lite/${encodeURIComponent(ip)}?token=${encodeURIComponent(process.env.IPINFO_TOKEN)}`;
  const result = await fetchJson(url);
  return result.data;
}

async function abuseIpDb(ip) {
  if (!process.env.ABUSEIPDB_API_KEY) return null;
  const url = new URL("https://api.abuseipdb.com/api/v2/check");
  url.searchParams.set("ipAddress", ip);
  url.searchParams.set("maxAgeInDays", "90");

  const result = await fetchJson(url.toString(), {
    headers: { Key: process.env.ABUSEIPDB_API_KEY }
  });
  return result.data;
}

async function virusTotal(type, value) {
  if (!process.env.VIRUSTOTAL_API_KEY) return null;

  let endpoint;

  if (type === "ip") {
    endpoint = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(value)}`;
  } else if (type === "hash") {
    endpoint = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(value)}`;
  } else {
    const id = Buffer.from(value).toString("base64")
      .replace(/=/g, "")
      .replace(/\+/g, "-")
      .replace(/\//g, "_");
    endpoint = `https://www.virustotal.com/api/v3/urls/${id}`;
  }

  const result = await fetchJson(endpoint, {
    headers: { "x-apikey": process.env.VIRUSTOTAL_API_KEY }
  });

  return result.data;
}

async function shodanInternetDb(ip) {
  const result = await fetchJson(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`);
  return result.data;
}

async function ripeNetwork(ip) {
  const result = await fetchJson(
    `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`
  );
  return result.data;
}

async function veriphone(phone) {
  if (!process.env.VERIPHONE_API_KEY) return null;

  const url = new URL("https://api.veriphone.io/v3/verify");
  url.searchParams.set("phone", phone);

  if (process.env.VERIPHONE_CURRENT_LOOKUP === "true") {
    url.searchParams.set("mode", "current");
  }

  const result = await fetchJson(url.toString(), {
    headers: { Authorization: `Bearer ${process.env.VERIPHONE_API_KEY}` }
  });

  return result.data;
}

async function xposedEmail(email) {
  const result = await fetchJson(
    `https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`
  );
  return result.data;
}

async function certSpotter(domain) {
  const url = new URL("https://api.certspotter.com/v1/issuances");
  url.searchParams.set("domain", domain);
  url.searchParams.set("include_subdomains", "true");
  url.searchParams.append("expand", "dns_names");
  url.searchParams.append("expand", "issuer");

  const headers = {};
  if (process.env.CERTSPOTTER_API_KEY) {
    headers.Authorization = `Bearer ${process.env.CERTSPOTTER_API_KEY}`;
  }

  const result = await fetchJson(url.toString(), { headers });
  return result.data;
}

async function malwareBazaar(hash) {
  if (!process.env.MALWAREBAZAAR_AUTH_KEY) return null;

  const body = new URLSearchParams({
    query: "get_info",
    hash
  });

  const result = await fetchJson("https://mb-api.abuse.ch/api/v1/", {
    method: "POST",
    headers: {
      "Auth-Key": process.env.MALWAREBAZAAR_AUTH_KEY,
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body
  });

  return result.data;
}

async function urlHaus(url) {
  if (!process.env.URLHAUS_AUTH_KEY) return null;

  const body = new URLSearchParams({ url });
  const result = await fetchJson("https://urlhaus-api.abuse.ch/v1/url/", {
    method: "POST",
    headers: {
      "Auth-Key": process.env.URLHAUS_AUTH_KEY,
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body
  });

  return result.data;
}

app.get("/", (req, res) => {
  res.json({
    service: "lec-global",
    version: "2.0.0",
    status: "online",
    modules: ["phone", "email", "ip", "domain", "url", "hash"],
    timestamp: new Date().toISOString()
  });
});

app.get("/health", (req, res) => {
  res.json({ status: "ok", service: "lec-global", version: "2.0.0" });
});

app.get("/api/integrations/status", (req, res) => {
  res.json({
    version: "2.0.0",
    providers: {
      abstractPhone: Boolean(process.env.PHONE_API_KEY),
      abstractEmail: Boolean(process.env.EMAIL_API_KEY),
      abstractIp: Boolean(process.env.IP_API_KEY),
      veriphone: Boolean(process.env.VERIPHONE_API_KEY),
      xposedOrNot: true,
      ipAtlas: true,
      ipDb: Boolean(process.env.IP_DB_API_KEY),
      ipInfo: Boolean(process.env.IPINFO_TOKEN),
      abuseIpDb: Boolean(process.env.ABUSEIPDB_API_KEY),
      virusTotal: Boolean(process.env.VIRUSTOTAL_API_KEY),
      shodanInternetDb: true,
      ripeStat: true,
      certSpotter: true,
      malwareBazaar: Boolean(process.env.MALWAREBAZAAR_AUTH_KEY),
      urlHaus: Boolean(process.env.URLHAUS_AUTH_KEY),
      rdap: true,
      dns: true
    },
    modules: ["phone", "email", "ip", "domain", "url", "hash"]
  });
});

app.post("/api/phone", async (req, res) => {
  const input = getValue(req, "valor", "value", "phone");
  if (!input) return res.status(400).json({ error: "Ingresá un número telefónico." });

  const parsed = parsePhoneNumberFromString(input);

  if (!parsed) {
    return res.status(400).json({ error: "No se pudo interpretar el número. Usá el prefijo internacional." });
  }

  const phone = parsed.number;
  const cacheKey = `phone:${phone}`;
  const existing = cacheGet(cacheKey);
  if (existing) return res.json({ ...existing, cached: true });

  const sources = await Promise.all([
    safeSource("Phone format validation", async () => ({
      input,
      international: phone,
      national: parsed.formatNational(),
      country: parsed.country || null,
      countryCallingCode: parsed.countryCallingCode,
      type: parsed.getType() || "unknown",
      possible: parsed.isPossible(),
      valid: parsed.isValid()
    })),
    process.env.PHONE_API_KEY
      ? safeSource("Abstract Phone Validation", () => abstractLookup("phone", phone, process.env.PHONE_API_KEY))
      : Promise.resolve(notConfigured("Abstract Phone Validation")),
    process.env.VERIPHONE_API_KEY
      ? cachedSource(`veriphone:${phone}`, "Veriphone", () => veriphone(phone))
      : Promise.resolve(notConfigured("Veriphone"))
  ]);

  const response = {
    success: true,
    module: "phone",
    input,
    normalized: phone,
    sources,
    generatedAt: new Date().toISOString()
  };

  cacheSet(cacheKey, response);
  res.json(response);
});

app.post("/api/email", async (req, res) => {
  const email = getValue(req, "valor", "value", "email").toLowerCase();

  if (!validEmail(email)) {
    return res.status(400).json({ error: "Correo electrónico no válido." });
  }

  const domain = email.split("@")[1];
  const cacheKey = `email:${email}`;
  const existing = cacheGet(cacheKey);
  if (existing) return res.json({ ...existing, cached: true });

  const sources = await Promise.all([
    process.env.EMAIL_API_KEY
      ? safeSource("Abstract Email Reputation", () => abstractLookup("email", email, process.env.EMAIL_API_KEY))
      : Promise.resolve(notConfigured("Abstract Email Reputation")),
    cachedSource(`xon:${email}`, "XposedOrNot", () => xposedEmail(email)),
    safeSource("Email DNS", () => dnsRecords(domain)),
    safeSource("Domain RDAP", () => rdapLookup("domain", domain))
  ]);

  const response = {
    success: true,
    module: "email",
    input: email,
    domain,
    sources,
    generatedAt: new Date().toISOString()
  };

  cacheSet(cacheKey, response);
  res.json(response);
});

app.post("/api/ip", async (req, res) => {
  const ip = getValue(req, "valor", "value", "ip");

  if (!publicIp(ip)) {
    return res.status(400).json({ error: "Ingresá una dirección IP pública válida." });
  }

  const cacheKey = `ip:${ip}`;
  const existing = cacheGet(cacheKey);
  if (existing) return res.json({ ...existing, cached: true });

  const sources = await Promise.all([
    cachedSource(`atlas:${ip}`, "IP-Atlas", () => ipAtlas(ip)),
    process.env.IP_DB_API_KEY
      ? cachedSource(`ipdb:${ip}`, "IP-DB", () => ipDb(ip))
      : Promise.resolve(notConfigured("IP-DB")),
    process.env.IPINFO_TOKEN
      ? cachedSource(`ipinfo:${ip}`, "IPinfo Lite", () => ipInfo(ip))
      : Promise.resolve(notConfigured("IPinfo Lite")),
    process.env.ABUSEIPDB_API_KEY
      ? cachedSource(`abuse:${ip}`, "AbuseIPDB", () => abuseIpDb(ip))
      : Promise.resolve(notConfigured("AbuseIPDB")),
    process.env.VIRUSTOTAL_API_KEY
      ? cachedSource(`vt-ip:${ip}`, "VirusTotal", () => virusTotal("ip", ip))
      : Promise.resolve(notConfigured("VirusTotal")),
    cachedSource(`rdap-ip:${ip}`, "IP RDAP", () => rdapLookup("ip", ip)),
    cachedSource(`shodan:${ip}`, "Shodan InternetDB", () => shodanInternetDb(ip)),
    cachedSource(`ripe:${ip}`, "RIPEstat Network", () => ripeNetwork(ip))
  ]);

  const response = {
    success: true,
    module: "ip",
    input: ip,
    sources,
    generatedAt: new Date().toISOString()
  };

  cacheSet(cacheKey, response);
  res.json(response);
});

app.post("/api/domain", async (req, res) => {
  const input = getValue(req, "valor", "value", "domain");
  const domain = normalizeDomain(input);

  if (!validDomain(domain)) {
    return res.status(400).json({ error: "Dominio no válido." });
  }

  const cacheKey = `domain:${domain}`;
  const existing = cacheGet(cacheKey);
  if (existing) return res.json({ ...existing, cached: true });

  const sources = await Promise.all([
    safeSource("DNS Records", () => dnsRecords(domain)),
    cachedSource(`rdap-domain:${domain}`, "Domain RDAP", () => rdapLookup("domain", domain)),
    cachedSource(`certspotter:${domain}`, "Cert Spotter CT", () => certSpotter(domain))
  ]);

  const response = {
    success: true,
    module: "domain",
    input,
    domain,
    sources,
    generatedAt: new Date().toISOString()
  };

  cacheSet(cacheKey, response);
  res.json(response);
});

app.post("/api/url", async (req, res) => {
  const input = getValue(req, "valor", "value", "url");

  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    return res.status(400).json({ error: "URL no válida." });
  }

  if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) {
    return res.status(400).json({ error: "Solo se admiten URLs HTTP o HTTPS sin credenciales incrustadas." });
  }

  const normalized = parsed.toString();
  const cacheKey = `url:${crypto.createHash("sha256").update(normalized).digest("hex")}`;
  const existing = cacheGet(cacheKey);
  if (existing) return res.json({ ...existing, cached: true });

  const sources = await Promise.all([
    process.env.VIRUSTOTAL_API_KEY
      ? cachedSource(`vt-url:${cacheKey}`, "VirusTotal URL", () => virusTotal("url", normalized))
      : Promise.resolve(notConfigured("VirusTotal URL")),
    process.env.URLHAUS_AUTH_KEY
      ? cachedSource(`urlhaus:${cacheKey}`, "URLhaus", () => urlHaus(normalized))
      : Promise.resolve(notConfigured("URLhaus"))
  ]);

  const response = {
    success: true,
    module: "url",
    input: normalized,
    hostname: parsed.hostname,
    sources,
    generatedAt: new Date().toISOString()
  };

  cacheSet(cacheKey, response);
  res.json(response);
});

app.post("/api/hash", async (req, res) => {
  const hash = getValue(req, "valor", "value", "hash").toLowerCase();

  if (!/^[a-f0-9]{64}$/.test(hash)) {
    return res.status(400).json({ error: "Ingresá un hash SHA-256 válido de 64 caracteres hexadecimales." });
  }

  const cacheKey = `hash:${hash}`;
  const existing = cacheGet(cacheKey);
  if (existing) return res.json({ ...existing, cached: true });

  const sources = await Promise.all([
    process.env.VIRUSTOTAL_API_KEY
      ? cachedSource(`vt-hash:${hash}`, "VirusTotal File Hash", () => virusTotal("hash", hash))
      : Promise.resolve(notConfigured("VirusTotal File Hash")),
    process.env.MALWAREBAZAAR_AUTH_KEY
      ? cachedSource(`mb:${hash}`, "MalwareBazaar", () => malwareBazaar(hash))
      : Promise.resolve(notConfigured("MalwareBazaar"))
  ]);

  const response = {
    success: true,
    module: "hash",
    input: hash,
    algorithm: "SHA-256",
    sources,
    generatedAt: new Date().toISOString()
  };

  cacheSet(cacheKey, response);
  res.json(response);
});

app.use((req, res) => {
  res.status(404).json({
    error: "not_found",
    message: "La ruta solicitada no existe."
  });
});

app.use((error, req, res, next) => {
  res.status(500).json({
    error: "internal_error",
    message: "Error interno del servidor."
  });
});

app.listen(PORT, () => {
  console.log(`LEC Global 2.0.0 activo en el puerto ${PORT}`);
});

        
