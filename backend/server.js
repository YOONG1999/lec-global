const express = require("express");
const dns = require("node:dns").promises;
const net = require("node:net");
const crypto = require("node:crypto");
const { parsePhoneNumberFromString } = require("libphonenumber-js/max");
const ipaddr = require("ipaddr.js");

const app = express();
const VERSION = "2.4.0";
const PORT = Number(process.env.PORT || 3000);
const TIMEOUT = Math.max(1000, Number(process.env.PROVIDER_TIMEOUT_MS || 9000));
const RATE_LIMIT = Math.max(1, Number(process.env.RATE_LIMIT_PER_MINUTE || 30));
const CACHE_TTL = Math.max(0, Number(process.env.CACHE_TTL_SECONDS || 300)) * 1000;

app.set("trust proxy", 1);

const allowedOrigins = new Set(
  (process.env.FRONTEND_ORIGINS || "https://lec-global.onrender.com,http://localhost:8080")
    .split(",")
    .map(value => value.trim())
    .filter(Boolean)
);

const requests = new Map();
const cache = new Map();
let requestCounter = 0;

app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (origin && allowedOrigins.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }

  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");

  if (req.method === "OPTIONS") return res.sendStatus(204);

  next();
});

app.use(express.json({ limit: "20kb" }));

app.use((req, res, next) => {
  if (!req.path.startsWith("/api/")) return next();

  const now = Date.now();
  const key = req.ip || req.socket.remoteAddress || "unknown";
  requestCounter++;

  if (requestCounter % 100 === 0 || requests.size > 5000) {
    for (const [address, entry] of requests) {
      if (now > entry.reset) requests.delete(address);
    }
  }

  const entry = requests.get(key) || {
    count: 0,
    reset: now + 60000
  };

  if (now > entry.reset) {
    entry.count = 0;
    entry.reset = now + 60000;
  }

  entry.count++;
  requests.set(key, entry);

  if (entry.count > RATE_LIMIT) {
    res.setHeader("Retry-After", String(Math.max(1, Math.ceil((entry.reset - now) / 1000))));
    return res.status(429).json({
      error: "rate_limit",
      message: "Demasiadas consultas. Esperá un minuto.",
      retryAfterSeconds: Math.max(1, Math.ceil((entry.reset - now) / 1000))
    });
  }

  next();
});

function getValue(req, ...names) {
  for (const name of names) {
    const value = req.body?.[name] ?? req.query?.[name];

    if (typeof value === "string" && value.trim()) {
      return value.trim();
    }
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
  if (CACHE_TTL <= 0) return;

  cache.set(key, {
    value,
    expires: Date.now() + CACHE_TTL
  });

  if (cache.size > 1000) {
    const now = Date.now();

    for (const [key, item] of cache) {
      if (now > item.expires) cache.delete(key);
    }

    while (cache.size > 1000) {
      const first = cache.keys().next().value;
      if (!first) break;
      cache.delete(first);
    }
  }
}

async function fetchJson(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT);
  const maxBytes = 1024 * 1024;

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
      redirect: "error",
      headers: {
        Accept: "application/json",
        "User-Agent": "LEC-Global/2.2",
        ...(options.headers || {})
      }
    });

    const declaredLength = Number(response.headers.get("content-length") || 0);

    if (declaredLength > maxBytes) {
      const error = new Error("La respuesta del proveedor supera el límite permitido");
      error.code = "RESPONSE_TOO_LARGE";
      throw error;
    }

    let text = "";

    if (response.body) {
      const reader = response.body.getReader();
      const chunks = [];
      let received = 0;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        received += value.byteLength;

        if (received > maxBytes) {
          await reader.cancel();
          const error = new Error("La respuesta del proveedor supera el límite permitido");
          error.code = "RESPONSE_TOO_LARGE";
          throw error;
        }

        chunks.push(value);
      }

      const combined = new Uint8Array(received);
      let offset = 0;

      for (const chunk of chunks) {
        combined.set(chunk, offset);
        offset += chunk.byteLength;
      }

      text = new TextDecoder().decode(combined);
    }

    let data = {};

    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text.slice(0, 1000) };
    }

    if (!response.ok) {
      const error = new Error(`HTTP ${response.status}`);
      error.status = response.status;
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
    let status = "unavailable";
    let message = "No se pudo consultar el proveedor";

    if (error.name === "AbortError") {
      message = "Tiempo de espera agotado";
    } else if (error.code === "RESPONSE_TOO_LARGE") {
      status = "provider_error";
      message = "La respuesta del proveedor superó el tamaño permitido";
    } else if (error.status === 404) {
      status = "no_data";
      message = "No se encontraron registros";
    } else if (error.status === 401 || error.status === 403) {
      status = "auth_error";
      message = "El proveedor rechazó la autenticación";
    } else if (error.status === 429) {
      status = "rate_limited";
      message = "El proveedor alcanzó su límite de consultas";
    } else if (error.status === 400 || error.status === 422) {
      status = "provider_error";
      message = "El proveedor rechazó los datos enviados";
    }

    return {
      name,
      status,
      data: null,
      message,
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

  if (existing) {
    return {
      ...existing,
      cached: true
    };
  }

  const result = await safeSource(name, callback);
if (result.status === "ok" || result.status === "no_data") {
    cacheSet(key, result);
  }

  return result;
}

function validEmail(value) {
  return value.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value);
}

function validDomain(value) {
  const domain = value.toLowerCase().replace(/\.$/, "");

  if (
    domain.length > 253 ||
    domain.includes("://") ||
    domain.includes("/")
  ) {
    return false;
  }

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
    if (input.includes("://")) {
      input = new URL(input).hostname;
    }
  } catch {
    return "";
  }

  return input.replace(/^www\./, "").replace(/\.$/, "");
}

function safeUrlHost(hostname) {
  const host = hostname
    .replace(/^\[|\]$/g, "")
    .toLowerCase()
    .replace(/\.$/, "");

  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".test") ||
    host.endsWith(".invalid") ||
    host.endsWith(".example")
  ) {
    return false;
  }

  if (net.isIP(host)) {
    return publicIp(host);
  }

  return validDomain(host);
}

async function abstractLookup(type, value, key) {
  if (!key) return null;

  const endpoints = {
    phone: "https://phonevalidation.abstractapi.com/v1/",
    email: "https://emailvalidation.abstractapi.com/v1/",
    ip: "https://ipgeolocation.abstractapi.com/v1/"
  };

  const parameters = {
    phone: "phone",
    email: "email",
    ip: "ip_address"
  };

  if (!endpoints[type]) return null;

  const url = new URL(endpoints[type]);
  url.searchParams.set("api_key", key);
  url.searchParams.set(parameters[type], value);

  const result = await fetchJson(url.toString());

  return result.data;
}

async function safeDnsTxt(host) {
  try {
    const records = await dns.resolveTxt(host);

    return [
      ...new Set(records.map(record => record.join("")))
    ];
  } catch {
    return [];
  }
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

  await Promise.all(
    tasks.map(async ([name, fn]) => {
      try {
        const records = await fn();

        output[name] = Array.isArray(records)
          ? [...new Set(records.map(record =>
              typeof record === "string"
                ? record
                : JSON.stringify(record)
            ))].map(record => {
              try {
                return JSON.parse(record);
              } catch {
                return record;
              }
            })
          : [];
      } catch (error) {
        output[name] = [];
        output[`${name}_error`] = error.code || "DNS_ERROR";
      }
    })
  );

  const txtRecords = (output.TXT || []).map(record =>
    Array.isArray(record) ? record.join("") : String(record)
  );

  const spfRecords = txtRecords.filter(record =>
    /^v=spf1(?:\s|$)/i.test(record)
  );

  const dmarc = await safeDnsTxt(`_dmarc.${domain}`);

  return {
    ...output,
    SPF: spfRecords,
    DMARC: dmarc
  };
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

  const result = await fetchJson(
    `https://api.ip-atlas.io/json/${encodeURIComponent(ip)}`,
    { headers }
  );

  return result.data;
}

async function ipDb(ip) {
  if (!process.env.IP_DB_API_KEY) return null;

  const result = await fetchJson(
    `https://api.ip-db.com/v1/check/${encodeURIComponent(ip)}`,
    {
      headers: {
        Key: process.env.IP_DB_API_KEY
      }
    }
  );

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
    headers: {
      Key: process.env.ABUSEIPDB_API_KEY
    }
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
    const id = Buffer.from(value)
      .toString("base64")
      .replace(/=/g, "")
      .replace(/\+/g, "-")
      .replace(/\//g, "_");

    endpoint = `https://www.virustotal.com/api/v3/urls/${id}`;
  }

  const result = await fetchJson(endpoint, {
    headers: {
      "x-apikey": process.env.VIRUSTOTAL_API_KEY
    }
  });

  return result.data;
}

async function shodanInternetDb(ip) {
  const result = await fetchJson(
    `https://internetdb.shodan.io/${encodeURIComponent(ip)}`
  );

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
    headers: {
      Authorization: `Bearer ${process.env.VERIPHONE_API_KEY}`
    }
  });

  return result.data;
}

async function xposedEmail(email) {
  const result = await fetchJson(
    `https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`
  );

  return result.data;
}


async function emailRep(email) {
  const result = await fetchJson(
    `https://emailrep.io/${encodeURIComponent(email)}`
  );
  return result.data;
}

async function gravatarProfile(email) {
  const hash = crypto.createHash("md5")
    .update(email.trim().toLowerCase())
    .digest("hex");
  const result = await fetchJson(
    `https://www.gravatar.com/${hash}.json`
  );
  const entry = result.data?.entry?.[0];
  if (!entry) return { found: false };
  return {
    found: true,
    profileUrl: entry.profileUrl || null,
    displayName: entry.displayName || null,
    preferredUsername: entry.preferredUsername || null,
    aboutMe: entry.aboutMe || null,
    accounts: (entry.accounts || []).map(account => ({
      domain: account.domain || null,
      display: account.display || null,
      url: account.url || null,
      username: account.username || null
    }))
  };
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

  const result = await fetchJson(
    "https://mb-api.abuse.ch/api/v1/",
    {
      method: "POST",
      headers: {
        "Auth-Key": process.env.MALWAREBAZAAR_AUTH_KEY,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body
    }
  );

  return result.data;
}

async function urlHaus(url) {
  if (!process.env.URLHAUS_AUTH_KEY) return null;

  const body = new URLSearchParams({ url });

  const result = await fetchJson(
    "https://urlhaus-api.abuse.ch/v1/url/",
    {
      method: "POST",
      headers: {
        "Auth-Key": process.env.URLHAUS_AUTH_KEY,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body
    }
  );

  return result.data;
}

function asyncHandler(callback) {
  return (req, res, next) => {
    Promise.resolve(callback(req, res, next)).catch(next);
  };
}

app.get("/", (req, res) => {
  res.json({
    service: "lec-global",
    version: VERSION,
    status: "online",
    modules: ["phone", "email", "ip", "domain", "url", "hash"],
    timestamp: new Date().toISOString()
  });
});

app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    service: "lec-global",
    version: VERSION
  });
});

app.get("/api/integrations/status", (req, res) => {
  const providers = {
    abstractPhone: Boolean(process.env.PHONE_API_KEY),
    abstractEmail: Boolean(process.env.EMAIL_API_KEY),
    emailRep: true,
    xposedOrNotAnalytics: true,
    gravatarPublicProfile: true,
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
  };

  const credentialedProviders = new Set([
    "abstractPhone", "abstractEmail", "abstractIp", "veriphone", "ipDb",
    "ipInfo", "abuseIpDb", "virusTotal", "malwareBazaar", "urlHaus"
  ]);

  const providerDetails = Object.entries(providers).map(([name, enabled]) => {
    const credentialRequired = credentialedProviders.has(name);
    const configured = credentialRequired ? enabled : false;

    return {
      name,
      implemented: true,
      enabled: credentialRequired ? enabled : true,
      credentialRequired,
      configured,
      publicAccess: !credentialRequired,
      access: credentialRequired
        ? configured ? "configured" : "credentials_required"
        : "public"
    };
  });

  res.json({
    version: VERSION,
    providers,
    providerDetails,
    modules: ["phone", "email", "ip", "domain", "url", "hash"],
    timestamp: new Date().toISOString()
  });
});

app.post("/api/phone", asyncHandler(async (req, res) => {
  const input = getValue(req, "valor", "value", "phone");

  if (!input) {
    return res.status(400).json({
      error: "Ingresá un número telefónico."
    });
  }

  const parsed = parsePhoneNumberFromString(input);

  if (!parsed) {
    return res.status(400).json({
      error: "No se pudo interpretar el número. Usá el prefijo internacional."
    });
  }

  if (!parsed.isValid()) {
    return res.status(422).json({
      error: "El número tiene un formato interpretable, pero no supera la validación del plan de numeración.",
      input,
      normalized: parsed.number,
      possible: parsed.isPossible(),
      valid: false,
      country: parsed.country || null
    });
  }

  const phone = parsed.number;
  const cacheKey = `phone:${phone}`;
  const existing = cacheGet(cacheKey);

  if (existing) {
    return res.json({
      ...existing,
      cached: true
    });
  }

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
      ? safeSource(
          "Abstract Phone Validation",
          () => abstractLookup("phone", phone, process.env.PHONE_API_KEY)
        )
      : Promise.resolve(notConfigured("Abstract Phone Validation")),
    process.env.VERIPHONE_API_KEY
      ? cachedSource(
          `veriphone:${phone}`,
          "Veriphone",
          () => veriphone(phone)
)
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
}));

app.post("/api/email", asyncHandler(async (req, res) => {
  const email = getValue(req, "valor", "value", "email").toLowerCase();

  if (!validEmail(email)) {
    return res.status(400).json({ error: "Correo electrónico no válido." });
  }

  const domain = email.split("@")[1];
  const cacheKey = `email:${email}`;
  const existing = cacheGet(cacheKey);

  if (existing) {
    return res.json({ ...existing, cached: true });
  }

  const sources = await Promise.all([
    process.env.EMAIL_API_KEY
      ? cachedSource(`abstract-email:${email}`, "Email validation", () =>
          abstractLookup("email", email, process.env.EMAIL_API_KEY))
      : Promise.resolve(notConfigured("Email validation")),
    cachedSource(`emailrep:${email}`, "Email reputation", () => emailRep(email)),
    cachedSource(`xon:${email}`, "Breach exposure", () => xposedEmail(email)),
    cachedSource(`xon-analytics:${email}`, "Breach analytics", async () => {
      const url = new URL("https://api.xposedornot.com/v1/breach-analytics");
      url.searchParams.set("email", email);
      const result = await fetchJson(url.toString());
      return result.data;
    }),
    safeSource("Email domain security", () => dnsRecords(domain)),
    cachedSource(`rdap-domain:${domain}`, "Domain registration metadata", () =>
      rdapLookup("domain", domain)),
    cachedSource(`gravatar:${email}`, "Public opt-in profile", () =>
      gravatarProfile(email))
  ]);

  const byName = Object.fromEntries(sources.map(item => [item.name, item]));
  const reputation = byName["Email reputation"]?.data || null;
  const breach = byName["Breach exposure"]?.data || null;
  const analytics = byName["Breach analytics"]?.data || null;
  const gravatar = byName["Public opt-in profile"]?.data || null;
  const dns = byName["Email domain security"]?.data || null;
  const rdap = byName["Domain registration metadata"]?.data || null;
  const registration = (rdap?.events || []).find(event =>
    /registration/i.test(event.eventAction || ""));

  const breachFound = Boolean(
    breach && (
      breach.breaches?.length ||
      breach.BreachesDetails?.length ||
      breach.status === "pwned"
    )
  );
  const publicProfileFound = Boolean(gravatar?.found);
  const reputationStatus = byName["Email reputation"]?.status || "unavailable";
  const breachStatus = byName["Breach exposure"]?.status || "unavailable";

  const response = {
    success: true,
    module: "email",
    input: email,
    domain,
    report: {
      summary: {
        reputation: reputation?.reputation || "unknown",
        suspicious: typeof reputation?.suspicious === "boolean" ? reputation.suspicious : null,
        exposure: breachFound ? "exposure_records_found" :
          breachStatus === "ok" ? "no_exposure_record_returned" : "not_verified",
        publicOptInProfile: publicProfileFound ? "found" : "not_found",
        domainSecurity: dns ? "checked" : "unavailable"
      },
      identity: {
        status: publicProfileFound ? "public_opt_in_profile_found" : "not_found",
        displayName: gravatar?.displayName || null,
        username: gravatar?.preferredUsername || null,
        profileUrl: gravatar?.profileUrl || null,
        imageUrl: gravatar?.thumbnailUrl || gravatar?.avatarUrl || null,
        linkedAccounts: (gravatar?.accounts || []).map(account => ({
          platform: account.display || account.domain || null,
          username: account.username || null,
          url: account.url || null,
          evidence: "El titular publicó estos enlaces en su perfil público de Gravatar; no prueba que otras cuentas usen este correo."
        }))
      },
      exposure: {
        status: breachStatus,
        records: breach,
        analytics: analytics,
        note: "Se muestran indicadores de exposición disponibles; nunca contraseñas ni datos sensibles filtrados."
      },
      publicSignals: {
        references: reputation?.references ?? null,
        firstObserved: reputation?.details?.first_seen || null,
        firstObservedMeaning: "Primera observación reportada por la fuente; no equivale a la creación del buzón.",
        reputationSignals: reputation?.details || null
      },
      domain: {
        dns,
        registrationDate: registration?.eventDate || null,
        registrationCountry: rdap?.country || null,
        note: "Los datos del dominio no identifican el país, domicilio ni ubicación del titular del buzón."
      },
      limitations: [
        "No hay una fuente pública universal que revele la fecha de creación de un buzón.",
        "No se atribuyen perfiles sociales por coincidencias de nombre, alias o usuario.",
        "Los enlaces de terceros solo se presentan cuando están publicados explícitamente en un perfil público opt-in.",
        "Un resultado sin registros no demuestra que nunca haya existido una filtración."
      ]
    },
    diagnostics: sources.map(item => ({
      source: item.name,
      status: item.status,
      checkedAt: item.checkedAt,
      cached: Boolean(item.cached),
      message: item.message || null
    })),
    generatedAt: new Date().toISOString()
  };

  cacheSet(cacheKey, response);
  res.json(response);
}));

app.post("/api/ip", asyncHandler(async (req, res) => {
  const ip = getValue(req, "valor", "value", "ip");

  if (!publicIp(ip)) {
    return res.status(400).json({
      error: "Ingresá una dirección IP pública válida."
    });
  }

  const cacheKey = `ip:${ip}`;
  const existing = cacheGet(cacheKey);

  if (existing) {
    return res.json({
      ...existing,
      cached: true
    });
  }

  const sources = await Promise.all([
    cachedSource(
      `atlas:${ip}`,
      "IP-Atlas",
      () => ipAtlas(ip)
    ),
    process.env.IP_API_KEY
      ? cachedSource(
          `abstract-ip:${ip}`,
          "Abstract IP Intelligence",
          () => abstractLookup("ip", ip, process.env.IP_API_KEY)
        )
      : Promise.resolve(notConfigured("Abstract IP Intelligence")),
    process.env.IP_DB_API_KEY
      ? cachedSource(
          `ipdb:${ip}`,
          "IP-DB",
          () => ipDb(ip)
        )
      : Promise.resolve(notConfigured("IP-DB")),
    process.env.IPINFO_TOKEN
      ? cachedSource(
          `ipinfo:${ip}`,
          "IPinfo Lite",
          () => ipInfo(ip)
        )
      : Promise.resolve(notConfigured("IPinfo Lite")),
    process.env.ABUSEIPDB_API_KEY
      ? cachedSource(
          `abuse:${ip}`,
          "AbuseIPDB",
          () => abuseIpDb(ip)
        )
      : Promise.resolve(notConfigured("AbuseIPDB")),
    process.env.VIRUSTOTAL_API_KEY
      ? cachedSource(
          `vt-ip:${ip}`,
          "VirusTotal",
          () => virusTotal("ip", ip)
        )
      : Promise.resolve(notConfigured("VirusTotal")),
    cachedSource(
      `rdap-ip:${ip}`,
      "IP RDAP",
      () => rdapLookup("ip", ip)
    ),
    cachedSource(
      `shodan:${ip}`,
      "Shodan InternetDB",
      () => shodanInternetDb(ip)
    ),
    cachedSource(
      `ripe:${ip}`,
      "RIPEstat Network",
      () => ripeNetwork(ip)
    )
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
}));

app.post("/api/domain", asyncHandler(async (req, res) => {
  const input = getValue(req, "valor", "value", "domain");
  const domain = normalizeDomain(input);

  if (!validDomain(domain)) {
    return res.status(400).json({
      error: "Dominio no válido."
    });
  }

  const cacheKey = `domain:${domain}`;
  const existing = cacheGet(cacheKey);

  if (existing) {
    return res.json({
      ...existing,
      cached: true
    });
  }

  const sources = await Promise.all([
    safeSource(
      "DNS Records",
      () => dnsRecords(domain)
    ),
    cachedSource(
      `rdap-domain:${domain}`,
      "Domain RDAP",
      () => rdapLookup("domain", domain)
    ),
    cachedSource(
      `certspotter:${domain}`,
      "Cert Spotter CT",
      () => certSpotter(domain)
    )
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
}));

app.post("/api/url", asyncHandler(async (req, res) => {
  const input = getValue(req, "valor", "value", "url");

  if (!input || input.length > 2048) {
    return res.status(400).json({
      error: "URL no válida."
    });
  }

  let parsed;

  try {
    parsed = new URL(input);
  } catch {
    return res.status(400).json({
      error: "URL no válida."
    });
  }

  if (
    !["http:", "https:"].includes(parsed.protocol) ||
    parsed.username ||
    parsed.password ||
    !safeUrlHost(parsed.hostname)
  ) {
    return res.status(400).json({
      error: "La URL debe ser HTTP o HTTPS y utilizar un dominio o una IP pública válida."
    });
  }

  const normalized = parsed.toString();

  const cacheKey = `url:${crypto
    .createHash("sha256")
.update(normalized)
    .digest("hex")}`;

  const existing = cacheGet(cacheKey);

  if (existing) {
    return res.json({
      ...existing,
      cached: true
    });
  }

  const sources = await Promise.all([
    process.env.VIRUSTOTAL_API_KEY
      ? cachedSource(
          `vt-url:${cacheKey}`,
          "VirusTotal URL",
          () => virusTotal("url", normalized)
        )
      : Promise.resolve(notConfigured("VirusTotal URL")),
    process.env.URLHAUS_AUTH_KEY
      ? cachedSource(
          `urlhaus:${cacheKey}`,
          "URLhaus",
          () => urlHaus(normalized)
        )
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
}));

app.post("/api/hash", asyncHandler(async (req, res) => {
  const hash = getValue(req, "valor", "value", "hash").toLowerCase();

  if (!/^[a-f0-9]{64}$/.test(hash)) {
    return res.status(400).json({
      error: "Ingresá un hash SHA-256 válido de 64 caracteres hexadecimales."
    });
  }

  const cacheKey = `hash:${hash}`;
  const existing = cacheGet(cacheKey);

  if (existing) {
    return res.json({
      ...existing,
      cached: true
    });
  }

  const sources = await Promise.all([
    process.env.VIRUSTOTAL_API_KEY
      ? cachedSource(
          `vt-hash:${hash}`,
          "VirusTotal File Hash",
          () => virusTotal("hash", hash)
        )
      : Promise.resolve(notConfigured("VirusTotal File Hash")),
    process.env.MALWAREBAZAAR_AUTH_KEY
      ? cachedSource(
          `mb:${hash}`,
          "MalwareBazaar",
          () => malwareBazaar(hash)
        )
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
}));

app.use((req, res) => {
  res.status(404).json({
    error: "not_found",
    message: "La ruta solicitada no existe."
  });
});

app.use((error, req, res, next) => {
  if (res.headersSent) {
    return next(error);
  }

  if (error.type === "entity.too.large") {
    return res.status(413).json({
      error: "payload_too_large",
      message: "La solicitud supera el tamaño permitido."
    });
  }

  if (error.type === "entity.parse.failed") {
    return res.status(400).json({
      error: "invalid_json",
      message: "El contenido JSON no es válido."
    });
  }

  res.status(500).json({
    error: "internal_error",
    message: "Error interno del servidor."
  });
});

app.listen(PORT, () => {
  console.log(`LEC Global ${VERSION} activo en el puerto ${PORT}`);
});