const FEEDS = {
  'CISA KEV': 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
  'NIST NVD': 'https://services.nvd.nist.gov/rest/json/cves/2.0',
  'CISA advisories': 'https://www.cisa.gov/cybersecurity-advisories/all.xml',
  URLhaus: 'https://urlhaus-api.abuse.ch/v1/urls/recent/',
};
const MAX_RESPONSE_BYTES = 12 * 1024 * 1024;
const REFRESH_COOLDOWN_MS = 30000;

function clean(value, max = 2000) {
  return String(value ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
}

function isoDate(value, fallback = new Date().toISOString()) {
  const normalized = String(value ?? '').replace(' UTC', 'Z').replace(' ', 'T');
  const parsed = new Date(normalized);
  return Number.isNaN(parsed.getTime()) ? fallback : parsed.toISOString();
}

function plainText(value, max = 600) {
  return clean(String(value ?? '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'"), max);
}

function xmlTag(block, name) {
  const safeName = name.replace(':', '\\:');
  const match = block.match(new RegExp(`<${safeName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${safeName}\\s*>`, 'i'));
  if (!match) return '';
  return match[1]
    .replace(/^\s*<!\[CDATA\[/i, '')
    .replace(/\]\]>\s*$/i, '')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'");
}

function item(source, externalId, fields, raw, fetchedAt) {
  const id = clean(externalId, 500);
  return {
    id: `${source}:${id}`,
    source,
    externalId: id,
    title: clean(fields.title || 'Security update', 500),
    category: clean(fields.category || 'Security update', 120),
    target: clean(fields.target, 300),
    summary: clean(fields.summary, 1200),
    date: isoDate(fields.date),
    url: fields.url,
    rawJson: JSON.stringify(raw),
    fetchedAt,
  };
}

async function readResponse(response) {
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const body = await response.arrayBuffer();
  if (body.byteLength > MAX_RESPONSE_BYTES) throw new Error('Feed response is too large');
  return new TextDecoder().decode(body);
}

async function get(url, headers = {}) {
  return fetch(url, {
    headers,
    signal: AbortSignal.timeout(20000),
  });
}

async function pullKev(fetchedAt) {
  const response = await get(FEEDS['CISA KEV']);
  const catalog = JSON.parse(await readResponse(response));
  const vulnerabilities = Array.isArray(catalog.vulnerabilities) ? catalog.vulnerabilities : [];
  return vulnerabilities
    .sort((a, b) => String(b.dateAdded || '').localeCompare(String(a.dateAdded || '')))
    .slice(0, 100)
    .map((v) => item('CISA KEV', v.cveID, {
      date: v.dateAdded,
      title: `${v.cveID}: ${v.vulnerabilityName || 'Known exploited vulnerability'}`,
      category: 'Known exploited vulnerability',
      target: [v.vendorProject, v.product].filter(Boolean).join(' · '),
      summary: v.shortDescription || v.requiredAction || '',
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID || '')}`,
    }, v, fetchedAt));
}

async function pullNvd(env, fetchedAt) {
  const end = new Date();
  const start = new Date(end.getTime() - 7 * 24 * 60 * 60 * 1000);
  const url = new URL(FEEDS['NIST NVD']);
  url.search = new URLSearchParams({
    pubStartDate: start.toISOString(),
    pubEndDate: end.toISOString(),
    resultsPerPage: '40',
  }).toString();
  const headers = env.NVD_API_KEY ? { apiKey: env.NVD_API_KEY } : {};
  const response = await get(url, headers);
  const data = JSON.parse(await readResponse(response));
  return (Array.isArray(data.vulnerabilities) ? data.vulnerabilities : []).map((entry) => {
    const cve = /** @type {any} */ (entry?.cve || {});
    const description = cve.descriptions?.find((entry) => entry.lang === 'en')?.value || '';
    return item('NIST NVD', cve.id, {
      date: cve.published,
      title: `${cve.id || 'CVE'}: ${description.slice(0, 155)}`,
      category: 'New vulnerability (CVE)',
      target: 'NIST vulnerability database',
      summary: description,
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id || '')}`,
    }, cve, fetchedAt);
  });
}

async function pullAdvisories(fetchedAt) {
  const response = await get(FEEDS['CISA advisories']);
  const xml = await readResponse(response);
  const blocks = xml.match(/<item(?:\s[^>]*)?>[\s\S]*?<\/item\s*>/gi) || [];
  return blocks.slice(0, 40).map((block) => {
    const title = xmlTag(block, 'title') || 'CISA advisory';
    const link = xmlTag(block, 'link') || 'https://www.cisa.gov/news-events/cybersecurity-advisories';
    const safeLink = /^https:\/\/(www\.)?cisa\.gov\//i.test(link)
      ? link
      : 'https://www.cisa.gov/news-events/cybersecurity-advisories';
    return item('CISA advisories', safeLink, {
      date: xmlTag(block, 'pubDate') || xmlTag(block, 'dc:date'),
      title: plainText(title, 500),
      category: 'Security advisory',
      target: 'Defensive guidance',
      summary: plainText(xmlTag(block, 'description'), 1200),
      url: safeLink,
    }, { title, link: safeLink }, fetchedAt);
  });
}

async function pullUrlhaus(env, fetchedAt) {
  if (!env.URLHAUS_AUTH_KEY) return null;
  const response = await get(FEEDS.URLhaus, { 'Auth-Key': env.URLHAUS_AUTH_KEY });
  const data = JSON.parse(await readResponse(response));
  if (data.query_status !== 'ok' && data.query_status !== 'no_results') {
    throw new Error(`URLhaus returned ${clean(data.query_status || 'unknown status', 80)}`);
  }
  return (Array.isArray(data.urls) ? data.urls : []).map((entry) => {
    const id = clean(entry.id, 100);
    return item('URLhaus', id, {
      date: entry.date_added,
      title: `Malware URL: ${entry.host || 'reported host'}`,
      category: 'Malware URL indicator',
      target: entry.host || '',
      summary: [`Status: ${entry.url_status || 'unknown'}`, ...(entry.tags || [])].join(' · '),
      url: `https://urlhaus.abuse.ch/url/${encodeURIComponent(id)}/`,
    }, entry, fetchedAt);
  });
}

const pullers = {
  'CISA KEV': (_env, time) => pullKev(time),
  'NIST NVD': pullNvd,
  'CISA advisories': (_env, time) => pullAdvisories(time),
  URLhaus: pullUrlhaus,
};

async function storeItems(env, items) {
  const sql = `INSERT INTO feed_items
    (id, source, external_id, title, category, target, summary, published_at, url, raw_json, fetched_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET title=excluded.title, category=excluded.category,
      target=excluded.target, summary=excluded.summary, published_at=excluded.published_at,
      url=excluded.url, raw_json=excluded.raw_json, fetched_at=excluded.fetched_at
    WHERE feed_items.raw_json != excluded.raw_json`;
  for (let offset = 0; offset < items.length; offset += 40) {
    const batch = items.slice(offset, offset + 40).map((record) => env.DB.prepare(sql).bind(
      record.id, record.source, record.externalId, record.title, record.category,
      record.target, record.summary, record.date, record.url, record.rawJson, record.fetchedAt,
    ));
    if (batch.length) await env.DB.batch(batch);
  }
}

async function saveSource(env, source, status, count, updatedAt, error = null) {
  await env.DB.prepare(`INSERT INTO feed_sources (source, url, status, count, updated_at, error)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(source) DO UPDATE SET url=excluded.url, status=excluded.status,
      count=excluded.count, updated_at=excluded.updated_at, error=excluded.error`)
    .bind(source, FEEDS[source], status, count, updatedAt, error).run();
}

async function refreshSource(env, source) {
  const fetchedAt = new Date().toISOString();
  try {
    const records = await pullers[source](env, fetchedAt);
    if (records === null) return;
    await storeItems(env, records);
    await saveSource(env, source, 'online', records.length, fetchedAt);
  } catch (error) {
    const message = clean(error?.message || error, 240);
    const count = await env.DB.prepare('SELECT COUNT(*) AS count FROM feed_items WHERE source = ?').bind(source).first();
    await saveSource(env, source, 'unavailable', count?.count || 0, fetchedAt, message);
    console.error(`[${source}] ${message}`);
  }
}

async function refreshAll(env) {
  const sources = ['CISA KEV', 'NIST NVD', 'CISA advisories'];
  if (env.URLHAUS_AUTH_KEY) sources.push('URLhaus');
  await Promise.all(sources.map((source) => refreshSource(env, source)));
}

async function dashboardData(env, limit) {
  const [items, sources] = await Promise.all([
    env.DB.prepare(`SELECT id, source, external_id AS externalId, title, category AS type,
      target, summary, published_at AS date, url, fetched_at AS fetchedAt
      FROM feed_items ORDER BY published_at DESC LIMIT ?`).bind(limit).all(),
    env.DB.prepare(`SELECT source AS name, url, status, count, updated_at AS lastUpdated, error
      FROM feed_sources ORDER BY source`).all(),
  ]);
  const lastUpdated = (sources.results || []).map((source) => source.lastUpdated).filter(Boolean).sort().at(-1) || null;
  return { items: items.results || [], sources: sources.results || [], lastUpdated };
}

function json(data, status, request, env) {
  const origin = request.headers.get('Origin');
  const siteOrigin = env.SITE_ORIGIN || 'https://cybsten.github.io';
  const allowed = new Set([siteOrigin, 'http://localhost:5500', 'http://127.0.0.1:5500']);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Vary': 'Origin',
  };
  if (origin && allowed.has(origin)) headers['Access-Control-Allow-Origin'] = origin;
  return new Response(JSON.stringify(data), { status, headers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') return json({}, 200, request, env);
    if (request.method === 'GET' && url.pathname === '/api/health') {
      return json({ ok: true, database: 'Cloudflare D1', time: new Date().toISOString() }, 200, request, env);
    }
    if (request.method === 'GET' && url.pathname === '/api/feeds') {
      const requested = Number.parseInt(url.searchParams.get('limit'), 10);
      const limit = Number.isFinite(requested) ? Math.max(1, Math.min(requested, 500)) : 250;
      return json(await dashboardData(env, limit), 200, request, env);
    }
    if (request.method === 'POST' && url.pathname === '/api/refresh') {
      const last = await env.DB.prepare("SELECT last_started_at FROM refresh_state WHERE name = 'manual'").first();
      if (last?.last_started_at && Date.now() - Date.parse(last.last_started_at) < REFRESH_COOLDOWN_MS) {
        return json({ error: 'Please wait before requesting another source refresh.' }, 429, request, env);
      }
      const started = new Date().toISOString();
      await env.DB.prepare(`INSERT INTO refresh_state (name, last_started_at) VALUES ('manual', ?)
        ON CONFLICT(name) DO UPDATE SET last_started_at=excluded.last_started_at`).bind(started).run();
      await refreshAll(env);
      return json(await dashboardData(env, 250), 200, request, env);
    }
    return json({ error: 'Not found' }, 404, request, env);
  },

  async scheduled(_event, env, ctx) {
    ctx.waitUntil(refreshAll(env));
  },
};
