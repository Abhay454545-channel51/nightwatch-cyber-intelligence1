import './styles.css';


type Entry = {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  knownRansomwareCampaignUse: string;
};
type Catalog = {
  catalogVersion?: string;
  dateReleased?: string;
  vulnerabilities?: Entry[];
};
type ShareItem = { code?: string; name?: string; share?: number };
type RadarStats = { ok?: boolean; source?: string; origin?: ShareItem[]; target?: ShareItem[]; categories?: ShareItem[]; pairs?: Array<{from?: string; to?: string; origin?: string; target?: string; name?: string; share?: number}>; meta?: {generatedAt?: string; observation?: string} };
type FeedEvent = {
  id?: string;
  from?: {name?: string; country?: string};
  to?: {name?: string; country?: string};
  type?: string;
  feedAt?: string;
  sourceLabel?: string;
  indicator?: string;
  malware?: string;
  severity?: number;
  real?: boolean;
  status?: string;
};
type Country = {
  code: string;
  name: string;
  region: string;
  agency: string;
  url: string;
};
type DemoEvent = { signal: string; zone: string };
type CyberNewsItem = {
  title: string;
  summary?: string;
  url: string;
  source: string;
  publishedAt?: string;
  country?: string;
  severity?: string;
  verification?: string;
};
type CyberNewsData = {
  generatedAt?: string;
  global?: CyberNewsItem[];
  india?: CyberNewsItem[];
  alerts?: CyberNewsItem[];
  sourceStatus?: Array<{source: string; status: string; items?: number}>;
};


const demoEvents: DemoEvent[] = [
  { signal: 'Network scan pattern', zone: 'Sample zone A' },
  { signal: 'Credential spray pattern', zone: 'Sample zone B' },
  { signal: 'Malware beacon pattern', zone: 'Sample zone C' },
  { signal: 'DDoS traffic pattern', zone: 'Sample zone D' },
  { signal: 'Exploit attempt pattern', zone: 'Sample zone E' },
  { signal: 'Bot traffic pattern', zone: 'Sample zone F' },
];
const countries: Country[] = [
  {
    code: 'US',
    name: 'United States',
    region: 'North America',
    agency: 'CISA',
    url: 'https://www.cisa.gov/',
  },
  {
    code: 'IN',
    name: 'India',
    region: 'South Asia',
    agency: 'CERT-In',
    url: 'https://www.cert-in.org.in/',
  },
  {
    code: 'GB',
    name: 'United Kingdom',
    region: 'Europe',
    agency: 'NCSC UK',
    url: 'https://www.ncsc.gov.uk/',
  },
  {
    code: 'AU',
    name: 'Australia',
    region: 'Oceania',
    agency: 'Australian Cyber Security Centre',
    url: 'https://www.cyber.gov.au/',
  },
  {
    code: 'CA',
    name: 'Canada',
    region: 'North America',
    agency: 'Canadian Centre for Cyber Security',
    url: 'https://www.cyber.gc.ca/',
  },
  {
    code: 'DE',
    name: 'Germany',
    region: 'Europe',
    agency: 'BSI',
    url: 'https://www.bsi.bund.de/',
  },
  {
    code: 'FR',
    name: 'France',
    region: 'Europe',
    agency: 'CERT-FR',
    url: 'https://www.cert.ssi.gouv.fr/',
  },
  {
    code: 'JP',
    name: 'Japan',
    region: 'East Asia',
    agency: 'JPCERT/CC',
    url: 'https://www.jpcert.or.jp/english/',
  },
  {
    code: 'SG',
    name: 'Singapore',
    region: 'Southeast Asia',
    agency: 'Cyber Security Agency of Singapore',
    url: 'https://www.csa.gov.sg/',
  },
  {
    code: 'BR',
    name: 'Brazil',
    region: 'South America',
    agency: 'CERT.br',
    url: 'https://www.cert.br/',
  },
];

const root = document.querySelector<HTMLDivElement>('#app');
if (!root) throw new Error('App root missing.');
const state = {
  items: [] as Entry[],
  query: '',
  checked: null as Date | null,
  sourceReleasedAt: null as Date | null,
  demoTick: 0,
  error: false,
  loading: false,
  radar: null as RadarStats | null,
  feedEvents: [] as FeedEvent[],
  cyberNews: null as CyberNewsData | null,
  mapChecked: null as Date | null,
  mapError: false,
  watch: readWatch(),
};

function esc(value: unknown): string {
  return String(value ?? '').replace(
    /[&<>"']/g,
    ch =>
      ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[
        ch
      ] || ch
  );
}
function readWatch(): string[] {
  try {
    const data: unknown = JSON.parse(
      localStorage.getItem('nightwatch-watchlist') || '[]'
    );
    if (!Array.isArray(data)) return [];
    return data.filter(
      (code): code is string =>
        typeof code === 'string' &&
        countries.some(country => country.code === code)
    );
  } catch {
    return [];
  }
}
function saveWatch(): void {
  localStorage.setItem('nightwatch-watchlist', JSON.stringify(state.watch));
}
function fmtDate(date: string): string {
  const parsed = new Date(date + 'T00:00:00Z');
  return Number.isNaN(parsed.getTime())
    ? date
    : new Intl.DateTimeFormat('en', {
        month: 'short',
        day: '2-digit',
        year: 'numeric',
        timeZone: 'UTC',
      }).format(parsed);
}
function checkAge(): string {
  if (!state.checked) return 'Not checked';
  const sec = Math.floor((Date.now() - state.checked.getTime()) / 1000);
  return sec < 8 ? 'Just checked' : 'Checked ' + Math.floor(sec / 60) + 'm ago';
}
function sourceReleaseDate(): string {
  if (!state.sourceReleasedAt) return '—';
  return new Intl.DateTimeFormat('en', {
    month: 'short', day: '2-digit', year: 'numeric', timeZone: 'UTC',
  }).format(state.sourceReleasedAt);
}
function mapShare(items: ShareItem[] | undefined): string {
  const item = items?.[0];
  return item && typeof item.share === 'number'
    ? `${esc(item.name || item.code || 'Unknown')} · ${countupValueMarkup(item.share, 2, '%')}`
    : '—';
}
function mapDataMarkup(): string {
  const radar = state.radar;
  const events = state.feedEvents.slice(0, 5);
  const rows = events.length ? events.map(event =>
    '<div class="map-feed-row"><strong>' + esc(event.type || 'Provider signal') + '</strong><span>' +
    esc((event.from?.name || event.from?.country || 'Unknown') + ' → ' + (event.to?.name || event.to?.country || 'Unknown')) +
    '</span><small>' + esc(event.feedAt ? new Date(event.feedAt).toLocaleString() : 'Timestamp unavailable') + '</small></div>'
  ).join('') : '<p class="map-data-muted">No feed samples are currently available.</p>';
  const route = radar?.pairs?.[0];
  return '<div class="map-data-panel"><div class="map-data-heading"><strong>Cloudflare Radar · 24-hour aggregate shares</strong><span>' +
    (state.mapError ? 'LAST AVAILABLE SNAPSHOT' : state.mapChecked ? 'DATA LOADED' : 'WAITING FOR DATA') +
    '</span></div><div class="map-data-grid">' +
    '<div class="map-data-card"><small>TOP ORIGIN SHARE</small><strong>' + mapShare(radar?.origin) + '</strong></div>' +
    '<div class="map-data-card"><small>TOP DESTINATION SHARE</small><strong>' + mapShare(radar?.target) + '</strong></div>' +
    '<div class="map-data-card"><small>TOP CATEGORY SHARE</small><strong>' + mapShare(radar?.categories) + '</strong></div>' +
    '<div class="map-data-card"><small>TOP ROUTE SHARE</small><strong>' +
    (route && typeof route.share === 'number' ? esc((route.from || route.origin || '?') + ' → ' + (route.to || route.target || '?')) + ' · ' + countupValueMarkup(route.share, 2, '%') : '—') +
    '</strong></div></div><div class="map-feed-heading">Recent provider feed samples</div>' + rows +
    '<p class="map-data-note">Percentages are provider aggregate distributions, not attack counts. Feed rows are provider samples, not a complete global incident log. ' +
    (state.mapChecked ? 'Snapshot checked: ' + esc(state.mapChecked.toLocaleString()) : '') + '</p></div>';
}
function demoRows(): string {
  return Array.from({ length: 5 }, (_, index) => {
    const sample = demoEvents[(state.demoTick + index) % demoEvents.length];
    const age = (state.demoTick * 3 + index * 11) % 60;
    return (
      '<tr><td>Simulated · ' +
      esc(sample.signal) +
      '</td><td>' +
      esc(sample.zone) +
      '</td><td>' +
      age +
      ' sec ago</td></tr>'
    );
  }).join('');
}
function demoPulseLabel(): string {
  return 'DEMO TICK ' + String(state.demoTick + 1).padStart(3, '0');
}
function demoCounters(): { events: number; regions: number; intensity: number } {
  return {
    events: 18 + (state.demoTick * 7) % 43,
    regions: 4 + (state.demoTick * 3) % 9,
    intensity: 32 + (state.demoTick * 11) % 63,
  };
}



function countryThreatStatus(country: {code: string; name: string}): {
  key: string; label: string; detail: string;
} {
  const matches = state.feedEvents.filter(event => {
    const time = Date.parse(event.feedAt || '');
    if (!Number.isFinite(time) || Date.now() - time > 30 * 60 * 1000 || time > Date.now() + 5 * 60 * 1000) return false;

    return [event.from?.country, event.from?.name, event.to?.country, event.to?.name]
      .some(value => {
        const normalized = (value || '').trim().toLowerCase();
        return normalized === country.name.toLowerCase() || normalized === country.code.toLowerCase();
      });
  });

  const explicit = matches.find(event =>
    /infected|compromised|deactivated|neutralized|resolved|remediated/i.test(event.status || '')
  );

  if (explicit) {
    const value = (explicit.status || '').toLowerCase();
    if (/infected|compromised/.test(value)) {
      return {key:'infected', label:'INFECTED', detail:'Source reports confirmed compromise'};
    }
    if (/deactivated|neutralized|resolved|remediated/.test(value)) {
      return {key:'deactivated', label:'DEACTIVATED', detail:'Source reports threat neutralized'};
    }
  }

  const suspicious = matches.find(event =>
    event.real === true &&
    /suspicious|malware|ransomware|phishing|exploit|botnet|credential|recon|ddos|attack|threat|intrusion/i
      .test([event.type, event.indicator, event.malware].filter(Boolean).join(' '))
  );

  if (suspicious) {
    return {key:'detected', label:'THREAT DETECTED', detail:'Fresh provider threat indicator'};
  }

  return {key:'monitoring', label:'MONITORING', detail:'No verified current status'};
}

function sixCountryActivityMarkup(): string {
  const selected = [
    { code: 'US', flag: '🇺🇸', name: 'United States' },
    { code: 'CN', flag: '🇨🇳', name: 'China' },
    { code: 'IN', flag: '🇮🇳', name: 'India' },
    { code: 'GB', flag: '🇬🇧', name: 'United Kingdom' },
    { code: 'DE', flag: '🇩🇪', name: 'Germany' },
    { code: 'SG', flag: '🇸🇬', name: 'Singapore' },
  ];

  const findShare = (items: ShareItem[] | undefined, country: typeof selected[number]) => {
    const item = items?.find(entry =>
      entry.code?.toUpperCase() === country.code ||
      entry.name?.toLowerCase() === country.name.toLowerCase()
    );
    return typeof item?.share === 'number' && Number.isFinite(item.share)
      ? countupMarkup(item.share, 1, '%')
      : '<strong>—</strong>';
  };

  const rows = selected.map(country => {
    const threatStatus = countryThreatStatus(country);

    return `<article class="nw-country-card nw-status-${threatStatus.key}">
      <div class="nw-country-name"><span>${country.flag}</span><strong>${country.name}</strong></div>
      <div class="nw-country-shares">
        <div><small>ORIGIN SHARE</small>${findShare(state.radar?.origin, country)}</div>
        <div><small>TARGET SHARE</small>${findShare(state.radar?.target, country)}</div>
      </div>
      <span class="nw-country-status">${esc(threatStatus.label)}</span><small class="nw-country-detail">${esc(threatStatus.detail)}</small>
    </article>`;
  }).join('');

  const generated = state.radar?.meta?.generatedAt;
  const parsed = generated ? new Date(generated) : null;
  const snapshot = parsed && Number.isFinite(parsed.getTime())
    ? parsed.toLocaleString()
    : 'Date unavailable';

  return `<section class="nw-six-country" aria-label="Six-country observed traffic activity">
    <div class="nw-six-country-head">
      <div><span class="eyebrow">COUNTRY ACTIVITY MONITOR</span>
      <h3>Six-Country Activity</h3></div>
      <span class="nw-country-count">06 COUNTRIES</span>
    </div>
    <div class="nw-country-grid">${rows}</div>
    <p class="nw-country-note">Observed Cloudflare Radar traffic distribution — not confirmed attacks or victim counts. Source snapshot: ${esc(snapshot)}.</p>
  </section>`;
}

function radarWidgetMarkup(): string {
  const radar = state.radar;
  const events = state.feedEvents.slice(0, 4);
  const share = (n?: number) =>
    typeof n === 'number' ? n.toFixed(1) + '%' : '—';
  const rows = events.length
    ? events.map(e => `<p>● ${esc(e.from?.name || 'Unknown')} → ${esc(e.to?.name || 'Unknown')} <span>${esc(e.type || 'Radar traffic')}</span></p>`).join('')
    : '<p>No provider records available.</p>';
  const checked = state.mapChecked
    ? state.mapChecked.toLocaleString()
    : 'Not checked yet';
  const status = state.mapError
    ? '● LAST SNAPSHOT / REFRESH FAILED'
    : radar?.ok ? '● PROVIDER DATA LOADED' : '● DATA UNAVAILABLE';

  return `<section class="nw-global-threat-radar" id="global-threat-radar">
    <div class="nw-radar-heading">
      <div><div class="eyebrow">GLOBAL THREAT MONITOR</div>
      <h2>Worldwide Threat Radar</h2>
      <p>Cloudflare Radar aggregates · CISA vulnerability intelligence</p></div>
      <span class="nw-demo-status">${status}</span>
    </div>
    ${sixCountryActivityMarkup()}
    <div class="nw-radar-layout">
      <div class="nw-radar-stage">
        <div class="nw-radar-grid"></div><div class="nw-radar-sweep"></div>
        <svg class="nw-radar-map" viewBox="0 0 600 300" aria-label="Stylized world map">
          <g>
            <path d="M55 75 L82 48 122 43 177 57 195 79 158 105 145 129 119 132 83 146 75 119Z"/>
            <path d="M160 159 L207 171 215 202 188 270 171 250 164 220Z"/>
            <path d="M260 69 L315 61 326 80 282 91Z"/>
            <path d="M285 105 L357 104 369 133 342 199 317 226 295 202 286 169Z"/>
            <path d="M333 63 L371 42 419 47 487 65 520 91 467 110 449 132 396 142 373 122Z"/>
            <path d="M447 158 L499 165 510 190 465 196Z"/>
          </g>
        </svg>
        <i class="nw-country-map-dot nw-map-us" data-country="US" data-status="${countryThreatStatus({code:'US', name:'United States'}).key}" aria-label="United States status"></i>
        <i class="nw-country-map-dot nw-map-cn" data-country="CN" data-status="${countryThreatStatus({code:'CN', name:'China'}).key}" aria-label="China status"></i>
        <i class="nw-country-map-dot nw-map-in" data-country="IN" data-status="${countryThreatStatus({code:'IN', name:'India'}).key}" aria-label="India status"></i>
        <i class="nw-country-map-dot nw-map-gb" data-country="GB" data-status="${countryThreatStatus({code:'GB', name:'United Kingdom'}).key}" aria-label="United Kingdom status"></i>
        <i class="nw-country-map-dot nw-map-de" data-country="DE" data-status="${countryThreatStatus({code:'DE', name:'Germany'}).key}" aria-label="Germany status"></i>
        <i class="nw-country-map-dot nw-map-sg" data-country="SG" data-status="${countryThreatStatus({code:'SG', name:'Singapore'}).key}" aria-label="Singapore status"></i>
        <i class="nw-threat-dot dot-one"></i><i class="nw-threat-dot dot-two"></i>
        <i class="nw-threat-dot dot-three"></i><i class="nw-threat-dot dot-four"></i>
        <i class="nw-threat-dot dot-five"></i>
        <div class="nw-radar-center">NW</div>
        <small class="nw-radar-caption">AGGREGATED GLOBAL TRAFFIC · ANIMATED</small>
      </div>
      <div class="nw-radar-side">
        <article><small>CISA KNOWN EXPLOITED CVEs</small>
          <strong>${countupMarkup(state.items.length)}</strong>
          <p>Catalogue entries loaded</p></article>
        <article><small>TOP ORIGIN SHARE</small>
          <strong>${countupMarkup(radar?.origin?.[0]?.share, 1, "%")}</strong>
          <p>${esc(radar?.origin?.[0]?.name || 'No data')}</p></article>
        <article><small>TOP TARGET SHARE</small>
          <strong>${countupMarkup(radar?.target?.[0]?.share, 1, "%")}</strong>
          <p>${esc(radar?.target?.[0]?.name || 'No data')}</p></article>
        <article><small>TOP MITIGATION CATEGORY</small>
          <strong>${countupMarkup(radar?.categories?.[0]?.share, 1, "%")}</strong>
          <p>${esc(radar?.categories?.[0]?.name || 'No data')}</p></article>
        <article class="nw-radar-feed">
          <small>CLOUDFLARE RADAR · COUNTRY-PAIR SAMPLES</small>
          ${rows}
          <small>Aggregated 24-hour traffic patterns, not individual live attacks.</small>
        </article>
        <article><small>DATA SOURCES</small>
          <p>Cloudflare Radar · Snapshot checked: ${checked}</p>
          <p>CISA KEV · Catalogue release: ${state.sourceReleasedAt ? state.sourceReleasedAt.toLocaleString() : 'Not available'}</p>
        </article>
      </div>
    </div>
  </section>`;
}
function countupValueMarkup(value?: number, decimals = 0, suffix = ''): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
  return `<span data-countup="${value}" data-decimals="${decimals}" data-suffix="${suffix}">0</span>`;
}

function countupMarkup(value?: number, decimals = 0, suffix = ''): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '<strong>—</strong>';
  return `<strong data-countup="${value}" data-decimals="${decimals}" data-suffix="${suffix}">0</strong>`;
}

function animateRadarNumbers(): void {
  const nodes = document.querySelectorAll<HTMLElement>('[data-countup]');
  nodes.forEach(node => {
    const target = Number(node.dataset.countup);
    const decimals = Number(node.dataset.decimals || 0);
    const suffix = node.dataset.suffix || '';
    if (!Number.isFinite(target)) return;
    const start = performance.now();
    const duration = 1700;
    node.textContent = '0' + suffix;
    const tick = (now: number) => {
      const progress = Math.min((now - start) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      node.textContent = (target * eased).toLocaleString(undefined, {
        minimumFractionDigits: decimals,
        maximumFractionDigits: decimals
      }) + suffix;
      if (progress < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  });
}

function updateDemo(): void {
  state.demoTick += 1;
  const rows = document.querySelector<HTMLTableSectionElement>('#demo-rows');
  if (rows) rows.innerHTML = demoRows();
  const pulse = document.querySelector('#demo-pulse');
  if (pulse) pulse.textContent = demoPulseLabel();
  const values = demoCounters();
  const events = document.querySelector<HTMLElement>('#demo-event-rate [data-countup]');
  if (events) events.dataset.countup = String(values.events);
  const regions = document.querySelector<HTMLElement>('#demo-region-count [data-countup]');
  if (regions) regions.dataset.countup = String(values.regions);
  const intensity = document.querySelector<HTMLElement>('#demo-intensity [data-countup]');
  if (intensity) intensity.dataset.countup = String(values.intensity);
    const re = document.querySelector('#nw-radar-events');
    if (re) re.textContent = values.events.toLocaleString();
    const rr = document.querySelector('#nw-radar-regions');
    if (rr) rr.textContent = String(values.regions);
    const ri = document.querySelector('#nw-radar-intensity');
    if (ri) ri.textContent = values.intensity + '%';

}
function recent(days: number): number {
  const limit = Date.now() - days * 86400000;
  return state.items.filter(
    item => new Date(item.dateAdded + 'T00:00:00Z').getTime() >= limit
  ).length;
}
function ransomwareFlag(value: string): boolean {
  return /^(known|yes|true)$/i.test((value || '').trim());
}
function ransomware(): number {
  return state.items.filter(item =>
    ransomwareFlag(item.knownRansomwareCampaignUse)
  ).length;
}
function chart(): string {
  if (!state.items.length)
    return '<svg id="kev-chart" viewBox="0 0 600 144" role="img" aria-label="Chart unavailable until the CISA feed loads"><text class="chart-empty" x="20" y="72">Catalog history appears after a successful source check.</text></svg>';
  const today = new Date();
  today.setUTCHours(0, 0, 0, 0);
  const buckets = Array.from({ length: 21 }, (_, index) => {
    const date = new Date(today.getTime() - (20 - index) * 86400000);
    const key = date.toISOString().slice(0, 10);
    return {
      key,
      count: state.items.filter(item => item.dateAdded === key).length,
    };
  });
  const max = Math.max(1, ...buckets.map(bucket => bucket.count));
  const points = buckets
    .map((bucket, index) => {
      const x = 26 + index * 27.4;
      const y = 15 + 96 - (bucket.count / max) * 96;
      return x.toFixed(1) + ',' + y.toFixed(1);
    })
    .join(' ');
  const area = '26,111 ' + points + ' 574,111';
  return (
    '<svg id="kev-chart" viewBox="0 0 600 144" role="img" aria-label="CISA KEV additions over 21 days">' +
    '<defs><linearGradient id="chartFill" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#00bfff" stop-opacity=".2"/><stop offset="1" stop-color="#00bfff" stop-opacity="0"/></linearGradient></defs>' +
    '<line class="chart-grid" x1="26" y1="15" x2="574" y2="15"/><line class="chart-grid" x1="26" y1="63" x2="574" y2="63"/><line class="chart-grid" x1="26" y1="111" x2="574" y2="111"/>' +
    '<polygon class="chart-area" points="' +
    area +
    '"/><polyline class="chart-line" points="' +
    points +
    '"/>' +
    '<text class="chart-label" x="26" y="136">' +
    esc(buckets[0].key.slice(5)) +
    '</text><text class="chart-label" x="278" y="136">' +
    esc(buckets[10].key.slice(5)) +
    '</text><text class="chart-label" x="540" y="136">TODAY</text></svg>'
  );
}
function tableRows(): string {
  const query = state.query.trim().toLowerCase();
  const rows = state.items
    .filter(item =>
      [
        item.cveID,
        item.vendorProject,
        item.product,
        item.vulnerabilityName,
        item.shortDescription,
      ].some(value =>
        String(value || '')
          .toLowerCase()
          .includes(query)
      )
    )
    .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded))
    .slice(0, 12);
  if (!rows.length)
    return (
      '<tr><td class="empty-state" colspan="4">' +
      (state.items.length
        ? 'No entries match that search.'
        : 'Waiting for the live source. Try refreshing shortly.') +
      '</td></tr>'
    );
  return rows
    .map(item => {
      const flagged = ransomwareFlag(item.knownRansomwareCampaignUse);
      return (
        '<tr><td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/' +
        encodeURIComponent(item.cveID) +
        '" target="_blank" rel="noopener noreferrer">' +
        esc(item.cveID) +
        ' ↗</a></td>' +
        '<td class="product-cell"><span class="product-name">' +
        esc(item.vendorProject) +
        ' · ' +
        esc(item.product) +
        '</span><span class="product-sub">' +
        esc(
          item.vulnerabilityName ||
            item.shortDescription ||
            'Known exploited vulnerability'
        ) +
        '</span></td>' +
        '<td class="date-cell">' +
        esc(fmtDate(item.dateAdded)) +
        '</td><td><span class="tag ' +
        (flagged ? 'ransomware' : 'none') +
        '">' +
        (flagged ? 'RANSOMWARE' : 'NO FLAG') +
        '</span></td></tr>'
      );
    })
    .join('');
}
function watchRows(): string {
  if (!state.watch.length)
    return '<div class="watch-empty">Choose a country to pin its national cyber agency here. Your list stays in this browser.</div>';
  return (
    '<div class="watch-list">' +
    state.watch
      .map(code => {
        const country = countries.find(entry => entry.code === code);
        if (!country) return '';
        return (
          '<div class="watch-item"><div><div class="watch-country">' +
          esc(country.name) +
          '</div><div class="watch-region">' +
          esc(country.agency) +
          ' · ' +
          esc(country.region) +
          '</div></div><button class="remove-watch" data-remove="' +
          esc(country.code) +
          '" aria-label="Remove ' +
          esc(country.name) +
          ' from watchlist">×</button></div>'
        );
      })
      .join('') +
    '</div>'
  );
}
function countryRows(): string {
  const field = document.querySelector<HTMLInputElement>('#country-search');
  const query = (field?.value || '').toLowerCase().trim();
  const filtered = countries.filter(country =>
    [country.name, country.region, country.agency].some(value =>
      value.toLowerCase().includes(query)
    )
  );
  if (!filtered.length)
    return '<div class="empty-state">No agencies match that search.</div>';
  return filtered
    .map(
      country =>
        '<a class="cert-entry" href="' +
        esc(country.url) +
        '" target="_blank" rel="noopener noreferrer"><span class="cert-country">' +
        esc(country.name) +
        '</span><span class="cert-agency">' +
        esc(country.agency) +
        ' · ' +
        esc(country.region) +
        '</span><span class="cert-arrow">↗</span></a>'
    )
    .join('');
}

function renderCyberNews(items: CyberNewsItem[] | undefined, emptyMessage: string): string {
  if (!items?.length) {
    return `<div class="nw-news-list"><p class="nw-brief-empty">${esc(emptyMessage)}</p></div>`;
  }
  return `<div class="nw-news-list">` + items.map(item => {
    const date = item.publishedAt
      ? new Date(item.publishedAt).toLocaleDateString()
      : 'Date unavailable';
    const status = item.verification || 'unverified';
    const severity = item.severity || 'medium';
    return `<article class="nw-news-card">
      <div class="nw-news-meta">
        <span class="nw-news-source-name">${esc(item.source)}</span>
        <span>${esc(date)}</span>
      </div>
      <h4>${esc(item.title)}</h4>
      ${item.summary ? `<p>${esc(item.summary)}</p>` : ''}
      <div class="nw-news-tags">
        <span class="nw-news-severity ${esc(severity)}">${esc(severity.toUpperCase())}</span>
        <span class="nw-news-verification ${esc(status)}">${esc(status.replaceAll('-', ' ').toUpperCase())}</span>
      </div>
      <a class="nw-brief-link" href="${esc(item.url)}" target="_blank" rel="noopener noreferrer">Read Full Story ↗</a>
    </article>`;
  }).join('') + `</div>`;
}
function briefingMarkup(): string {
  const latest = [...state.items]
    .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded))
    .slice(0, 5);

  const cveCards = latest.length
    ? latest.map(item => `
      <article class="nw-brief-card">
        <div class="nw-brief-card-top"><span class="nw-brief-tag">CISA KEV</span><span class="nw-brief-date">${esc(fmtDate(item.dateAdded))}</span></div>
        <a class="nw-brief-cve" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer">${esc(item.cveID)} ↗</a>
        <h4>${esc(item.vendorProject)} · ${esc(item.product)}</h4>
        <p>${esc(item.vulnerabilityName || item.shortDescription || 'See the CISA catalog for vulnerability details.')}</p>
        <div class="nw-brief-action">Ransomware use: ${esc(item.knownRansomwareCampaignUse || 'Not specified')}</div>
      </article>`).join('')
    : '<p class="nw-brief-empty">CISA vulnerability data is loading. Refresh the dashboard shortly.</p>';

  const recentEvents = state.feedEvents
    .filter(event => event.real === true && event.feedAt &&
      Date.now() - new Date(event.feedAt).getTime() <= 7 * 86400000 &&
      Date.now() >= new Date(event.feedAt).getTime())
    .slice(0, 30);

  const countryCounts = new Map<string, number>();
  recentEvents.forEach(event => {
    const name = event.to?.country || event.from?.country;
    if (name) countryCounts.set(name, (countryCounts.get(name) || 0) + 1);
  });

  const countryMarkup = countryCounts.size
    ? [...countryCounts.entries()].sort((a,b) => b[1]-a[1]).slice(0,6)
      .map(([name,count]) => `<div class="nw-country-row"><span>${esc(name)}</span><strong>${count} <small>reported feed events</small></strong></div>`).join('')
    : '<p class="nw-brief-empty">No verified country-attributed events are available in the current feed window. This does not mean there are no attacks.</p>';

  const sources = [
    ['CISA Alerts','https://www.cisa.gov/news-events/cybersecurity-advisories','US cybersecurity advisories'],
    ['CERT-In','https://www.cert-in.org.in/','India security advisories'],
    ['NCSC UK','https://www.ncsc.gov.uk/section/keep-up-to-date/all-updates','UK security updates'],
    ['Australian Cyber Security Centre','https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories','Australia alerts and advisories'],
    ['BleepingComputer','https://www.bleepingcomputer.com/','Cyber incident reporting']
  ];

  const checklist = [
    'Check CISA KEV for vulnerabilities affecting your software.',
    'Install vendor security updates for internet-facing systems.',
    'Enable MFA for email, administrator and cloud accounts.',
    'Review unusual sign-ins and privileged account activity.',
    'Verify offline or protected backups and test restoration.'
  ];

  return `<section class="section nw-briefing" id="daily-briefing">
    <div class="section-head"><div>
      <div class="section-kicker">DAILY SECURITY INTELLIGENCE</div>
      <h2 class="section-title">Today's Cyber Threat Briefing</h2>
      <p class="section-sub">Incident reporting, exploited vulnerabilities and practical defensive guidance.</p>
    </div><span class="period-chip">SOURCE-AWARE BRIEFING</span></div>

    <div class="nw-brief-grid">
      <article class="panel nw-brief-panel nw-brief-wide">
        <div class="panel-top"><div><div class="panel-title">Important World Cyber Attacks</div><div class="panel-meta">Latest reports from tracked cybersecurity publishers</div></div><span class="period-chip">${state.cyberNews ? 'NEWS FEED' : 'LOADING'}</span></div>
        <div class="nw-news-columns">
          <section class="nw-news-group">
            <h3>🌐 Global Cyber News <span>TOP 5</span></h3>
            ${renderCyberNews(state.cyberNews?.global, 'No global cyber reports are available in the latest feed snapshot.')}
          </section>
          <section class="nw-news-group">
            <h3>🇮🇳 India Cyber News <span>INDIA</span></h3>
            ${renderCyberNews(state.cyberNews?.india, 'No India-related reports were found in the latest feed snapshot.')}
          </section>
          <section class="nw-news-group">
            <h3>🚨 Critical Alerts <span>ALL SOURCES</span></h3>
            ${renderCyberNews(state.cyberNews?.alerts, 'No critical-severity news is available in the latest feed snapshot.')}
          </section>
        </div>
        <p class="nw-brief-note">News is collected from publisher RSS feeds. Verification describes the available source evidence, not guaranteed attribution. Always open the original source before acting.</p>
        <p class="nw-brief-note">Last feed update: ${state.cyberNews?.generatedAt ? esc(new Date(state.cyberNews.generatedAt).toLocaleString()) : 'Not available'}</p>
      </article>

      <article class="panel nw-brief-panel">
        <div class="panel-top"><div><div class="panel-title">Newly exploited CVEs</div><div class="panel-meta">Latest five entries from the loaded CISA KEV catalog</div></div><span class="period-chip">${state.items.length ? 'CISA DATA' : 'LOADING'}</span></div>
        <div class="nw-cve-list">${cveCards}</div>
        <a class="nw-brief-link" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer">Open official CISA KEV catalog ↗</a>
      </article>

      <article class="panel nw-brief-panel">
        <div class="panel-top"><div><div class="panel-title">Country-wise cyber activity</div><div class="panel-meta">Country attribution from available real feed events · last 7 days</div></div><span class="period-chip">FEED DATA</span></div>
        <div class="nw-country-list">${countryMarkup}</div>
        <p class="nw-brief-note">Feed coverage is incomplete. Event counts are not national attack totals or proof of attack origin.</p>
      </article>

      <article class="panel nw-brief-panel">
        <div class="panel-top"><div><div class="panel-title">Critical security advisories</div><div class="panel-meta">Official vendor and government notices</div></div><span class="period-chip">OFFICIAL SOURCES</span></div>
        <div class="nw-advisory-list">${sources.slice(0,4).map(([name,url,desc]) => `<a href="${url}" target="_blank" rel="noopener noreferrer"><span><strong>${name}</strong><small>${desc}</small></span><b>↗</b></a>`).join('')}</div>
      </article>

      <article class="panel nw-brief-panel">
        <div class="panel-top"><div><div class="panel-title">Recommended defensive actions</div><div class="panel-meta">Personal checklist · saved in this browser</div></div><span class="period-chip">DEFEND</span></div>
        <div class="nw-defense-list">${checklist.map((item,i) => `<label class="nw-defense-item"><input type="checkbox" data-defense="${i}"><span>${item}</span></label>`).join('')}</div>
        <p class="nw-brief-note">Checklist progress is stored locally on this device.</p>
      </article>
    </div>
  </section>`;
}

function render(): void {
  const status = state.loading
    ? 'CHECKING SOURCE'
    : state.error
      ? 'SOURCE UNAVAILABLE'
      : state.items.length
        ? 'SOURCE CONNECTED'
        : 'WAITING FOR SOURCE';
  root.innerHTML =
    '<div class="shell"><aside class="sidebar" aria-label="Main navigation">' +
    '<div class="brand"><img class="brand-logo" src="/nightwatch-logo.png" alt="Nightwatch Cyber Intelligence" /></div><div class="nav-label">MONITOR</div>' +
    '<nav class="nav"><a class="active" href="#overview"><span class="nav-icon">⌂</span><span>Overview</span></a><a href="#demo-telemetry"><span class="nav-icon">◌</span><span>Demo stream</span></a><a href="#activity"><span class="nav-icon">◌</span><span>Global signals</span></a><a href="#daily-briefing"><span class="nav-icon">✦</span><span>Daily briefing</span></a><a href="#vulnerabilities"><span class="nav-icon">⌁</span><span>Exploited CVEs</span></a><a href="#countries"><span class="nav-icon">◎</span><span>Country sources</span></a><a href="#sources"><span class="nav-icon">↗</span><span>Data sources</span></a></nav>' +
    '<div class="sidebar-bottom"><div class="local-note"><b>Local watchlist</b><br>Your pinned countries stay in this browser.</div><div class="side-version">PUBLIC INTEL · V1.0</div></div></aside>' +
    '<div class="main"><div class="topbar"><div class="breadcrumb"><span>THREAT DESK</span><span>/</span><strong>GLOBAL OVERVIEW</strong></div><div class="top-controls"><span class="utc-clock" id="utc-clock"></span><span class="status-pill ' +
    (state.error ? 'offline' : '') +
    '" id="source-pill"><i class="status-dot"></i><span>' +
    status +
    '</span></span></div></div>' +
    '<main id="overview"><section class="hero"><div><div class="eyebrow">Public threat intelligence · CISA feed checked every minute</div><h1>Cyber Intelligence Radar</h1><p class="hero-copy">A source-aware view of vulnerabilities confirmed as exploited, cyber advisories by country, and live telemetry from independent threat-map providers.</p></div>' +
    '<div class="hero-visual" aria-hidden="true"><div class="hero-orbit orbit-one"></div><div class="hero-orbit orbit-two"></div><div class="hero-globe"><svg viewBox="0 0 220 220" role="presentation"><defs><radialGradient id="nw-globe-fill"><stop offset="0%" stop-color="#123b65"/><stop offset="72%" stop-color="#071a30"/><stop offset="100%" stop-color="#061426"/></radialGradient></defs><circle cx="110" cy="110" r="82" fill="url(#nw-globe-fill)" stroke="#168bff" stroke-opacity=".55"/><ellipse cx="110" cy="110" rx="36" ry="82" fill="none" stroke="#168bff" stroke-opacity=".42"/><ellipse cx="110" cy="110" rx="65" ry="82" fill="none" stroke="#168bff" stroke-opacity=".22"/><path d="M31 110h158M42 76h136M42 144h136" fill="none" stroke="#168bff" stroke-opacity=".32"/><path d="M52 65L110 110 169 73M55 154l55-44 59 47M110 28v164" fill="none" stroke="#00bfff" stroke-opacity=".72" stroke-width="1.2"/><g fill="#00bfff"><circle cx="52" cy="65" r="3.5"/><circle cx="169" cy="73" r="3"/><circle cx="55" cy="154" r="3"/><circle cx="169" cy="157" r="4"/><circle cx="110" cy="110" r="4"/></g></svg></div><span class="hero-signal signal-a"></span><span class="hero-signal signal-b"></span><span class="hero-signal signal-c"></span><div class="hero-visual-label"><i></i> NETWORK SIGNALS · VISUALIZATION</div></div>' +
    '<div class="hero-actions"><button class="button primary" id="refresh-button" ' +
    (state.loading ? 'disabled' : '') +
    '>↻ ' +
    (state.loading ? 'Checking…' : 'Refresh intelligence') +
    '</button><a class="button" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer">CISA catalog ↗</a><a class="button" href="https://www.facebook.com/sharer/sharer.php?u=https%3A%2F%2Fnightwatch-cyber-intelligence-0119q6.v2.appdeploy.ai%2F" target="_blank" rel="noopener noreferrer">Share dashboard ↗</a></div></section>' +
    radarWidgetMarkup() +
    briefingMarkup() +
    '<section class="metrics" aria-label="CISA catalog summary"><article class="metric"><div class="metric-head">Known exploited <span class="metric-symbol">◉</span></div><div class="metric-value">' +
    (state.items.length ? countupValueMarkup(state.items.length) : '—') +
    '</div><div class="metric-foot">CISA catalog entries · <span class="good">' +
    (state.items.length ? 'source loaded' : 'waiting for source') +
    '</span></div></article>' +
    '<article class="metric"><div class="metric-head">Added · 7 days <span class="metric-symbol">↗</span></div><div class="metric-value">' +
    (state.items.length ? countupValueMarkup(recent(7)) : '—') +
    '</div><div class="metric-foot">Catalog additions in the last week</div></article>' +
    '<article class="metric"><div class="metric-head">Ransomware linked <span class="metric-symbol">⌘</span></div><div class="metric-value">' +
    (state.items.length ? countupValueMarkup(ransomware()) : '—') +
    '</div><div class="metric-foot">Marked known by CISA</div></article>' +
    '<article class="metric"><div class="metric-head">CISA data released <span class="metric-symbol">◷</span></div><div class="metric-value metric-time" id="metric-release">' +    esc(sourceReleaseDate()) +
    '</div><div class="metric-foot">Last check <span id="metric-check">' +
    esc(checkAge()) +
    '</span>' +
    (state.error ? ' · latest request failed' : ' · checked every minute') +
    '</div></article></section>' +
    '<section class="section" id="demo-telemetry"><div class="section-head"><div><div class="section-kicker">DEMO MODE · SYNTHETIC ONLY</div><h2 class="section-title">Simulated activity stream</h2><p class="section-sub">Counters and sample events change every three seconds. All are synthetic, not live incidents or CISA records.</p></div><span class="period-chip">DEMO · SIMULATED</span></div><div class="demo-metrics" aria-label="Simulated counters updated every three seconds"><article class="panel demo-metric"><span class="demo-metric-label">SIMULATED EVENTS / MIN</span><strong class="demo-metric-value" id="demo-event-rate">' + countupValueMarkup(demoCounters().events) + '</strong><span class="demo-metric-foot">DEMO ONLY</span></article><article class="panel demo-metric"><span class="demo-metric-label">SAMPLE REGIONS</span><strong class="demo-metric-value" id="demo-region-count">' + countupValueMarkup(demoCounters().regions) + '</strong><span class="demo-metric-foot">DEMO ONLY</span></article><article class="panel demo-metric"><span class="demo-metric-label">SIGNAL INDEX</span><strong class="demo-metric-value" id="demo-intensity">' + countupValueMarkup(demoCounters().intensity, 0, '%') + '</strong><span class="demo-metric-foot">DEMO ONLY</span></article></div><article class="panel list-panel"><div class="panel-top"><div><div class="panel-title">Sample signal feed</div><div class="panel-meta">Synthetic entries for interface demonstration only</div></div><span class="period-chip" id="demo-pulse">' +
    esc(demoPulseLabel()) +
    '</span></div><div class="table-scroll"><table><thead><tr><th>Simulated event</th><th>Sample region</th><th>Demo age</th></tr></thead><tbody id="demo-rows">' +
    demoRows() +
    '</tbody></table></div></article></section>' +
    '<section class="section" id="activity"><div class="section-head"><div><div class="section-kicker">Signal overview</div><h2 class="section-title">Global threat context</h2><p class="section-sub">Track the public signals this dashboard can verify.</p></div></div><div class="grid-two">' +
    '<article class="panel intel-panel"><div class="panel-top"><div><div class="panel-title">Known exploited vulnerabilities · additions</div><div class="panel-meta">CISA KEV catalog · daily entries over 21 days</div></div><span class="period-chip">21 DAYS</span></div><div class="chart-wrap">' +
    chart() +
    '<div class="chart-legend"><i></i> CISA catalog additions by date added</div></div></article>' +
    '<article class="panel map-panel"><div class="map-content">' +
'<div class="map-label">LIVE PROVIDER MAP · AGGREGATED TELEMETRY</div>' +
'<h3 class="map-title">What kinds of threats are shown?</h3>' +
'<p class="map-copy">Common categories described by the map provider:</p>' +
'<div class="attack-map-frame"><iframe src="https://cyberattackmap.net/embed.php?autoplay=1" title="Global cyber threat map powered by CyberAttackMap.net" loading="lazy" referrerpolicy="no-referrer-when-downgrade" allow="fullscreen"></iframe></div>' +
    mapDataMarkup() +
'<p class="map-attribution">Map powered by <a href="https://cyberattackmap.net/" target="_blank" rel="noopener noreferrer">CyberAttackMap.net</a> · aggregated provider telemetry.</p>' +
'<div class="attack-types" aria-label="Common attack categories shown by the provider">' +
'<article class="attack-type"><span>01</span><div><strong>DDoS patterns</strong><p>Traffic floods that can overwhelm online services.</p></div></article>' +
'<article class="attack-type"><span>02</span><div><strong>Network scanning</strong><p>Automated checks for exposed or vulnerable systems.</p></div></article>' +
'<article class="attack-type"><span>03</span><div><strong>Brute-force attempts</strong><p>Repeated login guesses against accounts or services.</p></div></article>' +
'<article class="attack-type"><span>04</span><div><strong>Malware traffic</strong><p>Signals tied to malware delivery or communication.</p></div></article>' +
'</div>' +
'<p class="disclosure">These are common provider categories, not confirmation that each attack is happening right now. The provider says its map may include supplemental visualization data, so use it as context rather than an incident monitor.</p>' +
'<div class="provider-links"><a class="provider-link" href="https://threatmap.checkpoint.com/" target="_blank" rel="noopener noreferrer"><span>◌</span> Check Point map ↗</a><a class="provider-link" href="https://radar.cloudflare.com/" target="_blank" rel="noopener noreferrer"><span>◉</span> Cloudflare Radar ↗</a></div>' +
'</div></article></div></section>' +
    '<section class="section" id="vulnerabilities"><div class="section-head"><div><div class="section-kicker">Prioritized vulnerability intelligence</div><h2 class="section-title">Known exploited vulnerabilities</h2><p class="section-sub">CISA entries follow its publication schedule; this dashboard checks the feed every minute.</p></div><span class="period-chip">' +
    (state.items.length ? 'CATALOG LIVE' : 'LIVE FEED') +
    '</span></div>' +
    '<article class="panel list-panel"><div class="search-row"><div class="search-wrap"><span class="search-icon">⌕</span><input class="search-input" id="kev-search" type="search" placeholder="Search CVE, vendor, product…" aria-label="Search known exploited vulnerabilities" value="' +
    esc(state.query) +
    '"></div><span class="row-count" id="row-count">' +
    (state.items.length
      ? 'SHOWING ' +
        Math.min(state.items.length, 12) +
        ' OF ' +
        state.items.length
      : 'WAITING FOR FEED') +
    '</span></div><div class="table-scroll"><table><thead><tr><th>CVE</th><th>Product / vulnerability</th><th>Date added</th><th>Campaign signal</th></tr></thead><tbody id="kev-rows">' +
    tableRows() +
    '</tbody></table></div></article></section>' +
    '<section class="section" id="countries"><div class="section-head"><div><div class="section-kicker">National response sources</div><h2 class="section-title">Country watchlist</h2><p class="section-sub">Pin official cyber agencies and open their current notices.</p></div><input class="search-input" id="country-search" type="search" placeholder="Find a country…" aria-label="Search country agencies" style="width:160px;padding-left:10px"></div><div class="watch-grid">' +
    '<article class="panel watch-main"><div class="panel-title">My watchlist</div><div class="panel-meta">Saved on this device · no account required</div><div class="form-line"><select class="select" id="country-select" aria-label="Choose a country"><option value="">Choose a country</option>' +
    countries
      .map(
        country =>
          '<option value="' +
          esc(country.code) +
          '">' +
          esc(country.name) +
          ' · ' +
          esc(country.agency) +
          '</option>'
      )
      .join('') +
    '</select><button class="button" id="add-country">Pin country</button></div><div id="watchlist">' +
    watchRows() +
    '</div></article>' +
    '<article class="panel list-panel"><div class="panel-top"><div><div class="panel-title">National cyber agencies</div><div class="panel-meta">Official source directory · open agency site</div></div><span class="period-chip">10 SOURCES</span></div><div class="cert-list" id="country-list">' +
    countryRows() +
    '</div><div class="cert-note">These links lead to official agencies. Availability and publication schedules vary by country.</div></article></div></section>' +
    '<section class="section" id="sources"><div class="section-head"><div><div class="section-kicker">Evidence & methodology</div><h2 class="section-title">Sources behind the dashboard</h2><p class="section-sub">Each source measures a different part of the threat landscape.</p></div></div><div class="sources-grid">' +
    '<a class="source-card" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer"><div class="source-card-head"><span class="source-type">EXPLOITED CVEs</span><span class="source-arrow">↗</span></div><div class="source-name">CISA KEV catalog</div><div class="source-desc">Vulnerabilities CISA identifies as exploited in the wild. Powers the counts, chart, and table above.</div><div class="source-status"><i class="status-dot"></i><span>' +
    (state.error
      ? 'SOURCE UNAVAILABLE'
      : state.items.length
        ? 'LIVE FEED CONNECTED'
        : 'CHECKING PUBLIC FEED') +
    '</span></div></a>' +
    '<a class="source-card" href="https://threatmap.checkpoint.com/" target="_blank" rel="noopener noreferrer"><div class="source-card-head"><span class="source-type">THREAT MAP</span><span class="source-arrow">↗</span></div><div class="source-name">Check Point Live Threat Map</div><div class="source-desc">A provider view of activity observed by its security telemetry. Open the map for current visualized signals.</div><div class="source-status"><i class="status-dot"></i>PROVIDER VIEW</div></a>' +
    '<a class="source-card" href="https://radar.cloudflare.com/" target="_blank" rel="noopener noreferrer"><div class="source-card-head"><span class="source-type">INTERNET TRENDS</span><span class="source-arrow">↗</span></div><div class="source-name">Cloudflare Radar</div><div class="source-desc">Global internet traffic, security, and network trends reported from Cloudflare observability.</div><div class="source-status"><i class="status-dot"></i>PROVIDER VIEW</div></a></div></section>' +
    '<footer class="footer"><strong>Nightwatch · Open-source signal desk</strong><span>Public feeds can be delayed or unavailable. No public dashboard sees every attack, and country attribution depends on source coverage.</span></footer></main></div></div>';
  updateClock();
  bindEvents();
}
let toastTimer = 0;
function toast(message: string): void {
  document.querySelector('.toast')?.remove();
  const node = document.createElement('div');
  node.className = 'toast';
  node.setAttribute('role', 'status');
  node.textContent = message;
  document.body.append(node);
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => node.remove(), 2600);
}
function removeBindings(): void {
  document
    .querySelectorAll<HTMLButtonElement>('[data-remove]')
    .forEach(button => {
      button.addEventListener('click', () => {
        state.watch = state.watch.filter(
          code => code !== button.dataset.remove
        );
        saveWatch();
        const list = document.querySelector<HTMLDivElement>('#watchlist');
        if (list) list.innerHTML = watchRows();
        removeBindings();
      });
    });
}
function bindBriefingChecklist(): void {
  const key = 'nightwatch-briefing-checklist';
  let saved: string[] = [];
  try {
    const parsed = JSON.parse(localStorage.getItem(key) || '[]');
    if (Array.isArray(parsed)) saved = parsed.filter(x => typeof x === 'string');
  } catch {}
  document.querySelectorAll<HTMLInputElement>('[data-defense]').forEach(input => {
    const id = input.dataset.defense || '';
    input.checked = saved.includes(id);
    input.addEventListener('change', () => {
      const current = new Set(saved);
      if (input.checked) current.add(id);
      else current.delete(id);
      saved = [...current];
      try { localStorage.setItem(key, JSON.stringify(saved)); } catch {}
    });
  });
}
function bindEvents(): void {
  document
    .querySelector<HTMLButtonElement>('#refresh-button')
    ?.addEventListener('click', () => void loadFeed(true));
  document
    .querySelector<HTMLInputElement>('#kev-search')
    ?.addEventListener('input', event => {
      state.query = (event.currentTarget as HTMLInputElement).value;
      const rows = document.querySelector<HTMLTableSectionElement>('#kev-rows');
      if (rows) rows.innerHTML = tableRows();
      const count = document.querySelector('#row-count');
      if (count)
        count.textContent = state.items.length
          ? 'FILTERED RESULTS · ' +
            Math.min(
              12,
              state.items.filter(item =>
                [
                  item.cveID,
                  item.vendorProject,
                  item.product,
                  item.vulnerabilityName,
                ].some(value =>
                  String(value || '')
                    .toLowerCase()
                    .includes(state.query.toLowerCase())
                )
              ).length
            )
          : 'WAITING FOR FEED';
    });
  document
    .querySelector<HTMLInputElement>('#country-search')
    ?.addEventListener('input', () => {
      const list = document.querySelector<HTMLDivElement>('#country-list');
      if (list) list.innerHTML = countryRows();
    });
  document
    .querySelector<HTMLButtonElement>('#add-country')
    ?.addEventListener('click', () => {      const select =
        document.querySelector<HTMLSelectElement>('#country-select');
      const code = select?.value;
      if (!code) {
        toast('Choose a country first.');
        return;
      }
      if (state.watch.includes(code)) {
        toast('That country is already pinned.');
        return;
      }
      state.watch.push(code);
      saveWatch();
      const list = document.querySelector<HTMLDivElement>('#watchlist');
      if (list) list.innerHTML = watchRows();
      if (select) select.value = '';
      toast('Country added to your device watchlist.');
      removeBindings();
    });
  removeBindings();
  bindBriefingChecklist();
  document.querySelectorAll<HTMLAnchorElement>('.nav a').forEach(link =>
    link.addEventListener('click', () => {
      document
        .querySelectorAll('.nav a')
        .forEach(item => item.classList.remove('active'));
      link.classList.add('active');
    })
  );
}
function updateClock(): void {
  const clock = document.querySelector<HTMLSpanElement>('#utc-clock');
  if (clock)
    clock.textContent =
      new Intl.DateTimeFormat('en-GB', {
        timeZone: 'UTC',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      }).format(new Date()) + ' UTC';
  const check = document.querySelector('#metric-check');
  if (check) check.textContent = checkAge();
}
async function loadFeed(showToast = false): Promise<void> {
  if (state.loading) return;
  state.loading = true; render();
  try {
    const url = `${import.meta.env.BASE_URL}data/cisa-kev.json?v=${Date.now()}`;
    const response = await fetch(url, { headers: { Accept: 'application/json' } });
    if (!response.ok) throw new Error(`CISA snapshot HTTP ${response.status}`);
    const catalog = await response.json() as Catalog;
    if (!Array.isArray(catalog.vulnerabilities)) throw new Error('Unexpected CISA catalog format');
    state.items = catalog.vulnerabilities;
    const releasedAt = catalog.dateReleased ? new Date(catalog.dateReleased) : null;
    state.sourceReleasedAt = releasedAt && !Number.isNaN(releasedAt.getTime()) ? releasedAt : null;
    state.error = false; state.checked = new Date();
    if (showToast) toast('CISA snapshot loaded.');
  } catch {
    state.error = true; state.checked = new Date();
    if (showToast) toast('CISA snapshot unavailable; data may be stale.');
  } finally { state.loading = false; render(); }
}
async function loadCyberNews(): Promise<void> {
  try {
    const url = `${import.meta.env.BASE_URL}data/cyber-news.json?v=${Date.now()}`;
    const response = await fetch(url, {headers: {Accept: 'application/json'}});
    if (!response.ok) throw new Error(`News snapshot HTTP ${response.status}`);
    const data = await response.json() as CyberNewsData;
    state.cyberNews = {
      ...data,
      global: Array.isArray(data.global) ? data.global : [],
      india: Array.isArray(data.india) ? data.india : [],
      alerts: Array.isArray(data.alerts) ? data.alerts : [],
    };
  } catch {
    state.cyberNews = null;
  }
  render();
}

async function loadMapData(): Promise<void> {
  const base = `${import.meta.env.BASE_URL}data/`;
  try {
    const [statsResponse, feedResponse] = await Promise.all([
      fetch(`${base}radar-stats.json?v=${Date.now()}`, {headers:{Accept:'application/json'}}),
      fetch(`${base}live-feed.json?v=${Date.now()}`, {headers:{Accept:'application/json'}}),
    ]);
    if (!statsResponse.ok || !feedResponse.ok) throw new Error('Map snapshot unavailable');
    const radar = await statsResponse.json() as RadarStats;
    const feed = await feedResponse.json() as {events?: FeedEvent[]};
    if (!radar.ok || !Array.isArray(radar.origin) || !Array.isArray(radar.target)) throw new Error('Unexpected Radar stats format');
    state.radar = radar; state.feedEvents = Array.isArray(feed.events) ? feed.events : [];
    state.mapError = false; state.mapChecked = new Date();
  } catch { state.mapError = true; }
  render();
}

render();
window.setTimeout(animateRadarNumbers, 250);
window.setInterval(animateRadarNumbers, 2000);
void loadFeed();
void loadMapData();
void loadCyberNews();
window.setInterval(() => void loadFeed(), 15 * 60 * 1000);
window.setInterval(() => void loadMapData(), 15 * 60 * 1000);
window.setInterval(() => void loadCyberNews(), 15 * 60 * 1000);
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') void loadFeed();
});
window.setInterval(updateDemo, 3000);
window.setInterval(updateClock, 1000);

