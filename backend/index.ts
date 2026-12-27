import { router, json, error } from '@appdeploy/sdk';

const CISA_KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const FEEDPULSE_TRAFFIC_URL =
  'https://feed-pulse.com/api/widget/traffic/ac40a897-9f98-4349-8062-ed82c9e5cf41?limit=100&include_bots=0';

export const handler = router({
  'GET /api/kev': [
    async () => {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 10000);

      try {
        const response = await fetch(CISA_KEV_URL, {
          headers: { Accept: 'application/json' },
          cache: 'no-store',
          signal: controller.signal,
        });
        if (!response.ok) return error('CISA feed returned ' + response.status, 502);

        const catalog = (await response.json()) as {
          vulnerabilities?: unknown[];
        };
        if (!Array.isArray(catalog.vulnerabilities)) {
          return error('CISA catalog format was unexpected', 502);
        }

        const result = json(catalog);
        result.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate';
        result.headers.Pragma = 'no-cache';
        return result;
      } catch (cause) {
        console.error('CISA catalog request failed', cause);
        return error('CISA feed is temporarily unavailable', 502);
      } finally {
        clearTimeout(timeout);
      }
    },
  ],
  'GET /api/visitor-count': [
    async () => {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 10000);

      try {
        const response = await fetch(FEEDPULSE_TRAFFIC_URL, {
          headers: { Accept: 'application/json' },
          cache: 'no-store',
          signal: controller.signal,
        });
        if (!response.ok) return error('FeedPulse returned ' + response.status, 502);

        const data = (await response.json()) as {
          visits?: { created_at?: string; is_bot?: boolean }[];
        };
        if (!Array.isArray(data.visits)) {
          return error('FeedPulse traffic format was unexpected', 502);
        }

        const now = Date.now();
        const cutoff = now - 5 * 60 * 1000;
        const count = data.visits.filter(visit => {
          const createdAt = Date.parse(visit.created_at || '');
          return (
            !visit.is_bot &&
            Number.isFinite(createdAt) &&
            createdAt >= cutoff &&
            createdAt <= now + 60_000
          );
        }).length;
        const result = json({ count, windowMinutes: 5, source: 'FeedPulse' });
        result.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate';
        result.headers.Pragma = 'no-cache';
        return result;
      } catch (cause) {
        console.error('FeedPulse count request failed', cause);
        return error('FeedPulse count is temporarily unavailable', 502);
      } finally {
        clearTimeout(timeout);
      }
    },
  ],
});
