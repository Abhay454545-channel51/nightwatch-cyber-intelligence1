# Nightwatch Cyber Intelligence site export

Production URL: https://nightwatch-cyber-intelligence-0119q6.v2.appdeploy.ai/
AppDeploy source snapshot: 1798185379959
Exported: 2026-12-25

This folder contains the deployed site source, frontend/backend code, configuration, static crawler files, QA metadata, and the complete CISA KEV dataset captured during export. It contains no deployment credentials or secrets.

## Live data

The dashboard retrieves the CISA Known Exploited Vulnerabilities catalog from its backend every minute. The snapshot in data/current-cisa-catalog.json reports catalog version 2026.12.23, released 2026-12-23T17:48:01.4745Z, with 1867 records. Those totals change when CISA publishes a new catalog.

The FeedPulse visitor widget is a live external service and is not stored as a local dataset in this export.

## Staged update

This export also contains locally staged demo-only counters that change every three seconds and a backend proxy for the FeedPulse recent-visit count. These edits have not been deployed to production: AppDeploy reported that the usage limit is active. The real CISA totals are unchanged from the source snapshot.
