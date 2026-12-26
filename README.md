# SOC Triage Console

A browser-based SOC Level 1 triage workbench: alert inbox, enrichment, explainable
verdicts, analyst decisions, reports and tickets.

- **Live:** https://somvv3a.github.io/soc-triage-console/
- Static site. No build step, no server, no account.
- Each visitor's queue, decisions and notes are stored in their own browser (localStorage).

## Files

All files sit at the repository root so the site works as plain static hosting
(no build step, no bundler, ES modules loaded straight by the browser).

```
index.html     app shell
app.css        design tokens, layout, components, RTL, responsive rules
app.js         routing, events, import/export, keyboard shortcuts
i18n.js        English + Arabic strings, RTL helpers
data.js        15 sample alerts, asset/user context, threat-intel table
triage.js      the scoring engine (every point attributable to a signal)
store.js       persistence, import parsing, CSV/JSON export, dashboard stats
report.js      report and ticket text builders
ui.js          view rendering
charts.js      SVG donut / area / bar charts, no dependencies
favicon.svg    mark
```

## Adding your own alerts

Import JSON (an array, or an object with an `alerts` array) or CSV. Recognised CSV
headers include `id, timestamp, source, title, host, user, src_ip, dst_ip, domain,
hash, url, count, severity, description, technique`.

Missing fields are filled with safe defaults and the detection type is inferred
from the title when it is not supplied.

## Notes

Enrichment uses a local threat-intel table (`data.js`), not a live feed. That keeps
the triage logic auditable and safe to demo. Swap `INTEL` for a real feed adapter if
you want to wire it to a live source.
