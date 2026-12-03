<div align="center">
    <h1 align="center">plone-csp-reporting</h1>
</div>
<div align="center">

[![Latest version](https://img.shields.io/github/v/tag/zestsoftware/plone-csp-reporting?sort=semver&label=version)](https://github.com/zestsoftware/plone-csp-reporting/tags)
[![Image](https://img.shields.io/badge/image-ghcr.io%2Fzestsoftware%2Fplone--csp--reporting-blue?logo=docker&logoColor=white)](https://github.com/zestsoftware/plone-csp-reporting/pkgs/container/plone-csp-reporting)
[![License](https://img.shields.io/badge/license-MIT-green)](https://github.com/zestsoftware/plone-csp-reporting/blob/main/LICENSE.md)

[![Plone 6](https://img.shields.io/badge/Plone-6-0083BE)](https://plone.org)
[![Classic UI and Volto](https://img.shields.io/badge/Classic%20UI-Volto-0083BE)](https://plone.org)

[![CI](https://github.com/zestsoftware/plone-csp-reporting/actions/workflows/ci.yml/badge.svg)](https://github.com/zestsoftware/plone-csp-reporting/actions/workflows/ci.yml)

</div>

**Know what your Content-Security-Policy would block, before it blocks it.**

A Content-Security-Policy is safe to enforce once you know what it blocks:
the analytics script nobody remembered, the embed an editor added, the
browser extension of half your visitors.  Browsers tell you, by sending a
report for every violation to the address in the policy.  plone-csp-reporting
receives those reports and turns them into numbers you can graph and alert
on.

- ✅ **NIS2.**  Adds the monitoring and logging of what the browsers of your
  visitors load, which NIS2 asks for and server logs do not show: see
  [NIS2](#nis2).
- ✅ **Counts, no flood.**  One wrong directive gives a report on every page
  view.  Instead of a log line per report, the reports are counted per
  directive and blocked origin, and logged as one JSON line per kind each
  minute.
- ✅ **No personal data.**  Only the origin of a blocked URL is kept, and the
  path of one example page: no query strings, no IP addresses.
- ✅ **Both formats.**  `report-uri`, and `report-to` of the Reporting API
  (Chrome, Edge), which sends the reports of about a minute in one batch.
- ✅ **Bounded.**  At most 200 kinds a minute plus one `other` per directive,
  bodies up to 256 KB, and with Varnish at most 20 reports a minute per
  client.  Made up reports cannot flood your logs or your Loki labels.
- ✅ **Classic UI and Volto.**  A container of its own, behind Traefik: no
  add-on to install, nothing in Plone or Volto to keep up to date.
- ✅ **Small.**  Node and nothing else: no dependencies.


## NIS2

NIS2 ([Directive (EU) 2022/2555](https://eur-lex.europa.eu/eli/dir/2022/2555/oj))
asks essential and important entities to detect and handle incidents
(Article 21(2)(b)), to manage the security of their suppliers
(Article 21(2)(d)), and to give an early warning of a significant incident
within 24 hours (Article 23).  For the entities in
[Implementing Regulation (EU) 2024/2690](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj),
point 3.2 of its annex makes this concrete: monitor and log the activity on
network and information systems, to detect events that could be incidents.

For a public Plone site, plone-csp-reporting adds that logging for the part
that runs in the browser:

- **Detection.**  A script, frame, connection or form target from an origin
  the site does not use shows up as a report: a compromised third-party
  script, injected code, a changed embed.  In `Report-Only` you see it; once
  the policy is enforced, the browser blocks it too.
- **Suppliers.**  The counts per blocked origin list the third parties the
  pages actually load, so a new or changed supplier does not go unnoticed.
- **In time.**  One log line per kind each minute, in Loki with an alert
  (see [The logs](#4-the-logs)): a new origin or a rise shows within
  minutes, well inside the 24 hours.
- **No personal data.**  The lines hold origins and page paths only, so the
  logs you keep for NIS2 add no personal data under the GDPR.

It is one of the measures, not all of them.  NIS2 also asks for logs of
access, changes, servers and network, for a retention period (set it in
Loki), and for procedures to act on an alert.  The counts tell you that
something happens and where, not which visitor saw it: to analyse an
incident, use the access logs of Traefik or Varnish as well.

## How it works

```
browser ── POST /csp-report ──→ Traefik ──→ Varnish (csp-reporting.vcl)
        ──→ Traefik (internal) ──→ csp-reporting ──→ stdout ──→ Alloy ──→ Loki
```

Traefik adds the policy to every page, in `Content-Security-Policy-Report-Only`
first.  The policy names `/csp-report` of the site itself, so the reports go
the same way as every other request.  With
[plone-varnish](https://github.com/zestsoftware/plone-varnish),
`csp-reporting.vcl` passes them on and limits them per client; Traefik routes
`/csp-report` to the csp-reporting container.  That logs one line per kind
each minute, like

```json
{"event":"csp_violation","directive":"script-src-elem","blocked":"https://example.org","count":3412,"example_page":"/news/..."}
```

and your log collector does the rest.

## Use it

### 1. The container

In the `docker-compose.yml` or stack file of the site, next to Traefik,
Varnish, Volto and Plone (as in the examples of plone-varnish):

```yaml
  csp-reporting:
    image: ghcr.io/zestsoftware/plone-csp-reporting:1
    labels:
      - traefik.enable=true
      - traefik.http.services.svc-csp-reporting.loadbalancer.server.port=8080
      - traefik.http.routers.rt-csp-reporting.rule=Host(`www.example.com`) && Path(`/csp-report`)
      # Behind Varnish: the entrypoint Varnish sends its requests to.  Without
      # Varnish: the public entrypoint.
      - traefik.http.routers.rt-csp-reporting.entrypoints=internal
      - traefik.http.routers.rt-csp-reporting.service=svc-csp-reporting
```

Traefik gives a longer rule a higher priority, so this router comes before
the router of Volto or Plone with `Host(...)` only or `PathPrefix(`/`)`.

### 2. The policy

A middleware with the policy and the endpoint, on the routers of the pages
(Volto, and Plone for Classic UI):

```yaml
      - "traefik.http.middlewares.mw-csp.headers.contentsecuritypolicyreportonly=default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data:; connect-src 'self'; frame-src https:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'; report-uri /csp-report; report-to csp-endpoint"
      - 'traefik.http.middlewares.mw-csp.headers.customresponseheaders.Reporting-Endpoints=csp-endpoint="https://www.example.com/csp-report"'
      - traefik.http.routers.rt-frontend.middlewares=mw-csp
```

This policy is a start, not an advice: add the analytics, maps, video and
other services of the site, and see what the reports show.  Keep it in
`Report-Only` until they only show what you mean to block, then rename the
label to `contentsecuritypolicy` to enforce it.

`report-uri` is for browsers without the Reporting API.  Browsers that have it
(Chrome, Edge) send their reports to the `Reporting-Endpoints` instead, and
only to an https address: on a site on plain http, only browsers such as
Firefox report.

### 3. Varnish

plone-varnish ships `csp-reporting.vcl`.  Include it in the `default.vcl`
of the site and call its subroutines:

```vcl
include "csp-reporting.vcl";            # after the plone includes

sub vcl_recv {
    set req.backend_hint = traefik;
    call plone_detect_client_ip;
    call plone_block_junk;
    call csp_reporting_recv;
    call plone_volto_recv;
    call plone_recv;
}

sub vcl_synth {
    call csp_reporting_synth;
    call plone_synth;
}
```

`csp_reporting_recv` answers anything but a POST to `/csp-report` with a 405,
passes the reports on (never caches them), and lets each client send at most
20 a minute.  The rest get an empty 204 from Varnish: more add nothing to the
counts.  The client is the one plone-varnish found
(`req.http.x-client-ip`).  Without Varnish there is no such limit; the
container still bounds what it logs.

For another Varnish, copy [`vcl/csp-reporting.vcl`](vcl/csp-reporting.vcl):
it needs vsthrottle of the
[varnish-modules](https://github.com/varnish/varnish-modules), which the
official Varnish image has.

### 4. The logs

The container writes its lines to standard output.  For Loki with Grafana
Alloy, [`example/csp-reporting.alloy`](example/csp-reporting.alloy) gives
these lines the labels `event="csp_violation"` and `directive`, and keeps
`blocked` as structured metadata.  Each container writes its own lines: sum
the `count` to get the total.

```logql
# violations per directive and blocked origin, over the last hour
sum by (directive, blocked) (sum_over_time({event="csp_violation"} | json | unwrap count | __error__="" [1h]))
```

An alert, for example in a Grafana alert rule:

```logql
sum by (directive, blocked) (sum_over_time({event="csp_violation"} | json | unwrap count | __error__="" [15m])) > 100
```

Browser extensions cause violations too, hence the threshold: raise it if
they keep firing it.  Keep the `__error__=""`: a line with the event that is
not JSON or has no `count` makes Loki fail the whole query instead of
skipping that line.

Directives that are not in CSP are counted as `other`, reports without a
directive as `unknown`, and bodies that cannot be read (too large, not JSON,
or with another Content-Type than `application/csp-report`,
`application/reports+json` or `application/json`) as `unreadable`: clients
choose what they send.  So an alert on `directive` has to include `other`,
`unknown` and `unreadable` to see every report.

## Settings

Environment variables of the container:

| Variable | Default | |
|---|---|---|
| `CSP_REPORTS_MAX_BODY` | `256` | the largest request, in KB |
| `CSP_REPORTS_MAX_KEYS` | `200` | the kinds (directive and blocked origin) per interval; the rest count as `other` per directive, which adds at most 28 lines |
| `CSP_REPORTS_INTERVAL` | `60` | seconds between the log lines, from 1 up to 2147483 (about 24.8 days) |
| `PORT` | `8080` | the port it listens on |

A wrong value gives the default.  At the start, the container logs the
values it uses (`"event":"csp_reporting_started"`), and on a stop (SIGTERM,
as on a deploy) it logs the counts since the last interval first.

`/healthz` answers 204, for the `HEALTHCHECK` of the image.  Only Traefik
routes to the container, and only `/csp-report`.

## The image

```
ghcr.io/zestsoftware/plone-csp-reporting:1
```

Tags: `1.2.3`, `1.2`, `1`, only for releases.  Pin a release; Dependabot or
Renovate opens the update.  It runs as the user `node`, for linux/amd64 and
linux/arm64.

## Development

```
make test
```

runs the tests of `src/` with the Node of the image, the varnishtest cases in
`test/` against `vcl/csp-reporting.vcl`, and builds the image and sends it a
report.  Needs Docker, nothing else.

## Release

On an up to date `main`:

```
make release
```

This runs `uvx --from zest.releaser fullrelease`
([zest.releaser](https://zestreleaser.readthedocs.io/)).  It takes the
version from `version.txt` (`1.1.0.dev0` becomes `1.1.0`), dates the section
in `CHANGES.md`, commits, tags (`1.1.0`, no `v`), goes back to development
(`1.1.1.dev0`, a new changelog section) and pushes.  On the tag, CI checks
that the tag matches `version.txt`, tests, and pushes the image with the
tags `1.1.0`, `1.1` and `1`.

A release that changes `vcl/csp-reporting.vcl` needs a release of
plone-varnish too, which ships the file unchanged:
`make update-csp-reporting VERSION=<release>` there.

## License

MIT, see [LICENSE.md](LICENSE.md).
