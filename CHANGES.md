# Changelog

## 1.0.1 (unreleased)


- Nothing changed yet.


## 1.0.0 (2026-12-03)


- First version: a small image that receives the Content-Security-Policy
  reports of browsers at `/csp-report`, in the format of `report-uri` and of
  `report-to`, counts them per directive and blocked origin, and logs one JSON
  line per kind each minute.  With `vcl/csp-reporting.vcl` for Varnish, which
  passes the reports and allows 20 a minute per client, and examples for
  Traefik and Grafana Alloy.
