# The CSP reports of plone-csp-reporting in Varnish: browsers POST them to
# /csp-report, Varnish passes them on (never caches them), and lets each
# client send at most 20 a minute.  The rest get an empty 204 without reaching
# the backend: more add nothing to the counts.
#
# Include this file at the top level of your VCL and call its subroutines
# from your own:
#
#     include "csp-reporting.vcl";
#
#     sub vcl_recv {
#         # After setting the client IP (plone_detect_client_ip of
#         # plone-varnish sets req.http.x-client-ip), after the blocks and
#         # before the caching rules.
#         call csp_reporting_recv;
#         ...
#     }
#
#     sub vcl_synth {
#         # Before anything that sets a body.
#         call csp_reporting_synth;
#         ...
#     }
#
# The client is req.http.x-client-ip, or client.ip when that is not set.
# Without a load balancer or proxy that sets X-Forwarded-For, all visitors may
# be one client, and so share these 20.
#
# https://github.com/zestsoftware/plone-csp-reporting

import vsthrottle;

sub csp_reporting_recv {
    # Only /csp-report itself, with or without a query string.  VCL strings
    # have no escapes: \? reaches PCRE as is.
    if (req.url ~ "^/csp-report(\?|$)") {
        if (req.method != "POST") {
            return (synth(405, "Method Not Allowed"));
        }
        if (req.http.x-client-ip) {
            set req.http.x-csp-client = req.http.x-client-ip;
        } else {
            set req.http.x-csp-client = client.ip;
        }
        if (vsthrottle.is_denied("csp:" + req.http.x-csp-client, 20, 60s)) {
            unset req.http.x-csp-client;
            return (synth(204, "No Content"));
        }
        unset req.http.x-csp-client;
        return (pass);
    }
}

sub csp_reporting_synth {
    # The reports over the limit: no body, not even an error page.
    if (resp.status == 204 && req.url ~ "^/csp-report(\?|$)") {
        return (deliver);
    }
}
