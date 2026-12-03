#!/bin/sh
# The image: healthy, a report answered with 204, and its count logged when
# the container stops.  Usage: test/image.sh <image>
set -eu

image="$1"
container="$(docker run -d -p 127.0.0.1::8080 "$image")"
cleanup() {
    docker container rm --force "$container" > /dev/null
}
trap cleanup EXIT

port="$(docker port "$container" 8080 | head -1 | sed 's/.*://')"
url="http://127.0.0.1:$port"

healthy=no
for _ in $(seq 1 50); do
    if curl -fs "$url/healthz"; then
        healthy=yes
        break
    fi
    sleep 0.2
done
test "$healthy" = yes || { echo "No answer on /healthz"; docker logs "$container"; exit 1; }

status="$(curl -s -o /dev/null -w '%{http_code}' -X POST \
    -H 'Content-Type: application/csp-report' \
    --data '{"csp-report": {"effective-directive": "img-src", "blocked-uri": "https://example.org/x.png", "document-uri": "https://example.com/"}}' \
    "$url/csp-report")"
test "$status" = 204 || { echo "POST /csp-report: $status"; exit 1; }

docker stop -t 5 "$container" > /dev/null
if ! docker logs "$container" | grep -F '"event":"csp_violation","directive":"img-src","blocked":"https://example.org","count":1'; then
    echo "No count in the log:"
    docker logs "$container"
    exit 1
fi
code="$(docker inspect -f '{{.State.ExitCode}}' "$container")"
test "$code" = 0 || { echo "Exit code $code, not 0"; exit 1; }
echo "The image works."
