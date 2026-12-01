#!/bin/bash
set -e

if [ "$#" -eq 0 ]; then
    set -- uvicorn "${APP_MODULE:-app.main:app}" --host 0.0.0.0 --port 8080 --workers 1 --loop "${UVICORN_LOOP:-auto}"
fi

rm -f /tmp/drain

if [ "$(id -u)" = "0" ]; then
    mkdir -p /app/data
    chown -R 1000:1000 /app/data
    # As root, a symlink planted in /app/data would make root create or touch a file elsewhere
    gosu appuser touch /app/data/container.log
    exec gosu appuser "$@"
else
    exec "$@"
fi
