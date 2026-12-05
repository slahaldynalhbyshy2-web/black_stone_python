#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p backups
STAMP="$(date -u +%Y%m%d_%H%M%S)"
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB"' | gzip > "backups/blackstone_${STAMP}.sql.gz"
# الاحتفاظ بآخر 30 نسخة فقط
ls -1t backups/blackstone_*.sql.gz 2>/dev/null | tail -n +31 | xargs -r rm -f
