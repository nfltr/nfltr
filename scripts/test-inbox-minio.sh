#!/usr/bin/env bash
# Copyright 2026 nfltr
# SPDX-License-Identifier: Apache-2.0
# test-inbox-minio.sh: the object storage tests against a real store, MinIO in
# a container on this machine (loopback alone, a key of this run alone, removed
# at the end). `make test` runs the same tests against a store in the process.
# MINIO_IMAGE overrides the pinned image. Needs docker and curl.
set -euo pipefail
cd "$(dirname "$0")/.."
image=${MINIO_IMAGE:-cgr.dev/chainguard/minio@sha256:c993248207127cc1e7d551822093bfc1c23b11b23fa27dea9b97544de95571b7}
AWS_ACCESS_KEY_ID=test-$RANDOM$RANDOM
AWS_SECRET_ACCESS_KEY=$(head -c 24 /dev/urandom | base64 | tr -d '+/=')
export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
id=$(MINIO_ROOT_USER=$AWS_ACCESS_KEY_ID MINIO_ROOT_PASSWORD=$AWS_SECRET_ACCESS_KEY \
	docker run -d -p 127.0.0.1::9000 -e MINIO_ROOT_USER -e MINIO_ROOT_PASSWORD "$image" server /data)
trap 'docker rm -f "$id" >/dev/null' EXIT
at=http://$(docker port "$id" 9000/tcp | sed -n 1p)
for _ in $(seq 60); do
	curl -fsS -o /dev/null "$at/minio/health/live" 2>/dev/null && break
	sleep 0.5
done
printf 'user = "%s:%s"\n' "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" |
	curl -fsS -K - --aws-sigv4 aws:amz:us-east-1:s3 -X PUT "$at/files"
export NFLTR_TEST_S3_ENDPOINT=$at NFLTR_TEST_S3_BUCKET=files
out=$(go test -count=1 -v -run 'RealStore' ./internal/adapters/s3 ./cmd/nfltr/internal/connectcli/conformance "$@" 2>&1) || { echo "$out"; exit 1; }
echo "$out" | grep -E '^(ok|---|\s+---)'
if [[ $out == *"--- SKIP"* ]]; then echo "test-inbox-minio: a test was skipped" >&2; exit 1; fi
