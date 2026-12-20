# Sann-bygd Zitadel (v4.20.8-sann.8e31287f3cdd)

Denne grenen er kildekoden til Zitadel-bildet som kjører i Sanns produksjon. Den publiseres etter
AGPL-3.0-only. Grunnlaget er upstream-taggen `v4.20.8` (`b09dcc6d75c66d0d1f115b63b0a30db7ee0a98f1`). Hver commit over taggen legger på én patch:

- `sann/patches/0001-sperre-per-kode.patch`
- `sann/patches/0002-p4-kommandovern.patch`
- `sann/patches/0003-v1-sperremelding.patch`
- `sann/patches/0004-v1-norske-feiltekster.patch`
- `sann/patches/0010-egen-epost-sperre.patch`

Patchene og byggeoppskriften kommer fra `zitadel/` i sann.auth, commit `8e31287f3cdd5096e6d40a75c3098586ae41cffe`.

## Bygg

```sh
docker build -t sann-zitadel-bygg - < sann/verktoy.Dockerfile
docker run --rm -v "$PWD:/kilde" -w /kilde \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/kilde \
  -e NX_NO_CLOUD=true -e NX_DAEMON=false -e NX_SKIP_NX_CACHE=true -e ZITADEL_VERSION=v4.20.8 \
  sann-zitadel-bygg bash -ec 'pnpm install --frozen-lockfile; \
    pnpm nx run "@zitadel/api:pack-linux-$(go env GOARCH)" --parallel=1 --outputStyle=static'
docker build -f apps/api/Dockerfile --build-arg TARGETPLATFORM=linux/<amd64|arm64> \
  --build-context "debian:latest=docker-image://debian:trixie@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6" -t sann-zitadel:v4.20.8 .
```

Bildet er ikke byteidentisk med vårt: byggdato og byggmiljø varierer.
