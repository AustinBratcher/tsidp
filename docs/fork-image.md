# Container image for this fork

The `Publish Containers` workflow publishes the image under the repository that
runs it, so this fork's image is `ghcr.io/austinbratcher/tsidp` (GHCR names are
lowercase). Every push to `main` publishes the tags `main` and `sha-<short sha>`;
`latest` only moves when a tag is pushed, which this fork does not do. Each run
writes the pushed reference with its digest to the job summary. Copy that line
into your compose file to pin the exact image, for example
`image: ghcr.io/austinbratcher/tsidp@sha256:<digest>`, and update it deliberately
when you want a newer build. `docker buildx imagetools inspect
ghcr.io/austinbratcher/tsidp:main` also shows the current digest. GHCR packages
are private when first created; to pull without logging in, set the package's
visibility to public in its package settings on GitHub.
