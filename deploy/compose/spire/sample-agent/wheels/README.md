# wheels

A wheel of the SDK, `brutor-agent-auth`, placed here is installed into the
sample agent's image instead of the one on PyPI. Either is installed only by
the sha256 `../sdk.txt` pins: the SDK's release build is reproducible, so the
wheel built here is byte for byte the published one, and anything else stops
the image's build. From the root of a clone of the source repository, with the
SDK's build tools (`python -m pip install --require-hashes -r
sdk/python/brutor-agent-auth/build-requirements.txt`, Python 3.14):

```bash
python3 deploy/compose/spire/sample-agent/wheels/build.py
```

For the Enterprise package's sample agent, the same script in its folder:
`python3 deploy/compose/enterprise/spire/sample-agent/wheels/build.py`.

Wheels here are not part of the package (`.gitignore`).
