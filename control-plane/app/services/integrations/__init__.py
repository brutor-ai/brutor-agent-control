# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Partner integrations

A partner (an integration source) posts findings to
`POST /v1/integrations/findings` with an integration credential. This
package holds what decides whether it may, and what its findings may do:

* `principal`: the integration caller as a principal of the registry, and
  the authentication of the ingest (a partner's workload-identity token, or
  a shared secret; mTLS partners arrive through the core's mTLS listener);
* `oidc_auth`: the verifier of a partner's workload-identity token;
* `source_policy`: a source's trust policy (the severity cap, the health
  effect, the kinds it may post, its limits);
* `abuse`: the rate limits and the automatic suspension of a credential that
  misbehaves;
* `expiry`: the rotation reminders and the expiry of credentials;
* `clock`: the one clock all of it reads.

The ingest itself is `app/services/external_findings.py`; the administration
of credentials `app/services/integration_credentials.py`.
"""
