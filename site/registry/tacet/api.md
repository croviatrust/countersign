# TACET public data API — getting started

Use TACET when you need dated evidence of what an AI provider disclosed, or did not disclose, on specified public model-card surfaces under the published predicate. The data measures observations; it is not legal advice, a judgment of intent or proof about unobserved surfaces.

## Access and compatibility

These five HTTPS GET endpoints require no account, API key, registration or payment. The public data is CC BY 4.0; attribute Crovia Trust and link to the exact source. They are documented as CORS-open. Cache locally; if you need more than roughly one request per second, cache and reduce polling. No enforced numeric limit or uptime guarantee is specified here. Respect HTTP 429 and Retry-After when supplied. This page does not describe the separate signing service, older Registry backend, PNX tools or partner billing.

- OpenAPI 3.1: <https://croviatrust.com/.well-known/tacet-openapi.yaml>
- API access notes (JSON): <https://croviatrust.com/.well-known/tacet-api-access.json>
- Discovery: <https://croviatrust.com/apis.json> and <https://croviatrust.com/.well-known/api-catalog.json>
- Live status: <https://croviatrust.com/registry/data/tacet/latest.json>
- Specification and reference: <https://github.com/croviatrust/countersign>
- Security contact: <https://croviatrust.com/.well-known/security.txt>

## Start with status, not a cached number

```sh
curl --fail --silent --show-error https://croviatrust.com/registry/data/tacet/latest.json
```

Read `status.state`, `status.as_of`, `status.rule`, `latest_epoch` and `anchored_epochs`. A successful HTTP response only means the document could be retrieved. If `status.as_of` is missing, invalid, in the future or older than two hours, treat the status as unknown/stale rather than healthy. A cached `ok` is not proof of current operation. Pending epochs are not confirmed Bitcoin anchors.

## Choose the correct document

| Purpose | GET URL on croviatrust.com |
|---|---|
| Observation and anchoring status | `/registry/data/tacet/latest.json` |
| Per-model summary | `/registry/data/tacet/targets.json` |
| Public verification parameters | `/registry/data/tacet/trust_root.json` |
| One signed epoch sheet | `/registry/data/tacet/sheets/{epoch}.json` |
| Featured proof references | `/registry/data/tacet/proofs/index.json` |

Example: retrieve only the public proof index to find a target and its observation bounds.

```sh
curl --fail --silent --show-error https://croviatrust.com/registry/data/tacet/proofs/index.json
```

Match `target_id`, `from_epoch`, `to_epoch`, `observed_from` and `observed_to`. A URL in the featured index may be refreshed. For reproducible citations retain the exact bytes, artifact SHA-256, observation bounds and independently pinned trust root. Do not treat a changing URL as immutable. If a fetch fails or the expected hash does not match, stop and report that evidence was unavailable or different.

The supported reference verifier is described at <https://croviatrust.com/registry/tacet/>. Use the published CLI with an independently pinned expected trust root and offline mode to validate an artifact. Offline verification checks the proof's local cryptographic and structural evidence; it does not independently confirm the remote drand round bytes or Bitcoin anchors. A signature is evidence of who signed bytes, not proof of every claim about the world.

## Agent output guidance

Report the actual target, observation bounds, source URL and verification scope. Separate missing/unavailable data from a negative observation. Keep raw counters and observations separate from conclusions. Ask a human before making legal, compliance or payment decisions. This contract does not authorize actions or expose operations that write data.

## Support and change history

For technical questions: info@croviatrust.com. See the [source history](https://github.com/croviatrust/countersign) and [released verifier versions](https://github.com/croviatrust/countersign/releases). This API description does not promise that historical endpoints or other Crovia products are live. Check the actual current status and release-specific documentation.
