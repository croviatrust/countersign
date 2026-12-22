#!/usr/bin/env python3
"""Offline validation of the TACET public-data discovery documents.

Install PyYAML, jsonschema and openapi-spec-validator in an isolated env.
Optionally supply a directory containing five previously fetched public JSON
samples (latest.json, targets.json, trust_root.json, sheet.json,
proofs_index.json) and a local copy of APIs.json's 0.20 schema.
This check never contacts a network, executes the service, or verifies a proof.
"""
import argparse
import json
from pathlib import Path
from urllib.parse import urlparse

import yaml
from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from openapi_spec_validator import validate

SITE = Path(__file__).resolve().parents[1] / 'site'
WELL_KNOWN = SITE / '.well-known'
BASE = 'https://croviatrust.com'
PREFIX = '/registry/data/tacet/'


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def check_schema(spec, name, value):
    root = {'$schema': 'https://json-schema.org/draft/2020-12/schema',
            '$ref': '#/components/schemas/' + name,
            'components': spec['components']}
    Draft202012Validator(root, format_checker=FormatChecker()).validate(value)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--samples', type=Path)
    ap.add_argument('--apis-schema', type=Path)
    args = ap.parse_args()
    spec = yaml.safe_load((WELL_KNOWN / 'tacet-openapi.yaml').read_text())
    validate(spec)
    assert spec['servers'] == [{'url': BASE}] and spec['security'] == []
    expected = {PREFIX + p for p in ('latest.json', 'targets.json',
        'trust_root.json', 'sheets/{epoch}.json', 'proofs/index.json')}
    assert set(spec['paths']) == expected
    assert all(set(p) == {'get'} and p['get']['security'] == [] for p in spec['paths'].values())
    assert len({p['get']['operationId'] for p in spec['paths'].values()}) == len(expected)
    print('PASS: valid OpenAPI 3.1; exactly five credential-free GET operations')

    access = read_json(WELL_KNOWN / 'tacet-api-access.json')
    assert access['scope']['methods'] == ['GET'] and access['scope']['mutation'] is False
    assert access['scope']['authentication'] == 'none' and access['scope']['public'] is True
    assert set(access['scope']['operations']) == {p['get']['operationId'] for p in spec['paths'].values()}
    assert access['availability']['stale_after_seconds'] == 7200
    assert access['rate_limits']['published_enforced_quota'] is None
    assert access['availability']['guaranteed_sla'] is None
    catalog = read_json(WELL_KNOWN / 'api-catalog')
    assert catalog == read_json(WELL_KNOWN / 'api-catalog.json')
    links = catalog['linkset'][0]
    assert links['anchor'] == BASE + '/registry/tacet/'
    for key in ('service-desc', 'service-doc', 'service-meta'):
        for entry in links[key]:
            url = urlparse(entry['href'])
            assert url.scheme == 'https' and url.netloc == 'croviatrust.com'
            assert (SITE / url.path.lstrip('/')).is_file(), entry['href']
    assert links['status'][0]['href'] == access['availability']['status_url'] == BASE + PREFIX + 'latest.json'
    index = read_json(SITE / 'apis.json')
    assert index['specificationVersion'] == '0.20'
    assert len(index['apis']) == 1 and index['apis'][0]['baseURL'] == BASE
    props = {p['type']: p['url'] for p in index['apis'][0]['properties']}
    assert props['OpenAPI'] == links['service-desc'][0]['href']
    assert props['Authentication'] == props['Pricing'] == props['RateLimits'] == links['service-meta'][0]['href']
    assert props['StatusPage'] == links['status'][0]['href']
    if args.apis_schema:
        schema = yaml.safe_load(args.apis_schema.read_text())
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(index)
        print('PASS: APIs.json 0.20 against supplied upstream schema')
    else:
        print('SKIP: upstream APIs.json schema not supplied; local consistency checked')
    assert '/registry/tacet/api.md' in (SITE / 'registry/tacet/index.html').read_text()
    assert '/.well-known/tacet-openapi.yaml' in (SITE / 'llms.txt').read_text()
    print('PASS: discovery links, access policy, status and catalog copies agree')

    # An empty ledger is a legitimate stale state. This is synthetic test data,
    # not a measured epoch or a published observation.
    tm = '2000-01-01T00:00:00Z'
    empty = {'latest_version':'crovia.tacet.latest.v1','map_id':'urn:example:test',
        'latest_epoch':None,'epochs':0,'anchored_epochs':0,'map_size':0,
        'snapshots_total':0,'negative_snapshots_total':0,'latest_sheet':None,
        'generated_at':tm,'status':{'state':'stale','as_of':tm,
            'reasons':['no observation'], 'rule':'synthetic test; not production',
            'observation':{'last_observed_epoch':None,'last_observed_at':None,
                'age_seconds':None,'run_delay_seconds':None,'late_runs_24h':[], 'empty_epochs_24h':[]},
            'anchoring':{'pending_epochs':0,'oldest_pending_epoch':None,'oldest_pending_age_seconds':None}}}
    check_schema(spec, 'Latest', empty)
    bad = dict(empty, epochs='zero')
    try:
        check_schema(spec, 'Latest', bad)
    except ValidationError:
        print('PASS: empty/stale fixture accepted; invalid counter rejected')
    else:
        raise AssertionError('counter of wrong type accepted')

    if args.samples:
        for name, file in [('Latest','latest.json'),('Targets','targets.json'),
                           ('TrustRoot','trust_root.json'),('Sheet','sheet.json'),
                           ('ProofIndex','proofs_index.json')]:
            sample = read_json(args.samples / file)
            check_schema(spec, name, sample)
            print('PASS: saved public response ' + file)


if __name__ == '__main__':
    main()
