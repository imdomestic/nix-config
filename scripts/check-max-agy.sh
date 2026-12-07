#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
llm=$(mktemp)
trap 'rm -f "$llm"' EXIT
nix eval --json .#nixosConfigurations.tank.config.services.maxx.settings.llm > "$llm"
python3 - "$llm" <<'PY'
import json
import sys

llm = json.load(open(sys.argv[1]))
provider = llm['providers']['agy-completions']
assert provider['protocol'] == 'chat'
assert provider['base_url'] == 'https://gizmo.inner.imdomestic.com/agy/v1'
assert provider['retries'] == 0
assert provider['api_key_file'] == '/run/secrets/maxx/agy-completions-api-key'
assert len(provider['models']) == 14
for family in ['argon', 'carbon']:
    for level in ['low', 'medium', 'high']:
        model = provider['models'][f'gemini-4-{family}-{level}']
        assert model['context_window'] == 262144
        assert model['max_output'] == 65536
        assert not model.get('video', False)
    assert f'gemini-4-{family}-xhigh' not in provider['models']
for level in ['low', 'medium', 'high', 'xhigh']:
    assert provider['models'][f'gemini-4-hydrogen-{level}']['video']
assert provider['models']['gemini-3.8-flash-tiered']['video']
assert llm['default'] == {'model': 'agy-completions/gemini-3.8-flash-tiered', 'effort': 'medium'}
assert llm['job'] == {'model': 'taipan/qwen4-35b-a3b', 'effort': 'high'}
job_provider, job_model = llm['job']['model'].split('/', 1)
assert llm['providers'][job_provider]['protocol'] == 'chat'
assert llm['providers'][job_provider]['base_url'] == 'http://taipan.inner.imdomestic.com:8000/v1'
assert llm['providers'][job_provider]['api_key_file'] == '/run/secrets/maxx/taipan-api-key'
assert job_model in llm['providers'][job_provider]['models']
# Gemini is agy-proxy's alone (docs/agy-proxy.md).
assert not any('gemini' in model for name, entry in llm['providers'].items() if name != 'agy-completions'
               for model in entry['models'])
assert not any(model.startswith(('vertex/', 'vertex-c820/'))
               for entry in llm['providers'].values() for model in entry['models'])
assert not any('vertex/' in json.dumps(llm[role]) or 'vertex-c820/' in json.dumps(llm[role])
               for role in ['default', 'intent', 'caption', 'job'])
print('Max agy-completions: 14 models, all 6 Argon/Carbon presets, no fake XHigh or Vertex routes; Gemini only through agy-proxy')
print('Max defaults: foreground Gemini 3.8 Flash tiered / medium; background taipan Qwen3.8 27B / high')
PY
