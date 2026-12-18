#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
llm=$(mktemp)
agent=$(mktemp)
trap 'rm -f "$llm" "$agent"' EXIT
nix eval --json .#nixosConfigurations.tank.config.services.maxx.settings.llm > "$llm"
nix eval --json .#nixosConfigurations.tank.config.services.maxx.vm.agent > "$agent"
python3 - "$llm" "$agent" <<'PY'
import json
import sys

llm = json.load(open(sys.argv[1]))
agent = json.load(open(sys.argv[2]))
flash = ['gemini-3-flash', 'gemini-3.1-flash-lite', 'gemini-3.5-flash-lite', 'gemini-3.8-flash-tiered']
hydrogen = [f'gemini-4-hydrogen-{level}' for level in ['low', 'medium', 'high', 'xhigh']]
neon = [f'gemini-4-neon-{level}' for level in ['low', 'medium', 'high', 'xhigh']]
carbon = [f'gemini-4-carbon-{level}' for level in ['low', 'medium', 'high']]
helium = [f'gemini-helium-{level}' for level in ['low', 'medium', 'high', 'xhigh']]
expected = {
    'agy-completions': ('agy', flash + hydrogen + neon + helium + carbon),
    'agy-3208': ('agy-3208', flash + hydrogen + neon + helium),
}
for name, (path, models) in expected.items():
    provider = llm['providers'][name]
    assert provider['protocol'] == 'chat'
    assert provider['base_url'] == f'https://gizmo.inner.imdomestic.com/{path}/v1'
    assert provider['api_key_file'] == '/run/secrets/maxx/agy-completions-api-key'
    assert sorted(provider['models']) == sorted(models), (name, sorted(provider['models']))
    assert agent['models'][name]['retries'] == 1
    for model in neon + helium + carbon:
        if model in provider['models']:
            entry = provider['models'][model]
            assert entry['context_window'] == 262144
            assert entry['max_output'] == 65536
            assert not entry.get('video', False)
    for model in hydrogen:
        assert provider['models'][model]['video']
    assert provider['models']['gemini-3.8-flash-tiered']['video']
assert llm['job'] == {'model': 'taipan/qwen4-35b-a3b', 'effort': 'high'}
job_provider, job_model = llm['job']['model'].split('/', 1)
assert llm['providers'][job_provider]['protocol'] == 'chat'
assert llm['providers'][job_provider]['base_url'] == 'http://gizmo:8100/v1'
assert llm['providers'][job_provider]['api_key_file'] == '/run/secrets/maxx/taipan-api-key'
assert job_model in llm['providers'][job_provider]['models']
# Gemini comes from agy-proxy, or from farmsharex directly (farm, linwhite).
gemini_providers = {'agy-completions', 'agy-3208', 'farm', 'linwhite'}
assert not any('gemini' in model for name, entry in llm['providers'].items() if name not in gemini_providers
               for model in entry['models'])
assert not any(model.startswith(('vertex/', 'vertex-c820/'))
               for entry in llm['providers'].values() for model in entry['models'])
assert not any('vertex/' in json.dumps(llm[role]) or 'vertex-c820/' in json.dumps(llm[role])
               for role in ['job'])
print('Max agy-completions: 19 models (Flash, Hydrogen, Neon, Helium, Carbon); agy-3208: 16 (no Carbon); one retry each')
print('Max background agents: taipan Qwen4 35B-A3B / high; Gemini only through agy-proxy or farmsharex')
PY
