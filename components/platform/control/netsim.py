"""The network simulator's files (ADR 0018).

A simulator that runs in the learner's browser: routers, switches and PCs with an IOS-style command line. The
platform only hands out its files; it keeps nothing, grades nothing and calls no model. Only the files named in
`netsim/manifest.json` (written by `scripts/vendor-netsim.py`) are served.
"""
from functools import lru_cache
import json
from pathlib import Path

from django.http import HttpResponse, JsonResponse
from django.views.decorators.http import require_safe

ROOT = Path(__file__).resolve().parent.parent / 'netsim'
TYPES = {'.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.html': 'text/html; charset=utf-8'}
# The page is shown inside the Core page (same origin only) and runs no inline script or style.
POLICY = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
          "frame-ancestors 'self'; base-uri 'none'; form-action 'none'")


@lru_cache(maxsize=1)
def files():
    try:
        names = json.loads((ROOT / 'manifest.json').read_text())['files']
    except (OSError, ValueError, KeyError, TypeError):
        return frozenset()
    return frozenset(name for name in names if isinstance(name, str) and Path(name).suffix in TYPES)


def available():
    return 'index.html' in files()


@require_safe
def serve(request, name='index.html'):
    if name not in files():
        return JsonResponse({'error': 'not_found'}, status=404)
    response = HttpResponse((ROOT / name).read_bytes(), content_type=TYPES[Path(name).suffix])
    response['X-Content-Type-Options'] = 'nosniff'
    response.content_security_policy = POLICY
    return response
