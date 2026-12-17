"""
Stub MINIMO do boto3 para testes offline (nao chama a AWS).
Le as respostas falsas do arquivo indicado na variavel de ambiente FAKE_AWS (gerado por tests/fixtures/make_fixture.py).
Qualquer operacao nao cadastrada devolve {} (lista vazia nos paginadores).
"""
import json, os
from botocore.exceptions import ClientError
FIX = json.load(open(os.environ["FAKE_AWS"]))
class _SM:
    def __init__(s, n): s.service_name = n
class _Meta:
    def __init__(s, n): s.service_model = _SM(n)
class _Pag:
    def __init__(s, c, op): s.c, s.op = c, op
    def paginate(s, **kw):
        yield s.c._resp(s.op, kw)
class FakeClient:
    def __init__(s, svc, region): s.svc, s.region, s.meta = svc, region, _Meta(svc)
    def can_paginate(s, op): return True
    def get_paginator(s, op): return _Pag(s, op)
    def _resp(s, op, kw):
        for key in (f"{s.svc}.{op}@{s.region}", f"{s.svc}.{op}"):
            if key in FIX:
                r = FIX[key]
                if isinstance(r, dict) and "__error__" in r:
                    raise ClientError({"Error": {"Code": r["__error__"], "Message": "fake"}}, op)
                if isinstance(r, dict) and "__by__" in r:
                    arg = str(kw.get(r["__by__"]))
                    return r.get(arg, r.get("__default__", {}))
                return r
        return {}
    def __getattr__(s, op):
        if op.startswith("_"): raise AttributeError(op)
        return lambda **kw: s._resp(op, kw)
class Session:
    def __init__(s, profile_name=None): s.region_name = "us-east-1"
    def client(s, svc, region_name=None, config=None): return FakeClient(svc, region_name or "us-east-1")
    def get_available_regions(s, svc, partition_name="aws"): return ["us-east-1", "sa-east-1"]
