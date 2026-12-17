#!/usr/bin/env python3
"""
run_tests.py - Harness de testes da skill aws-security-audit (sem AWS, sem internet, só stdlib).

O que faz:
  1. Gera uma conta AWS FALSA com problemas plantados (tests/fixtures/make_fixture.py)
  2. Roda o pipeline real: collect.py (com stub do boto3) -> analyze.py -> validate_ai.py -> build_report.py
  3. Confere contratos de dados (schemas/*.json), regras esperadas, API Gateway, grafo, caminhos e o HTML
  4. (opcional) Smoke test no navegador se Node + Playwright estiverem disponíveis: tests/smoke_browser.js

Uso:
  python3 tests/run_tests.py            # tudo
  python3 tests/run_tests.py -v         # verboso
  KEEP_TMP=1 python3 tests/run_tests.py # mantém a pasta temporária para inspeção

Regra para qualquer IA/pessoa que alterar a skill: estes testes DEVEM passar antes de entregar.
Ao criar uma regra nova: plante o cenário em tests/fixtures/make_fixture.py e adicione o check_id em EXPECTED_CHECKS.
"""
import glob
import json
import re
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
sys.path.insert(0, SCRIPTS)
import analyze  # noqa: E402

ACCOUNT = "111122223333"
# Regras que a conta falsa DEVE disparar (uma por cenário plantado). Mantenha esta lista atualizada.
EXPECTED_CHECKS = {
    "IAM.ROOT_KEYS", "IAM.ROOT_MFA", "IAM.USER_NO_MFA", "IAM.USER_ADMIN", "IAM.POLICY_ADMIN", "IAM.GITHUB_OIDC_NO_SUB",
    "IAM.ROLE_XACCOUNT_NO_EXTID", "IAM.PASSWORD_POLICY", "EC2.IMDSV1", "EC2.NO_SSM", "EC2.AMI_PUBLIC", "EBS.SNAPSHOT_PUBLIC",
    "EBS.UNATTACHED", "SG.OPEN_ADMIN", "SG.OPEN_DATA", "SG.OPEN_ALL", "S3.PUBLIC_POLICY", "S3.PUBLIC_ACL", "S3.NO_TLS_ENFORCE",
    "ELB.HTTP_NO_REDIRECT", "ELB.WEAK_TLS", "ELB.NO_WAF", "ELB.TG_NO_LB", "ELB.CLASSIC", "ACM.EXPIRED_IN_USE", "CF.ALLOW_HTTP",
    "CF.S3_NO_OAC", "R53.DANGLING_S3", "R53.DANGLING_EB", "RDS.PUBLIC", "RDS.UNENCRYPTED", "RDS.SNAPSHOT_PUBLIC",
    "RDS.TLS_NOT_ENFORCED", "RDS.EXTENDED_SUPPORT", "RDS.CLUSTER_TLS_NOT_ENFORCED", "EC.NO_TRANSIT_ENC", "EC.SECURITY_UPDATE_PENDING",
    "OS.PUBLIC", "OS.NO_HTTPS", "EKS.EXTENDED_SUPPORT", "EKS.PUBLIC_ENDPOINT", "EKS.NODEGROUP_SKEW", "ECS.TD_SECRET_ENV",
    "LAMBDA.RUNTIME_DEPRECATED", "LAMBDA.URL_NO_AUTH", "SQS.PUBLIC_POLICY", "SNS.HTTP_SUB", "KMS.NO_ROTATION",
    "CT.NO_MULTIREGION", "GD.DISABLED", "SH.DISABLED", "DDB.NO_PITR", "EFS.UNENCRYPTED", "MSK.PLAINTEXT", "TRANSFER.FTP",
    "CB.PLAINTEXT_SECRET", "PQC.CERT_INVENTORY",
    # API Gateway (v2)
    "APIGW.INVENTORY", "APIGW.NO_AUTH", "APIGW.NO_WAF", "APIGW.NO_CUSTOM_DOMAIN", "APIGW.DEFAULT_ENDPOINT_ENABLED",
    "APIGW.DOMAIN_TLS10", "APIGW.INTEGRATION_RISK", "APIGW.TIMEOUT_LOW", "APIGW.NOT_DEPLOYED", "APIGW.AUTH_HEADER_NOT_VALIDATED",
    "APIGW.DOMAIN_UNUSED", "APIGW.CORS_WILDCARD_CREDS",
}
EXPECTED_PATH_PREFIXES = ["Instância pública", "Supply chain", "Exfiltração direta", "API public-api", "Subdomain takeover",
                          "Comprometimento da conta root"]


def read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def write_text(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def mini_validate(obj, schema, path="$"):
    """Validador JSON Schema minimo (type, enum, const, required, properties, items, additionalProperties)."""
    errs = []
    t = schema.get("type")
    tmap = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool, "number": (int, float), "null": type(None)}
    if t:
        ts = t if isinstance(t, list) else [t]
        if not any(isinstance(obj, tmap[x]) and not (x == "integer" and isinstance(obj, bool)) for x in ts):
            return [f"{path}: tipo {type(obj).__name__} ≠ {t}"]
    if "enum" in schema and obj not in schema["enum"]:
        errs.append(f"{path}: valor {obj!r} fora de {schema['enum']}")
    if "const" in schema and obj != schema["const"]:
        errs.append(f"{path}: valor {obj!r} ≠ {schema['const']!r}")
    if isinstance(obj, dict):
        for r in schema.get("required", []):
            if r not in obj:
                errs.append(f"{path}: campo obrigatório ausente '{r}'")
        for k, sub in schema.get("properties", {}).items():
            if k in obj:
                errs += mini_validate(obj[k], sub, f"{path}.{k}")
        ap = schema.get("additionalProperties")
        if isinstance(ap, dict):
            for k, v in obj.items():
                if k not in schema.get("properties", {}):
                    errs += mini_validate(v, ap, f"{path}.{k}")
    if isinstance(obj, list) and "items" in schema:
        for i, v in enumerate(obj[:500]):
            errs += mini_validate(v, schema["items"], f"{path}[{i}]")
    return errs


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def schema(name):
    return read_json(os.path.join(ROOT, "schemas", name))


class TestHelpers(unittest.TestCase):
    def test_short_arn(self):
        self.assertEqual(analyze.short_arn("arn:aws:ec2:sa-east-1:1:instance/i-123"), "i-123")
        self.assertEqual(analyze.short_arn("arn:aws:lambda:sa-east-1:1:function:fn"), "fn")
        self.assertEqual(analyze.short_arn("arn:aws:ecr:r:1:repository/api/sha256:x"), "api/sha256:x")

    def test_policy_helpers(self):
        pub = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]}
        cond = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "x", "Resource": "*",
                               "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}}}]}
        tls = {"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*",
                              "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
        self.assertTrue(analyze.public_allow(pub))
        self.assertFalse(analyze.public_allow(cond))
        self.assertTrue(analyze.denies_insecure_transport(tls))
        self.assertFalse(analyze.denies_insecure_transport(pub))

    def test_apigw_integration(self):
        A = analyze.Analyzer.apigw_integration
        self.assertEqual(A({"integrationType": "MOCK"}), ("Mock", True))
        self.assertEqual(A({"integrationType": "HTTP_PROXY", "connectionType": "VPC_LINK"})[1], True)
        self.assertEqual(A({"integrationType": "AWS_PROXY", "integrationUri": "arn:aws:lambda:r:1:function:f"}), ("Lambda", True))
        self.assertFalse(A({"integrationType": "HTTP_PROXY", "integrationUri": "http://x"})[1])
        self.assertIn("sem TLS", A({"integrationType": "HTTP", "integrationUri": "http://x"})[0])
        self.assertFalse(A({"integrationType": "AWS", "integrationUri": "arn:aws:apigateway:r:s3:path/b"})[1])

    def test_apigw_auth(self):
        A = analyze.Analyzer.apigw_auth
        self.assertTrue(A({"authorizationType": "AWS_IAM"})[2])
        self.assertTrue(A({"authorizationType": "CUSTOM", "authorizer": {"identitySource": "method.request.header.Authorization"}})[2])
        self.assertFalse(A({"authorizationType": "NONE", "apiKeyRequired": True})[2])
        self.assertIn("NADA valida", A({"authorizationType": "NONE", "authHeaderParam": True})[1])

    def test_vkey(self):
        self.assertGreater(analyze.vkey("13.20"), analyze.vkey("13.9"))


class TestPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="audit-test-")
        fx = os.path.join(cls.tmp, "fixture.json")
        subprocess.run([sys.executable, os.path.join(ROOT, "tests", "fixtures", "make_fixture.py"), fx], check=True,
                       stdout=subprocess.DEVNULL)
        env = dict(os.environ, FAKE_AWS=fx, PYTHONPATH=os.path.join(ROOT, "tests", "stub"))
        out = os.path.join(cls.tmp, "audit-out")
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "collect.py"), "--out", out, "--workers", "6"],
                           env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr[-2000:]
        cls.run_dir = glob.glob(os.path.join(out, ACCOUNT, "*"))[0]
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "analyze.py"), cls.run_dir], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr[-2000:]
        shutil.copytree(os.path.join(ROOT, "examples", "ai"), os.path.join(cls.run_dir, "ai"))
        cls.load = lambda self, n: read_json(os.path.join(self.run_dir, n))

    @classmethod
    def tearDownClass(cls):
        if not os.environ.get("KEEP_TMP"):
            shutil.rmtree(cls.tmp, ignore_errors=True)
        else:
            print("\nPasta mantida:", cls.tmp)

    def test_01_meta_and_raw(self):
        meta = self.load("meta.json")
        self.assertEqual(meta["account_id"], ACCOUNT)
        self.assertGreaterEqual(len(os.listdir(os.path.join(self.run_dir, "raw"))), 30)

    def test_02_expected_checks(self):
        got = {f["check_id"] for f in self.load("findings.json")}
        missing = sorted(EXPECTED_CHECKS - got)
        self.assertFalse(missing, f"regras esperadas que não dispararam: {missing}")
        self.assertNotIn("ENGINE.ERROR", got, "alguma regra levantou exceção (ver achado ENGINE.ERROR)")

    def test_03_findings_contract(self):
        sc = schema("finding.schema.json")
        F = self.load("findings.json")
        errs = [e for f in F for e in mini_validate(f, sc, f["id"])]
        self.assertFalse(errs, "\n".join(errs[:20]))
        self.assertEqual(len(F), len({f["id"] for f in F}), "ids de achados duplicados")

    def test_04_exposure_contract(self):
        sc = schema("exposure.schema.json")
        X = self.load("exposure.json")
        self.assertGreaterEqual(len(X), 8)
        errs = [e for x in X for e in mini_validate(x, sc, x.get("resource", "?"))]
        self.assertFalse(errs, "\n".join(errs[:20]))
        for x in X:
            self.assertTrue(x["reason"].strip() and x["remediation"].strip() and x["finding"].strip(), x)

    def test_05_gateways(self):
        G = self.load("gateways.json")
        sc = schema("gateway.schema.json")
        errs = [e for g in G.values() for e in mini_validate(g, sc, g["api_id"])]
        self.assertFalse(errs, "\n".join(errs[:20]))
        a = next(g for g in G.values() if g["api_id"] == "a1b2")
        self.assertEqual(len(a["endpoints"]), 8)
        self.assertEqual(sum(1 for e in a["endpoints"] if not e["integration_ok"]), 3)
        self.assertEqual(sum(1 for e in a["endpoints"] if e["timeout_low"]), 3)
        ws = next(g for g in G.values() if g["api_id"] == "w1")
        self.assertEqual(sum(1 for e in ws["endpoints"] if not e["protected"]), 1, "WebSocket: só $connect exige auth")

    def test_06_graph(self):
        g = self.load("graph.json")
        self.assertFalse(mini_validate(g, schema("graph.schema.json")))
        ids = {n["id"] for n in g["nodes"]}
        for must in ("internet", "apigw:a1b2", "dns:api-legacy.empresa.com.br", "ext:github-actions", "rds:pg-prod"):
            self.assertIn(must, ids)
        edges = {(e["s"], e["t"]) for e in g["edges"]}
        self.assertIn(("internet", "dns:api-legacy.empresa.com.br"), edges)
        self.assertIn(("apigw:a1b2", "s3:empresa-backups-db"), edges)
        self.assertIn(("ext:github-actions", "iam:github-deploy"), edges)

    def test_07_attack_paths(self):
        P = self.load("attack_paths_rules.json")
        sc, sb = schema("attack_path.schema.json"), schema("blue_team.schema.json")
        errs = [e for p in P for e in mini_validate(p, sb if p.get("group") == "blue" else sc, p["title"][:30])]
        groups = {p.get("group") for p in P}
        self.assertEqual(groups, {"correlation", "red", "blue"}, "v4: os 3 grupos devem existir no fixture")
        for p in P:  # todo red tem par blue
            if p["group"] == "red":
                self.assertTrue(p.get("pair"), f"red sem par blue: {p['title']}")
        self.assertFalse(errs, "\n".join(errs[:20]))
        for pre in EXPECTED_PATH_PREFIXES:
            self.assertTrue(any(p["title"].startswith(pre) for p in P), f"caminho esperado ausente: {pre}")

    def test_12_frameworks(self):
        """v4: todo achado tem frameworks e as regras especificas funcionam."""
        F = read_json(os.path.join(self.run_dir, "findings.json"))
        sem = [f["check_id"] for f in F if not f.get("frameworks") and not f["check_id"].startswith("ENGINE")]
        self.assertLessEqual(len(sem), len(F) * 0.05, f"achados sem framework: {sorted(set(sem))[:15]}")
        ok = {"ZT", "DEP", "NIST", "ISO", "OWASP"}
        for f in F:
            for x in f.get("frameworks", []):
                self.assertIn(x["fw"], ok)
                self.assertTrue(x["ctrl"] and x["name"] and x["why"], f"framework incompleto em {f['check_id']}")
        by = {f["check_id"]: f for f in F}
        self.assertIn(("OWASP", "A01"), {(x["fw"], x["ctrl"]) for x in by["APIGW.NO_AUTH"]["frameworks"]})
        self.assertIn(("ISO", "A.8.5"), {(x["fw"], x["ctrl"]) for x in by["IAM.USER_NO_MFA"]["frameworks"]})

    def test_13_red_blue(self):
        """v4: escalada de privilegio no IAM, pares red/blue e incidentes do GuardDuty."""
        P = read_json(os.path.join(self.run_dir, "attack_paths_rules.json"))
        red = [p for p in P if p.get("group") == "red"]
        blue = [p for p in P if p.get("group") == "blue"]
        titles = " | ".join(p["title"] for p in red)
        for who in ("suporte.n1", "ci-runner"):
            self.assertIn(who, titles, f"escalada de privilegio esperada para {who}")
        self.assertNotIn("god-mode", titles, "administrador nao deve aparecer como escalada")
        ids = {p["id"] for p in P}
        self.assertEqual(len(ids), len(P), "ids de caminhos devem ser unicos")
        for p in red:
            self.assertIn(p["pair"], ids)
            self.assertIn(p["detectable"], ("Sim", "Parcial", "Não"))
            self.assertTrue(p["technique"]["id"].startswith("T"))
        self.assertTrue(any(p.get("incident") for p in blue), "alerta ativo do GuardDuty deve virar item blue")
        self.assertTrue(any(p["technique"]["id"] == "T1535" for p in red), "regiao sem visibilidade (us-east-1) esperada")

    def test_14_ids_ignore_problem_text(self):
        """v5: o id do achado nao depende do texto do problema (reescrever textos nao perde progresso)."""
        F = self.load("findings.json")
        import hashlib
        prim = [f for f in F if f.get("legacy_id")]
        self.assertGreater(len(prim), len(F) * 0.9)
        for f in prim:
            base = f"{f['account_id']}|{f['check_id']}|{f['region']}|{f.get('resource_arn') or f['resource']}"
            self.assertEqual(f["id"], hashlib.sha1(base.encode()).hexdigest()[:14])
        self.assertEqual(len({f["id"] for f in F}), len(F), "ids duplicados")

    def test_15_continuity_between_scans(self):
        """v5: um arquivo por conta; a segunda varredura herda o progresso e compara com a primeira."""
        base = os.path.join(self.tmp, "cont", "audit-out", ACCOUNT)
        r1, r2 = os.path.join(base, "20261213-120000"), os.path.join(base, "20261215-120000")
        shutil.copytree(self.run_dir, r1)
        F = read_json(os.path.join(r1, "findings.json"))
        live = [f for f in F if not f.get("duplicate_of")]
        a, b, c, gone, fp = live[0], live[1], live[2], live[3], live[4]
        build = os.path.join(SCRIPTS, "build_report.py")
        r = subprocess.run([sys.executable, build, r1], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        rep = glob.glob(os.path.join(base, "relatorio-*.html"))
        self.assertEqual(len(rep), 1, "deve existir um único arquivo por conta")
        rep = rep[0]
        html = read_text(rep)
        st = {"version": 2, "items": {
            "f:" + a["id"]: {"done": True, "at": "2026-12-13T15:00:00+00:00", "by": "Ana", "label": "a"},
            "f:" + b["id"]: {"done": True, "at": "2026-12-13T15:00:00+00:00", "by": "Ana", "label": "b"},
            "f:" + c["id"]: {"done": True, "accepted": True, "at": "2026-12-13T15:00:00+00:00", "by": "Ana", "label": "c"},
            "f:" + fp["id"]: {"done": True, "status": "fp", "owner": "Bruno", "note": "porta 22 é do bastion via VPN",
                              "at": "2026-12-13T15:00:00+00:00", "by": "Bruno", "label": "fp"}}, "log": []}
        html = re.sub(r'(<script id="audit-status" type="application/json">).*?(</script>)',
                      lambda m: m.group(1) + json.dumps(st) + m.group(2), html, flags=re.S)
        write_text(rep, html)
        shutil.copytree(r1, r2)
        F2 = [f for f in read_json(os.path.join(r2, "findings.json")) if f["id"] not in (a["id"], gone["id"])]
        novo = dict(F2[0], id="feedfacecafe01", resource="recurso-novo")
        F2.append(novo)
        write_text(os.path.join(r2, "findings.json"), json.dumps(F2))
        r = subprocess.run([sys.executable, build, r2], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(rep[:-5] + "-anterior.html"))
        self.assertEqual(len(glob.glob(os.path.join(base, "relatorio-*.html"))), 2, "só o atual e o -anterior")
        html = read_text(rep)
        data = json.loads(html.split('<script id="audit-data" type="application/json">')[1].split("</script>")[0])
        st2 = json.loads(html.split('<script id="audit-status" type="application/json">')[1].split("</script>")[0])
        self.assertFalse(mini_validate(st2, schema("audit-status.schema.json")))
        it = st2["items"]
        self.assertTrue(it["f:" + a["id"]]["done"] and it["f:" + a["id"]].get("confirmed"), "corrigido deve ser confirmado")
        self.assertFalse(it["f:" + b["id"]]["done"], "marcado mas ainda presente deve reabrir")
        self.assertIn("reopened", it["f:" + b["id"]])
        self.assertTrue(it["f:" + c["id"]]["done"], "exceção aceita não reabre")
        self.assertTrue(it["f:" + fp["id"]]["done"] and it["f:" + fp["id"]]["status"] == "fp", "falso positivo não reabre")
        self.assertEqual(it["f:" + b["id"]]["status"], "open")
        self.assertTrue(it["f:" + gone["id"]].get("auto"), "sumiu sem marcação entra como corrigido pela varredura")
        self.assertEqual(len(data["history"]), 2)
        self.assertEqual(data["scan_summary"], {"new": 1, "reopened": 1, "confirmed": 1, "gone": 1})
        self.assertTrue(any(f.get("scan_state") == "novo" for f in data["findings"]))

    def test_16_ui_text_style(self):
        """v5: textos de ajuda sem travessão e sem plural com (s)."""
        t = read_text(os.path.join(ROOT, "assets", "report_template.html"))
        helpblk = t[t.index("const HELP = {"):t.index("\n};", t.index("const HELP = {"))]
        self.assertNotIn("—", helpblk)
        self.assertNotIn("(s)", helpblk)
        for bad in ("linear-gradient", "radial-gradient", "🎉"):
            self.assertNotIn(bad, t, f"sinal visual proibido no template: {bad}")

    def test_17_github_team_status(self):
        """v6: status da equipe no GitHub. Servidor falso local: o build lê o JSON (só GET), reconcilia e herda a configuração."""
        import base64
        import http.server
        import threading
        import gh_status
        base = os.path.join(self.tmp, "gh", "audit-out", ACCOUNT)
        r1, r2 = os.path.join(base, "20261213-120000"), os.path.join(base, "20261215-120000")
        shutil.copytree(self.run_dir, r1)
        live = [f for f in read_json(os.path.join(r1, "findings.json")) if not f.get("duplicate_of")]
        a, b = live[0], live[1]
        remote = {"version": 2, "accounts": [ACCOUNT], "items": {
            "f:" + a["id"]: {"done": True, "status": "done", "owner": "Ana", "at": "2026-12-14T10:00:00+00:00", "by": "Ana", "label": "a",
                             "fat": {"status": "2026-12-14T10:00:00+00:00", "owner": "2026-12-14T09:00:00+00:00"}},
            "f:" + b["id"]: {"done": False, "status": "doing", "owner": "Bruno", "note": "SEC-1", "at": "2026-12-14T11:00:00+00:00", "by": "Bruno",
                             "label": "b", "fat": {"status": "2026-12-14T11:00:00+00:00", "owner": "2026-12-14T11:00:00+00:00", "note": "2026-12-14T11:00:00+00:00"}}},
            "log": [{"at": "2026-12-14T10:00:00+00:00", "k": "f:" + a["id"], "action": "Aberto → Resolvido", "by": "Ana"}]}
        state = {"pages_public": False, "seen": [], "methods": set()}
        TOKEN = "github_pat_TESTE_nao_vazar_123"

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                state["methods"].add("GET")
                state["seen"].append(self.path)
                if self.headers.get("Authorization") != "Bearer " + TOKEN:
                    return self._send(401, {"message": "Bad credentials"})
                if self.path == "/repos/empresa/seg-aws":
                    return self._send(200, {"private": True, "visibility": "internal", "default_branch": "main"})
                if self.path == "/repos/empresa/seg-aws/pages":
                    return self._send(200, {"public": state["pages_public"]})
                if self.path == f"/repos/empresa/seg-aws/contents/status/{ACCOUNT}.json?ref=audit-status":
                    raw = json.dumps(remote).encode()
                    return self._send(200, {"sha": "abc", "size": len(raw), "content": base64.b64encode(raw).decode()})
                return self._send(404, {"message": "Not Found"})

            def do_PUT(self):
                state["methods"].add("PUT")
                self._send(405, {})

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        api = f"http://127.0.0.1:{srv.server_address[1]}"
        env = dict(os.environ, NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
        for k in ("GH_TOKEN", "GITHUB_TOKEN"):
            env.pop(k, None)
        old_np = os.environ.get("NO_PROXY"), os.environ.get("no_proxy")
        os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
        try:
            # check: repositório interno ok; Pages público bloqueia
            probs, notes = gh_status.check(api, "empresa/seg-aws", TOKEN)
            self.assertEqual(probs, [], notes)
            state["pages_public"] = True
            probs, _ = gh_status.check(api, "empresa/seg-aws", TOKEN)
            self.assertTrue(any("PÚBLICO" in p for p in probs))
            self.assertEqual(gh_status.default_path([ACCOUNT]), f"status/{ACCOUNT}.json")
            build = os.path.join(SCRIPTS, "build_report.py")
            # sem token: o build para e explica
            r = subprocess.run([sys.executable, build, r1, "--gh-repo", "empresa/seg-aws", "--gh-api", api], capture_output=True, text=True, env=env)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("GH_TOKEN", r.stderr)
            # com token: lê o status da equipe e embute a configuração (sem o token)
            env["GH_TOKEN"] = TOKEN
            r = subprocess.run([sys.executable, build, r1, "--gh-repo", "empresa/seg-aws", "--gh-api", api], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            rep = glob.glob(os.path.join(base, "relatorio-*.html"))[0]
            html = read_text(rep)
            self.assertNotIn(TOKEN, html, "o token nunca vai para o HTML")
            data = json.loads(html.split('<script id="audit-data" type="application/json">')[1].split("</script>")[0])
            self.assertEqual(data["sync"], {"provider": "github", "api": api, "repo": "empresa/seg-aws", "branch": "audit-status", "path": f"status/{ACCOUNT}.json"})
            st = json.loads(html.split('<script id="audit-status" type="application/json">')[1].split("</script>")[0])
            self.assertEqual(st["items"]["f:" + b["id"]]["owner"], "Bruno")
            # segunda varredura sem --gh-repo: herda a configuração; "a" (Resolvido no GitHub) ainda aparece e reabre
            shutil.copytree(r1, r2)
            r = subprocess.run([sys.executable, build, r2], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            html = read_text(rep)
            data = json.loads(html.split('<script id="audit-data" type="application/json">')[1].split("</script>")[0])
            st = json.loads(html.split('<script id="audit-status" type="application/json">')[1].split("</script>")[0])
            self.assertEqual(data["sync"]["repo"], "empresa/seg-aws")
            ia = st["items"]["f:" + a["id"]]
            self.assertEqual((ia["status"], ia["done"], ia["owner"]), ("open", False, "Ana"), "resolvido no GitHub e ainda detectado: reabre e mantém o responsável")
            self.assertGreater(ia["fat"]["status"], "2026-12-14T10:00:00+00:00")
            self.assertEqual(st["items"]["f:" + b["id"]]["status"], "doing", "em andamento continua")
            self.assertFalse(mini_validate(st, schema("audit-status.schema.json")))
            self.assertEqual(state["methods"], {"GET"}, "o build só lê do GitHub")
            # --gh-off remove a configuração
            r = subprocess.run([sys.executable, build, r2, "--gh-off"], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn('"sync"', read_text(rep).split('<script id="audit-data"')[1].split("</script>")[0])
            # de volta com a equipe, para o teste do navegador (test_19)
            r = subprocess.run([sys.executable, build, r2, "--gh-repo", "empresa/seg-aws", "--gh-api", api], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            srv.shutdown()
            srv.server_close()
            for k, v in zip(("NO_PROXY", "no_proxy"), old_np):
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.__class__.gh_report = rep

    def test_18_merge_by_field(self):
        """v6: duas pessoas no mesmo item (uma no status, outra na observação): as duas mudanças ficam."""
        import build_report
        x = {"items": {"f:1": {"done": True, "status": "done", "at": "2026-12-17T10:00:05Z", "by": "Ana", "note": "",
                               "fat": {"status": "2026-12-17T10:00:05Z"}}}, "log": [{"at": "2026-12-17T10:00:05Z", "k": "f:1", "action": "Aberto → Resolvido"}]}
        y = {"items": {"f:1": {"done": False, "status": "open", "at": "2026-12-17T10:00:09Z", "by": "Bruno", "note": "PR #12",
                               "fat": {"note": "2026-12-17T10:00:09Z"}}}, "log": [{"at": "2026-12-17T10:00:09Z", "k": "f:1", "action": "nota"}]}
        for order in ((x, y), (y, x)):
            m = build_report.merge_status(*order)["items"]["f:1"]
            self.assertEqual((m["status"], m["done"], m["note"]), ("done", True, "PR #12"))
        self.assertEqual(len(build_report.merge_status(x, y)["log"]), 2)
        old = {"items": {"f:2": {"done": True, "at": "2026-12-01T00:00:00Z"}}}
        new = {"items": {"f:2": {"done": False, "at": "2026-12-02T00:00:00Z", "fat": {"status": "2026-12-02T00:00:00Z"}}}}
        self.assertFalse(build_report.merge_status(old, new)["items"]["f:2"]["done"], "item sem 'fat' segue o mais recente")

    def test_19_browser_github_team(self):
        """v6: duas pessoas no navegador com um GitHub simulado (criação da branch, conflito de sha, junção por campo, leitura periódica)."""
        js = os.path.join(ROOT, "tests", "smoke_github.js")
        rep = getattr(self.__class__, "gh_report", None)
        if not rep or not shutil.which("node"):
            self.skipTest("Node.js indisponível ou test_17 não rodou")
        r = subprocess.run(["node", js, rep], capture_output=True, text=True, timeout=240)
        if r.returncode == 3:
            self.skipTest("Playwright/Chromium indisponível: " + r.stdout.strip()[:200])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def _clone_account(self, dst, acct, alias, folder="20261215-120000", big=False):
        """Copia a execução da conta falsa com outro id/alias (para o site com várias contas)."""
        run = os.path.join(dst, "audit-out", acct, folder)
        shutil.copytree(self.run_dir, run, ignore=shutil.ignore_patterns("raw"))
        for root, _, files in os.walk(run):
            for f in files:
                if f.endswith((".json", ".md")):
                    p = os.path.join(root, f)
                    write_text(p, read_text(p).replace(ACCOUNT, acct).replace("empresa-prod", alias))
        if big:  # conta grande: muitos caminhos da mesma regra e milhares de recursos no grafo
            P = read_json(os.path.join(run, "attack_paths_rules.json"))
            red = [p for p in P if p.get("group") == "red"][0]
            for i in range(600):
                P.append(dict(red, id=f"pz{i:012d}", title=red["title"] + f" #{i}", pair=None,
                              components=[dict(c, resource=f"{c.get('resource')}-{i}") for c in red.get("components") or []]))
            write_text(os.path.join(run, "attack_paths_rules.json"), json.dumps(P))
            G = read_json(os.path.join(run, "graph.json"))
            for i in range(1300):
                G["nodes"] += [{"id": f"elb:a{i}", "label": f"alb-{i}", "kind": "lb", "tier": 2, "sub": "ALB", "findings": []},
                               {"id": f"ec2:v{i}", "label": f"i-{i}", "kind": "compute", "tier": 3, "sub": "EC2", "findings": []}]
                G["edges"] += [{"s": "internet", "t": f"elb:a{i}", "label": "HTTPS"}, {"s": f"elb:a{i}", "t": f"ec2:v{i}", "label": "TG"}]
            write_text(os.path.join(run, "graph.json"), json.dumps(G))
        return run

    def test_20_site_many_accounts(self):
        """v6: site com várias contas. Cada conta numa pasta; a central é montada sem apagar nada; continuidade pelo site."""
        root = os.path.join(self.tmp, "site")
        os.makedirs(root)
        write_text(os.path.join(root, "audit-site.json"), json.dumps({
            "title": "Segurança AWS", "github": {"api": "https://github.empresa.local/api/v3", "repo": "seg/aws", "branch": "audit-status"},
            "produtos": {"222222222222": {"produto": "Pagamentos", "ambiente": "prd"}}}))
        build = [sys.executable, os.path.join(SCRIPTS, "build_report.py")]
        pub = [sys.executable, os.path.join(SCRIPTS, "publish_site.py"), "--site", "docs"]
        r1 = self._clone_account(root, "222222222222", "qualquer-nome")
        r2 = self._clone_account(root, "333333333333", "cadastro-hml", big=True)
        r3 = self._clone_account(root, "444444444444", "prd-logistica")
        for run in (r1, r2):
            r = subprocess.run(build + [run, "--site", "docs", "--no-gh-pull"], cwd=root, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(out["caminhos_agrupados"]["antes"] - out["caminhos_agrupados"]["depois"] >= 600, True, out)
        r = subprocess.run(pub, cwd=root, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        man = read_json(os.path.join(root, "docs", "contas.json"))
        self.assertEqual([a["id"] for a in man["accounts"]], ["333333333333", "222222222222"])  # ordem por produto
        by = {a["id"]: a for a in man["accounts"]}
        self.assertEqual((by["222222222222"]["produto"], by["222222222222"]["ambiente"]), ("Pagamentos", "prd"), "audit-site.json manda")
        self.assertEqual((by["333333333333"]["produto"], by["333333333333"]["ambiente"]), ("cadastro", "hom"), "alias produto-ambiente")
        self.assertEqual(man["sync"], {"api": "https://github.empresa.local/api/v3", "repo": "seg/aws", "branch": "audit-status"})
        self.assertTrue(os.path.exists(os.path.join(root, "docs", ".nojekyll")))
        portal = read_text(os.path.join(root, "docs", "index.html"))
        for tok in ("__DATA__", "__TITLE__", "/*__STYLE__*/"):
            self.assertNotIn(tok, portal)
        # terceira conta depois: a central ganha uma conta e as outras não mudam
        before = read_text(os.path.join(root, "docs", "contas", "222222222222", "index.html"))
        r = subprocess.run(build + [r3, "--site", "docs", "--no-gh-pull"], cwd=root, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        subprocess.run(pub, cwd=root, check=True, capture_output=True)
        man = read_json(os.path.join(root, "docs", "contas.json"))
        self.assertEqual(len(man["accounts"]), 3)
        self.assertEqual({a["id"]: (a["produto"], a["ambiente"]) for a in man["accounts"]}["444444444444"], ("logistica", "prd"))
        self.assertEqual(before, read_text(os.path.join(root, "docs", "contas", "222222222222", "index.html")))
        # continuidade a partir do site (outra pessoa, outra máquina): só a pasta docs/ existe
        rep = os.path.join(root, "docs", "contas", "222222222222", "index.html")
        h = read_text(rep)
        data = json.loads(h.split('<script id="audit-data" type="application/json">')[1].split("</script>")[0])
        self.assertEqual(data["site"]["root"], "../../")
        self.assertEqual(data["sync"]["api"], "https://github.empresa.local/api/v3")
        fid = [f for f in data["findings"] if not f.get("duplicate_of")][0]["id"]
        st = {"version": 2, "items": {"f:" + fid: {"done": True, "status": "done", "at": "2026-12-14T10:00:00+00:00", "by": "Ana",
                                                     "fat": {"status": "2026-12-14T10:00:00+00:00"}}}, "log": []}
        h = re.sub(r'(<script id="audit-status" type="application/json">).*?(</script>)', lambda m: m.group(1) + json.dumps(st) + m.group(2), h, flags=re.S)
        write_text(rep, h)
        shutil.rmtree(os.path.join(root, "audit-out", "222222222222"))
        r1b = self._clone_account(root, "222222222222", "qualquer-nome", folder="20261216-120000")
        r = subprocess.run(build + [r1b, "--site", "docs", "--no-gh-pull"], cwd=root, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        st2 = json.loads(read_text(rep).split('<script id="audit-status" type="application/json">')[1].split("</script>")[0])
        self.assertEqual(st2["items"]["f:" + fid]["status"], "open", "resolvido e ainda detectado: reabre usando o relatório do site")
        self.assertFalse(glob.glob(os.path.join(root, "docs", "**", "*anterior*"), recursive=True), "cópia anterior não vai para o site")
        self.assertTrue(glob.glob(os.path.join(root, "audit-out", "222222222222", "*-anterior.html")))
        # token no arquivo de configuração é recusado
        write_text(os.path.join(root, "audit-site.json"), json.dumps({"github": {"repo": "seg/aws", "token": "x"}}))
        r = subprocess.run(build + [r1b, "--site", "docs", "--no-gh-pull"], cwd=root, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("token", r.stderr)
        self.__class__.site_dir = os.path.join(root, "docs")

    def test_21_group_paths(self):
        """v6: caminhos da mesma regra viram um card; caminhos da IA ficam como estão; status e par migram para o grupo."""
        import build_report
        red = lambda i, sev: {"id": f"r{i}", "group": "red", "title": f"Escalada de privilégio: role r{i} consegue virar administrador",
                              "severity": sev, "technique": {"id": "T1098.001"}, "pair": f"b{i}", "account_id": "1", "detectable": "Parcial",
                              "components": [{"resource": f"role-{i}", "finding_id": f"f{i}"}]}
        blue = lambda i: {"id": f"b{i}", "group": "blue", "title": f"Detecção: escalada via r{i}", "severity": "MEDIUM",
                          "technique": {"id": "T1098.001"}, "pair": f"r{i}", "account_id": "1"}
        data = {"attack_paths": [red(1, "HIGH"), red(2, "CRITICAL"), red(3, "MEDIUM"), blue(1), blue(2), blue(3),
                                 {"id": "c1", "group": "correlation", "pattern": "corr.api", "title": "API a", "severity": "HIGH", "account_id": "1"},
                                 {"id": "c2", "group": "correlation", "pattern": "corr.api", "title": "API b", "severity": "LOW", "account_id": "1"},
                                 {"id": "ai1", "group": "red", "origin": "Análise IA", "title": "x", "technique": {"id": "T1098.001"}, "severity": "LOW", "account_id": "1"},
                                 {"id": "s1", "group": "correlation", "title": "único", "severity": "LOW", "account_id": "1"}]}
        st = {"items": {"p:r3": {"done": True, "status": "done", "at": "2026-12-10T00:00:00Z"}}}
        n = build_report.group_paths(data, st)
        self.assertEqual(n, 3)
        P = {p["id"]: p for p in data["attack_paths"]}
        self.assertIn("ai1", P)
        self.assertIn("s1", P)
        g = [p for p in data["attack_paths"] if p.get("grouped") and p["group"] == "red"][0]
        self.assertEqual((g["severity"], len(g["members"]), g["members"][0]["id"]), ("CRITICAL", 3, "r2"))
        self.assertTrue(g["title"].startswith("Escalada de privilégio") and "(3 casos)" in g["title"], g["title"])
        gb = [p for p in data["attack_paths"] if p.get("grouped") and p["group"] == "blue"][0]
        self.assertEqual((g["pair"], gb["pair"]), (gb["id"], g["id"]), "red e blue agrupados continuam ligados")
        self.assertTrue(st["items"]["p:" + g["id"]]["done"], "o grupo herda a marcação feita num caso")
        ga = [p for p in data["attack_paths"] if p.get("grouped") and p["group"] == "correlation"][0]
        self.assertEqual(ga["title"], "APIs com endpoints sem autenticação até o backend (2 casos)")
        self.assertEqual(build_report.group_paths({"attack_paths": [red(1, "LOW"), red(2, "LOW")]}, {"items": {}}, 0), 0)

    def test_22_browser_site(self):
        """v6: central e troca de conta servidas por HTTP (como no Pages); conta grande abre rápido."""
        site = getattr(self.__class__, "site_dir", None)
        js = os.path.join(ROOT, "tests", "smoke_site.js")
        if not site or not shutil.which("node"):
            self.skipTest("Node.js indisponível ou test_20 não rodou")
        import http.server
        import threading
        import functools
        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *a):
                pass
        H = functools.partial(Quiet, directory=site)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            env = dict(os.environ, NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
            r = subprocess.run(["node", js, f"http://127.0.0.1:{srv.server_address[1]}/"], capture_output=True, text=True, timeout=240, env=env)
        finally:
            srv.shutdown()
            srv.server_close()
        if r.returncode == 3:
            self.skipTest("Playwright/Chromium indisponível: " + r.stdout.strip()[:200])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_08_validate_ai_examples(self):
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "validate_ai.py"), self.run_dir], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_09_validate_ai_rejects_bad(self):
        bad = os.path.join(self.tmp, "bad")
        shutil.copytree(self.run_dir, bad)
        with open(os.path.join(bad, "ai", "relatorio.html"), "w") as fh:
            fh.write("<html></html>")
        with open(os.path.join(bad, "ai", "attack_paths.json"), "w") as fh:
            json.dump([{"title": "x", "severity": "ALTA"}], fh)
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "validate_ai.py"), bad], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("arquivo inesperado", r.stdout)

    def test_10_build_report_and_status(self):
        st = {"version": 1, "items": {"f:abc": {"done": True, "at": "2026-12-01T10:00:00Z", "by": "teste", "label": "x"}}}
        self.assertFalse(mini_validate(st, schema("audit-status.schema.json")))
        sp = os.path.join(self.tmp, "audit-status.json")
        with open(sp, "w") as fh:
            json.dump(st, fh)
        out = os.path.join(self.tmp, "relatorio.html")
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "build_report.py"), self.run_dir, "--out", out, "--status", sp],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out, encoding="utf-8") as fh:
            html = fh.read()
        for token in ("__DATA__", "__STATUS__", "__TITLE__"):
            self.assertNotIn(token, html, f"placeholder {token} não foi substituído")
        self.assertIn('"f:abc"', html)
        data = json.loads(html.split('<script id="audit-data" type="application/json">')[1].split("</script>")[0])
        for k in ("findings", "exposure", "gateways", "graph", "attack_paths", "versions", "runs"):
            self.assertIn(k, data)
        self.assertGreater(len(data["graph"]["nodes"]), 20)
        self.__class__.report = out

    def test_11_browser_smoke(self):
        js = os.path.join(ROOT, "tests", "smoke_browser.js")
        rep = getattr(self.__class__, "report", None)
        if not rep or not shutil.which("node"):
            self.skipTest("Node.js indisponível")
        r = subprocess.run(["node", js, rep], capture_output=True, text=True, timeout=180)
        if r.returncode == 3:
            self.skipTest("Playwright/Chromium indisponível: " + r.stdout.strip()[:200])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2 if "-v" in sys.argv else 1, argv=[sys.argv[0]])
