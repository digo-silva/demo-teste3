// smoke_github.js - v6: duas pessoas no mesmo relatorio com um GitHub SIMULADO (nenhuma chamada sai da maquina).
// Uso: node tests/smoke_github.js relatorio.html   (o relatorio precisa ter sido gerado com --gh-repo)
// Saida: 0 = ok, 1 = falha, 3 = Playwright/Chromium indisponivel (o teste e pulado).
// Confere: criacao da branch e do arquivo na primeira gravacao, leitura pela outra pessoa, conflito de sha
// com nova tentativa, juncao por campo no mesmo item, leitura periodica com 304 e bloqueio de repositorio publico.
const fs = require("fs");
const path = require("path");
let pw = null;
for (const m of [process.env.PLAYWRIGHT_MODULE, "playwright", "playwright-core", "@playwright/test"].filter(Boolean)) {
  try { pw = require(m); break; } catch (e) {}
}
if (!pw) { console.log("playwright não encontrado"); process.exit(3); }

const rep = path.resolve(process.argv[2]);
const html = fs.readFileSync(rep, "utf8");
const DATA = JSON.parse(html.split('<script id="audit-data" type="application/json">')[1].split("</script>")[0]);
if (!DATA.sync) { console.log("relatório sem DATA.sync (gere com --gh-repo)"); process.exit(1); }
const API = DATA.sync.api.replace(/\/+$/, "");
const REPO = "/repos/" + DATA.sync.repo;

// ------------------------------------------------------------------ GitHub falso (em memória)
const G = { branches: { main: "c0" }, files: {}, commits: [], conflicts: 0, inject: 0, puts: 0, notMod: 0, created: 0, isPublic: false,
            tokens: { tokA: "ana-gh", tokB: "bruno-gh" } };
let shaN = 0;
async function handler(route) {
  const req = route.request(), u = new URL(req.url()), p = decodeURIComponent(u.pathname), m = req.method();
  const H = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "*", "Access-Control-Expose-Headers": "ETag",
              "Access-Control-Allow-Methods": "GET,PUT,POST,OPTIONS", "Content-Type": "application/json" };
  const send = (status, obj, extra) => route.fulfill({ status, headers: Object.assign({}, H, extra || {}), body: obj == null ? "" : JSON.stringify(obj) });
  if (m === "OPTIONS") return send(204, null);
  const login = G.tokens[(req.headers()["authorization"] || "").replace("Bearer ", "")];
  if (!login) return send(401, { message: "Bad credentials" });
  if (p === "/user") return send(200, { login });
  if (p === REPO && m === "GET") return send(200, { private: !G.isPublic, visibility: G.isPublic ? "public" : "internal", default_branch: "main" });
  let mm;
  if ((mm = p.match(/\/branches\/(.+)$/))) return G.branches[mm[1]] ? send(200, { name: mm[1] }) : send(404, { message: "Branch not found" });
  if ((mm = p.match(/\/git\/ref\/heads\/(.+)$/))) return G.branches[mm[1]] ? send(200, { object: { sha: G.branches[mm[1]] } }) : send(404, {});
  if (p.endsWith("/git/refs") && m === "POST") {
    const b = JSON.parse(req.postData()), name = b.ref.replace("refs/heads/", "");
    if (G.branches[name]) return send(422, { message: "Reference already exists" });
    G.branches[name] = b.sha; G.created++; return send(201, { ref: b.ref });
  }
  if ((mm = p.match(/\/contents\/(.+)$/))) {
    const fp = mm[1];
    if (m === "GET") {
      const br = u.searchParams.get("ref");
      if (!G.branches[br]) return send(404, { message: "No commit found for the ref" });
      const f = G.files[br + "|" + fp]; if (!f) return send(404, { message: "Not Found" });
      const et = '"' + f.sha + '"';
      if (req.headers()["if-none-match"] === et) { G.notMod++; return send(304, null, { ETag: et }); }
      return send(200, { sha: f.sha, size: f.content.length, content: Buffer.from(f.content).toString("base64") }, { ETag: et });
    }
    if (m === "PUT") {
      G.puts++;
      const b = JSON.parse(req.postData()), key = b.branch + "|" + fp, f = G.files[key];
      if (!G.branches[b.branch]) return send(404, { message: "Branch not found" });
      if (G.inject > 0) { G.inject--; G.conflicts++; return send(409, { message: "is at x but expected y" }); }
      if (f && !b.sha) { G.conflicts++; return send(422, { message: "sha wasn't supplied" }); }
      if (f && b.sha !== f.sha) { G.conflicts++; return send(409, { message: "does not match" }); }
      const sha = "s" + (++shaN);
      G.files[key] = { sha, content: Buffer.from(b.content, "base64").toString("utf8") };
      G.commits.push({ by: login, message: b.message });
      return send(f ? 200 : 201, { content: { sha } });
    }
  }
  return send(404, { message: "Not Found" });
}
const remote = () => { const f = G.files[DATA.sync.branch + "|" + DATA.sync.path]; return f ? JSON.parse(f.content) : null; };

(async () => {
  let browser;
  try { browser = await pw.chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}); }
  catch (e) { console.log("chromium indisponível: " + e.message.split("\n")[0]); process.exit(3); }
  const errs = [];
  const fail = m => errs.push(m);
  async function person(name, tok) {
    const ctx = await browser.newContext({ viewport: { width: 1366, height: 900 } });
    await ctx.route(API + "/**", handler);
    await ctx.addInitScript(({ api, tok, name }) => { if (!localStorage.getItem("aws-audit-settings")) localStorage.setItem("aws-audit-settings", JSON.stringify({ name, tokens: { [api]: tok } })); }, { api: API, tok, name });
    const p = await ctx.newPage();
    p.on("pageerror", e => fail(`${name} pageerror: ${e.message}`));
    p.on("console", m => { if (m.type() === "error" && !/Failed to load resource/.test(m.text())) fail(`${name} console: ${m.text()}`); });
    await p.goto("file://" + rep);
    return p;
  }
  const settled = p => p.waitForFunction(() => { const s = window.__audit.gh.state; return s.last && !s.dirty && !s.busy; }, null, { timeout: 20000 });
  const item = (p, k) => p.evaluate(k => window.__audit.ST().items[k] || null, k);
  try {
    const live = DATA.findings.filter(f => !f.duplicate_of);
    const [k2, k3, k4] = [live[2], live[3], live[4]].map(f => "f:" + f.id);

    // 1. Ana abre: o arquivo ainda não existe; o status embutido no relatório é gravado e cria branch + arquivo
    const A = await person("Ana", "tokA");
    await settled(A);
    if (G.created !== 1) fail(`branch ${DATA.sync.branch} deveria ser criada uma vez (criada ${G.created})`);
    if (!remote()) fail("arquivo de status não foi criado na primeira gravação");
    const hdrA = await A.textContent("#saveBtn");
    if (!/Sincronizado/.test(hdrA)) fail("cabeçalho deveria mostrar Sincronizado: " + hdrA);

    // 2. Bruno abre e vê o mesmo status
    const B = await person("Bruno", "tokB");
    await settled(B);
    const nA = Object.keys(remote().items).length, nB = await B.evaluate(() => Object.keys(window.__audit.ST().items).length);
    if (nB < nA) fail(`Bruno deveria ver ${nA} itens, vê ${nB}`);

    // 3. Os dois gravam ao mesmo tempo em itens diferentes, com um conflito de sha forçado
    G.inject = 1;
    await Promise.all([A.evaluate(k => window.__audit.setStatus(k, "done"), k2), B.evaluate(k => window.__audit.setStatus(k, "fp"), k3)]);
    await Promise.all([settled(A), settled(B)]);
    let r = remote();
    if (!(r.items[k2] && r.items[k2].status === "done")) fail("gravação da Ana se perdeu");
    if (!(r.items[k3] && r.items[k3].status === "fp")) fail("gravação do Bruno se perdeu");
    if (G.conflicts < 1) fail("o conflito de sha não foi exercitado");

    // 4. Mesmo item: Ana muda o status, Bruno (sem ter lido ainda) escreve a observação. As duas ficam.
    await A.evaluate(k => window.__audit.setStatus(k, "doing"), k4); await settled(A);
    await B.evaluate(k => window.__audit.setNote(k, "PR #7 aberto"), k4); await settled(B);
    r = remote();
    const f4 = r.items[k4] || {};
    if (f4.status !== "doing" || f4.note !== "PR #7 aberto" || f4.owner !== "Ana") fail("junção por campo falhou: " + JSON.stringify(f4));
    if (r.log.filter(e => e.k === k4).length < 2) fail("histórico deveria ter as duas ações no mesmo item");

    // 5. Ana lê de novo (como a leitura de 60 s): recebe a observação do Bruno e o aviso
    await A.evaluate(() => window.__audit.gh.pull(false)); await settled(A);
    const a4 = await item(A, k4);
    if (!a4 || a4.note !== "PR #7 aberto" || a4.status !== "doing") fail("Ana não recebeu a mudança do Bruno: " + JSON.stringify(a4));
    const toast = await A.textContent("#toast");
    if (!/Bruno/.test(toast)) fail("aviso de alteração do colega não apareceu: " + toast);

    // 6. Leitura sem mudanças usa If-None-Match e recebe 304
    const nm = G.notMod;
    await A.evaluate(() => window.__audit.gh.pull(false)); await A.evaluate(() => window.__audit.gh.pull(false));
    if (G.notMod < nm + 1) fail("leitura periódica deveria usar ETag (304)");

    // 7. Commits no nome de cada um; token nunca no JSON
    const who = new Set(G.commits.map(c => c.by));
    if (!who.has("ana-gh") || !who.has("bruno-gh")) fail("commits deveriam sair no nome de cada pessoa: " + [...who]);
    const raw = G.files[DATA.sync.branch + "|" + DATA.sync.path].content;
    if (/tokA|tokB/.test(raw)) fail("token apareceu no JSON de status");
    if (!/"accounts"/.test(raw)) fail("JSON de status deveria trazer as contas");

    // 8. Repositório público: não grava
    G.isPublic = true; const puts = G.puts;
    const C = await person("Carla", "tokA");
    await C.waitForFunction(() => /bloqueado/.test(document.querySelector("#saveBtn").textContent), null, { timeout: 10000 });
    await C.evaluate(k => window.__audit.setStatus(k, "blocked"), k2); await C.waitForTimeout(2500);
    if (G.puts !== puts) fail("gravou em repositório público");
    G.isPublic = false;
  } catch (e) { fail("exceção: " + e.message.split("\n")[0]); }
  await browser.close();
  if (errs.length) { console.log("FALHAS:\n" + errs.join("\n")); process.exit(1); }
  console.log(`ok: ${G.commits.length} commits, ${G.conflicts} conflito(s) resolvido(s), ${G.notMod} leitura(s) 304`);
  process.exit(0);
})();
