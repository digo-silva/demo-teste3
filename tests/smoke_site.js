// smoke_site.js - v6: site com varias contas servido por HTTP (como no GitHub Pages).
// Uso: node tests/smoke_site.js http://127.0.0.1:PORTA/   (a pasta servida e a do --site, com index.html e contas/)
// Saida: 0 = ok, 1 = falha, 3 = Playwright/Chromium indisponivel (o teste e pulado).
let pw = null;
for (const m of [process.env.PLAYWRIGHT_MODULE, "playwright", "playwright-core", "@playwright/test"].filter(Boolean)) {
  try { pw = require(m); break; } catch (e) {}
}
if (!pw) { console.log("playwright não encontrado"); process.exit(3); }
const BASE = process.argv[2];
(async () => {
  let browser;
  try { browser = await pw.chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}); }
  catch (e) { console.log("chromium indisponível: " + e.message.split("\n")[0]); process.exit(3); }
  const errs = [], fail = m => errs.push(m);
  const ctx = await browser.newContext({ viewport: { width: 1366, height: 900 } });
  const p = await ctx.newPage();
  p.on("pageerror", e => fail("pageerror: " + e.message));
  p.on("console", m => { if (m.type() === "error") fail("console: " + m.text()); });
  try {
    // central
    await p.goto(BASE + "index.html"); await p.waitForTimeout(300);
    const cells = await p.locator("a.cell").count();
    if (cells !== 3) fail(`central deveria ter 3 contas, tem ${cells}`);
    const opts = await p.locator("#pSel option").count();
    if (opts !== 4) fail(`lista da central deveria ter 3 contas + "Abrir uma conta", tem ${opts}`);
    // abrir a conta grande pela lista suspensa
    const big = await p.locator('#pSel option', { hasText: "cadastro-hml" }).getAttribute("value");
    await Promise.all([p.waitForNavigation(), p.selectOption("#pSel", big)]);
    if (!/contas\/333333333333\//.test(p.url())) fail("lista da central não abriu a conta: " + p.url());
    await p.waitForFunction(() => document.querySelectorAll("#acctSel option").length >= 3, null, { timeout: 5000 }).catch(() => fail("lista de contas do relatório não carregou contas.json"));
    if (await p.locator("#acctNav").isHidden()) fail("navegação entre contas escondida no relatório do site");
    // conta grande: caminhos agrupados e paginados
    let t0 = Date.now();
    await p.click("nav.tabs button[data-tab=paths]"); await p.waitForTimeout(50);
    const tPaths = Date.now() - t0;
    if (tPaths > 3000) fail(`aba Caminhos lenta: ${tPaths} ms`);
    const grp = p.locator(".path .grpnote").first();
    if (!(await grp.count())) fail("caminho agrupado não apareceu");
    const card = p.locator(".path", { has: p.locator("[data-mem]") }).first();
    const rows0 = await card.locator("table.mem tbody tr").count();
    if (rows0 !== 15) fail(`lista de casos deveria começar com 15, tem ${rows0}`);
    await card.locator("[data-mem]").click(); await p.waitForTimeout(100);
    const rows1 = await p.locator(".path", { has: p.locator("table.mem tbody tr:nth-child(16)") }).first().locator("table.mem tbody tr").count();
    if (rows1 !== 30) fail(`"Mostrar mais" deveria levar a 30 casos, tem ${rows1}`);
    // correlações: fluxos e mapa com limite
    t0 = Date.now();
    await p.click("nav.tabs button[data-tab=graph]"); await p.waitForTimeout(50);
    await p.click("#gMode button[data-m=map]"); await p.waitForTimeout(100);
    const tMap = Date.now() - t0;
    if (tMap > 4000) fail(`mapa lento: ${tMap} ms`);
    if (await p.locator("#gNote").isHidden()) fail("aviso de limite do mapa não apareceu numa conta com milhares de recursos");
    await p.click("#gMode button[data-m=flow]");
    // trocar de conta pela lista do relatório
    await Promise.all([p.waitForNavigation(), p.selectOption("#acctSel", "222222222222")]);
    if (!/contas\/222222222222\//.test(p.url())) fail("troca de conta não navegou: " + p.url());
    const home = await p.getAttribute("#homeLink", "href");
    if (home !== "../../index.html") fail("link Todas as contas errado: " + home);
    console.log(`ok: caminhos ${tPaths} ms, mapa ${tMap} ms`);
  } catch (e) { fail("exceção: " + e.message.split("\n")[0]); }
  await browser.close();
  if (errs.length) { console.log("FALHAS:\n" + errs.join("\n")); process.exit(1); }
  process.exit(0);
})();
