// smoke_browser.js - abre o relatorio num Chromium headless e confere que nada quebra.
// Uso: node tests/smoke_browser.js relatorio.html
// Saida: 0 = ok, 1 = falha, 3 = Playwright/Chromium indisponivel (o teste e pulado).
// Variaveis opcionais: PLAYWRIGHT_MODULE (caminho do playwright/playwright-core), CHROMIUM_PATH (executavel).
const path = require("path");
let pw = null;
for (const m of [process.env.PLAYWRIGHT_MODULE, "playwright", "playwright-core", "@playwright/test"].filter(Boolean)) {
  try { pw = require(m); break; } catch (e) {}
}
if (!pw) { console.log("playwright não encontrado"); process.exit(3); }
(async () => {
  let browser;
  try { browser = await pw.chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}); }
  catch (e) { console.log("chromium indisponível: " + e.message.split("\n")[0]); process.exit(3); }
  const errs = [];
  const ctx = await browser.newContext({ viewport: { width: 1366, height: 900 } });
  const p = await ctx.newPage();
  p.on("pageerror", e => errs.push("pageerror: " + e.message));
  p.on("console", m => { if (m.type() === "error") errs.push("console: " + m.text()); });
  await p.goto("file://" + path.resolve(process.argv[2]));
  for (const t of ["overview", "findings", "paths", "graph", "exposure", "versions", "coverage", "done"]) {
    await p.click(`nav.tabs button[data-tab=${t}]`); await p.waitForTimeout(150);
  }
  const before = parseInt((await p.textContent("#cnt-done")).trim() || "0", 10);
  await p.click("nav.tabs button[data-tab=findings]");
  await p.locator("#fbody select.stsel").first().selectOption("done"); await p.waitForTimeout(100);  // v6: status no lugar do checkbox
  await p.reload(); await p.waitForTimeout(200);
  const after = parseInt((await p.textContent("#cnt-done")).trim() || "0", 10);
  if (after !== before + 1) errs.push(`progresso não persistiu no navegador (antes=${before}, depois=${after})`);
  // v6: responsável e status "Em andamento" pelo detalhe do achado
  await p.click("nav.tabs button[data-tab=findings]");
  await p.locator("#fbody tr.row td.prob").first().click(); await p.waitForTimeout(100);
  await p.locator("#fbody tr.detail input.owner").fill("Teste"); await p.locator("#fbody tr.detail input.owner").press("Tab"); await p.waitForTimeout(100);
  const own = await p.evaluate(() => Object.values(window.__audit.ST().items).some(v => v.owner === "Teste"));
  if (!own) errs.push("responsável não foi salvo");
  // v5: modo Fluxos das Correlações
  await p.click("nav.tabs button[data-tab=graph]"); await p.waitForTimeout(200);
  if ((await p.locator("#flows .fnode").count()) < 3) errs.push("modo Fluxos não desenhou as caixas");
  await p.click("nav.tabs button[data-tab=overview]");
  // v5: Salvar no arquivo, com o seletor de arquivos do Chrome simulado (o headless não abre a janela)
  const fs = require("fs"); const txt = fs.readFileSync(path.resolve(process.argv[2]), "utf8");
  await p.evaluate(t => { window.__w = null; window.__audit.FS.can = true; window.showOpenFilePicker = async () => [{ getFile: async () => ({ text: async () => t }),
    queryPermission: async () => "granted", requestPermission: async () => "granted",
    createWritable: async () => { let b = ""; return { write: async d => { b += d; }, close: async () => { window.__w = b; } }; } }]; }, txt);
  await p.click("#saveBtn"); await p.waitForTimeout(400);
  const w = await p.evaluate(() => window.__w || "");
  if (!/id="audit-status"/.test(w) || !/"done":true/.test(w)) errs.push("Salvar no arquivo não gravou o progresso no HTML");
  await p.click("button.help[data-help=lacunas]");
  if (!(await p.isVisible("#helpPop"))) errs.push("popup de ajuda não abriu");
  await browser.close();
  if (errs.length) { console.log(errs.join("\n")); process.exit(1); }
  console.log("ok"); process.exit(0);
})();
