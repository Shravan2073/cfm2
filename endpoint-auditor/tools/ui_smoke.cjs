/* Real-browser interaction checks. Uses an existing Playwright install, no download. */
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { chromium } = require(process.env.AUDITOR_PLAYWRIGHT || 'playwright');

(async () => {
  const browser = await chromium.launch({headless:true, ...(process.env.AUDITOR_CHROME ? {executablePath:process.env.AUDITOR_CHROME} : {})});
  const page = await browser.newPage({viewport:{width:1440,height:1100},deviceScaleFactor:1,reducedMotion:'reduce'});
  const errors = [];
  let expectingValidationError = false;
  page.on('pageerror',error => errors.push(error.message));
  page.on('console',msg => {
    // The invalid-import test deliberately receives HTTP 422 and verifies its UI.
    if (msg.type() === 'error' && !(expectingValidationError && msg.text().includes('status of 422'))) errors.push(msg.text());
  });
  const output = path.resolve('output/ui'); fs.mkdirSync(output,{recursive:true});
  let checks = 0;
  const check = (condition,message) => { assert.ok(condition,message); checks++; };
  try {
    await page.goto(process.env.AUDITOR_URL || 'http://127.0.0.1:8765');
    await page.getByRole('heading',{name:'Fleet overview',exact:true}).waitFor();
    check(await page.locator('.stat-value').first().innerText() === '83.3\n%', 'reference baseline is correct');
    check((await page.locator('.stat-value').nth(1).innerText()).startsWith('10'), 'ten real matched findings');
    await page.screenshot({path:path.join(output,'desktop.png'),fullPage:true});
    check(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth),'desktop has no page overflow');

    await page.getByRole('link',{name:/^Vulnerabilities/}).click();
    await page.getByRole('button',{name:/^Exploited/}).click();
    check(await page.locator('tbody tr').count() === 2,'exploited filter selects two findings');
    await page.locator('tbody tr').first().click();
    check(await page.locator('#drawer').isVisible(),'evidence drawer opens');
    check((await page.locator('#drawer').innerText()).includes('Matched affected range'),'drawer contains range evidence');
    await page.keyboard.press('Escape');
    await page.getByRole('button',{name:/^All findings/}).click();
    await page.locator('[data-filter=asset]').selectOption('A5');
    check(await page.locator('tbody tr').count() === 1,'endpoint filter is applied');
    await page.locator('[data-filter=asset]').selectOption('all');

    await page.getByRole('link',{name:'Application control',exact:true}).click();
    await page.locator('#table-query').fill('pinned');
    check(await page.locator('tbody tr').count() === 4,'search finds the four pinned cases');
    await page.locator('tbody tr').first().click();
    check((await page.locator('#drawer').innerText()).includes('HASH_MISMATCH_TAMPER'),'reference detail includes reason');
    await page.keyboard.press('Escape');

    await page.getByRole('link',{name:'Endpoints 8',exact:true}).click();
    check(await page.locator('.endpoint-card').count() === 8,'all eight endpoint cards render');
    await page.getByRole('link',{name:'Patch planner',exact:true}).click();
    check(await page.locator('.patch-card').count() === 7,'seven branch-aware proposals render');
    check((await page.locator('#app').innerText()).includes('not an optimized schedule'),'scheduler limitation is visible');
    await page.getByRole('link',{name:'Baseline audit',exact:true}).click();
    check(await page.locator('tbody tr').count() === 15,'all fifteen checklist definitions render');

    await page.getByRole('button',{name:'Import dataset',exact:true}).click();
    const initial = await (await page.request.get(new URL('/api/data',page.url()).href)).json();
    const invalid = structuredClone(initial.inputs); invalid.inventory[0].sha256 = 'bad';
    await page.locator('#file-input').setInputFiles({name:'invalid.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(invalid))});
    expectingValidationError = true;
    await page.getByRole('button',{name:'Validate & match',exact:true}).click();
    await page.locator('.error-list').waitFor();
    check((await page.locator('.error-list').innerText()).includes('sha256'),'invalid input error is visible');
    expectingValidationError = false;

    const imported = structuredClone(initial.inputs);
    imported.inventory[0].signer = '<script>window.__hostile = true</script>|`\n\u202e';
    await page.locator('#file-input').setInputFiles({name:'dataset.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(imported))});
    await page.getByRole('button',{name:'Validate & match',exact:true}).click();
    await page.locator('#modal').waitFor({state:'hidden'});
    check((await page.locator('.source-tag').innerText()).includes('Imported dataset'),'successful import switches dataset source');
    check((await page.locator('.stat-value').first().innerText()).includes('—'),'import never fabricates a baseline score');
    await page.getByRole('link',{name:'Application control',exact:true}).click();
    await page.locator('#table-query').fill('alpha:browser');
    await page.locator('tbody tr').first().click();
    check((await page.locator('#drawer').innerText()).includes('<script>window.__hostile'), 'hostile signer is displayed literally');
    check(await page.evaluate(()=>window.__hostile === undefined),'hostile script never executes');
    check(await page.locator('#drawer script').count() === 0,'hostile input does not create a script element');
    await page.keyboard.press('Escape');

    await page.getByRole('button',{name:'Export report',exact:true}).click();
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button',{name:/Complete workspace/}).click();
    const download = await downloadPromise; const filename = path.join(output,download.suggestedFilename());
    await download.saveAs(filename);
    check(JSON.parse(fs.readFileSync(filename,'utf8')).source === 'imported','JSON download contains the actual imported workspace');
    await page.keyboard.press('Escape');

    await page.setViewportSize({width:390,height:844});
    await page.getByRole('button',{name:'Toggle navigation'}).click();
    await page.getByRole('link',{name:'Fleet overview',exact:true}).click();
    await page.reload();
    await page.getByRole('heading',{name:'Fleet overview',exact:true}).waitFor();
    await page.screenshot({path:path.join(output,'mobile.png'),fullPage:true});
    check(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth),'mobile has no page overflow');
    await page.getByRole('button',{name:'Toggle navigation'}).click();
    await page.waitForFunction(()=>document.querySelector('.sidebar').getBoundingClientRect().left === 0);
    check(await page.locator('.sidebar').evaluate(el=>el.getBoundingClientRect().left === 0),'mobile navigation opens');
    await page.getByRole('link',{name:/^Vulnerabilities/}).click();
    check(!(await page.locator('.sidebar').getAttribute('class')).includes('open'),'mobile navigation closes after selection');
    check(errors.length === 0,`no browser errors: ${errors.join('; ')}`);
    const summary = {status:'PASS',checks,browser:'Chromium',viewports:['1440x1100','390x844'],console_errors:errors};
    fs.writeFileSync(path.join(output,'smoke-results.json'),JSON.stringify(summary,null,2)+'\n');
    console.log(JSON.stringify(summary,null,2));
  } finally { await browser.close(); }
})().catch(error=>{console.error(error);process.exitCode=1;});
