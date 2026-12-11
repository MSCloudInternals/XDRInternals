const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

async function loadPanel(browser) {
    const folder = join(__dirname, '..', '..', browser);
    const element = () => ({ style: {}, appendChild() {}, addEventListener() {} });
    const fetchFile = async file => new Response(readFileSync(join(folder, file)));
    let onRequestFinished;
    const context = vm.createContext({
        URL,
        URLSearchParams,
        console,
        fetch: fetchFile,
        document: { getElementById: element, createElement: element },
        chrome: {
            devtools: { network: { onRequestFinished: {
                addListener(listener) { onRequestFinished = listener; }
            } } },
            runtime: { sendMessage(_message, callback) { callback(null); } }
        }
    });
    vm.runInContext(readFileSync(join(folder, 'panel.js'), 'utf8'), context);
    await new Promise(resolve => setImmediate(resolve));

    return {
        fetchFile,
        render(method, url) {
            onRequestFinished({ request: { method, url } });
            return vm.runInContext('generatePowerShellCode(capturedRequests.at(-1))', context);
        }
    };
}

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} matches all attack disruption exclusion routes`, async () => {
        const { fetchFile, render } = await loadPanel(browser);
        const cmdlet = 'Get-XdrEndpointConfigurationAttackDisruptionExclusion';
        const mappings = (await (await fetchFile('CmdletApiMapping.json')).json())
            .filter(mapping => mapping.Cmdlet === cmdlet);
        assert.equal(mappings.length, 3);

        for (const [path, type] of [
            ['IP', 'IP'],
            ['DeviceTag', 'DeviceTag'],
            ['deviceTag/default', 'DefaultDeviceTag']
        ]) {
            const url = `https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/${path}`;
            assert.equal(mappings.find(mapping => mapping.ApiUri === url)?.Parameters.Type, `fixed:${type}`);
            const code = render('GET', url);
            assert.equal(code, `# ${cmdlet}\n${cmdlet} -Type "${type}"`, path);
        }
    });

    test(`${browser} renders unified detection rule captures with the matching command`, async () => {
        const { render } = await loadPanel(browser);
        const route = 'https://security.microsoft.com/apiproxy/hunting/huntingService/rules/unified';
        const query = 'pageIndex=1&pageSize=10000&sortOrder=Ascending&isUnifiedRulesListEnabled=true';
        const url = `${route}?${query}`;
        const cmdlet = 'Get-XdrAdvancedHuntingUnifiedDetectionRules';
        assert.equal(render('GET', url), `# ${cmdlet}\n${cmdlet}`);
        assert.equal(render('GET', `${route}?${query.split('&').reverse().join('&')}`), `# ${cmdlet}\n${cmdlet}`);

        for (const otherUrl of [
            route,
            url.replace('pageIndex=1', 'pageIndex=2'),
            url.replace('pageSize=10000', 'pageSize=3'),
            url.replace('Ascending', 'Descending'),
            url.replace('Enabled=true', 'Enabled=false'),
            `${url}&pageSize=3`,
            `${url}&filter=enabled`
        ]) {
            assert.equal(render('GET', otherUrl), `Invoke-XdrRestMethod -Uri "${otherUrl}" -Method "GET"`);
        }

        assert.equal(render('POST', url), `Invoke-XdrRestMethod -Uri "${url}" -Method "POST"`);
    });
}
