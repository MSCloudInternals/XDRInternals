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
    let requestBody;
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
            runtime: {
                sendMessage(_message, callback) {
                    callback(requestBody === undefined ? null : { success: true, body: JSON.stringify(requestBody) });
                }
            }
        }
    });
    vm.runInContext(readFileSync(join(folder, 'panel.js'), 'utf8'), context);
    await new Promise(resolve => setImmediate(resolve));

    return {
        fetchFile,
        render(method, url, body) {
            requestBody = body;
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

    test(`${browser} preserves the method and URL of saved-function captures`, async () => {
        const { fetchFile, render } = await loadPanel(browser);
        const base = 'https://security.microsoft.com/apiproxy';
        const restored = `${base}/hunting/huntingService/savedFunctions`;
        const legacy = `${base}/mtp/huntingService/savedFunctions`;
        const detail = `${base}/mtp/huntingService/functions/defender/savedfunctions/42`;
        const getter = 'Get-XdrAdvancedHuntingFunction';
        const creator = 'New-XdrAdvancedHuntingFunction';
        const mappings = await (await fetchFile('CmdletApiMapping.json')).json();
        assert.deepEqual(mappings.find(mapping => mapping.ApiUri === restored), {
            Cmdlet: getter, ApiUri: restored, Method: 'GET', Query: '', Parameters: {}
        });

        assert.equal(render('GET', restored), `# ${getter}\n${getter}`);
        for (const [method, url] of [
            ['POST', restored],
            ['GET', `${restored}/42`],
            ['PATCH', `${restored}/42`],
            ['DELETE', `${restored}/42`],
            ['GET', `${restored}?pageIndex=2&filter=a%2Bb`],
            ['GET', legacy]
        ]) {
            assert.equal(render(method, url), `Invoke-XdrRestMethod -Uri "${url}" -Method "${method}"`);
        }

        const body = { Name: 'Synthetic', Body: 'print 1' };
        assert.equal(render('POST', legacy, body), `# ${creator}\n${creator} -KQLQuery "print 1" -Name "Synthetic"`);
        assert.equal(render('GET', detail), `Invoke-XdrRestMethod -Uri "${detail}" -Method "GET"`);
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

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} replays only the automated investigation settings GET by name`, async () => {
        const { render } = await loadPanel(browser);
        const url = 'https://security.microsoft.com/apiproxy/mtp/autoIr/ui/admin/advanced';
        const cmdlet = 'Get-XdrEndpointConfigurationAutomatedInvestigation';

        assert.equal(render('GET', url), `# ${cmdlet}\n${cmdlet}`);
        for (const [method, route] of [
            ['POST', url], ['PATCH', url], ['GET', `${url}?other=1`]
        ]) {
            assert.equal(render(method, route), `Invoke-XdrRestMethod -Uri "${route}" -Method "${method}"`);
        }
    });

    test(`${browser} replays only the supported automated investigation exclusion GETs by name`, async () => {
        const { render } = await loadPanel(browser);
        const base = 'https://security.microsoft.com/apiproxy/mtp/autoIr';
        const cmdlet = 'Get-XdrEndpointConfigurationAutomatedInvestigationExclusion';
        const acl = `${base}/acl/all`;
        const folder = `${base}/folder_exclusion/all`;

        for (const [url, type] of [
            [`${acl}?type=memory_content`, 'MemoryContent'],
            [`${folder}?page_size=99999&type=folder`, 'Folder'],
            [`${folder}?type=folder&page_size=99999`, 'Folder']
        ]) {
            assert.equal(render('GET', url), `# ${cmdlet}\n${cmdlet} -Type "${type}"`);
        }

        for (const [method, url] of [
            ['POST', `${acl}?type=memory_content`],
            ['GET', acl],
            ['GET', `${acl}?type=folder`],
            ['GET', `${acl}?type=memory_content&type=memory_content`],
            ['GET', `${acl}?type=memory_content&scroll=synthetic`],
            ['GET', `${folder}?type=folder`],
            ['GET', `${folder}?page_size=100&type=folder`]
        ]) {
            assert.equal(render(method, url), `Invoke-XdrRestMethod -Uri "${url}" -Method "${method}"`);
        }
    });
}
