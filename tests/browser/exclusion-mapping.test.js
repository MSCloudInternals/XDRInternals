const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} matches all attack disruption exclusion routes`, async () => {
        const folder = join(__dirname, '..', '..', browser);
        const element = () => ({ style: {}, appendChild() {}, addEventListener() {} });
        let onRequestFinished;
        const context = vm.createContext({
            URL,
            console,
            fetch: async file => new Response(readFileSync(join(folder, file))),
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

        for (const [path, type] of [
            ['IP', 'IP'],
            ['DeviceTag', 'DeviceTag'],
            ['deviceTag/default', 'DefaultDeviceTag']
        ]) {
            onRequestFinished({ request: {
                method: 'GET',
                url: `https://security.microsoft.com/apiproxy/mtp/disrupt/api/exclusions/${path}`
            } });
            const code = vm.runInContext('generatePowerShellCode(capturedRequests.at(-1))', context);
            const cmdlet = 'Get-XdrEndpointConfigurationAttackDisruptionExclusion';
            assert.equal(code, `# ${cmdlet}\n${cmdlet} -Type "${type}"`, path);
        }
    });
}
