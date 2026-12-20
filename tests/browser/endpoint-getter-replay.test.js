const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

async function loadCapture(browser) {
    const folder = join(__dirname, '..', '..', browser);
    const read = file => readFileSync(join(folder, file), 'utf8');
    const element = () => ({
        style: {},
        children: [],
        appendChild(child) { this.children.push(child); },
        addEventListener() {}
    });
    const list = element();
    let onBeforeRequest;
    let onMessage;
    let onRequestFinished;

    vm.runInNewContext(read('background.js'), {
        TextDecoder,
        console: { log() {} },
        setInterval() {},
        setTimeout() {},
        chrome: {
            webRequest: { onBeforeRequest: {
                addListener(listener) { onBeforeRequest = listener; }
            } },
            runtime: { onMessage: {
                addListener(listener) { onMessage = listener; }
            } }
        }
    });
    vm.runInNewContext(read('panel.js'), {
        URL,
        URLSearchParams,
        console,
        fetch: async file => new Response(read(file)),
        document: {
            getElementById: id => id === 'request-list' ? list : element(),
            createElement: element
        },
        chrome: {
            devtools: { network: { onRequestFinished: {
                addListener(listener) { onRequestFinished = listener; }
            } } },
            runtime: {
                sendMessage(message, callback) { onMessage(message, {}, callback); }
            }
        }
    });
    await new Promise(resolve => setImmediate(resolve));

    return (request, background) => {
        if (background) onBeforeRequest({ url: request.url, ...background });
        onRequestFinished({ request });
        const details = list.children.at(-1).children[1];
        const urlIndex = details.children.findIndex(child => child.textContent === `# Full URL: ${request.url}`);
        return details.children[urlIndex - 1].textContent;
    };
}

const endpoints = [
    ['Get-XdrConfigurationAccount', '/mtp/settings/GetUserSettings'],
    ['Get-XdrConfigurationAdvancedFeatures', '/mtp/settings/mtpAdvancedFeaturesSetting'],
    ['Get-XdrConfigurationOAuthAppExclusion', '/mtp/exclusionsApi/exclusions/OAuthApplication/specific-exclusion'],
    ['Get-XdrConfigurationAttackDisruptionExclusion', '/mtp/exclusionsApi/exclusions/Identity', '-Area "User" -Scope "Specific"'],
    ['Get-XdrConfigurationAttackDisruptionExclusion', '/mtp/exclusionsApi/exclusions/Identity/global-exclusion', '-Area "User" -Scope "Global"'],
    ['Get-XdrConfigurationAttackDisruptionDeviceState', '/mtp/exclusionsApi/exclusions/device-containment'],
    ['Get-XdrEndpointOnboardingActivator', '/mtp/packages/DownloadOnboardingWindowsActivator/List'],
    ['Get-XdrEndpointOnboardingActivator', '/mtp/packages/DownloadOnboardingWindowsActivator/ListHidden', '-Hidden'],
    ['Get-XdrEndpointOnboardingStatus', '/mtp/settings/EndpointOnboardingStatus'],
    ['Get-XdrEndpointWebContentFilteringPolicy', '/mtp/userRequests/webcategory/policies'],
    ['Get-XdrEndpointConfigurationCustomCollectionModel', '/mtp/mdeCustomCollection/model'],
    ['Get-XdrEndpointConfigurationAttackDisruptionExclusion', '/mtp/exclusionsApi/exclusions/IP', 'IP'],
    ['Get-XdrEndpointConfigurationAttackDisruptionExclusion', '/mtp/exclusionsApi/exclusions/DeviceTag', 'DeviceTag'],
    ['Get-XdrEndpointConfigurationAttackDisruptionExclusion', '/mtp/exclusionsApi/exclusions/deviceTag/default', 'DefaultDeviceTag']
];
const transportCheck = String.raw`
$ErrorActionPreference = 'Stop'
$captures = ConvertFrom-Json -InputObject $env:XDRAY_REPLAY_TEST_COMMANDS
. ./XDRInternals/functions/Invoke-XdrRestMethod.ps1

function Update-XdrConnectionSettings {}
function Invoke-RestMethod {
    param($Uri, $Method, $ContentType, $WebSession, $Headers, $Body)
    @{
        uri = $Uri
        method = $Method
        contentType = $ContentType
        body = $Body
        bodyBound = $PSBoundParameters.ContainsKey('Body')
    }
}

$results = foreach ($capture in $captures) {
    try {
        $tokens = $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($capture, [ref]$tokens, [ref]$parseErrors)
        $statements = $ast.EndBlock.Statements
        if ($parseErrors.Count -or $statements.Count -ne 1 -or
            $statements[0].PipelineElements.Count -ne 1) {
            throw 'Expected a single replay command'
        }
        $command = $statements[0].PipelineElements[0]
        if ($command.GetCommandName() -ne 'Invoke-XdrRestMethod' -or $command.Redirections.Count) {
            throw 'Unexpected replay command'
        }
        $arguments = @{}
        $elements = $command.CommandElements
        for ($i = 1; $i -lt $elements.Count; $i += 2) {
            $parameter = $elements[$i]
            $value = $elements[$i + 1]
            if ($parameter -isnot [System.Management.Automation.Language.CommandParameterAst] -or
                $parameter.ParameterName -notin @('Uri', 'Method', 'ContentType', 'Body') -or
                $value -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or
                $value.StringConstantType -ne 'SingleQuoted') {
                throw 'Expected a replay parameter with a single-quoted literal value'
            }
            $arguments.Add($parameter.ParameterName, $value.Value)
        }
        # Invoke only the known cmdlet, with literal values extracted from the syntax tree.
        $transport = Invoke-XdrRestMethod @arguments
        @{ bodyArgument = $arguments.Body; transport = $transport }
    } catch {
        @{ error = $_.Exception.Message }
    }
}
ConvertTo-Json -InputObject @($results) -Depth 5 -Compress
`;

function checkMockTransport(commands) {
    const ps = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
        Buffer.from(transportCheck, 'utf16le').toString('base64')], {
        cwd: join(__dirname, '..', '..'),
        env: { ...process.env, XDRAY_REPLAY_TEST_COMMANDS: JSON.stringify(commands) },
        stdio: ['ignore', 'pipe', 'pipe'],
        encoding: 'utf8',
        timeout: 15000
    });
    assert.ifError(ps.error);
    assert.equal(ps.status, 0, ps.stderr);
    return JSON.parse(ps.stdout);
}

const json = '{  "name": "D\'Angelo $tenant ‘one’ ‚two‛ “three”",\r\n "valid": false }\r\n';
const plain = "D'Angelo's \u2018literal\u2019 \u201aquotes\u201b and $tenant with a backtick `";
const raw = text => ({ raw: [{ bytes: new TextEncoder().encode(text) }] });
const formType = 'application/x-www-form-urlencoded; charset=UTF-8';
const formHeaders = [{ name: 'Content-Type', value: formType }];
const orderedFields = [
    { name: 'a', value: 'a+b' },
    { name: 'b & c', value: "O'Neil $name" },
    { name: 'a', value: 'a b' },
    { name: 'empty' }
];
const orderedForm = 'a=a%2Bb&b+%26+c=O%27Neil+%24name&a=a+b&empty=';
const groupedFields = { a: ['a+b', 'a b'], 'b & c': ["O'Neil $name"], empty: [''] };
const groupedForm = 'a=a%2Bb&a=a+b&b+%26+c=O%27Neil+%24name&empty=';

for (const browser of ['XDRay', 'XDRay Firefox']) {
    for (const [cmdlet, path, type] of endpoints) {
        const url = 'https://security.microsoft.com/apiproxy' + path;
        const typeArgument = type?.startsWith('-') ? ` ${type}` : type ? ` -Type "${type}"` : '';
        const getter = `# ${cmdlet}\n${cmdlet}${typeArgument}`;
        const odataUrl = url + "?$filter=Name%20eq%20'O''Neil'&$select=Name&extra=a%2Bb&extra=";
        const cached = (method, body) => ({ method, requestBody: raw(body) });
        const cases = [
            ['POST', { method: 'POST', url }],
            ['GET with OData query', { method: 'GET', url: odataUrl }],
            ['GET with empty query delimiter', { method: 'GET', url: url + '?' }],
            ['GET with raw HAR JSON', { method: 'GET', url, postData: { text: json, mimeType: 'application/json' } },
                null, json],
            ['GET with HAR text and cached body', { method: 'GET', url, postData: { text: plain, mimeType: 'text/plain' } },
                cached('GET', json), plain, 'text/plain'],
            ['GET with an explicitly empty HAR body', { method: 'GET', url, postData: { text: '', mimeType: 'text/plain' } },
                cached('GET', plain), '', 'text/plain'],
            ['GET with raw background JSON', { method: 'GET', url }, cached('GET', json), json],
            ['POST with raw background text', { method: 'POST', url: odataUrl }, cached('POST', plain), plain],
            ['POST with stale GET body', { method: 'POST', url }, cached('GET', plain)],
            ['POST with raw HAR form', { method: 'POST', url, postData: {
                text: 'a=%2b%20', params: orderedFields, mimeType: formType
            } }, null, 'a=%2b%20', formType],
            ['POST with ordered HAR form fields', { method: 'POST', url, postData: {
                params: orderedFields, mimeType: formType
            } }, { method: 'POST', requestBody: { formData: groupedFields } }, orderedForm, formType],
            ['POST with ordered HAR form fields and no cache', { method: 'POST', url, postData: {
                params: orderedFields, mimeType: formType
            } }, null, orderedForm, formType],
            ['POST with exact raw cached form', { method: 'POST', url, postData: {
                params: orderedFields, mimeType: formType
            } }, cached('POST', 'a=%2b%20'), 'a=%2b%20', formType],
            ['POST with raw JSON resembling grouped fields and ordered HAR form fields', { method: 'POST', url, postData: {
                params: orderedFields, mimeType: formType
            } }, cached('POST', JSON.stringify(groupedFields)), JSON.stringify(groupedFields), formType],
            ['POST with raw JSON resembling grouped fields and a form header only', { method: 'POST', url,
                headers: formHeaders }, cached('POST', JSON.stringify(groupedFields)), JSON.stringify(groupedFields), formType],
            ['POST with grouped background form values', { method: 'POST', url, headers: formHeaders },
                { method: 'POST', requestBody: { formData: groupedFields } }, groupedForm, formType],
            ['POST with raw JSON shaped like grouped form values', { method: 'POST', url },
                cached('POST', JSON.stringify(groupedFields)), JSON.stringify(groupedFields)],
            ['POST with empty background body', { method: 'POST', url }, cached('POST', ''), ''],
            ['POST with literal content type parameter', { method: 'POST', url, postData: {
                text: plain, mimeType: "text/plain; name='D’Angelo $tenant'"
            } }, null, plain, "text/plain; name='D’Angelo $tenant'"]
        ];

        if (['Get-XdrConfigurationAccount', 'Get-XdrConfigurationAttackDisruptionDeviceState',
            'Get-XdrConfigurationAttackDisruptionExclusion', 'Get-XdrConfigurationOAuthAppExclusion'].includes(cmdlet)) {
            cases.push(
                ['GET with positive HAR bodySize and no body text', { method: 'GET', url, bodySize: 10 }],
                ['GET with positive Content-Length and no body text', { method: 'GET', url,
                    headers: [{ name: 'Content-Length', value: '10' }] }]
            );
        }

        if (cmdlet === 'Get-XdrConfigurationOAuthAppExclusion') {
            cases.push(['zero HAR bodySize with a positive Content-Length preserves the background body',
                { method: 'GET', url, bodySize: 0, headers: [{ name: 'Content-Length', value: String(Buffer.byteLength(json)) }] },
                cached('GET', json), json]);
        }

        test(`${browser} ${cmdlet}${typeArgument}: plain GET uses the named getter`, async () => {
            const capture = await loadCapture(browser);
            assert.equal(capture({ method: 'GET', url }, { method: 'GET' }), getter);
            assert.equal(capture({ method: 'GET', url }, cached('POST', json)), getter);
            assert.equal(capture({ method: 'GET', url, bodySize: 0,
                headers: [{ name: 'Content-Length', value: '0' }] }), getter);
            assert.equal(capture({ method: 'GET', url, bodySize: -1 }), getter);
            if (['Get-XdrConfigurationAttackDisruptionExclusion', 'Get-XdrConfigurationOAuthAppExclusion'].includes(cmdlet)) {
                assert.equal(capture({ method: 'GET', url, bodySize: 0 }, cached('GET', json)), getter);
            }
        });

        test(`${browser} ${cmdlet}${typeArgument}: generic replay through mocked PowerShell transport`, async t => {
            const commands = [];
            for (const [, request, background] of cases) {
                commands.push((await loadCapture(browser))(request, background));
            }
            const results = checkMockTransport(commands);
            assert.equal(results.length, cases.length);
            for (const [index, [label, request, , body = null, contentType = 'application/json']] of cases.entries()) {
                await t.test(label, () => {
                    assert.deepEqual(results[index], {
                        bodyArgument: body,
                        transport: {
                            uri: request.url,
                            method: request.method,
                            contentType,
                            // Invoke-XdrRestMethod currently omits falsey bodies at the transport boundary.
                            body: body || null,
                            bodyBound: Boolean(body)
                        }
                    });
                });
            }
        });
    }
}

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} device containment requires the exact route and ignores stale bodies for a known empty request`, async () => {
        const capture = await loadCapture(browser);
        const url = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/device-containment';
        for (const variant of [url.replace('device-containment', 'Device-Containment'), url + '/',
            url.replace('device-containment', '%64evice-containment')]) {
            assert.match(capture({ method: 'GET', url: variant }), /^Invoke-XdrRestMethod /);
        }

        const stale = { method: 'GET', requestBody: raw(json) };
        assert.equal(capture({ method: 'GET', url, bodySize: 0 }, stale),
            '# Get-XdrConfigurationAttackDisruptionDeviceState\nGet-XdrConfigurationAttackDisruptionDeviceState');
        assert.match(capture({ method: 'GET', url, bodySize: 0,
            headers: [{ name: 'Content-Length', value: '10' }] }, stale), /^Invoke-XdrRestMethod /);
    });

    test(`${browser} executes a captured single MDI picker page with literal query and search values`, async () => {
        const capture = await loadCapture(browser);
        const url = 'https://security.microsoft.com/apiproxy/aatp/odata/SearchSecurityPrincipals?$count=true&$top=20&$skip=40';
        const body = JSON.stringify({ SearchType: 'Computer', Filter: "fixture $literal with a ' quote" });
        const replay = capture({ method: 'POST', url, headers: [],
            postData: { mimeType: 'application/json', text: body }
        }, { method: 'GET', requestBody: raw('{}') });
        assert.match(replay, /^Invoke-XdrRestMethod /);
        const harness = String.raw`
function Invoke-XdrRestMethod {
    param([string]$Uri, [string]$Method, [string]$Body, [string]$ContentType)
    ConvertTo-Json -InputObject $PSBoundParameters -Compress
}
& ([scriptblock]::Create($env:XDRAY_PICKER_COMMAND))
`;
        const result = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
            Buffer.from(harness, 'utf16le').toString('base64')], {
            cwd: join(__dirname, '..', '..'),
            env: { ...process.env, XDRAY_PICKER_COMMAND: replay },
            encoding: 'utf8', timeout: 15000
        });
        assert.ifError(result.error);
        assert.equal(result.status, 0, result.stderr);
        assert.deepEqual(JSON.parse(result.stdout), { Uri: url, Method: 'POST', Body: body, ContentType: 'application/json' });
        assert.match(capture({ method: 'POST', url }, { method: 'GET', requestBody: raw(body) }),
            /picker request body was not captured/);
    });

    test(`${browser} only exact activator list URLs use the getter`, async () => {
        const capture = await loadCapture(browser);
        const root = 'https://security.microsoft.com/apiproxy/mtp/packages/DownloadOnboardingWindowsActivator';
        for (const suffix of ['/list', '/ListHidden/', '/%4Cist', '/Download']) {
            assert.match(capture({ method: 'GET', url: root + suffix }), /^Invoke-XdrRestMethod /);
        }
    });

    test(`${browser} incident case detail preserves the decimal string CaseId`, async () => {
        const capture = await loadCapture(browser);
        const root = 'https://security.microsoft.com/apiproxy/mtp/CaseManagement/be/cases/incidents';
        const id = '9007199254740993';
        const detail = `${root}/${id}`;
        assert.equal(capture({ method: 'GET', url: detail }),
            `# Get-XdrIncidentCase\nGet-XdrIncidentCase -CaseId "${id}"`);
        assert.match(capture({ method: 'GET', url: `${detail}?q=1` }), /^Invoke-XdrRestMethod /);
        assert.match(capture({ method: 'GET', url: `${root}/not-a-case-id` }), /^Invoke-XdrRestMethod /);
        assert.match(capture({ method: 'POST', url: detail }), /^Invoke-XdrRestMethod /);
    });

    test(`${browser} incident case list replay retains its captured filter`, async () => {
        const capture = await loadCapture(browser);
        const url = 'https://security.microsoft.com/apiproxy/mtp/CaseManagement/be/cases/incidents/list';
        const filter = 'lastModifiedDateTime ge 2025-04-30T02:45:00.125Z';
        const code = capture({ method: 'POST', url }, {
            method: 'POST',
            requestBody: raw(JSON.stringify({ filter }))
        });
        assert.match(code, /^Invoke-XdrRestMethod /);
        assert.ok(code.includes(filter));
    });
}

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} User exclusion requires the exact path`, async () => {
        const capture = await loadCapture(browser);
        const base = 'https://security.microsoft.com/apiproxy/mtp/exclusionsApi/exclusions/';
        for (const path of ['identity', 'Identity/', '%49dentity', 'Identity/Global-Exclusion', 'Identity/global-exclusion/']) {
            assert.match(capture({ method: 'GET', url: base + path }), /^Invoke-XdrRestMethod /);
        }
    });
}

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} isolation and identity requests retain captured selectors and pagination`, async () => {
        const capture = await loadCapture(browser);
        const root = 'https://security.microsoft.com/apiproxy';
        const urls = [
            root + '/mtp/customizationApi/?customizationType=IsolationAllowRules&osPlatform=Windows',
            root + '/mtp/customizationApi/?customizationType=IsolationAllowRules&osPlatform=MacOs',
            root + '/aatp/odata/SecurityAlertExclusionDatas/?$count=true&$top=20&$skip=20',
            root + '/aatp/odata/ExclusionEntityDatas/Global?$count=true&$top=20&$skip=0&$filter=ExclusionType%20eq%20%27Subnet%27',
            root + '/aatp/odata/ExclusionEntityDatas/FirstSecurityAlert?$count=true&$top=20&$skip=0&$filter=ExclusionType%20eq%20%27User%27'
        ];
        const results = checkMockTransport(urls.map(url => capture({ method: 'GET', url })));
        assert.deepEqual(results.map(result => result.transport?.uri), urls);
        assert.ok(results.every(result => result.transport.method === 'GET'));
    });
}

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} unrelated customization GETs retain generic replay`, async () => {
        const capture = await loadCapture(browser);
        const root = 'https://security.microsoft.com/apiproxy/mtp/customizationApi/';
        for (const query of ['', '?customizationType=Other&osPlatform=Windows',
            '?customizationType=IsolationAllowRules&customizationType=Other']) {
            const url = root + query;
            assert.equal(capture({ method: 'GET', url }), `Invoke-XdrRestMethod -Uri "${url}" -Method "GET"`);
        }
    });
}

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} preserves the identity inventory sort and captured filter semantics`, async () => {
        const capture = await loadCapture(browser);
        const url = 'https://security.microsoft.com/apiproxy/mdi/identity/userapiservice/identities';
        const supported = {
            PageSize: 20, Skip: 40, SortBy: { Field: 'AccountDomain', Direction: 'Desc' },
            Filters: { IdentityProviders: { has: ['ActiveDirectory', 'AzureActiveDirectory'] },
                PrimaryIdentityProvider: { eq: ['AzureActiveDirectory'] } },
            SearchText: 'fixture'
        };
        const human = { ...supported, Filters: { IdentityType: { eq: ['User'] } } };
        const humanJson = JSON.stringify(human, null, 2) + '\n';
        const captureJson = (text, target = url) => capture({
            method: 'POST', url: target, postData: { text, mimeType: 'application/json' }
        }, { method: 'POST', requestBody: raw(JSON.stringify(supported)) });
        const exact = captureJson(JSON.stringify(supported));
        const generic = captureJson(humanJson);
        const queryUrl = url + '?tenantSelector=fixture';
        const queryFallback = captureJson(JSON.stringify(supported), queryUrl);
        assert.match(exact, /^Get-XdrIdentityIdentity .* -SortDirection 'Dsc'/);
        assert.match(exact, /-IdentityProvider 'ActiveDirectory','EntraID' -IdentityEnvironment 'EntraID'/);
        assert.match(generic, /^Invoke-XdrRestMethod /);
        assert.match(queryFallback, /^Invoke-XdrRestMethod /);
        assert.match(captureJson(JSON.stringify({ ...supported, Filters: { IdentityProviders: { eq: ['Hybrid'] } } })),
            /^Invoke-XdrRestMethod /);
        assert.match(capture({ method: 'POST', url }, { method: 'GET', requestBody: raw(humanJson) }), /^# Replay unavailable/);

        const harness = String.raw`
$ErrorActionPreference = 'Stop'
Import-Module ./XDRInternals/XDRInternals.psd1
$captured = & (Get-Module XDRInternals) {
    $script:session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $script:headers = @{ 'x-tid' = 'fixture-tenant'; 'tenant-id' = 'fixture-tenant' }
    $script:requests = [System.Collections.Generic.List[object]]::new()
    function Update-XdrConnectionSettings {}
    function Get-XdrCache {}
    function Set-XdrCache {}
    function Invoke-RestMethod {
        param($Uri, $Method, $ContentType, $WebSession, $Headers, $Body)
        $script:requests.Add(@{ uri = $Uri; method = $Method; type = $ContentType; body = $Body; mdi = $Headers['m-package'] })
        [pscustomobject]@{ data = @() }
    }
    foreach ($line in (ConvertFrom-Json -InputObject $env:XDRAY_IDENTITY_REPLAY_COMMANDS)) {
        $null = & ([scriptblock]::Create($line))
    }
    $script:requests
}
ConvertTo-Json -InputObject @($captured) -Depth 8 -Compress
`;
        const result = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
            Buffer.from(harness, 'utf16le').toString('base64')], {
            cwd: join(__dirname, '..', '..'),
            env: { ...process.env, XDRAY_IDENTITY_REPLAY_COMMANDS: JSON.stringify([exact, generic, queryFallback]) },
            encoding: 'utf8', timeout: 15000
        });
        assert.ifError(result.error);
        assert.equal(result.status, 0, result.stderr);
        const requests = JSON.parse(result.stdout);
        assert.deepEqual(JSON.parse(requests[0].body), supported);
        assert.deepEqual(requests[1], { uri: url, method: 'POST', type: 'application/json', body: humanJson, mdi: 'identities' });
        assert.deepEqual(requests[2], { uri: queryUrl, method: 'POST', type: 'application/json', body: JSON.stringify(supported), mdi: 'identities' });
    });
}

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} renders Optional features replay Booleans for PowerShell`, async () => {
        const capture = await loadCapture(browser);
        const makeCapture = (route, body) => capture({
            method: 'POST', url: `https://security.microsoft.com/apiproxy/mtp/settings/${route}`, headers: [],
            postData: { mimeType: 'application/json', text: JSON.stringify(body) }
        }, { method: 'POST', requestBody: raw(JSON.stringify(body)) });
        const advanced = makeCapture('SaveAdvancedFeaturesSetting', {
            EnableHVAOnboardingOptions: false, ShowUserAadProfile: true
        });
        const reversed = makeCapture('SaveAdvancedFeaturesSetting', {
            EnableHVAOnboardingOptions: true, ShowUserAadProfile: false
        });
        assert.match(advanced, /-AllowRestrictedSecurityOperationsDuringOnboarding \$false(?:\s|$)/);
        assert.match(advanced, /-ShowUserDetails \$true(?:\s|$)/);
        assert.match(reversed, /-AllowRestrictedSecurityOperationsDuringOnboarding \$true(?:\s|$)/);
        assert.match(reversed, /-ShowUserDetails \$false(?:\s|$)/);

        const harness = String.raw`
$ErrorActionPreference = 'Stop'
function Set-XdrEndpointAdvancedFeatures {
    param([bool]$AllowRestrictedSecurityOperationsDuringOnboarding, [bool]$ShowUserDetails)
    return $PSBoundParameters
}
$rows = foreach ($line in (ConvertFrom-Json -InputObject $env:XDRAY_OPTIONAL_REPLAY_COMMANDS)) {
    & ([scriptblock]::Create($line))
}
ConvertTo-Json -InputObject @($rows) -Compress
`;
        const result = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
            Buffer.from(harness, 'utf16le').toString('base64')], {
            cwd: join(__dirname, '..', '..'),
            env: { ...process.env, XDRAY_OPTIONAL_REPLAY_COMMANDS: JSON.stringify([advanced, reversed]) },
            encoding: 'utf8', timeout: 15000
        });
        assert.ifError(result.error);
        assert.equal(result.status, 0, result.stderr);
        assert.deepEqual(JSON.parse(result.stdout), [
            { AllowRestrictedSecurityOperationsDuringOnboarding: false, ShowUserDetails: true }, { AllowRestrictedSecurityOperationsDuringOnboarding: true, ShowUserDetails: false }
        ]);
    });
}
