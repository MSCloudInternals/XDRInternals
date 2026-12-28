let capturedRequests = [];
const cmdletRoutes = [];
const reportRoutes = new Map();

function reportRouteKey(method, path) {
    return method.toLowerCase() + ' ' + path.toLowerCase();
}

function loadCmdletMapping(mappings) {
    cmdletRoutes.length = 0;
    reportRoutes.clear();
    for (const map of mappings) {
        const api = new URL(map.ApiUri);
        if (map.Cmdlet === 'Get-XdrReport') {
            if (map.ReportBinary) continue;
            // A report endpoint can serve several ordered query or body variants.
            const key = reportRouteKey(map.Method, api.pathname);
            if (!reportRoutes.has(key)) reportRoutes.set(key, []);
            reportRoutes.get(key).push(map);
        } else {
            const pattern = '^' + api.pathname.replace(/\{[^}]+\}/g, '([^/]+)') + '$';
            cmdletRoutes.push({ map, api, regex: new RegExp(pattern, 'i') });
        }
    }
}

fetch('CmdletApiMapping.json')
    .then(response => response.json())
    .then(loadCmdletMapping)
    .catch(err => console.error('Failed to load mapping', err));

// Add disclaimer on load
addDisclaimerToUI();

function getDefenderRequestPath(url) {
    if (url.origin !== 'https://security.microsoft.com' || url.username || url.password || url.hash) return null;
    try {
        const segments = url.pathname.split('/').map(segment => decodeURIComponent(segment));
        if (segments.slice(1, -1).includes('')) return null;
        if (segments.some(segment => /[%\\/?#\u0000-\u001f\u007f]/u.test(segment))) return null;
        return segments.join('/');
    } catch {
        return null;
    }
}

// Listen for network requests
chrome.devtools.network.onRequestFinished.addListener(request => {
    const path = getDefenderRequestPath(new URL(request.request.url));
    if (path && (path.startsWith('/apiproxy/') || /^\/api\/(?:Report(?:V2)?\/GetReport|historicalsearch\/GetList|reportschedule\/GetList)/.test(path))) {
        processRequest(request);
    }
});

function findReportMapping(url, method, body) {
    const path = getDefenderRequestPath(url);
    if (!path) return null;
    const candidates = reportRoutes.get(reportRouteKey(method, path));
    return candidates?.find(map =>
        Object.entries(map.QueryMatch || {}).every(([key, value]) => url.searchParams.getAll(key).length === 1 && url.searchParams.get(key) === value) &&
        Object.entries(map.BodyMatch || {}).every(([key, value]) => {
            let actualValue = body;
            const pathParts = key.split('.');
            for (const [index, part] of pathParts.entries()) {
                if (Array.isArray(actualValue) && /^\d+$/.test(part)) {
                    const prefix = pathParts.slice(0, index + 1).join('.');
                    const identityField = ['metricId', 'id'].find(field => Object.prototype.hasOwnProperty.call(map.BodyMatch, `${prefix}.${field}`));
                    actualValue = identityField ? actualValue.find(item => item?.[identityField] === map.BodyMatch[`${prefix}.${identityField}`]) : actualValue[part];
                } else {
                    actualValue = actualValue?.[part];
                }
            }
            return actualValue === value;
        }));
}

function processRequest(request) {
    const url = new URL(request.request.url);
    const method = request.request.method;
    // Replay these collection reads exactly, including platform selectors and OData pagination.
    const rawCollectionReplay = method === 'GET' &&
        ((url.pathname === '/apiproxy/mtp/customizationApi/' &&
            url.searchParams.getAll('customizationType').length === 1 &&
            url.searchParams.get('customizationType') === 'IsolationAllowRules') ||
            /^\/apiproxy\/aatp\/odata\/(?:SecurityAlertExclusionDatas\/?|ExclusionEntityDatas\/[A-Za-z][A-Za-z0-9_]{0,127})$/.test(url.pathname));
    const identityPicker = method === 'POST' &&
        getDefenderRequestPath(url) === '/apiproxy/aatp/odata/SearchSecurityPrincipals' &&
        url.pathname === '/apiproxy/aatp/odata/SearchSecurityPrincipals';
    const schemaRequest = url.pathname.toLowerCase() === '/apiproxy/hunting/huntingservice/schema';
    const path = url.pathname + url.search;

    // Extract headers
    const headers = {};
    if (request.request.headers) {
        request.request.headers.forEach(h => {
            headers[h.name.toLowerCase()] = h.value;
        });
    }

    // Find matching cmdlet
    let matchedCmdlet = null;
    let matchedParams = null;
    let matchedApiUri;
    let matchedReport = null;

    for (const { map, api, regex } of cmdletRoutes) {
        if (map.Method && map.Method !== method) continue;

        if (map.Query !== undefined) {
            const requestQuery = new URLSearchParams(url.search);
            const mappingQuery = new URLSearchParams(map.Query);
            requestQuery.sort();
            mappingQuery.sort();
            if (requestQuery.toString() !== mappingQuery.toString()) continue;
        }

        if (map.Cmdlet === 'Get-XdrAdvancedHuntingTableSchema' && request.request.url !== map.ApiUri) continue;

        if (map.Cmdlet === 'Get-XdrIncidentCase') {
            const template = getDefenderRequestPath(api);
            const placeholder = '{CaseId}';
            if (!template?.endsWith(placeholder)) continue;
            const prefix = template.slice(0, -placeholder.length);
            if (url.search || getDefenderRequestPath(url) !== url.pathname || !url.pathname.startsWith(prefix)) continue;
            const caseId = url.pathname.slice(prefix.length);
            if (!/^[0-9]+$/.test(caseId)) continue;
            matchedCmdlet = map.Cmdlet;
            matchedParams = { CaseId: `fixed:${caseId}` };
            matchedApiUri = map.ApiUri;
            break;
        }

        if (regex.test(url.pathname)) {
            matchedCmdlet = map.Cmdlet;
            matchedParams = map.Parameters;
            matchedApiUri = map.ApiUri;
            break;
        }

        if (url.pathname.toLowerCase() === api.pathname.toLowerCase()) {
            matchedCmdlet = map.Cmdlet;
            matchedParams = map.Parameters;
            matchedApiUri = map.ApiUri;
            break;
        }
    }

    // Get the request body from the background script
    // The background script captures it via chrome.webRequest.onBeforeRequest
    chrome.runtime.sendMessage(
        { type: 'GET_REQUEST_BODY', url: request.request.url },
        (response) => {
            // The background cache is keyed by URL, so another verb can own the entry.
            const validationRequest = matchedCmdlet === 'Invoke-XdrHuntingQueryValidation';
            const backgroundBody = response?.success &&
                (!(schemaRequest || validationRequest) || !response.method || response.method === method)
                ? response.body : null;
            // Parsed formData groups values by key and is not the original wire body.
            const replayableBackgroundBody = schemaRequest && response?.bodyFromFormData ? null : backgroundBody;
            let body = null;

            if (replayableBackgroundBody) {
                try {
                    body = JSON.parse(replayableBackgroundBody);
                } catch (e) {
                    body = replayableBackgroundBody;
                }
            }

            let validationBody = null;
            if (validationRequest) {
                const harText = request.request.postData?.text;
                if (typeof harText === 'string') {
                    try {
                        body = JSON.parse(harText);
                        validationBody = harText;
                    } catch {
                        // Keep the method-compatible cache entry if HAR text is invalid.
                    }
                }
                if (typeof body?.QueryText !== 'string' || body.QueryText.length === 0) {
                    matchedCmdlet = null;
                    body = null;
                } else {
                    validationBody = null;
                }
            }

            const postData = schemaRequest ? request.request.postData : null;
            const isUrlEncoded = postData?.mimeType?.split(';', 1)[0].trim().toLowerCase() === 'application/x-www-form-urlencoded';
            let schemaBody = schemaRequest ? postData?.text ?? replayableBackgroundBody : null;
            if (schemaBody == null && isUrlEncoded && Array.isArray(postData.params)) {
                schemaBody = new URLSearchParams(postData.params.map(({ name, value }) => [name, value ?? ''])).toString();
            }
            const useGenericSchemaReplay = matchedCmdlet === 'Get-XdrAdvancedHuntingTableSchema' &&
                (postData || backgroundBody != null);

            if (!matchedCmdlet) {
                let reportBody = body;
                const wireText = request.request.postData?.text;
                if (typeof wireText === 'string') {
                    try { reportBody = JSON.parse(wireText); } catch { reportBody = null; }
                } else if (response?.method && response.method !== method) {
                    reportBody = null;
                }
                const reportMap = findReportMapping(url, method, reportBody);
                if (reportMap) {
                    matchedCmdlet = reportMap.Cmdlet;
                    matchedParams = reportMap.Parameters;
                    matchedReport = { name: reportMap.Parameters.Name.substring(6), queryKeys: reportMap.ReportQueryKeys };
                    body = reportBody;
                }
            }

            const requestData = {
                method: method,
                url: request.request.url,
                headers: headers,
                cmdlet: useGenericSchemaReplay ? 'Invoke-XdrRestMethod' : matchedCmdlet || 'Invoke-XdrRestMethod',
                schemaBody,
                validationBody,
                schemaContentType: isUrlEncoded ? postData.mimeType : null,
                parameters: matchedParams,
                report: matchedReport,
                body: body,
                timestamp: new Date().toISOString()
            };

            if (identityPicker) {
                const pickerPost = request.request.postData;
                requestData.body = pickerPost?.text ??
                    (response?.success && response.method === method && !response.bodyFromFormData ? response.body : null);
                requestData.endpointReplay = {
                    contentType: pickerPost?.mimeType || headers['content-type'] || 'application/json',
                    identityPicker: true
                };
            }
            if (matchedCmdlet === 'Get-XdrIdentityIdentity') {
                applyIdentityInventoryReplay(requestData, matchedApiUri, request.request.postData, response);
            }
            if (rawCollectionReplay || matchedCmdlet === 'Get-XdrConfigurationAccount' ||
                matchedCmdlet === 'Get-XdrConfigurationAdvancedFeatures' ||
                matchedCmdlet === 'Get-XdrConfigurationOAuthAppExclusion' ||
                matchedCmdlet === 'Get-XdrConfigurationAttackDisruptionDeviceState' ||
                matchedCmdlet === 'Get-XdrConfigurationAttackDisruptionExclusion' ||
                matchedCmdlet === 'Get-XdrEndpointOnboardingActivator' ||
                matchedCmdlet === 'Get-XdrEndpointOnboardingStatus' ||
                matchedCmdlet === 'Get-XdrEndpointWebContentFilteringPolicy' ||
                matchedCmdlet === 'Get-XdrEndpointConfigurationCustomCollectionModel' ||
                matchedCmdlet === 'Get-XdrEndpointConfigurationAttackDisruptionExclusion') {
                const deviceContainment = matchedCmdlet === 'Get-XdrConfigurationAttackDisruptionDeviceState';
                const unifiedExclusion = matchedCmdlet === 'Get-XdrConfigurationAttackDisruptionExclusion';
                const oauthExclusion = matchedCmdlet === 'Get-XdrConfigurationOAuthAppExclusion';
                const hasBodyMetadata = (matchedCmdlet === 'Get-XdrConfigurationAccount' || deviceContainment || unifiedExclusion || oauthExclusion) &&
                    (request.request.bodySize > 0 || Number(headers['content-length']) > 0);
                // A known-empty capture must not reuse a previous same-URL request body.
                const knownEmpty = !request.request.postData &&
                    ((deviceContainment || unifiedExclusion || (oauthExclusion && !hasBodyMetadata)) && request.request.bodySize === 0 ||
                        deviceContainment && !hasBodyMetadata && headers['content-length']?.trim() === '0');
                applyEndpointGetterReplay(requestData, rawCollectionReplay ? null : matchedApiUri, request.request.postData,
                    knownEmpty ? null : response, hasBodyMetadata);
            }

            capturedRequests.push(requestData);
            addRequestToUI(requestData);
        }
    );
}

function applyIdentityInventoryReplay(data, apiUri, postData, response) {
    const raw = postData?.text ?? (response?.success && response.method === data.method && !response.bodyFromFormData
        ? response.body : null);
    let body;
    if (typeof raw === 'string') {
        try { body = JSON.parse(raw); } catch { /* Preserve the captured body for generic replay. */ }
    }

    function nativeArguments() {
        const object = value => value != null && typeof value === 'object' && !Array.isArray(value);
        if (data.method !== 'POST' || data.url !== apiUri || !object(body) ||
            Object.keys(body).some(key => !['PageSize', 'Skip', 'SortBy', 'Filters', 'SearchText'].includes(key)) ||
            !Number.isInteger(body.PageSize) || body.PageSize < 1 || body.PageSize > 500 ||
            !Number.isInteger(body.Skip) || body.Skip < 0 || body.Skip > 2147483647 ||
            !object(body.SortBy) || Object.keys(body.SortBy).length !== 2 ||
            !['RepresentableName', 'AccountDomain', 'CreatedDateTime'].includes(body.SortBy.Field) ||
            !['Asc', 'Desc'].includes(body.SortBy.Direction) || !object(body.Filters) ||
            typeof body.SearchText !== 'string' || !/^[a-zA-Z0-9 \t\r\n\v\f]*$/.test(body.SearchText)) return null;

        const args = {
            PageSize: body.PageSize,
            Skip: body.Skip,
            SortByField: body.SortBy.Field,
            SortDirection: body.SortBy.Direction === 'Desc' ? 'Dsc' : 'Asc',
            SearchText: body.SearchText
        };
        const supported = new Map([
            ['IdentityProviders', ['IdentityProvider', 'has']],
            ['PrimaryIdentityProvider', ['IdentityEnvironment', 'eq']]
        ]);
        for (const [filter, predicate] of Object.entries(body.Filters)) {
            if (!supported.has(filter) || !object(predicate) || Object.keys(predicate).length !== 1) return null;
            const [parameter, operator] = supported.get(filter);
            const values = predicate[operator];
            if (!Array.isArray(values) || values.length === 0 ||
                values.some(value => !['ActiveDirectory', 'AzureActiveDirectory', 'Hybrid'].includes(value))) return null;
            args[parameter] = values.map(value => value === 'AzureActiveDirectory' ? 'EntraID' : value);
        }
        return args;
    }

    data.identityInventoryArguments = nativeArguments();
    if (data.identityInventoryArguments) {
        data.body = body;
        return;
    }
    data.cmdlet = 'Invoke-XdrRestMethod';
    data.body = typeof raw === 'string' ? raw : null;
    data.endpointReplay = { contentType: postData?.mimeType || data.headers['content-type'], identityInventory: true };
}

function applyEndpointGetterReplay(data, apiUri, postData, response, hasBodyMetadata) {
    // The background cache uses the URL as its key, so require the captured verb to match.
    const backgroundBody = response?.success && response.method === data.method ? response.body : null;
    const contentType = postData?.mimeType || data.headers['content-type'];
    const isForm = contentType?.split(';', 1)[0].trim().toLowerCase() === 'application/x-www-form-urlencoded';
    let body = postData?.text ?? backgroundBody ?? null;

    if (postData?.text == null && isForm) {
        const backgroundFields = response?.bodyFromFormData ? getBackgroundFormFields(backgroundBody) : null;
        if ((backgroundBody == null || backgroundFields) && Array.isArray(postData?.params)) {
            body = new URLSearchParams(postData.params.map(({ name, value }) => [name, value ?? ''])).toString();
        } else if (backgroundFields) {
            // The browser grouped values by field. Original interleaving and escape spelling are unavailable.
            body = new URLSearchParams(backgroundFields).toString();
        }
    }

    data.body = body;
    if (data.method !== 'GET' || data.url !== apiUri || postData || body != null || hasBodyMetadata) {
        data.cmdlet = 'Invoke-XdrRestMethod';
        data.parameters = null;
        data.endpointReplay = { contentType };
    }
}

function getBackgroundFormFields(body) {
    // webRequest formData is serialized as an object of string arrays by the background script.
    if (!body?.trimStart().startsWith('{')) return null;
    let form;
    try {
        form = JSON.parse(body);
    } catch {
        return null;
    }
    const entries = Object.entries(form);
    if (!entries.every(([, values]) => Array.isArray(values) && values.every(value => typeof value === 'string'))) {
        return null;
    }
    return entries.flatMap(([name, values]) => values.map(value => [name, value]));
}

function generateEndpointReplay(data) {
    const literal = value => "'" + value.replace(/['\u2018-\u201B]/g, quote => quote + quote) + "'";
    let code = `Invoke-XdrRestMethod -Uri ${literal(data.url)} -Method ${literal(data.method)}`;
    if (data.endpointReplay.contentType) code += ` -ContentType ${literal(data.endpointReplay.contentType)}`;
    if (data.endpointReplay.identityPicker && data.body == null) {
        return '# Replay unavailable because the Identity Exclusion picker request body was not captured.';
    }
    if (data.endpointReplay.identityInventory) {
        if (data.method === 'POST' && data.body == null) return '# Replay unavailable because the Identity Inventory request body was not captured.';
        code += ' -Headers (& (Get-Module XDRInternals) { $null = Initialize-XdrCollectionReadConnection; Get-XdrIdentityHeaders -IncludeTenantId:$false })';
    }
    if (data.body != null) code += ` -Body ${literal(data.body)}`;
    return code;
}

function addRequestToUI(data) {
    const list = document.getElementById('request-list');
    const item = document.createElement('div');
    item.className = 'request-item';

    const summary = document.createElement('div');
    summary.className = 'request-summary';

    const methodSpan = document.createElement('span');
    methodSpan.className = `method ${data.method}`;
    methodSpan.textContent = data.method;
    summary.appendChild(methodSpan);

    const cmdletSpan = document.createElement('span');
    cmdletSpan.className = 'cmdlet';
    cmdletSpan.textContent = data.cmdlet;
    summary.appendChild(cmdletSpan);

    const urlSpan = document.createElement('span');
    urlSpan.className = 'url';
    // Safely handle URL splitting
    const urlParts = data.url.split('apiproxy');
    urlSpan.textContent = urlParts.length > 1 ? urlParts[1] : data.url;
    summary.appendChild(urlSpan);

    const details = document.createElement('div');
    details.className = 'details';

    // Generate PowerShell Code
    const psCode = generatePowerShellCode(data);

    const copyBtn = document.createElement('button');
    copyBtn.className = 'copy-btn';
    copyBtn.textContent = 'Copy Code';
    details.appendChild(copyBtn);

    const codeDiv = document.createElement('div');
    codeDiv.style.marginBottom = '10px';
    codeDiv.style.color = '#9cdcfe';
    codeDiv.style.whiteSpace = 'pre-wrap'; // Preserve formatting
    codeDiv.textContent = psCode;
    details.appendChild(codeDiv);

    const urlDiv = document.createElement('div');
    urlDiv.style.color = '#6a9955';
    urlDiv.textContent = `# Full URL: ${data.url}`;
    details.appendChild(urlDiv);

    if (data.body) {
        const bodyDiv = document.createElement('div');
        bodyDiv.style.marginTop = '5px';
        bodyDiv.style.color = '#6a9955';
        bodyDiv.style.whiteSpace = 'pre-wrap';
        bodyDiv.textContent = `# Request Payload: ${JSON.stringify(data.body, null, 2)}`;
        details.appendChild(bodyDiv);
    }

    summary.addEventListener('click', () => {
        details.classList.toggle('open');
    });

    copyBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        copyToClipboard(psCode, copyBtn);
    });

    item.appendChild(summary);
    item.appendChild(details);
    list.appendChild(item);
}

function generatePowerShellCode(data) {
    const urlObj = new URL(data.url);
    const replayPath = getDefenderRequestPath(urlObj);
    if (!replayPath) return '# Replay unavailable for this origin or ambiguous request path.';
    if (/^\/apiproxy\/aatp\/api\/reports\/(?:Summary|SensitiveGroupMembershipChanges|LdapCleartextPasswords|LateralMovementPaths)\/?$/i.test(replayPath)) {
        return '# This Identity report action generates a report on demand. No existing-file replay is available.';
    }
    if (data.identityInventoryArguments) {
        const literal = value => typeof value === 'number' ? String(value) : "'" + value.replace(/['\u2018-\u201B]/g, '$&$&') + "'";
        const parameters = Object.entries(data.identityInventoryArguments).map(([name, value]) =>
            ` -${name} ${Array.isArray(value) ? value.map(literal).join(',') : literal(value)}`).join('');
        return 'Get-XdrIdentityIdentity' + parameters;
    }
    if (data.endpointReplay) return generateEndpointReplay(data);

    let code = '';
    if (data.report) {
        const quote = value => `'${String(value).replace(/'/g, "''")}'`;
        code = `Get-XdrReport -Name ${quote(data.report.name)}`;
        const query = [...urlObj.searchParams].filter(([key]) => data.report.queryKeys.includes(key) && urlObj.searchParams.getAll(key).length === 1);
        if (query.length) code += ` -Parameters @{ ${query.map(([key, value]) => `${quote(key)} = ${quote(value)}`).join('; ')} }`;
        if (data.body && typeof data.body === 'object') code += ` -Body (${quote(JSON.stringify(data.body))} | ConvertFrom-Json -AsHashtable)`;
        return code;
    }

    if (data.cmdlet === 'Get-XdrEndpointIndicator') {
        if (data.parameters?.CountOnly === 'fixed:true') return 'Get-XdrEndpointIndicator -CountOnly';
        const types = urlObj.searchParams.getAll('type');
        if (!types.length) return data.cmdlet;
        if (types.length !== 1 || !/^(files|ip|url|certificate)$/i.test(types[0])) {
            return '# Replay unavailable for this indicator type.';
        }
        return data.cmdlet + ' -Type ' + types[0];
    }

    // Helper function to escape values for PowerShell
    function escapeForPowerShell(value) {
        if (typeof value === 'string') {
            // Escape double quotes with backticks and backslashes
            return value.replace(/"/g, '`"').replace(/\\/g, '\\');
        } else if (typeof value === 'object' && value !== null) {
            // For objects, convert to JSON and escape
            return JSON.stringify(value, null, 2).replace(/"/g, '`"');
        }
        return value;
    }

    // Helper to resolve values from data based on path
    function resolveValue(data, path) {
        if (path.startsWith('fixed:')) {
            return path.substring(6);
        }
        if (path.startsWith('header:')) {
            const headerName = path.substring(7).toLowerCase();
            return data.headers ? data.headers[headerName] : undefined;
        }

        const parts = path.split('.');
        let current = data;

        for (const part of parts) {
            if (current === null || current === undefined) return undefined;
            current = current[part];
        }

        return current;
    }

    if (data.cmdlet === 'Invoke-XdrHuntingQueryValidation') {
        function quoteLiteral(value) {
            // PowerShell also recognizes smart single quotes as delimiters.
            return `'${value.replace(/['‘’‚‛]/g, quote => quote + quote)}'`;
        }

        code = `# ${data.cmdlet}\n${data.cmdlet}`;
        const queryText = resolveValue(data, data.parameters.QueryText);
        const huntingRule = resolveValue(data, data.parameters.HuntingRule);
        if (queryText != null) {
            code += ` -QueryText ${quoteLiteral(String(queryText))}`;
        }
        if (huntingRule != null) {
            const json = quoteLiteral(JSON.stringify(huntingRule));
            code += ` -HuntingRule (ConvertFrom-Json -InputObject ${json} -AsHashtable -NoEnumerate -DateKind String)`;
        }
        return code;
    }

    if (data.cmdlet !== 'Invoke-XdrRestMethod') {
        code += `# ${data.cmdlet}\n`;
        code += `${data.cmdlet}`;

        if (data.parameters) {
            // Use explicit mapping
            for (const [paramName, sourcePath] of Object.entries(data.parameters)) {
                if (data.cmdlet === 'Get-XdrEndpointOnboardingActivator' && paramName === 'Hidden' && sourcePath === 'fixed:true') {
                    code += ' -Hidden';
                    continue;
                }
                const value = resolveValue(data, sourcePath);
                if (data.cmdlet === 'Set-XdrEndpointAdvancedFeatures' && typeof value === 'boolean') {
                    code += ` -${paramName} $${value}`;
                    continue;
                }
                if (value !== undefined && value !== null) {
                    const escapedValue = escapeForPowerShell(value);
                    code += ` -${paramName} "${escapedValue}"`;
                }
            }
        } else {
            // Fallback to heuristics
            // Try to map parameters from Query String
            urlObj.searchParams.forEach((value, key) => {
                // Simple heuristic: capitalize first letter
                const paramName = key.charAt(0).toUpperCase() + key.slice(1);
                const escapedValue = escapeForPowerShell(value);
                code += ` -${paramName} "${escapedValue}"`;
            });

            // Try to map parameters from Body
            if (data.body && typeof data.body === 'object') {
                // If body is flat, map keys to parameters
                // This is a best-effort guess
                Object.keys(data.body).forEach(key => {
                    const paramName = key.charAt(0).toUpperCase() + key.slice(1);
                    const value = data.body[key];
                    if (typeof value !== 'object' && value !== null) {
                        const escapedValue = escapeForPowerShell(value);
                        code += ` -${paramName} "${escapedValue}"`;
                    }
                });
            }
        }

        // Don't show fallback when native cmdlet is available
        return code;
    }

    // Only use Invoke-XdrRestMethod when no native cmdlet is found
    const replayBody = data.validationBody ?? data.schemaBody;
    if (replayBody != null) {
        const quote = value => `'${value.replace(/['\u2018-\u201B]/g, '$&$&')}'`;
        const contentType = data.schemaContentType ? ` -ContentType ${quote(data.schemaContentType)}` : '';
        return `Invoke-XdrRestMethod -Uri ${quote(data.url)} -Method ${quote(data.method)}${contentType} -Body ${quote(replayBody)}`;
    }

    code += `Invoke-XdrRestMethod -Uri "${data.url}" -Method "${data.method}"`;

    if (data.body) {
        // Properly escape the JSON body for PowerShell
        // Replace " with `" and wrap in single quotes to preserve formatting
        const bodyJson = JSON.stringify(data.body, null, 2).replace(/"/g, '`"');
        code += ` -Body "${bodyJson}"`;
    }

    return code;
}

// UI Event Listeners
document.getElementById('clear-btn').addEventListener('click', () => {
    capturedRequests = [];
    document.getElementById('request-list').innerHTML = '';
    addDisclaimerToUI();
});

document.getElementById('save-btn').addEventListener('click', () => {
    let scriptContent = '# XDRay Generated Script\n';
    scriptContent += '# The mapping to cmdlets is based on best effort but might not reflect the actual parameters of the parameter in question.\n';
    scriptContent += '# Do NOT run this code without verifying it yourself.\n\n';

    capturedRequests.forEach(req => {
        scriptContent += generatePowerShellCode(req) + '\n\n';
    });

    const blob = new Blob([scriptContent], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'XDRay-Script.ps1.txt'; // .txt to avoid browser warnings
    a.click();
    URL.revokeObjectURL(url);
});

document.getElementById('danger-zone-toggle').addEventListener('click', (e) => {
    const btn = e.currentTarget;
    if (btn.textContent.includes('Danger Zone')) {
        btn.textContent = 'I understand the security risks';
        btn.style.backgroundColor = '#ce9178';
        btn.style.color = '#1e1e1e';
    } else {
        document.getElementById('danger-zone-content').style.display = 'flex';
        addDangerZoneInfoToUI();
        btn.style.display = 'none';
    }
});

function addDangerZoneInfoToUI() {
    const list = document.getElementById('request-list');
    const item = document.createElement('div');
    item.className = 'request-item';
    item.style.borderColor = '#ce9178';

    const summary = document.createElement('div');
    summary.className = 'request-summary';
    summary.style.backgroundColor = '#3e2d2d';

    const iconSpan = document.createElement('span');
    iconSpan.textContent = '⚠';
    iconSpan.style.marginRight = '10px';
    iconSpan.style.color = '#ce9178';
    summary.appendChild(iconSpan);

    const titleSpan = document.createElement('span');
    titleSpan.textContent = 'Setup XDRInternals with captured tokens';
    titleSpan.style.fontWeight = 'bold';
    titleSpan.style.color = '#ce9178';
    summary.appendChild(titleSpan);

    const details = document.createElement('div');
    details.className = 'details open'; // Open by default

    const codeBlock = document.createElement('div');
    codeBlock.style.color = '#dcdcaa';
    codeBlock.style.whiteSpace = 'pre-wrap';
    codeBlock.style.marginBottom = '10px';
    codeBlock.textContent = `Import-Module XDRInternals.psd1
$SccAuth = Read-Host -Prompt "Paste the sccauth cookie value" -AsSecureString
$Xsrf = Read-Host -Prompt "Paste the XSRF-TOKEN cookie value" -AsSecureString
Set-XdrConnectionSettings -SccAuth $SccAuth -Xsrf $Xsrf -Verbose`;

    const copyBtn = document.createElement('button');
    copyBtn.className = 'copy-btn';
    copyBtn.textContent = 'Copy Code';
    copyBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        copyToClipboard(codeBlock.textContent, copyBtn);
    });

    details.appendChild(copyBtn);
    details.appendChild(codeBlock);

    summary.addEventListener('click', () => {
        details.classList.toggle('open');
    });

    item.appendChild(summary);
    item.appendChild(details);

    // Prepend to list
    list.insertBefore(item, list.firstChild);
}

function addDisclaimerToUI() {
    const list = document.getElementById('request-list');
    const item = document.createElement('div');
    item.className = 'request-item';
    item.style.borderColor = '#007acc';

    const summary = document.createElement('div');
    summary.className = 'request-summary';
    summary.style.backgroundColor = '#1e2e3e';
    summary.style.cursor = 'default';

    const iconSpan = document.createElement('span');
    iconSpan.textContent = 'ℹ';
    iconSpan.style.marginRight = '10px';
    iconSpan.style.color = '#007acc';
    summary.appendChild(iconSpan);

    const titleSpan = document.createElement('span');
    titleSpan.textContent = 'The mapping to cmdlets is based on best effort but might not reflect the actual parameters of the parameter in question. Do NOT run this code without verifying it yourself.';
    titleSpan.style.color = '#cccccc';
    titleSpan.style.fontSize = '11px';
    summary.appendChild(titleSpan);

    item.appendChild(summary);

    // Prepend to list
    if (list.firstChild) {
        list.insertBefore(item, list.firstChild);
    } else {
        list.appendChild(item);
    }
}

document.getElementById('copy-sccauth-btn').addEventListener('click', (e) => {
    const btn = e.currentTarget;
    chrome.cookies.getAll({ domain: "security.microsoft.com" }, (cookies) => {
        const sccauthCookie = cookies.find(cookie => cookie.name === "sccauth");

        if (sccauthCookie) {
            copyToClipboard(sccauthCookie.value, btn, true);
            console.warn("WARNING: Sensitive sccauth value copied to clipboard! Do not share this value.");
        } else {
            console.warn("sccauth cookie not found.");
            const originalText = btn.textContent;
            btn.textContent = 'Not Found';
            setTimeout(() => btn.textContent = originalText, 2000);
        }
    });
});

document.getElementById('copy-xsrf-btn').addEventListener('click', (e) => {
    const btn = e.currentTarget;
    chrome.cookies.getAll({ domain: "security.microsoft.com" }, (cookies) => {
        const xsrfCookie = cookies.find(cookie => cookie.name === "XSRF-TOKEN");

        if (xsrfCookie) {
            copyToClipboard(xsrfCookie.value, btn, true);
            console.warn("WARNING: Sensitive XSRF-TOKEN value copied to clipboard! Do not share this value.");
        } else {
            console.warn("XSRF-TOKEN cookie not found.");
            const originalText = btn.textContent;
            btn.textContent = 'Not Found';
            setTimeout(() => btn.textContent = originalText, 2000);
        }
    });
});

function copyToClipboard(text, button, isSensitive = false) {
    // Try Clipboard API first
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => {
            if (isSensitive) {
                showSensitiveCopySuccess(button);
            } else {
                showCopySuccess(button);
            }
        }).catch(err => {
            console.warn('Clipboard API failed, trying execCommand fallback', err);
            fallbackCopyTextToClipboard(text, button, isSensitive);
        });
    } else {
        fallbackCopyTextToClipboard(text, button, isSensitive);
    }
}

function showCopySuccess(button) {
    if (button) {
        const originalText = button.textContent;
        button.textContent = '✓ Copied!';
        button.style.backgroundColor = '#16825d';

        setTimeout(() => {
            button.textContent = originalText;
            button.style.backgroundColor = '';
        }, 2000);
    }
}

function showSensitiveCopySuccess(button) {
    if (button) {
        const originalText = button.textContent;
        button.textContent = '⚠ Copied! SENSITIVE!';
        button.title = 'Do not share this value!';
        button.style.backgroundColor = '#d13438'; // Red
        button.style.color = 'white';

        setTimeout(() => {
            button.textContent = originalText;
            button.title = '';
            button.style.backgroundColor = '';
            button.style.color = '';
        }, 4000);
    }
}

function fallbackCopyTextToClipboard(text, button, isSensitive = false) {
    const textArea = document.createElement("textarea");
    textArea.value = text;

    // Avoid scrolling to bottom
    textArea.style.top = "0";
    textArea.style.left = "0";
    textArea.style.position = "fixed";

    document.body.appendChild(textArea);
    textArea.focus();
    textArea.select();

    try {
        const successful = document.execCommand('copy');
        if (successful) {
            if (isSensitive) {
                showSensitiveCopySuccess(button);
            } else {
                showCopySuccess(button);
            }
        }
    } catch (err) {
        console.error('Fallback: Oops, unable to copy', err);
    }

    document.body.removeChild(textArea);
}
