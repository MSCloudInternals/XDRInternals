Describe 'Software passkey Entra continuation' {
    BeforeAll {
        function New-PasskeyResponse([string]$Content = '{}', [int]$Status = 200, [string]$Location) {
            @{StatusCode=$Status; Content=$Content; Headers=@{Location=$Location}}
        }
        function New-PasskeyPage([string]$Page, [hashtable]$Extra = @{}) {
            $body = @{pgid=$Page; canary='fixture-canary'; sFT='fixture-flow'; correlationId='fixture-correlation'; sCtx='fixture-context'}
            foreach ($name in $Extra.Keys) { $body[$name] = $Extra[$name] }
            New-PasskeyResponse ($body | ConvertTo-Json -Compress)
        }
        function New-FixturePreVerificationState {
            @{
                pgid='ConvergedSignIn'
                sCrossDomainCanary='fixture-cross-domain'
                sessionId='fixture-session'
                sCtx='fixture-context'
                canary='fixture-canary'
                sFT='fixture-flow'
            }
        }
        function Set-FixturePreVerification([hashtable]$State) {
            $json = $State | ConvertTo-Json -Compress
            $global:XdrPasskeyFixture.preVerification = New-PasskeyResponse ('<script>$Config=' + $json + ';</script>')
        }
        function Invoke-FixturePasskey {
            Connect-XdrBySoftwarePasskey -KeyFilePath $script:key -ErrorAction Stop
        }
        function Get-FixturePasskeyCounter {
            $request = $global:XdrPasskeyFixture.requests | Where-Object Uri -eq 'https://login.microsoftonline.com/common/login' | Select-Object -Last 1
            $assertion = $request.Body.assertion | ConvertFrom-Json
            $encoded = $assertion.authenticatorData.Replace('-', '+').Replace('_', '/')
            $encoded = $encoded.PadRight($encoded.Length + (4 - $encoded.Length % 4) % 4, '=')
            $authenticatorData = [Convert]::FromBase64String($encoded)
            [Convert]::ToHexString($authenticatorData, 33, 4)
        }
        function Assert-NoFixtureDefenderSession {
            Should -Invoke Connect-XdrByEstsCookie -ModuleName XDRInternals -Times 0 -Exactly
        }
        function Add-FixtureResponse($Response) {
            $global:XdrPasskeyFixture.responses.Enqueue($Response)
        }
    }
    BeforeEach {
        $script:key = Join-Path $TestDrive ('fixture-credential-' + [guid]::NewGuid().ToString('N') + '.json')
        @{
            username='test@example.invalid'
            userHandle='fixture-handle'
            credentialId='fixture-credential'
            privateKey='fixture-key'
        } | ConvertTo-Json | Set-Content -LiteralPath $script:key
        $global:XdrPasskeyFixture = @{
            responses = [Collections.Generic.Queue[object]]::new()
            requests = [Collections.Generic.List[object]]::new()
        }
        Add-FixtureResponse (New-PasskeyResponse '{"pgid":"ConvergedSignIn","sErrorCode":"50058","sFidoChallenge":"fixture-challenge","sFT":"fixture-start-flow","sCtx":"fixture-context","oGetCredTypeResult":{"FlowToken":"fixture-reload","Credentials":{"HasFido":true}}}')
        Set-FixturePreVerification (New-FixturePreVerificationState)
        Mock Write-Host {} -ModuleName XDRInternals
        Mock Start-Sleep {} -ModuleName XDRInternals
        Mock ConvertTo-XdrPEMPrivateKey { 'fixture-pem' } -ModuleName XDRInternals
        Mock New-XdrPasskeySignature { @{ClientData=[byte[]]@(1,2);Signature=[byte[]]@(3,4)} } -ModuleName XDRInternals
        Mock Get-XdrKeyVaultAccessToken { 'fixture-vault-token' } -ModuleName XDRInternals
        Mock Invoke-RestMethod { throw 'Unexpected REST request in offline fixture.' } -ModuleName XDRInternals
        Mock Connect-XdrByEstsCookie { 'defender-handoff' } -ModuleName XDRInternals
        Mock Invoke-WebRequest {
            $capturedBody = if ($null -ne $Body) { @{} + $Body }
            $global:XdrPasskeyFixture.requests.Add(@{Uri=[string]$Uri;Method=$Method;Body=$capturedBody;Limit=$MaximumRedirection})
            if ($Uri -eq 'https://login.microsoft.com/common/fido/get?uiflavor=Web') {
                return $global:XdrPasskeyFixture.preVerification
            }
            if ($Uri -eq 'https://login.microsoftonline.com/common/login') {
                $WebSession.Cookies.Add([uri]'https://login.microsoftonline.com', [Net.Cookie]::new('ESTSAUTH', 'fixture-cookie'))
            }
            if (-not $global:XdrPasskeyFixture.responses.Count) { throw 'Unexpected request in offline fixture.' }
            $global:XdrPasskeyFixture.responses.Dequeue()
        } -ModuleName XDRInternals
    }
    AfterEach { $global:XdrPasskeyFixture = $null }

    It 'reloads exactly once after an accepted assertion and hands off the supported cookie' {
        Add-FixtureResponse (New-PasskeyResponse '{"sErrorCode":0}')
        Add-FixtureResponse (New-PasskeyResponse)
        Invoke-FixturePasskey | Should -BeExactly 'defender-handoff'
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Uri -like '*common/login?sso_reload=true' }
        Should -Invoke Connect-XdrByEstsCookie -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $EstsAuthCookieValue -ceq 'fixture-cookie' }
    }

    It 'preserves the assertion counter and creates no counter files for <Label>' -ForEach @(
        @{Label='a missing descriptor counter';Descriptor=$null;Sidecar=$null;Expected='00000000'},
        @{Label='an explicit zero';Descriptor=0;Sidecar=$null;Expected='00000000'},
        @{Label='a zero browser counter';Descriptor=$null;Sidecar='0';Expected='00000000'},
        @{Label='a supplied counter without a sidecar';Descriptor=7;Sidecar=$null;Expected='00000007'}
    ) {
        if ($null -ne $Descriptor) {
            $record = Get-Content -LiteralPath $script:key -Raw | ConvertFrom-Json -AsHashtable
            $record.signCount = $Descriptor
            $record | ConvertTo-Json | Set-Content -LiteralPath $script:key
        }
        $counterPath = "$script:key.browser-counter"
        if ($null -ne $Sidecar) { Set-Content -LiteralPath $counterPath -Value $Sidecar }

        Add-FixtureResponse (New-PasskeyResponse)
        Add-FixtureResponse (New-PasskeyResponse)
        Invoke-FixturePasskey | Should -BeExactly 'defender-handoff'

        Get-FixturePasskeyCounter | Should -BeExactly $Expected
        Test-Path -LiteralPath "$counterPath.lock" | Should -BeFalse
        if ($null -eq $Sidecar) {
            Test-Path -LiteralPath $counterPath | Should -BeFalse
        } else {
            (Get-Content -LiteralPath $counterPath -Raw).Trim() | Should -BeExactly $Sidecar
        }
    }

    It 'accepts a hidden credential with no counter' {
        $hidden = Join-Path $TestDrive '.fixture-credential.json'
        Move-Item -LiteralPath $script:key -Destination $hidden
        $script:key = $hidden
        Add-FixtureResponse (New-PasskeyResponse)
        Add-FixtureResponse (New-PasskeyResponse)
        Invoke-FixturePasskey | Should -BeExactly 'defender-handoff'
        Get-FixturePasskeyCounter | Should -BeExactly '00000000'
        Test-Path -LiteralPath "$hidden.browser-counter" | Should -BeFalse
    }

    It 'uses the next counter above both tracked values for <Label>' -ForEach @(
        @{Label='a higher browser counter';Descriptor=0;Sidecar='17';Expected='00000012';Persisted='18'},
        @{Label='a higher descriptor counter';Descriptor=22;Sidecar='17';Expected='00000017';Persisted='23'}
    ) {
        $record = Get-Content -LiteralPath $script:key -Raw | ConvertFrom-Json -AsHashtable
        $record.signCount = $Descriptor
        $credential = $record | ConvertTo-Json
        Set-Content -LiteralPath $script:key -Value $credential
        $counterPath = "$script:key.browser-counter"
        Set-Content -LiteralPath $counterPath -Value $Sidecar

        Add-FixtureResponse (New-PasskeyResponse)
        Add-FixtureResponse (New-PasskeyResponse)
        Invoke-FixturePasskey | Should -BeExactly 'defender-handoff'

        Get-FixturePasskeyCounter | Should -BeExactly $Expected
        (Get-Content -LiteralPath $counterPath -Raw).Trim() | Should -BeExactly $Persisted
        (Get-Content -LiteralPath $script:key -Raw).Trim() | Should -BeExactly $credential
    }

    It 'retains a reserved counter when the assertion request fails and releases the lock' {
        $counterPath = "$script:key.browser-counter"
        Set-Content -LiteralPath $counterPath -Value '17'
        Add-FixtureResponse (New-PasskeyResponse -Status 500)

        { Invoke-FixturePasskey } | Should -Throw '*request failed*'

        Get-FixturePasskeyCounter | Should -BeExactly '00000012'
        (Get-Content -LiteralPath $counterPath -Raw).Trim() | Should -BeExactly '18'
        $lock = [IO.File]::Open((Convert-Path -LiteralPath "$counterPath.lock"), 'Open', 'Write', 'None')
        $lock.Dispose()
        Assert-NoFixtureDefenderSession
    }

    It 'leaves a tracked counter alone when another process holds the lock' {
        $counterPath = "$script:key.browser-counter"
        Set-Content -LiteralPath $counterPath -Value '17'
        $lockPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath("$counterPath.lock")
        $lease = [IO.File]::Open($lockPath, 'CreateNew', 'Write', 'None')
        try {
            { Invoke-FixturePasskey } | Should -Throw
        } finally {
            $lease.Dispose()
        }

        $global:XdrPasskeyFixture.requests.Count | Should -Be 1
        (Get-Content -LiteralPath $counterPath -Raw).Trim() | Should -BeExactly '17'
        Assert-NoFixtureDefenderSession
    }

    It 'fails without submitting an assertion when the browser counter is <Label>' -ForEach @(
        @{Label='malformed';Value='invalid';Message='*malformed or out of range*'},
        @{Label='negative';Value='-1';Message='*malformed or out of range*'},
        @{Label='trailing NUL';Value=('17' + [char]0);Message='*malformed or out of range*'},
        @{Label='exhausted';Value='2147483647';Message='*exhausted*'}
    ) {
        $counterPath = "$script:key.browser-counter"
        Set-Content -LiteralPath $counterPath -Value $Value

        { Invoke-FixturePasskey } | Should -Throw $Message

        $global:XdrPasskeyFixture.requests.Count | Should -Be 1
        (Get-Content -LiteralPath $counterPath -Raw).Trim() | Should -BeExactly $Value
        Assert-NoFixtureDefenderSession
    }

    It 'uses all five inputs from ConvergedSignIn pre-verification in the assertion POST' {
        Add-FixtureResponse (New-PasskeyResponse)
        Add-FixtureResponse (New-PasskeyResponse)
        Invoke-FixturePasskey | Should -BeExactly 'defender-handoff'

        $assertion = $global:XdrPasskeyFixture.requests[2]
        $assertion.Uri | Should -BeExactly 'https://login.microsoftonline.com/common/login'
        $assertion.Method | Should -BeExactly 'Post'
        $assertion.Body.assertion | Should -Not -BeNullOrEmpty
        $assertion.Body.lmcCanary | Should -BeExactly 'fixture-cross-domain'
        $assertion.Body.hpgrequestid | Should -BeExactly 'fixture-session'
        $assertion.Body.ctx | Should -BeExactly 'fixture-context'
        $assertion.Body.canary | Should -BeExactly 'fixture-canary'
        $assertion.Body.flowToken | Should -BeExactly 'fixture-flow'
    }
    It 'refuses to post the assertion when pre-verification input <_> is missing' -ForEach @(
        'sCrossDomainCanary', 'sessionId', 'sCtx', 'canary', 'sFT'
    ) {
        $state = New-FixturePreVerificationState
        $state.Remove($_)
        Set-FixturePreVerification $state
        { Invoke-FixturePasskey } | Should -Throw '*invalid assertion inputs*'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 2
        Assert-NoFixtureDefenderSession
    }
    It 'rejects malformed pre-verification shape <Label> without posting the assertion' -ForEach @(
        @{Label='blank field';Field='sFT';Value=' ';Message='*invalid assertion inputs*'},
        @{Label='array field';Field='sessionId';Value=@('fixture');Message='*invalid assertion inputs*'},
        @{Label='null field';Field='sCtx';Value=$null;Message='*invalid assertion inputs*'},
        @{Label='array page';Field='pgid';Value=@('ConvergedSignIn');Message='*invalid page identifier*'},
        @{Label='null page';Field='pgid';Value=$null;Message='*invalid page identifier*'}
    ) {
        $state = New-FixturePreVerificationState
        $state[$Field] = $Value
        Set-FixturePreVerification $state
        { Invoke-FixturePasskey } | Should -Throw $Message
        $global:XdrPasskeyFixture.requests.Count | Should -Be 2
        Assert-NoFixtureDefenderSession
    }
    It 'rejects unexpected pre-verification page <_> even with valid assertion inputs' -ForEach @(
        'CmsiInterrupt', 'KmsiInterrupt', 'ConvergedConsent', 'UnexpectedFixturePage'
    ) {
        $state = New-FixturePreVerificationState
        $state.pgid = $_
        Set-FixturePreVerification $state
        { Invoke-FixturePasskey } | Should -Throw '*pre-verification requires an unsupported interaction*'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 2
        Assert-NoFixtureDefenderSession
    }

    It 'stops before reload on an unsuccessful first response: <Label>' -ForEach @(
        @{Label='HTTP error';Status=500;Content='{}';Message='*request failed*'},
        @{Label='server rejection';Status=200;Content='{"sErrorCode":"AADSTS135018","sErrTxt":"SYNTHETIC-SECRET"}';Message='*135018*'},
        @{Label='array page';Status=200;Content='{"pgid":["CmsiInterrupt"]}';Message='*invalid page identifier*'},
        @{Label='null page';Status=200;Content='{"pgid":null}';Message='*invalid page identifier*'},
        @{Label='blank page';Status=200;Content='{"pgid":" "}';Message='*invalid page identifier*'},
        @{Label='number page';Status=200;Content='{"pgid":23}';Message='*invalid page identifier*'},
        @{Label='no config';Status=200;Content='<html>SYNTHETIC-SECRET</html>';Message='*invalid configuration*'},
        @{Label='array config';Status=200;Content='[{}]';Message='*invalid configuration*'},
        @{Label='trailing content';Status=200;Content='{} SYNTHETIC-SECRET';Message='*malformed configuration*'},
        @{Label='duplicate page alias';Status=200;Content='{"pgid":"CmsiInterrupt","PGID":"KmsiInterrupt"}';Message='*ambiguous configuration*'},
        @{Label='duplicate page';Status=200;Content='{"pgid":"ConvergedConsent","pgid":"CmsiInterrupt"}';Message='*ambiguous configuration*'},
        @{Label='consent';Status=200;Content='{"pgid":"ConvergedConsent"}';Message='*unsupported pending*'},
        @{Label='sign-in restart';Status=200;Content='{"pgid":"ConvergedSignIn"}';Message='*unsupported pending*'}
    ) {
        Add-FixtureResponse (New-PasskeyResponse $Content $Status)
        $failure = $null
        try { $null = Invoke-FixturePasskey } catch { $failure = $_.Exception.Message }
        $failure | Should -BeLike $Message
        $failure | Should -Not -Match 'SYNTHETIC-SECRET'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 3
        Assert-NoFixtureDefenderSession
    }

    It 'fails closed when the assertion response object is null' {
        Add-FixtureResponse $null
        { Invoke-FixturePasskey } | Should -Throw '*request failed*'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 3
        Assert-NoFixtureDefenderSession
    }

    It 'redacts a transport exception under ErrorAction Stop' {
        Mock Invoke-WebRequest { throw 'SYNTHETIC-TRANSPORT-SECRET' } -ModuleName XDRInternals -ParameterFilter {
            $Uri -eq 'https://login.microsoftonline.com/common/login'
        }
        $caught = $null
        try { $null = Invoke-FixturePasskey } catch { $caught = $_.Exception.Message }
        $caught | Should -BeExactly 'Entra passkey request failed; details suppressed.'
        Assert-NoFixtureDefenderSession
    }

    It 'automatically confirms an application returned by reload' {
        Add-FixtureResponse (New-PasskeyResponse)
        Add-FixtureResponse (New-PasskeyPage CmsiInterrupt)
        Add-FixtureResponse (New-PasskeyResponse)
        Invoke-FixturePasskey | Should -BeExactly 'defender-handoff'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 5
        $global:XdrPasskeyFixture.requests[4].Uri | Should -BeExactly 'https://login.microsoftonline.com/appverify'
    }

    It 'submits only the appropriate continuation for an immediate <Page>' -ForEach @(
        @{Page='CmsiInterrupt'; Endpoint='appverify'},
        @{Page='KmsiInterrupt'; Endpoint='kmsi'}
    ) {
        Add-FixtureResponse (New-PasskeyPage $Page @{clientId='04b07795-8ddb-461a-bbee-02f9e1bf7b46'})
        Add-FixtureResponse (New-PasskeyResponse)
        Invoke-FixturePasskey | Should -BeExactly 'defender-handoff'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 4
        $global:XdrPasskeyFixture.requests[3].Uri | Should -BeExactly "https://login.microsoftonline.com/$Endpoint"
    }

    It 'rejects conflicting or invalid returned client identifier <Field>' -ForEach @(
        @{Field='appId';Value='00000000-0000-0000-0000-000000000001'},
        @{Field='clientId';Value=@('04b07795-8ddb-461a-bbee-02f9e1bf7b46')},
        @{Field='client_id';Value=''},
        @{Field='applicationId';Value=$null}
    ) {
        Add-FixtureResponse (New-PasskeyPage CmsiInterrupt @{$Field=$Value})
        { Invoke-FixturePasskey } | Should -Throw '*conflicting or invalid client*'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 3
        Assert-NoFixtureDefenderSession
    }

    It 'refuses an authorization URL with a different or duplicated client' {
        InModuleScope XDRInternals {
            $expected = [guid]'04b07795-8ddb-461a-bbee-02f9e1bf7b46'
            { Assert-XdrPasskeyApplicationClient @{} 'https://login.microsoftonline.com/authorize?client_id=00000000-0000-0000-0000-000000000001' $expected } |
                Should -Throw '*expected Entra public client*'
            { Assert-XdrPasskeyApplicationClient @{} "https://login.microsoftonline.com/authorize?client_id=$expected&client_id=$expected" $expected } |
                Should -Throw '*expected Entra public client*'
        }
    }

    It 'rejects an invalid confirmation field before appverify: <Field>' -ForEach @(
        @{Field='sFT';Value=$null}, @{Field='canary';Value=' '},
        @{Field='correlationId';Value=@('fixture')}, @{Field='sCtx';Value=1}
    ) {
        Add-FixtureResponse (New-PasskeyPage CmsiInterrupt @{$Field=$Value})
        { Invoke-FixturePasskey } | Should -Throw '*continuation state is missing or malformed*'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 3
        Assert-NoFixtureDefenderSession
    }

    It 'refuses a repeat application confirmation including after an intervening KMSI page: <_>' -ForEach @($false,$true) {
        Add-FixtureResponse (New-PasskeyPage CmsiInterrupt)
        if ($_) { Add-FixtureResponse (New-PasskeyPage KmsiInterrupt) }
        Add-FixtureResponse (New-PasskeyPage CmsiInterrupt)
        { Invoke-FixturePasskey } | Should -Throw '*already submitted*'
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Uri -like '*/appverify' }
        Assert-NoFixtureDefenderSession
    }

    It 'fails closed on <Label> after <Stage>' -ForEach @(
        foreach ($stage in 'reload','appverify','kmsi') {
            @{Stage=$stage;Label='HTTP failure';Status=403;Content='{}';Message='*request failed*'}
            @{Stage=$stage;Label='server error';Status=200;Content='{"errorCode":"135018","sErrTxt":"SYNTHETIC-SECRET"}';Message='*135018*'}
            @{Stage=$stage;Label='malformed config';Status=200;Content='$Config={"pgid":';Message='*malformed configuration*'}
            @{Stage=$stage;Label='OAuth consent';Status=200;Content='{"pgid":"ConvergedConsent"}';Message='*unsupported pending*'}
            @{Stage=$stage;Label='tenant policy';Status=200;Content='{"pgid":"TenantRestrictions"}';Message='*unsupported pending*'}
            @{Stage=$stage;Label='unknown page';Status=200;Content='{"pgid":"Unrecognized"}';Message='*unsupported pending*'}
        }
    ) {
        switch ($Stage) {
            'reload' { Add-FixtureResponse (New-PasskeyResponse) }
            'appverify' { Add-FixtureResponse (New-PasskeyPage CmsiInterrupt) }
            'kmsi' { Add-FixtureResponse (New-PasskeyPage KmsiInterrupt) }
        }
        Add-FixtureResponse (New-PasskeyResponse $Content $Status)
        { Invoke-FixturePasskey } | Should -Throw $Message
        $global:XdrPasskeyFixture.requests.Count | Should -Be 4
        Assert-NoFixtureDefenderSession
    }

    It 'reads HTML config with nested braces and escaped quotes and rejects oversized content' {
        InModuleScope XDRInternals {
            $parsed = Read-XdrPasskeyAssertionResponse @{Content='<script>$Config = {"nested":{"text":"fixture } \" text"}};</script>'}
            $parsed.nested.text | Should -BeExactly 'fixture } " text'
            { Read-XdrPasskeyAssertionResponse @{Content=('x' * 2097153)} } | Should -Throw '*oversized*'
        }
    }

    It 'continues a <Status> as a bounded allowlisted GET without forwarding the assertion' -ForEach @(301,302,303) {
        Add-FixtureResponse (New-PasskeyResponse '{}' $_ 'https://login.windows.net/continuation')
        Add-FixtureResponse (New-PasskeyPage KmsiInterrupt)
        Add-FixtureResponse (New-PasskeyResponse)
        Invoke-FixturePasskey | Should -Be 'defender-handoff'
        $get = $global:XdrPasskeyFixture.requests[3]
        $get.Uri | Should -BeExactly 'https://login.windows.net/continuation'
        $get.Method | Should -Be 'Get'
        $get.Body | Should -BeNullOrEmpty
        @($global:XdrPasskeyFixture.requests | Where-Object Limit -ne 0).Count | Should -Be 0
    }

    It 'stops on a prohibited redirect before any follow-up: <Label>' -ForEach @(
        @{Label='307';Status=307;Location='/continue';Message='*POST-preserving*'},
        @{Label='308';Status=308;Location='/continue';Message='*POST-preserving*'},
        @{Label='off origin';Status=302;Location='https://example.invalid/SYNTHETIC';Message='*Untrusted*'},
        @{Label='user info';Status=302;Location='https://SYNTHETIC@login.microsoftonline.com/continue';Message='*Untrusted*'},
        @{Label='port';Status=302;Location='https://login.microsoftonline.com:444/continue';Message='*Untrusted*'},
        @{Label='downgrade';Status=302;Location='http://login.microsoftonline.com/continue';Message='*Untrusted*'}
    ) {
        Add-FixtureResponse (New-PasskeyResponse '{}' $Status $Location)
        { Invoke-FixturePasskey } | Should -Throw $Message
        $global:XdrPasskeyFixture.requests.Count | Should -Be 3
        Assert-NoFixtureDefenderSession
    }

    It 'rejects an off-origin second hop after changing an assertion POST to GET' {
        Add-FixtureResponse (New-PasskeyResponse '{}' 302 '/continue')
        Add-FixtureResponse (New-PasskeyResponse '{}' 307 'https://example.invalid/SYNTHETIC-SECOND-HOP')
        { Invoke-FixturePasskey } | Should -Throw '*Untrusted Entra*'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 4
        $global:XdrPasskeyFixture.requests[3].Body | Should -BeNullOrEmpty
        Assert-NoFixtureDefenderSession
    }

    It 'bounds a redirect loop and never resends the form' {
        1..11 | ForEach-Object { Add-FixtureResponse (New-PasskeyResponse '{}' 302 '/continue') }
        { Invoke-FixturePasskey } | Should -Throw '*redirect limit*'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 13
        @($global:XdrPasskeyFixture.requests | Select-Object -Skip 3 | Where-Object Method -ne 'Get').Count | Should -Be 0
        Assert-NoFixtureDefenderSession
    }

    It 'recognizes the configured native callback locally without a web request' {
        Add-FixtureResponse (New-PasskeyResponse '{}' 302 'msauth.com.msauth.unsignedapp://auth?code=fixture')
        Invoke-FixturePasskey | Should -BeExactly 'defender-handoff'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 3
    }

    It 'rejects an unsuccessful or ambiguous native callback: <Query>' -ForEach @(
        @{Query='error=access_denied'}, @{Query='code=a&code=b'}, @{Query='code=s&error=access_denied'}
    ) {
        Add-FixtureResponse (New-PasskeyResponse '{}' 302 "msauth.com.msauth.unsignedapp://auth?$Query")
        { Invoke-FixturePasskey } | Should -Throw '*invalid Entra passkey completion callback*'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 3
        Assert-NoFixtureDefenderSession
    }

    It 'validates and escapes the Entra session continuation GET' {
        Add-FixtureResponse (New-PasskeyResponse)
        Add-FixtureResponse (New-PasskeyPage ConvergedSignIn @{urlLogin='/common/continue';sessionId='value&other=injected'})
        Add-FixtureResponse (New-PasskeyResponse)
        Invoke-FixturePasskey | Should -BeExactly 'defender-handoff'
        $get = $global:XdrPasskeyFixture.requests[4]
        $get.Method | Should -Be 'Get'
        $get.Body | Should -BeNullOrEmpty
        $params = [System.Web.HttpUtility]::ParseQueryString(([uri]$get.Uri).Query)
        $params['sessionid'] | Should -BeExactly 'value&other=injected'
        $params.Count | Should -Be 1
    }

    It 'rejects an off-origin session continuation before sending a GET' {
        Add-FixtureResponse (New-PasskeyResponse)
        Add-FixtureResponse (New-PasskeyPage ConvergedSignIn @{urlLogin='//example.invalid/continue';sessionId='fixture-session'})
        { Invoke-FixturePasskey } | Should -Throw '*Untrusted Entra*'
        $global:XdrPasskeyFixture.requests.Count | Should -Be 4
        Assert-NoFixtureDefenderSession
    }

    It 'uses Key Vault options and automatically confirms the expected application' {
        $counterPath = "$script:key.browser-counter"
        Set-Content -LiteralPath $counterPath -Value '17'

        @{
            username='test@example.invalid';userHandle='fixture-handle';credentialId='fixture-credential'
            keyVault=@{vaultName='fixture-vault';keyName='fixture-key'}
        } | ConvertTo-Json | Set-Content -LiteralPath $script:key
        Add-FixtureResponse (New-PasskeyPage CmsiInterrupt)
        Add-FixtureResponse (New-PasskeyResponse)
        Connect-XdrBySoftwarePasskey -KeyFilePath $script:key -KeyVaultTenantId 'fixture-tenant' -KeyVaultClientId 'fixture-managed-identity' -KeyVaultApiVersion '7.5' -ErrorAction Stop |
            Should -BeExactly 'defender-handoff'
        Should -Invoke Get-XdrKeyVaultAccessToken -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $KeyVaultTenantId -eq 'fixture-tenant' -and $KeyVaultClientId -eq 'fixture-managed-identity'
        }
        Should -Invoke New-XdrPasskeySignature -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter {
            $KeyVaultInfo.vaultName -eq 'fixture-vault' -and $KeyVaultApiVersion -eq '7.5' -and $KeyVaultToken -eq 'fixture-vault-token'
        }
        Should -Invoke Invoke-WebRequest -ModuleName XDRInternals -Times 1 -Exactly -ParameterFilter { $Uri -like '*/appverify' }
        Should -Invoke Invoke-RestMethod -ModuleName XDRInternals -Times 0 -Exactly
        Get-FixturePasskeyCounter | Should -BeExactly '00000000'
        (Get-Content -LiteralPath $counterPath -Raw).Trim() | Should -BeExactly '17'
        Test-Path -LiteralPath "$counterPath.lock" | Should -BeFalse
    }
}
