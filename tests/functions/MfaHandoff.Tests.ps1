InModuleScope XDRInternals {
    Describe 'Defender form handoff' {
        BeforeAll {
            function Get-FixturePortalForm {
                [pscustomobject]@{
                    InputFields = @(
                        foreach ($field in 'code', 'id_token', 'state', 'session_state', 'correlation_id') {
                            [pscustomobject]@{name = $field; type = 'hidden'; value = "fixture-$field"}
                        }
                    )
                }
            }
        }

        BeforeEach {
            $script:XdrPortalHandoffResponses = [Collections.Generic.Queue[object]]::new()
            Mock Invoke-WebRequest {
                if (-not $script:XdrPortalHandoffResponses.Count) { throw 'Unexpected fixture request.' }
                $script:XdrPortalHandoffResponses.Dequeue()
            }
        }

        AfterEach { $script:XdrPortalHandoffResponses = $null }

        It 'posts exactly the five required fields once and follows redirects as GETs' {
            $form = Get-FixturePortalForm
            $form.InputFields += [pscustomobject]@{name = 'extra'; type = 'hidden'; value = 'ignored'}
            $script:XdrPortalHandoffResponses.Enqueue(@{StatusCode = 303; Headers = @{Location = '/first'}})
            $script:XdrPortalHandoffResponses.Enqueue(@{StatusCode = 302; Headers = @{Location = '/second'}})
            $script:XdrPortalHandoffResponses.Enqueue(@{StatusCode = 200})
            $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()

            $response = Complete-XdrSecurityPortalFormPost -Body (Get-XdrSecurityPortalFormBody $form) -Session $session

            $response.StatusCode | Should -Be 200
            Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter {
                $Method -eq 'Post' -and $Body.Count -eq 5 -and $Body.state -eq 'fixture-state' -and
                $MaximumRedirection -eq 0 -and [object]::ReferenceEquals($WebSession, $session)
            }
            Should -Invoke Invoke-WebRequest -Times 2 -Exactly -ParameterFilter {
                $Method -eq 'Get' -and $null -eq $Body -and $MaximumRedirection -eq 0 -and
                [object]::ReferenceEquals($WebSession, $session)
            }
        }

        It 'rejects a malformed form before posting' -ForEach @('duplicate', 'missing', 'nonhidden', 'blank', 'array') {
            $form = Get-FixturePortalForm
            switch ($_) {
                'duplicate' { $form.InputFields += $form.InputFields[0] }
                'missing' { $form.InputFields = $form.InputFields[1..4] }
                'nonhidden' { $form.InputFields[0].type = 'text' }
                'blank' { $form.InputFields[0].value = ' ' }
                'array' { $form.InputFields[0].value = @('fixture-code') }
            }
            { Get-XdrSecurityPortalFormBody $form } | Should -Throw "*invalid 'code' form field*"
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        }

        It 'stops at an untrusted second hop without sending a third request' {
            $script:XdrPortalHandoffResponses.Enqueue(@{StatusCode = 302; Headers = @{Location = '/first'}})
            $script:XdrPortalHandoffResponses.Enqueue(@{StatusCode = 302; Headers = @{Location = 'https://example.invalid/'}})
            $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            {
                Complete-XdrSecurityPortalFormPost -Body (Get-XdrSecurityPortalFormBody (Get-FixturePortalForm)) -Session $session
            } | Should -Throw '*untrusted form or redirect destination*'
            Should -Invoke Invoke-WebRequest -Times 2 -Exactly
        }

        It 'refuses to replay the form after a POST-preserving redirect' {
            $script:XdrPortalHandoffResponses.Enqueue(@{StatusCode = 307; Headers = @{Location = '/again'}})
            $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            {
                Complete-XdrSecurityPortalFormPost -Body (Get-XdrSecurityPortalFormBody (Get-FixturePortalForm)) -Session $session
            } | Should -Throw '*unexpected bootstrap status*'
            Should -Invoke Invoke-WebRequest -Times 1 -Exactly
        }

        It 'checks the terminal page after posting the form' {
            $script:XdrPortalHandoffResponses.Enqueue(@{StatusCode = 200; Content = '{"pgid":"ConvergedConsent"}'})
            $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            {
                Resolve-XdrAuthenticationResponse -Response (Get-FixturePortalForm) -Session $session
            } | Should -Throw '*requires consent or blocked sign-in*'
            Should -Invoke Invoke-WebRequest -Times 1 -Exactly
        }

        It 'does not publish the public Defender session after a terminal <Label>' -ForEach @(
            @{Label = 'consent page'; Content = '{"pgid":"ConvergedConsent"}'; ExpectedError = '*requires consent or blocked sign-in*'}
            @{Label = 'error code'; Content = '{"sErrorCode":53003}'; ExpectedError = '*unsuccessful authentication response*'}
            @{Label = 'multiline configuration error'; Content = ('<script>$Config = {' + "`n" + '"sErrorCode":53003' + "`n" + '};</script>'); ExpectedError = '*unsuccessful authentication response*'}
            @{Label = 'malformed configuration'; Content = '<script>$Config = {"sErrorCode":53003'; ExpectedError = '*malformed authentication response*'}
        ) {
            Mock Set-XdrConnectionSettings {}
            $script:XdrPortalHandoffResponses.Enqueue(@{})
            $script:XdrPortalHandoffResponses.Enqueue((Get-FixturePortalForm))
            $script:XdrPortalHandoffResponses.Enqueue(@{StatusCode = 200; Content = $Content})

            { Connect-XdrByEstsCookie -EstsAuthCookieValue 'fixture-cookie' } | Should -Throw $ExpectedError
            Should -Invoke Set-XdrConnectionSettings -Times 0 -Exactly
        }

        It 'checks the terminal response after the fifth redirect for <Label>' -ForEach @(
            @{Label = 'consent'; Last = @{StatusCode = 200; Content = '{"pgid":"ConvergedConsent"}'}; ExpectedError = '*requires consent or blocked sign-in*'}
            @{Label = 'another redirect'; Last = @{StatusCode = 302; Headers = @{Location = '/next'}}; ExpectedError = '*exceeded the redirect limit*'}
        ) {
            $redirect = @{StatusCode = 302; Headers = @{Location = '/next'}}
            for ($index = 0; $index -lt 4; $index++) {
                $script:XdrPortalHandoffResponses.Enqueue($redirect)
            }
            $script:XdrPortalHandoffResponses.Enqueue($Last)
            $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            { Resolve-XdrAuthenticationResponse -Response $redirect -Session $session } | Should -Throw $ExpectedError
            Should -Invoke Invoke-WebRequest -Times 5 -Exactly
        }
    }

    Describe 'Credential application confirmation' {
        BeforeEach {
            $script:XdrCredentialFixturePage = @{
                pgid = 'CmsiInterrupt'
                canary = 'fixture-canary'
                sFT = 'fixture-flow'
                sCtx = 'fixture-context'
                correlationId = 'fixture-correlation'
            }
            Mock Start-Sleep {}
            Mock Connect-XdrByEstsCookie { 'fixture-connected' }
            Mock Invoke-WebRequest {
                if ($Uri -like '*/authorize?*') {
                    return @{Content = '{"urlPost":"https://login.microsoftonline.com/common/login"}'}
                }
                if ($Uri -eq 'https://login.microsoftonline.com/common/login') {
                    return @{Content = ($script:XdrCredentialFixturePage | ConvertTo-Json -Compress)}
                }
                if ($Uri -eq 'https://login.microsoftonline.com/common/SAS/ProcessAuth') {
                    $firstProcessRequest = $WebSession.Cookies.Count -eq 0
                    $WebSession.Cookies.Add([uri]'https://login.microsoftonline.com', [Net.Cookie]::new('ESTSAUTH', 'fixture-cookie'))
                    if ($script:XdrRetryProcessAuth -and $firstProcessRequest) {
                        return @{Content = '{"iErrorCode":90014,"strServiceExceptionMessage":"required field request missing"}'}
                    }
                    return @{Content = $script:XdrMfaCompletionBody}
                }
                if ($Uri -eq 'https://login.microsoftonline.com/appverify') {
                    $WebSession.Cookies.Add([uri]'https://login.microsoftonline.com', [Net.Cookie]::new('ESTSAUTH', 'fixture-cookie'))
                    return @{StatusCode = 200; Content = '{}'}
                }
                throw 'Unexpected request in offline fixture.'
            }
            $fixturePassword = [System.Security.SecureString]::new()
            $fixturePassword.AppendChar('p')
            $script:credentialArgs = @{Username = 'fixture@example.invalid'; Password = $fixturePassword; ErrorAction = 'Stop'}
        }

        AfterEach { $script:XdrCredentialFixturePage = $null }

        It 'confirms the expected application once without allowing automatic redirects' {
            Connect-XdrByCredential @script:credentialArgs | Should -BeExactly 'fixture-connected'
            Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter {
                $Uri -like '*/appverify' -and $MaximumRedirection -eq 0
            }
        }

        It 'stops a repeated application confirmation even when a cookie was set' {
            Mock Invoke-WebRequest -ParameterFilter { $Uri -like '*/appverify' } {
                $WebSession.Cookies.Add([uri]'https://login.microsoftonline.com', [Net.Cookie]::new('ESTSAUTH', 'fixture-cookie'))
                @{StatusCode = 200; Content = ($script:XdrCredentialFixturePage | ConvertTo-Json -Compress)}
            }
            { Connect-XdrByCredential @script:credentialArgs } | Should -Throw '*repeated the application confirmation*'
            Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter { $Uri -like '*/appverify' }
            Should -Invoke Connect-XdrByEstsCookie -Times 0 -Exactly
        }

        It 'rejects another application before confirming' {
            $script:XdrCredentialFixturePage.clientId = '00000000-0000-0000-0000-000000000001'
            { Connect-XdrByCredential @script:credentialArgs } | Should -Throw '*conflicting or invalid client identifier*'
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly -ParameterFilter { $Uri -like '*/appverify' }
        }

        It 'stops before Defender handoff when Entra requires consent' {
            $script:XdrCredentialFixturePage.pgid = 'ConvergedConsent'
            { Connect-XdrByCredential @script:credentialArgs } | Should -Throw '*requires consent or blocked sign-in*'
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly -ParameterFilter { $Uri -like '*/appverify' }
            Should -Invoke Connect-XdrByEstsCookie -Times 0 -Exactly
        }

        It 'refuses to use an existing cookie after <Label>' -ForEach @(
            @{Label = 'a redirect without Location'; Location = $null; ExpectedError = '*invalid redirect*'}
            @{Label = 'a failed redirect target'; Location = 'https://login.microsoftonline.com/fixture-error'; ExpectedError = '*unsuccessful response*'}
            @{Label = 'an OAuth error callback with a JSON body'; Location = 'msauth.com.msauth.unsignedapp://auth?error=access_denied'; ExpectedError = '*invalid completion callback*'}
        ) {
            $script:XdrConfirmationLocation = $Location
            Mock Invoke-WebRequest -ParameterFilter { $Uri -like '*/appverify' } {
                $WebSession.Cookies.Add([uri]'https://login.microsoftonline.com', [Net.Cookie]::new('ESTSAUTH', 'fixture-cookie'))
                @{StatusCode = 302; Content = '{}'; Headers = @{Location = $script:XdrConfirmationLocation}}
            }
            Mock Invoke-WebRequest -ParameterFilter { $Uri -like '*/fixture-error' } { @{StatusCode = 500} }

            { Connect-XdrByCredential @script:credentialArgs } | Should -Throw $ExpectedError
            Should -Invoke Connect-XdrByEstsCookie -Times 0 -Exactly
        }

        It 'rejects an explicit Entra error in an HTTP 200 confirmation response with <_>' -ForEach @('compact JSON', 'multiline JSON') {
            $script:XdrConfirmationBody = if ($_ -eq 'multiline JSON') {
                '{' + "`n" + '"sErrorCode":53003' + "`n" + '}'
            } else {
                '{"sErrorCode":53003}'
            }
            Mock Invoke-WebRequest -ParameterFilter { $Uri -like '*/appverify' } {
                $WebSession.Cookies.Add([uri]'https://login.microsoftonline.com', [Net.Cookie]::new('ESTSAUTH', 'fixture-cookie'))
                @{StatusCode = 200; Content = $script:XdrConfirmationBody}
            }

            { Connect-XdrByCredential @script:credentialArgs } | Should -Throw '*unsuccessful authentication response*'
            Should -Invoke Connect-XdrByEstsCookie -Times 0 -Exactly
        }

        It 'accepts the expected native success callback without requesting it' {
            Mock Invoke-WebRequest -ParameterFilter { $Uri -like '*/appverify' } {
                $WebSession.Cookies.Add([uri]'https://login.microsoftonline.com', [Net.Cookie]::new('ESTSAUTH', 'fixture-cookie'))
                @{StatusCode = 302; Headers = @{Location = 'msauth.com.msauth.unsignedapp://auth?code=fixture'}}
            }

            Connect-XdrByCredential @script:credentialArgs | Should -BeExactly 'fixture-connected'
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly -ParameterFilter { $Uri -like 'msauth.*' }
        }

        It 'handles <Label> after password plus <Method>' -ForEach @(
            foreach ($method in 'PhoneAppNotification', 'PhoneAppOTP') {
                @{Label = 'automatic confirmation'; Method = $method; Page = 'CmsiInterrupt'; ExpectedError = $null; Posts = 1}
                @{Label = 'client mismatch'; Method = $method; Page = 'CmsiInterrupt'; ExpectedError = '*conflicting or invalid client identifier*'; Posts = 0}
                @{Label = 'consent'; Method = $method; Page = 'ConvergedConsent'; ExpectedError = '*requires consent or blocked sign-in*'; Posts = 0}
                @{Label = 'completion error after retry'; Method = $method; Page = 'CmsiInterrupt'; ExpectedError = '*unsuccessful authentication response*'; Posts = 0}
            }
        ) {
            $confirmationState = $script:XdrCredentialFixturePage.Clone()
            $confirmationState.pgid = $Page
            if ($Label -eq 'client mismatch') { $confirmationState.clientId = '00000000-0000-0000-0000-000000000001' }
            $script:XdrRetryProcessAuth = $Label -eq 'completion error after retry'
            if ($script:XdrRetryProcessAuth) { $confirmationState.errorCode = 53003 }
            $script:XdrMfaCompletionBody = $confirmationState | ConvertTo-Json -Compress
            $script:XdrCredentialFixturePage = @{
                pgid = 'ConvergedTFA'
                sCtx = 'fixture-context'
                arrUserProofs = @(@{authMethodId = $method})
            }
            Mock Get-XdrEstsApiHeaderSet { @{} }
            Mock Invoke-XdrSasBeginAuth {
                [pscustomobject]@{ SessionId = 'fixture-session'; FlowToken = 'fixture-flow'; Ctx = 'fixture-context' }
            }
            Mock Invoke-XdrSasPushNotificationPolling { @{ BeginAuth = [pscustomobject]@{ FlowToken = 'approved' } } }
            Mock Get-XdrTotpCode { '123456' }
            Mock Invoke-RestMethod { [pscustomobject]@{ Success = $true; ResultValue = 'Success'; FlowToken = 'approved' } }

            if ($ExpectedError) {
                { Connect-XdrByCredential @script:credentialArgs -MfaMethod $method -TotpSecret 'FIXTURE' } | Should -Throw $ExpectedError
                Should -Invoke Connect-XdrByEstsCookie -Times 0 -Exactly
            } else {
                $output = @(Connect-XdrByCredential @script:credentialArgs -MfaMethod $method -TotpSecret 'FIXTURE' -Verbose 4>&1)
                $output[-1] | Should -BeExactly 'fixture-connected'
                ($output -join ' ') | Should -Not -Match '123456'
            }
            Should -Invoke Invoke-WebRequest -Times $Posts -Exactly -ParameterFilter { $Uri -like '*/appverify' }
            Should -Invoke Invoke-WebRequest -Times (1 + [int]$script:XdrRetryProcessAuth) -Exactly -ParameterFilter {
                $Uri -like '*/SAS/ProcessAuth' -and $Method -eq 'Post'
            }
            if ($method -eq 'PhoneAppOTP') {
                Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
                    $Uri -like '*/SAS/EndAuth' -and ($Body | ConvertFrom-Json).AdditionalAuthData -eq '123456'
                }
                Should -Invoke Invoke-XdrSasPushNotificationPolling -Times 0 -Exactly
            } else {
                Should -Invoke Invoke-XdrSasPushNotificationPolling -Times 1 -Exactly
                Should -Invoke Invoke-RestMethod -Times 0 -Exactly
            }
        }
    }

    Describe 'PhoneSignIn application confirmation and handoff' {
        It 'handles <Label> after <Flow> phone approval and only hands off valid sessions' -ForEach @(
            foreach ($flow in 'SAS', 'RemoteNGC') {
                @{Flow = $flow; Label = 'no confirmation'; Pending = $null; Terminal = '{}'; Posts = 0; Sessions = 1; ExpectedError = $null}
                @{Flow = $flow; Label = 'automatic confirmation'; Pending = 'CmsiInterrupt'; Terminal = '{}'; Posts = 1; Sessions = 1; ExpectedError = $null}
                @{Flow = $flow; Label = 'client mismatch'; Pending = 'CmsiInterrupt'; Terminal = '{}'; Posts = 0; Sessions = 0; ExpectedError = '*conflicting or invalid client identifier*'}
                @{Flow = $flow; Label = 'consent'; Pending = 'ConvergedConsent'; Terminal = '{}'; Posts = 0; Sessions = 0; ExpectedError = '*requires consent or blocked sign-in*'}
                @{Flow = $flow; Label = 'repeated confirmation'; Pending = 'CmsiInterrupt'; Terminal = '{"pgid":"CmsiInterrupt"}'; Posts = 1; Sessions = 0; ExpectedError = '*repeated the application confirmation*'}
                @{Flow = $flow; Label = 'completion error'; Pending = 'CmsiInterrupt'; Terminal = '{}'; Posts = 0; Sessions = 0; ExpectedError = '*unsuccessful authentication response*'}
                @{Flow = $flow; Label = 'terminal error'; Pending = 'CmsiInterrupt'; Terminal = '{"sErrorCode":53003}'; Posts = 1; Sessions = 0; ExpectedError = '*unsuccessful authentication response*'}
            }
        ) {
            $confirmationState = @{pgid = $Pending; canary = 'fixture-canary'; sFT = 'fixture-flow'; sCtx = 'fixture-context'; correlationId = 'fixture-correlation'}
            if ($Label -eq 'client mismatch') { $confirmationState.clientId = '00000000-0000-0000-0000-000000000001' }
            if ($Label -eq 'completion error') { $confirmationState.strServiceExceptionMessage = 'fixture error' }
            $script:XdrPhoneCompletionBody = if ($Pending) { $confirmationState | ConvertTo-Json -Compress } else { '{}' }
            $script:XdrPhoneTerminalBody = $Terminal
            Mock Invoke-XdrSasBeginAuth { [pscustomobject]@{ FlowToken = 'fixture-pending' } }
            Mock Invoke-XdrSasPushNotificationPolling { @{ BeginAuth = [pscustomobject]@{ FlowToken = 'fixture-approved' } } }
            Mock Invoke-XdrSasProcessAuth {
                if ($BeginAuth.FlowToken -ne 'fixture-approved') { throw 'Phone approval did not complete.' }
                $Session.Cookies.Add([uri]'https://login.microsoftonline.com', [Net.Cookie]::new('ESTSAUTH', 'fixture-cookie'))
                @{ Outcome = (Resolve-XdrAuthenticationResponse -Response @{Content = $script:XdrPhoneCompletionBody} -Session $Session) }
            }
            Mock Test-XdrPhoneSignInSasReady { $script:XdrPhoneTestFlow -eq 'SAS' }
            $script:XdrPhoneTestFlow = $Flow
            Mock Invoke-XdrPhoneSignInGetCredentialType { @{Credentials = @{RemoteNgcParams = @{SessionIdentifier = 'fixture-remote'}}} }
            Mock Invoke-XdrPhoneSignInStartRemoteNgcChallenge { @{SessionIdentifier = 'fixture-remote'; FlowToken = 'fixture-flow'} }
            Mock Invoke-XdrPhoneSignInPollSession {}
            Mock Set-XdrConnectionSettings {}
            Mock Invoke-WebRequest {
                switch -Wildcard ("$Method $Uri") {
                    'Get https://security.microsoft.com/' {
                        return @{Headers = @{Location = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=80ccca67-54bd-44ab-8625-4b79c4dc7775'}}
                    }
                    'Get https://login.microsoftonline.com/common/oauth2/v2.0/authorize?*' {
                        return @{Content = '{"arrUserProofs":[{"authMethodId":"PhoneAppNotification"}],"urlBeginAuth":"/common/SAS/BeginAuth","urlEndAuth":"/common/SAS/EndAuth","urlPost":"/common/SAS/ProcessAuth","urlGetOneTimeCode":"/common/GetOneTimeCode","sFT":"fixture-flow"}'}
                    }
                    'Post https://login.microsoftonline.com/common/SAS/ProcessAuth' {
                        $WebSession.Cookies.Add([uri]'https://login.microsoftonline.com', [Net.Cookie]::new('ESTSAUTH', 'fixture-cookie'))
                        return @{Content = $script:XdrPhoneCompletionBody}
                    }
                    'Post https://login.microsoftonline.com/appverify' {
                        return @{StatusCode = 200; Content = $script:XdrPhoneTerminalBody}
                    }
                    'Get https://login.microsoftonline.com/error' { return @{} }
                    'Get https://security.microsoft.com/?tid=*' {
                        return @{
                            InputFields = @(
                                foreach ($field in 'code', 'id_token', 'state', 'session_state', 'correlation_id') {
                                    @{ name = $field; type = 'hidden'; value = "fixture-$field" }
                                }
                            )
                        }
                    }
                    'Post https://security.microsoft.com/?tid=*' { return @{StatusCode = 200} }
                    default { throw 'Unexpected request in offline fixture.' }
                }
            }

            $signIn = { Connect-XdrByPhoneSignIn -Username 'fixture@example.invalid' -TenantId '00000000-0000-0000-0000-000000000001' -ErrorAction Stop }
            if ($ExpectedError) { $signIn | Should -Throw $ExpectedError } else { & $signIn }

            Should -Invoke Invoke-WebRequest -Times $Posts -Exactly -ParameterFilter {
                $Method -eq 'Post' -and $Uri -like '*/appverify' -and $MaximumRedirection -eq 0
            }
            $sasApprovals = [int]($Flow -eq 'SAS')
            Should -Invoke Invoke-XdrSasPushNotificationPolling -Times $sasApprovals -Exactly -ParameterFilter { $SelectedMethod -eq 'PhoneAppNotification' }
            Should -Invoke Invoke-XdrPhoneSignInPollSession -Times (1 - $sasApprovals) -Exactly
            Should -Invoke Invoke-WebRequest -Times $Sessions -Exactly -ParameterFilter {
                $Method -eq 'Post' -and $Uri -like 'https://security.microsoft.com/*' -and $Body.Count -eq 5 -and $MaximumRedirection -eq 0
            }
            Should -Invoke Set-XdrConnectionSettings -Times $Sessions -Exactly
        }
    }

    Describe 'Temporary Access Pass application confirmation' {
        It 'handles <Label> before selecting an ESTS cookie' -ForEach @(
            @{Label = 'automatic confirmation'; Page = 'CmsiInterrupt'; Posts = 1; FormPosts = 0; ErrorPattern = $null}
            @{Label = 'automatic confirmation with a generic form'; Page = 'CmsiInterrupt'; Form = $true; Posts = 1; FormPosts = 0; ErrorPattern = $null}
            @{Label = 'confirmation followed by a generic continuation'; Page = 'CmsiInterrupt'; ContinueForm = $true; Posts = 1; FormPosts = 1; ErrorPattern = $null}
            @{Label = 'repeated confirmation'; Page = 'CmsiInterrupt'; Repeat = $true; Posts = 1; FormPosts = 0; ErrorPattern = '*repeated the application confirmation*'}
            @{Label = 'repeated confirmation with a generic form'; Page = 'CmsiInterrupt'; Repeat = $true; Form = $true; Posts = 1; FormPosts = 0; ErrorPattern = '*repeated the application confirmation*'}
            @{Label = 'client mismatch with a generic form'; Page = 'CmsiInterrupt'; Mismatch = $true; Form = $true; Posts = 0; FormPosts = 0; ErrorPattern = '*conflicting or invalid client identifier*'}
            @{Label = 'consent without a form'; Page = 'ConvergedConsent'; Posts = 0; FormPosts = 0; ErrorPattern = '*requires consent or blocked sign-in*'}
            @{Label = 'consent with a generic form'; Page = 'ConvergedConsent'; Form = $true; Posts = 0; FormPosts = 0; ErrorPattern = '*requires consent or blocked sign-in*'}
            @{Label = 'explicit error with a generic form'; Page = 'CmsiInterrupt'; Form = $true; ErrorCode = 53003; Posts = 0; FormPosts = 0; ErrorPattern = '*unsuccessful authentication response*'}
            @{Label = 'error after confirmation with a generic form'; Page = 'CmsiInterrupt'; TerminalError = $true; Posts = 1; FormPosts = 0; ErrorPattern = '*unsuccessful authentication response*'}
            @{Label = 'error and code on the callback'; Page = 'CmsiInterrupt'; CallbackError = $true; Posts = 1; FormPosts = 0; ErrorPattern = '*unsuccessful TAP authentication redirect*'}
            @{Label = 'regular generic continuation'; Page = 'TAPComplete'; Form = $true; ErrorCode = 0; Posts = 0; FormPosts = 1; ErrorPattern = $null}
        ) {
            $state = @{
                pgid = $Page; canary = 'fixture-canary'; sFT = 'fixture-flow'
                sCtx = 'fixture-context'; correlationId = 'fixture-correlation'; iErrorCode = $ErrorCode
            }
            if ($Mismatch) { $state.clientId = '00000000-0000-0000-0000-000000000001' }
            $formHtml = '<form action="/common/continue"><input name="fixture" value="continue"></form>'
            $script:XdrTapPage = '<script>$Config = ' + ($state | ConvertTo-Json -Compress) + ';</script>'
            if ($Form) { $script:XdrTapPage += $formHtml }

            $script:XdrTapCallback = @{StatusCode = 302; Headers = @{Location = 'https://mysignins.microsoft.com/#code=fixture'}}
            if ($CallbackError) { $script:XdrTapCallback.Headers.Location += '&error=access_denied' }
            $script:XdrTapConfirmationResponse = if ($Repeat) {
                @{StatusCode = 200; Content = $script:XdrTapPage}
            } elseif ($TerminalError) {
                @{StatusCode = 200; Content = '<script>$Config = {"errorCode":53003};</script>' + $formHtml}
            } elseif ($ContinueForm) {
                @{StatusCode = 200; Content = $formHtml}
            } else {
                $script:XdrTapCallback
            }
            Mock Invoke-WebRequest {
                switch -Wildcard ("$Method $Uri") {
                    'Get https://login.microsoftonline.com/*/authorize?*' {
                        return @{Content = '{"urlPost":"/common/login"}'}
                    }
                    'Post https://login.microsoftonline.com/common/login' {
                        $WebSession.Cookies.Add([uri]'https://login.microsoftonline.com', [Net.Cookie]::new('ESTSAUTH', 'fixture-cookie'))
                        return @{StatusCode = 200; Content = $script:XdrTapPage}
                    }
                    'Post https://login.microsoftonline.com/appverify' { return $script:XdrTapConfirmationResponse }
                    'Post https://login.microsoftonline.com/common/continue' { return $script:XdrTapCallback }
                    default { throw 'Unexpected request in offline fixture.' }
                }
            }
            Mock Connect-XdrByEstsCookie { 'fixture-connected' }
            $tap = ConvertTo-SecureString 'fixture-tap' -AsPlainText -Force
            $signIn = {
                Connect-XdrByTemporaryAccessPass -Username 'fixture@example.invalid' -TAP $tap `
                    -TenantId '00000000-0000-0000-0000-000000000001' -ErrorAction Stop
            }

            if ($ErrorPattern) {
                $signIn | Should -Throw $ErrorPattern
                Should -Invoke Connect-XdrByEstsCookie -Times 0 -Exactly
            } else {
                & $signIn | Should -BeExactly 'fixture-connected'
                Should -Invoke Connect-XdrByEstsCookie -Times 1 -Exactly
            }
            Should -Invoke Invoke-WebRequest -Times $Posts -Exactly -ParameterFilter {
                $Uri -like '*/appverify' -and $Method -eq 'Post' -and $MaximumRedirection -eq 0
            }
            Should -Invoke Invoke-WebRequest -Times $FormPosts -Exactly -ParameterFilter { $Uri -like '*/common/continue' }
        }
    }
}
