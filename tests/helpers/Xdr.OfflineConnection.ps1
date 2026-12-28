# Dot-source in BeforeEach before connecting. Check Unexpected in AfterEach because
# a caller may catch a transport error or translate it into an expected failure.
$connectionHttp = @{ Unexpected = $false; Connecting = $false }
$denyConnectionHttp = {
    $connectionHttp.Unexpected = $true
    throw 'Unexpected fixture HTTP request'
}
Mock Invoke-RestMethod -ModuleName XDRInternals -MockWith $denyConnectionHttp
Mock Invoke-WebRequest -ModuleName XDRInternals -MockWith $denyConnectionHttp
Mock Invoke-XdrRedirectCapturingWebRequest -ModuleName XDRInternals -MockWith $denyConnectionHttp

function Invoke-XdrOfflineSetup {
    param(
        [scriptblock]$Setup,
        [ValidateSet('Invoke-RestMethod', 'Invoke-XdrPortalRequest')]
        [string]$DataMock
    )

    # Reconnects can run inside a data mock. Install a newer filtered mock so
    # even a matching data route cannot satisfy a setup request.
    Mock $DataMock -ModuleName XDRInternals -MockWith $denyConnectionHttp -ParameterFilter { $connectionHttp.Connecting }
    $connectionHttp.Connecting = $true
    try {
        & $Setup
    } finally {
        $connectionHttp.Connecting = $false
    }
}
