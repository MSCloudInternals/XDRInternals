if (-not ('XdrTestLoopbackRewriteHandler' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

public sealed class XdrTestLoopbackRewriteHandler : DelegatingHandler
{
    private readonly Uri _targetBase;

    public XdrTestLoopbackRewriteHandler(string targetBaseUrl, HttpMessageHandler innerHandler)
        : base(innerHandler)
    {
        _targetBase = new Uri(targetBaseUrl, UriKind.Absolute);
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.RequestUri != null)
        {
            var builder = new UriBuilder(request.RequestUri)
            {
                Scheme = _targetBase.Scheme,
                Host = _targetBase.Host,
                Port = _targetBase.Port
            };
            request.RequestUri = builder.Uri;
        }
        return base.SendAsync(request, cancellationToken);
    }
}
'@ -ReferencedAssemblies @('System.Net.Http', 'System.Runtime')
}

function New-XdrTestLoopbackHttpClient {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates only an in-memory test client.')]
    [OutputType([System.Net.Http.HttpClient])]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$TargetBaseUrl,

        [Parameter()]
        [object[]]$CookieData
    )

    $cookieContainer = [System.Net.CookieContainer]::new()
    foreach ($cookieInfo in @($CookieData)) {
        if ($null -eq $cookieInfo) { continue }
        $cookie = [System.Net.Cookie]::new(
            [string]$cookieInfo.Name,
            [string]$cookieInfo.Value,
            [string]$cookieInfo.Path,
            [string]$cookieInfo.Domain
        )
        $cookieContainer.Add($cookie)
    }

    $inner = [System.Net.Http.HttpClientHandler]::new()
    $inner.CookieContainer = $cookieContainer
    $inner.UseCookies = $true
    $inner.AllowAutoRedirect = $false
    $inner.AutomaticDecompression = [System.Net.DecompressionMethods]::All

    $rewriter = [XdrTestLoopbackRewriteHandler]::new($TargetBaseUrl, $inner)
    $client = [System.Net.Http.HttpClient]::new($rewriter, $true)
    $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
    return $client
}

function Open-XdrTimelineLoopbackServer {
    param(
        [Parameter(Mandatory)]
        [scriptblock]$Handler,

        [Parameter()]
        [hashtable]$State = @{}
    )

    $tcp = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $tcp.Start()
    $port = ([System.Net.IPEndPoint]$tcp.LocalEndpoint).Port
    $tcp.Stop()

    $httpListener = [System.Net.HttpListener]::new()
    $httpListener.Prefixes.Add("http://127.0.0.1:$port/")
    $httpListener.Start()

    $requests = [System.Collections.Concurrent.ConcurrentQueue[pscustomobject]]::new()
    $syncState = [hashtable]::Synchronized($State.Clone())
    $shutdownSignal = [System.Threading.ManualResetEventSlim]::new($false)
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($Listener, $HandlerText, $RequestsQueue, $SharedState, $ShutdownEvent)
        $handlerBlock = [scriptblock]::Create($HandlerText)
        while ($Listener.IsListening -and -not $ShutdownEvent.IsSet) {
            try {
                $ctx = $Listener.GetContext()
            } catch {
                break
            }
            $aborted = $false
            try {
                $req = $ctx.Request
                $bodyText = ''
                if ($req.HasEntityBody) {
                    $sr = [System.IO.StreamReader]::new($req.InputStream, [System.Text.Encoding]::UTF8, $true, 4096, $false)
                    try { $bodyText = $sr.ReadToEnd() } finally { $sr.Dispose() }
                }
                $reqInfo = [PSCustomObject]@{
                    Method  = $req.HttpMethod
                    RawUrl  = $req.RawUrl
                    Path    = $req.Url.AbsolutePath
                    Query   = $req.Url.Query
                    Body    = $bodyText
                    Headers = $req.Headers
                }
                $RequestsQueue.Enqueue($reqInfo)

                $result = & $handlerBlock $reqInfo $SharedState
                if ($result -and $result.AbortConnection) {
                    $aborted = $true
                    $ctx.Response.StatusCode = 200
                    $ctx.Response.ContentType = 'application/json; charset=utf-8'
                    $ctx.Response.ContentLength64 = 100
                    $partialBytes = [System.Text.Encoding]::UTF8.GetBytes('{"cou')
                    $ctx.Response.OutputStream.Write($partialBytes, 0, $partialBytes.Length)
                    $ctx.Response.OutputStream.Flush()
                    $ctx.Response.Abort()
                    continue
                }
                $statusCode = if ($result -and $null -ne $result.StatusCode) { [int]$result.StatusCode } else { 200 }
                $respBody = if ($result -and $null -ne $result.Body) { [string]$result.Body } else { '{}' }
                $ctx.Response.StatusCode = $statusCode
                $ctx.Response.ContentType = if ($result -and $result.ContentType) { [string]$result.ContentType } else { 'application/json; charset=utf-8' }
                if ($result -and $result.Headers) {
                    foreach ($h in $result.Headers.GetEnumerator()) {
                        $ctx.Response.Headers[[string]$h.Key] = [string]$h.Value
                    }
                }
                $bytes = [System.Text.Encoding]::UTF8.GetBytes($respBody)
                $ctx.Response.ContentLength64 = $bytes.Length
                if ($result -and $result.DelayMilliseconds) {
                    $null = $ShutdownEvent.Wait([int]$result.DelayMilliseconds)
                    if ($ShutdownEvent.IsSet) {
                        $aborted = $true
                        $ctx.Response.Abort()
                        continue
                    }
                }
                $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
            } catch {
                if (-not $aborted) {
                    try { $ctx.Response.StatusCode = 500 } catch { $null = $_ }
                }
            } finally {
                if (-not $aborted) {
                    try { $ctx.Response.Close() } catch { $null = $_ }
                }
            }
        }
    })
    [void]$ps.AddParameter('Listener', $httpListener)
    [void]$ps.AddParameter('HandlerText', $Handler.ToString())
    [void]$ps.AddParameter('RequestsQueue', $requests)
    [void]$ps.AddParameter('SharedState', $syncState)
    [void]$ps.AddParameter('ShutdownEvent', $shutdownSignal)
    $handle = $ps.BeginInvoke()

    return [PSCustomObject]@{
        BaseUrl       = "http://127.0.0.1:$port"
        HttpListener  = $httpListener
        PowerShell    = $ps
        Handle        = $handle
        Requests      = $requests
        State         = $syncState
        ShutdownEvent = $shutdownSignal
    }
}

function Close-XdrTimelineLoopbackServer {
    param($Server)
    if ($null -eq $Server) { return }
    try { if ($Server.ShutdownEvent) { $Server.ShutdownEvent.Set() } } catch { $null = $_ }
    try { $Server.HttpListener.Stop() } catch { $null = $_ }
    try { $Server.HttpListener.Close() } catch { $null = $_ }
    try { $null = $Server.PowerShell.EndInvoke($Server.Handle) } catch { $null = $_ }
    try { $Server.PowerShell.Dispose() } catch { $null = $_ }
    try { if ($Server.ShutdownEvent) { $Server.ShutdownEvent.Dispose() } } catch { $null = $_ }
}
