function Get-XdrLiveResponseCommandState {
    <#
    .SYNOPSIS
        Classifies a Defender Live Response command response.

    .DESCRIPTION
        Recognizes terminal status codes even when the response has no completion time.
        A completion timestamp also marks an unrecognized status as terminal.

    .PARAMETER Response
        The last response for the command.

    .EXAMPLE
        Get-XdrLiveResponseCommandState -Response $commandResponse
    #>
    param($Response)

    switch ($Response.status) {
        1 { return 'Completed' }
        { $_ -in 2, 3, 4, 5, 6 } { return 'Failed' }
        { $_ -in 0, 7, 130 } { return 'Pending' }
    }
    if ($Response.completed_on) { return 'Finished' }
    'Pending'
}
