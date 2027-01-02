@{
    'Invoke-XdrPaginatedPortalRequest' = @{
        File = 'PortalTransport.ps1'
        Owner = 'Vulnerability Management'
        Reason = 'The page limit warning is specific to TVM inventory.'
        RetireWhen = 'Move inventory paging to Vulnerability Management.'
        Test = 'TvmExposurePagination.Tests.ps1'
        Digest = '359D74D0C28CF6A1FF675D534B9AC8B2E6034B9F6AB0E12CDAECB1CC5DE7C718'
    }
    'Get-XdrEndpointFeatureConfiguration' = @{
        File = 'PortalTransport.ps1'
        Owner = 'Endpoint settings'
        Reason = 'The settings reader selects Advanced Features and Live Response routes.'
        RetireWhen = 'Move both routes to Endpoint settings.'
        Test = 'EndpointAdvancedFeatures.Tests.ps1'
        Digest = 'E1BB597B84E62ECF6331579DF5939E6AA1628EB1840FC3DD41CFD90069EBEAF6'
    }
}
