@{
    'Get-XdrPostureCatalog' = @{
        File = 'PortalTransport.ps1'
        Owner = 'Exposure Management'
        Reason = 'Metric identity depends on the oversight route.'
        RetireWhen = 'Move catalog paging to Exposure Management.'
        Test = 'ExposureManagementCatalog.Tests.ps1'
        Digest = '3C1DB7634B592FCBCA06685F77CFAF526DDB84583C70728BA3BFD77F5FBC7012'
    }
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
