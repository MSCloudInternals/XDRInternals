# Defender isolation allow-rule creation

The Defender LAB2 create wizard has separate Windows and Mac tabs. The tab
fixes the platform in the wizard. The table records the controls observed in
both native forms.

| Control | Windows | macOS |
| --- | --- | --- |
| Rule name and description | Both required, up to 256 characters each | Same |
| Direction | Outbound by default, or Inbound | Same |
| Remote IP | Optional when another matcher is supplied | Required |
| Process path | Optional, up to 260 characters | Unavailable |
| Service name | Optional short name, up to 256 characters | Unavailable |
| Package family name | Optional, up to 256 characters | Unavailable |

Windows requires at least one matcher. Use a `.exe` path rooted at a drive
or one of the observed variables `%WINDIR%`, `%SystemRoot%`, `%ProgramFiles%`,
`%ProgramFiles(x86)%`, or `%ProgramData%`. The service field rejects spaces
and asterisks. The package field validates the Windows package family format.
Entering a service name disables the
package field, and entering a package family name disables the service field.
The process path and remote IP can accompany either. The form exposes no
protocol, port, or device-group controls.

Use `-RemoteIpAddress` with up to 20 IPv4 or IPv6 hosts or CIDR entries. An
array or comma-separated string works, and one plain IPv4 host retains the
existing call syntax. The command accepts unscoped address literals and uses
canonical dotted decimal for IPv4 to avoid ambiguous leading-zero notation.
The native wizard accepts a `/0` input but sends a null prefix, giving it the
same request representation as a host. The cmdlet rejects `/0` to preserve
the meaning of the requested CIDR.
`-Direction Inbound` matches the remote source. The default, `Outbound`,
matches the remote destination.

```powershell
New-XdrEndpointConfigurationIsolationAllowRule -OsPlatform Windows `
    -Name 'Approved support process' -Description 'Support traffic during isolation' `
    -ProcessPath '%ProgramFiles%\Support\Support.exe' `
    -RemoteIpAddress '192.0.2.10', '2001:db8:1::/64' -WhatIf

New-XdrEndpointConfigurationIsolationAllowRule -OsPlatform MacOs `
    -Name 'Approved support sources' -Description 'Inbound support during isolation' `
    -Direction Inbound -RemoteIpAddress '198.51.100.0/28, 2001:db8:2::10' -WhatIf
```

## Native request and verification

The LAB2 wizard sent a single JSON object to
`POST /apiproxy/mtp/customizationApi/`. Its fields were `id` (client-generated
UUID), `name`, `description`, `supportedOs` (`Windows` or `MacOs`),
`customizationType` (`IsolationAllowRules`), and `allowRule`. The locally
intercepted POSTs covered:

- Windows inbound process + service + mixed IPv4/IPv6 remote entries.
- Windows outbound process + package + mixed remote entries.
- Windows outbound process-only, service-only, and package-only rules.
- macOS inbound IPv4 and IPv6 hosts and ranges. The earlier outbound IPv4
  fixture established its persisted readback on both platforms.

`allowRule.direction` is `Out` or `In`. The process, service, and package
keys are `applicationPath`, `serviceName`, and `packageFamilyName`.
An untouched optional text field is omitted. A field entered and cleared
can instead be sent as null. `ipProtocolNumber` is null. `remoteIpAddress`
is an array, empty for a Windows rule without an IP condition. Each entry
has `address` (string), `ipVersion` (4 or 6), and `prefix` (numeric
CIDR length or null for a host). The wizard retains address order and can
send host bits inside a CIDR address.

The cmdlet checks the returned persistent ID and requested settings against
a fresh collection on the original tenant. Unset matchers can be absent or
null, and an unset remote address condition can also be an empty array. A
verification error can follow a committed create. Refresh the original tenant's
rules before deciding whether to retry.

Use a fresh getter snapshot to edit a rule. Set's `-RemoteIpAddress` edit
applies only to rules that already have one outbound IPv4 host. Set can edit
the name or description from a complete snapshot, preserving the matchers.
