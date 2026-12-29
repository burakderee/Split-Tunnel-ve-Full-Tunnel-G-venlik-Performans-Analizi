<#
.SYNOPSIS
    Split Tunnel ortamında DNS sızıntısını önlemek için Windows NRPT (Name Resolution Policy Table) yapılandırma şablonu.
.DESCRIPTION
    Kurumsal alan adlarını (.corp.example, .internal.local) yalnızca kurumsal VPN DNS sunucusuna yönlendirir.
    Gerçek ortamda yönetici (Administrator) haklarıyla çalıştırılmalıdır.
    Bu betik laboratuvar referans şablonudur; varsayılan olarak -WhatIf ile test edilmesi önerilir.
#>

param(
    [string[]]$CorporateNamespaces = @(".corp.example", ".internal.local"),
    [string[]]$CorporateDnsServers = @("10.10.0.53", "10.10.0.54"),
    [switch]$Apply
)

Write-Host "=== Split-DNS NRPT Laboratuvar Politikası ===" -ForegroundColor Cyan

foreach ($ns in $CorporateNamespaces) {
    if ($Apply) {
        Add-DnsClientNrptRule -Namespace $ns -NameServers $CorporateDnsServers -Comment "Split-Tunnel Kurumsal DNS Sızıntı Koruması"
        Write-Host "[UYGULANDI] $ns -> $($CorporateDnsServers -join ', ')" -ForegroundColor Green
    } else {
        Write-Host "[ÖNİZLEME] Add-DnsClientNrptRule -Namespace '$ns' -NameServers '$($CorporateDnsServers -join ',')'" -ForegroundColor Yellow
    }
}

Write-Host "`nMevcut NRPT kurallarını görüntülemek için: Get-DnsClientNrptRule" -ForegroundColor Gray
