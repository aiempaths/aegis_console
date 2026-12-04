param(
    [Parameter(Mandatory = $true)][string]$Title,
    [Parameter(Mandatory = $true)][string]$Message
)
$ErrorActionPreference = 'SilentlyContinue'
$esc = [System.Security.SecurityElement]::Escape
$xml = "<toast><visual><binding template=`"ToastGeneric`"><text>$($esc($Title))</text><text>$($esc($Message))</text></binding></visual></toast>"
try {
    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType = WindowsRuntime] | Out-Null
    $doc = New-Object Windows.Data.Xml.Dom.XmlDocument
    $doc.LoadXml($xml)
    $toast = New-Object Windows.UI.Notifications.ToastNotification($doc)
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Aegis Console').Show($toast)
} catch {
    Write-Output "toast failed: $($_.Exception.Message)"
}
