$wshell = New-Object -ComObject WScript.Shell; while ($true) { $wshell.SendKeys('{F15}'); Start-Sleep -Seconds 60 }
