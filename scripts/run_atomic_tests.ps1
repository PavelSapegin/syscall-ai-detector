# =====================================================================
# Скрипт автоматизированного сбора трасс Atomic Red Team для Syscall AI Detector
# =====================================================================

# Требуются права Администратора
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "[!] Скрипт должен быть запущен от имени Администратора!"
    exit 1
}

# =====================================================================
# КОНФИГУРАЦИЯ
# =====================================================================
$MonitorDir       = "C:\Tools\SyscallMonitor"
$MonitorExe       = "SyscallMonitor.exe"
$OutputDir        = "C:\Dataset_Traces_Malware"

# Минимальная длительность сбора трассы (секунд).
# Модель использует горизонты 2, 5, 10 и 30 секунд. 
# Ставим 35 секунд, чтобы гарантированно покрыть окно 30с.
$MinTraceDurationSeconds = 35

# =====================================================================
# СПИСОК ТЕСТОВ (35 разноплановых техник MITRE ATT&CK)
# =====================================================================
$Tests = @(
    # --- Execution (Выполнение кода) ---
    @{ Tech = "T1059.001"; Test = 14 }, # PowerShell CommandLine Parameter Variations
    @{ Tech = "T1059.001"; Test = 15 }, # PowerShell EncodedCommand
    @{ Tech = "T1059.001"; Test = 17 }, # PowerShell Command Execution
    @{ Tech = "T1059.003"; Test = 1  }, # CMD execution
    @{ Tech = "T1059.003"; Test = 2  }, # CMD /c execution
    @{ Tech = "T1204.002"; Test = 1  }, # Malicious File Execution (VBScript)
    @{ Tech = "T1047";     Test = 1  }, # WMI Execution (wmic process call create)

    # --- Persistence (Закрепление в системе) ---
    @{ Tech = "T1547.001"; Test = 1  }, # Registry Run Key add
    @{ Tech = "T1547.001"; Test = 2  }, # Registry RunOnce Key add
    @{ Tech = "T1053.005"; Test = 1  }, # Scheduled Task Creation (schtasks)
    @{ Tech = "T1136.001"; Test = 1  }, # Create Local Account (net user)

    # --- Defense Evasion (Обход защиты) ---
    @{ Tech = "T1070.004"; Test = 1  }, # File Deletion
    @{ Tech = "T1112";     Test = 1  }, # Modify Registry
    @{ Tech = "T1140";     Test = 1  }, # Deobfuscate / Decode Files (Certutil decode)
    @{ Tech = "T1218.005"; Test = 1  }, # LOLBin: Mshta.exe execution
    @{ Tech = "T1218.010"; Test = 1  }, # LOLBin: Regsvr32 execution
    @{ Tech = "T1218.011"; Test = 1  }, # LOLBin: Rundll32 execution
    @{ Tech = "T1027";     Test = 1  }, # Obfuscated Files or Information

    # --- Discovery (Разведка) ---
    @{ Tech = "T1082";     Test = 1  }, # System Info Discovery (systeminfo)
    @{ Tech = "T1083";     Test = 1  }, # File and Directory Discovery (tree, dir)
    @{ Tech = "T1057";     Test = 1  }, # Process Discovery (tasklist)
    @{ Tech = "T1016";     Test = 1  }, # System Network Config (ipconfig /all)
    @{ Tech = "T1049";     Test = 1  }, # Network Connections Discovery (netstat)
    @{ Tech = "T1033";     Test = 1  }, # System Owner/User Discovery (whoami)
    @{ Tech = "T1069.001"; Test = 1  }, # Local Groups Discovery (net localgroup)
    @{ Tech = "T1018";     Test = 1  }, # Remote System Discovery

    # --- Credential Access (Доступ к паролям) ---
    @{ Tech = "T1003.002"; Test = 1  }, # Security Account Manager (SAM) registry dump
    @{ Tech = "T1555.003"; Test = 1  }, # Credentials from Web Browsers (discovery)
    @{ Tech = "T1552.001"; Test = 1  }, # Credentials in Files (searching for passwords)

    # --- Collection & Exfiltration (Сбор данных) ---
    @{ Tech = "T1560.001"; Test = 1  }, # Archive via Utility (tar/zip)
    @{ Tech = "T1119";     Test = 1  }, # Automated Collection (batch copy of sensitive extensions)
    @{ Tech = "T1005";     Test = 1  }, # Data from Local System
    @{ Tech = "T1074.001"; Test = 1  }, # Data Staged: Local Data Staging
    @{ Tech = "T1048.003"; Test = 1  }  # Exfiltration Over Alternative Protocol
)

# =====================================================================
# ВСПОМОГАТЕЛЬНАЯ ФУНКЦИЯ МЯГКОЙ ОСТАНОВКИ МОНИТОРА
# =====================================================================
function Stop-MonitorGracefully([System.Diagnostics.Process]$process) {
    if ($null -eq $process -or $process.HasExited) { return }

    Write-Host "[*] Мягкая остановка SyscallMonitor (сброс ETW буферов)..." -ForegroundColor DarkGray
    # Посылаем сигнал завершения через taskkill без флага /F
    Start-Process taskkill -ArgumentList "/PID $($process.Id)" -NoNewWindow -Wait | Out-Null

    # Ждём до 4 секунд корректного завершения процесса и записи файла
    $waited = 0
    while (-not $process.HasExited -and $waited -lt 8) {
        Start-Sleep -Milliseconds 500
        $waited++
    }

    # Если всё ещё не вышел — принудительно
    if (-not $process.HasExited) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    }
}

# =====================================================================
# ПОДГОТОВКА СРЕДЫ
# =====================================================================
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$MonitorFullPath = Join-Path $MonitorDir $MonitorExe
$TraceFile       = Join-Path $MonitorDir "traces.jsonl"

if (-not (Test-Path $MonitorFullPath)) {
    Write-Error "[!] Файл монитора '$MonitorFullPath' не найден! Проверьте путь."
    exit 1
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Запуск сбора датасета Atomic Red Team" -ForegroundColor Cyan
Write-Host "Всего тестов: $($Tests.Count) | Папка вывода: $OutputDir" -ForegroundColor Cyan
Write-Host "Длительность каждого окна: не менее $MinTraceDurationSeconds сек." -ForegroundColor Cyan
Write-Host "==========================================================`n" -ForegroundColor Cyan

# =====================================================================
# ОСНОВНОЙ ЦИКЛ
# =====================================================================
$counter = 1
foreach ($item in $Tests) {
    $tech   = $item.Tech
    $num    = $item.Test
    $testId = "${tech}_Test${num}"

    Write-Host "----------------------------------------------------------" -ForegroundColor Yellow
    Write-Host "[$counter/$($Tests.Count)] Тест: $testId" -ForegroundColor Yellow
    Write-Host "----------------------------------------------------------"

    # 1. Проверяем и подтягиваем зависимости теста
    Write-Host "[1/6] Подготовка зависимостей теста..." -ForegroundColor DarkGray
    try {
        Invoke-AtomicTest $tech -TestNumbers $num -GetPrereqs -Confirm:$false *>$null
    } catch {
        Write-Warning "[-] Ошибка проверки зависимостей для $testId, продолжаем..."
    }

    # 2. Очищаем старый файл трассы
    if (Test-Path $TraceFile) {
        Remove-Item $TraceFile -Force -ErrorAction SilentlyContinue
    }

    # 3. Запуск монитора SyscallMonitor
    # Запускаем с корректным аргументом --process-name=powershell.exe
    Write-Host "[2/6] Запуск SyscallMonitor..." -ForegroundColor Green
    $monProc = Start-Process -FilePath $MonitorFullPath `
                             -ArgumentList "--process-name=powershell.exe" `
                             -WorkingDirectory $MonitorDir `
                             -PassThru

    # Даём монитору 1.5 секунды гарантированно зарегистрировать сессию ядра в ETW
    Start-Sleep -Milliseconds 1500

    # 4. Запускаем атакующий процесс и засекаем время
    Write-Host "[3/6] Выполнение техники $testId в отдельном процессе..." -ForegroundColor Green
    $startTime = [System.Diagnostics.Stopwatch]::StartNew()

    try {
        $execProc = Start-Process powershell.exe `
            -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command Invoke-AtomicTest $tech -TestNumbers $num -Confirm:`$false" `
            -PassThru

        # Ждем завершения выполнения самой полезной нагрузки (макс. 45 сек)
        $finished = $execProc.WaitForExit(45000)
        if (-not $finished) {
            Write-Warning "[-] Тест завис, завершаем принудительно."
            Stop-Process -Id $execProc.Id -Force -ErrorAction SilentlyContinue
        }
    } catch {
        Write-Warning "[-] Исключение при выполнении теста $testId: $_"
    }

    # 5. КРИТИЧЕСКИЙ ШАГ: гарантируем горизонт не менее 35 секунд
    $elapsedSeconds = $startTime.Elapsed.TotalSeconds
    if ($elapsedSeconds -lt $MinTraceDurationSeconds) {
        $remaining = [math]::Ceiling($MinTraceDurationSeconds - $elapsedSeconds)
        Write-Host "[4/6] Дожидаемся полного горизонта наблюдения (ещё $remaining сек.)..." -ForegroundColor DarkGray
        Start-Sleep -Seconds $remaining
    }

    # 6. Корректная остановка монитора со сбросом буфера на диск
    Write-Host "[5/6] Остановка монитора..." -ForegroundColor DarkGray
    Stop-MonitorGracefully $monProc
    Start-Sleep -Milliseconds 800

    # 7. Сохранение файла трассы
    $DestinationFile = Join-Path $OutputDir "${testId}.jsonl"
    if (Test-Path $TraceFile) {
        Move-Item -Path $TraceFile -Destination $DestinationFile -Force
        $fileSizeKb = [math]::Round(((Get-Item $DestinationFile).Length / 1KB), 2)
        Write-Host "[✓] УСПЕХ: Сохранен ${testId}.jsonl ($fileSizeKb KB)" -ForegroundColor Cyan
    } else {
        Write-Warning "[!] traces.jsonl не найден после завершения теста $testId!"
    }

    # 8. Зачистка следов теста в системе
    Write-Host "[6/6] Зачистка среды (Cleanup)..." -ForegroundColor DarkGray
    try {
        Invoke-AtomicTest $tech -TestNumbers $num -Cleanup -Confirm:$false *>$null
    } catch {
        # Игнорируем ошибки очистки
    }

    $counter++
    Start-Sleep -Seconds 1
}

Write-Host "`n[✓✓✓] Готово! Все трассы успешно собраны в: $OutputDir" -ForegroundColor Green
