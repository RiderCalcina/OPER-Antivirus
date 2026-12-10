# Auditoría de Seguridad, Velocidad y Eficiencia — `C:\xampp\htdocs\OpenPER Antivirus`

- **Fecha del análisis:** 10 de diciembre de 2026
- **Directorio auditado:** `C:\xampp\htdocs\OpenPER Antivirus`
- **Stack técnico observado:** `.NET 8.0` (`net8.0-windows`, C# 12) + motor externo **ClamAV** (`clamscan.exe`, `clamd.exe`, `clamdscan.exe`, `freshclam.exe`).
- **Alcance del repositorio:** `204` archivos fuera de `.git/` (`23,793,888` bytes en disco), organizados en `Core.Storage`, `Core.ClamAV`, `Core.Monitor`, `CLI` (`percli.exe`) y `UI.Retro` (`OpenPER.exe`), más compilación distribuida en `dist\` y script auxiliar en `tools\clamav\install-clamav.ps1`.
- **Metodología:** Auditoría estática de arquitectura, seguridad, concurrencia, E/S y uso de memoria/GDI sobre código fuente, manifiestos, `.csproj` y configuración de distribución.

---

## 1. Resumen Ejecutivo

| Dimensión | Evaluación | Diagnóstico Principal |
|---|---|---|
| **Seguridad** | **Media–Alta (Requiere Endurecimiento)** | Excelente base defensiva en cuarentena (`AES-256-CBC` + `HMAC-SHA256` en tiempo constante + DPAPI) y en verificación SHA-256 del MSI de ClamAV; sin embargo, existen **inyección de comandos vía `cmd.exe /c` en `Firewall`**, bypass de la cola de vigilancia en tiempo real cuando supera `4,000` archivos, ausencia de ACLs restrictivas en `C:\ProgramData\OpenPER` con DPAPI `LocalMachine`, habilitación masiva de reglas de firewall, posible suplantación local de puerto `clamd` (`3310`) y feeds IOC descargados sin verificación criptográfica. |
| **Velocidad** | **Media (Cuellos de Botella en E/S y Red)** | El escaneo doble (`BuildFileList` + `clamscan`/`clamdscan`) duplica el recorrido de directorios NTFS; `UsbShield` recorre cada memoria USB **dos veces** antes de que `Scanner` la recorra una tercera; `IocStore.Search` lee cada archivo **hasta 3 veces** (SHA-256, MD5, SHA-1) con búsqueda lineal $O(N \times M)$ y sin *throttling* de progreso hacia la UI; `FirewallState.RestoreEnabledRules` abre un `cmd.exe + netsh` por cada regla. |
| **Eficiencia** | **Media–Baja (Fugas GDI/UI y Código Muerto)** | `MainForm.LoadDrivesForCurrentView` limpia controles sin llamar a `Dispose()` y acumula `Bitmap`s en `_ownedImages` hasta cerrar la aplicación; `_lstScanLog` crece sin límite; `TaskSchedulerRunner` existe pero **nunca se ejecuta** desde el servicio residente ni la UI; los 3 proyectos `Core.*` arrastran `<UseWindowsForms>true</UseWindowsForms>` y `OpenPER.dll` embebe `lookandfeel.png` (`4.42 MB`). |

---

## 2. Inventario Técnico de Módulos Auditados

| Proyecto / Carpeta | Archivos Clave | Líneas / Tamaño Observado | Responsabilidad |
|---|---|---:|---|
| `src\Core.Storage` | `AppPaths.cs`, `AppSettings.cs`, `Quarantine.cs`, `AppLog.cs`, `ScheduledTaskStore.cs` | 1,260 líneas | Rutas, configuración JSON, estado compartido, logs rotados, cuarentena cifrada y tareas |
| `src\Core.ClamAV` | `Scanner.cs`, `ClamAv.cs`, `Defender.cs`, `Ioc.cs`, `UsbShield.cs`, `Installer.cs`, `ProcessRunner.cs`, `Audit.cs`, `Firewall.cs`, `FirewallState.cs` | 3,493 líneas | Escáner ClamAV, servicio `clamd`, exclusiones/pausa de Defender, IOCs STIX2, Escudo USB, Firewall `netsh`, auditoría SACL |
| `src\Core.Monitor` | `ResidentService.cs`, `ServiceManager.cs`, `Elevation.cs`, `TaskSchedulerRunner.cs` | 1,496 líneas | Servicio Windows `OpenPERResident` (`LocalSystem`), `FileSystemWatcher`, sondeo USB, actualización periódica y UAC |
| `src\CLI` | `Program.cs` (`percli.exe`) | 572 líneas | Interfaz de consola compatible con modificadores clásicos de `PERD.EXE` |
| `src\UI.Retro` | `MainForm.cs` (2,989 líneas), `RetroArt.cs`, `RetroDialogs.cs`, `Program.cs`, `app.manifest` | 4,558 líneas + recursos | Interfaz WinForms tributo a PER Antivirus y bandeja del sistema |

---

## 3. Auditoría de Seguridad

### 3.1 Fortalezas ya implementadas
- **Cuarentena con cifrado autenticado (`src\Core.Storage\Quarantine.cs`):** Usa AES-256-CBC + HMAC-SHA256 (*Encrypt-then-MAC*), comparación en tiempo constante (`FixedTimeEquals`, líneas 488–494), verificación SHA-256 antes de restaurar (líneas 229–234) y bloqueo interproceso con `Mutex` global (`Global\OpenPERQuarantine`).
- **Verificación de integridad al instalar ClamAV (`src\Core.ClamAV\Installer.cs`):** Valida el `digest` SHA-256 del `.msi` antes de invocar `msiexec.exe` (líneas 154–162) y excluye *reparse points* al recorrer árboles de archivos en `Scanner.cs` (líneas 349, 407, 465–476), `UsbShield.cs` (líneas 207, 439) e `Ioc.cs` (línea 507).
- **Escapado correcto de argumentos Win32 en `Cmd.Quote` (`src\Core.ClamAV\ProcessRunner.cs`, líneas 26–55):** Implementa reglas completas de `CommandLineToArgvW` para invocaciones directas sin shell.

### 3.2 Vulnerabilidades y Brechas Identificadas

#### S1. Inyección de Comandos en `cmd.exe /c` al gestionar Firewall (`src\Core.ClamAV\Firewall.cs`) — **Alto**
- **Evidencia:**
  - `Firewall.RunNetsh` (líneas 27–37) ejecuta `Proc.Run("cmd.exe", "/c chcp 65001 >nul & netsh " + arguments, ...)`.
  - `AddProgram` (líneas 96, 99), `RemoveProgram` (líneas 108–109), `AddPort` (líneas 118, 121), `RemovePort` (líneas 130–131) y `FirewallState.RestoreEnabledRules` (`FirewallState.cs`, línea 100) concatenan directamente `name`, `path` o `protocol` entre comillas dentro de la cadena pasada a `cmd.exe /c`.
- **Impacto:** Como la app exige `requireAdministrator` (`app.manifest`, línea 8), cualquier comilla o metacaracter de `cmd.exe` (`&`, `|`, `&&`, `%VAR%`) en un nombre de regla o ruta permite inyectar comandos arbitrarios con privilegios de administrador (y en `FirewallState.RestoreEnabledRules`, incluso si una regla existente en el equipo contiene `&` o `"` en su nombre!).
- **Además (`Firewall.cs`, líneas 67 y 87):** En `SetMode("allowall")` y `SetMode("active")`, tras restaurar reglas previas, ejecuta `advfirewall firewall set rule all new enable=yes`, habilitando indiscriminadamente **todas** las reglas de firewall del sistema operativo (incluyendo reglas de entrada previamente deshabilitadas).

#### S2. Evasión silenciosa de la vigilancia en tiempo real por saturación de cola (`src\Core.Monitor\ResidentService.cs`) — **Alto**
- **Evidencia (`FileMonitor.Enqueue`, línea 601):**
  ```csharp
  if (_pending.Count > 4000) _pending.Clear();
  ```
- **Impacto:** Si se crean o modifican más de 4,000 archivos en una ráfaga rápida (descompresión de un ZIP grande, `npm install`, o actividad maliciosa intencional para saturar la cola), el monitor **borra todo el diccionario `_pending` sin analizar los archivos ya encolados**, creando una condición directa de evasión del escáner residente.

#### S3. Permisos por defecto en `ProgramData\OpenPER`, variable `OPENPER_DATA` y clave DPAPI `LocalMachine` (`AppPaths.cs`, `Quarantine.cs`, `Defender.cs`) — **Alto**
- **Evidencia:**
  - `AppPaths.ResolveDataRoot` (`AppPaths.cs`, líneas 22–34) acepta la variable de entorno `OPENPER_DATA` sin validar privilegios ni origen.
  - `AppPaths.EnsureLayout` (`AppPaths.cs`, líneas 63–71) crea `DataDir`, `QuarantineDir`, `DownloadsDir` y `TempDir` con `Directory.CreateDirectory` sin establecer ACLs restrictivas (`SYSTEM` + `Administrators`).
  - `QuarantineStore.GetKey` (`Quarantine.cs`, líneas 366 y 378) protege la clave maestra de cuarentena con `DataProtectionScope.LocalMachine` y **reutiliza exactamente la misma clave de 32 bytes (`key`) para cifrado AES-256-CBC y autenticación HMAC-SHA256** (líneas 142, 145, 151).
  - `Defender.RunScript` (`Defender.cs`, línea 459) y `Audit.cs` (líneas 59, 112–113) escriben scripts `.ps1` temporales (incluso en `Path.GetTempPath()` en `Audit.cs`) ejecutados con `powershell.exe -ExecutionPolicy Bypass -File`.
- **Impacto:** Cualquier usuario local con capacidad de lectura en `ProgramData\OpenPER\quarantine` puede descifrar `quarantine.key` vía DPAPI `LocalMachine`; asimismo, carpetas temporales sin ACL privada amplían el riesgo TOCTOU antes de ejecutar PowerShell o `msiexec.exe` (que tampoco valida la firma Authenticode del MSI en `Installer.cs`, líneas 154–167).

#### S4. Suplantación local del puerto `clamd` (`127.0.0.1:3310`) (`src\Core.Monitor\ResidentService.cs`) — **Medio–Alto**
- **Evidencia (`ClamdHost.EnsureRunning`, líneas 267–276):** Si cualquier proceso local escucha en el puerto configurado (`3310`) y responde `PONG` a `zPING\0`, `OpenPERResident` asume que es un demonio `clamd` legítimo y envía todo el tráfico `zINSTREAM` a ese socket.
- **Impacto:** Un proceso sin privilegios iniciado antes del servicio podría ocupar el puerto `3310` en loopback y responder `OK` a todo archivo enviado por `FileMonitor`, anulando de hecho la detección en tiempo real.

#### S5. Pausa predeterminada de Windows Defender y exclusiones sobre carpetas compartidas (`AppSettings.cs`, `Defender.cs`) — **Medio**
- **Evidencia:** `AppSettings` define `PauseDefender = true` por defecto (`AppSettings.cs`, línea 39), y `Defender.Enforce` (`ResidentService.cs`, línea 123) vuelve a desactivar la protección en tiempo real de Windows Defender cada ~10 minutos mientras el residente esté activo; además añade `AppPaths.DataDir` y `AppPaths.AppDir` a las exclusiones permanentes de Defender (`Defender.cs`, líneas 388–396). Si `clamd` falla o se detiene de forma anómala fuera de `OnStop`, el equipo queda temporalmente sin protección en tiempo real hasta la siguiente recuperación.

#### S6. Descarga de feeds IOC sin verificación criptográfica ni lista blanca estricta (`src\Core.ClamAV\Ioc.cs`) — **Medio**
- **Evidencia:** `IocStore.ResolveDownloadUrls` (líneas 148–164) parsea mediante `Regex` un YAML remoto (`mvt-indicators/indicators.yaml`) y descarga archivos con `WebClient` sin comprobar hashes SHA-256 ni firmas; además usa `Path.GetFileName(new Uri(url).AbsolutePath)` (línea 190), permitiendo que dos feeds con el mismo nombre de archivo se sobrescriban silenciosamente. En `Installer.cs` (líneas 278, 291), fijar `SecurityProtocolType.Tls12` bloquea la negociación automática de TLS 1.3 disponible en .NET 8.

#### S7. Desajustes menores de seguridad y configuración
- **`Audit.SetSacl` (`src\Core.ClamAV\Audit.cs`, líneas 63–67):** Recibe el parámetro `account`, lo asigna a `$account`, pero luego lo ignora y aplica la regla de auditoría siempre al SID universal `'S-1-1-0'` (`Everyone`).
- **`dist\OpenPER.runtimeconfig.json` (línea 16):** Activa `"System.Runtime.Serialization.EnableUnsafeBinaryFormatterSerialization": true` (heredado por `UseWindowsForms=true`).
- **`Elevation.cs` (líneas 19–66):** Expone el bypass `OPENPER_NO_ELEVATE` / `--no-elevate` pensado para pruebas; aunque el manifiesto sigue imponiendo `requireAdministrator`, conviene restringirlo a compilaciones `DEBUG`.

---

## 4. Auditoría de Velocidad (Latencia, Concurrencia y E/S)

1. **Doble recorrido completo de disco en cada análisis (`src\Core.ClamAV\Scanner.cs`, líneas 90, 305–438):**
   - `BuildFileList` recorre de forma síncrona y monohilo todas las rutas llamando `info.GetFiles()` + `info.GetDirectories()` (materializando arrays completos en memoria en lugar de usar `EnumerateFileSystemInfos`), llama de nuevo a `File.GetAttributes` en `IsReparsePoint`, vuelca cada ruta a un `.txt` y luego `clamdscan.exe`/`clamscan.exe` vuelve a recorrer y abrir cada archivo desde cero. En discos grandes (`C:\`) esto duplica la latencia de I/O antes de empezar el escaneo real.
2. **Triple lectura de archivo y $O(N \times M)$ lineal en búsqueda IOC (`src\Core.ClamAV\Ioc.cs`, líneas 232–326, 442–518):**
   - `SafeEnumerateFiles` carga **todas las rutas en una `List<string>`** antes de empezar a analizarlas.
   - Para cada archivo $\le 25\text{ MB}$ en Escritorio, Documentos, `%TEMP%` y Inicio, calcula **por separado en 3 pasadas de lectura completa** `SHA-256`, `MD5` y `SHA-1` (incluso cuando la base IOC no contenga hashes MD5/SHA1 o cuando bastaría calcular los 3 en una sola pasada de streaming con `IncrementalHash`).
   - Los indicadores se almacenan en `Dictionary<string, List<string>>` y se comparan linealmente (`for`), en lugar de usar `HashSet<string>` para hashes/dominios exactos.
   - `progress.Report(...)` se invoca en **cada archivo y cada proceso** sin intervalo mínimo de *throttling* (a diferencia de `Scanner.ScanState` que sí limita a 200 ms), saturando el hilo de UI cuando se usa desde WinForms.
3. **Triple recorrido de memorias USB al insertarlas (`src\Core.ClamAV\UsbShield.cs` + `ResidentService.cs` / `MainForm.cs`):**
   - `UsbShield.ProcessRemovableTargets` realiza **un primer recorrido completo** buscando `.lnk` (`InspectAndCleanShortcutsAndAutorun`) y **un segundo recorrido completo idéntico** para desocultar archivos (`UnhideSafeTree`), y acto seguido `Scanner.Scan` ejecuta **un tercer recorrido** (`BuildFileList`) + lectura ClamAV.
4. **Escaneo residente monohilo + conexión TCP por archivo (`ResidentService.cs`, `ClamAv.cs`):**
   - Aunque `ClamAv.WriteConfigs` configura `MaxThreads 4` en `clamd.conf` (`ClamAv.cs`, línea 217), `FileMonitor.Work` (`ResidentService.cs`, líneas 644–648) procesa los archivos listos de forma estrictamente secuencial y `ClamAv.ScanStream` (`ClamAv.cs`, líneas 341–376) abre un `TcpClient` nuevo por archivo (sin `zIDSESSION`) asignando `byte[32768]` en cada llamada.
5. **Sondeos periódicos y procesos externos repetitivos:**
   - `RemovableDriveWatcher` (`ResidentService.cs`, línea 783) sondea `DriveInfo.GetDrives()` cada `2,000 ms` y `MainForm._usbStatePollTimer` (`MainForm.cs`, línea 2553) lee fechas de `state.json` cada `2,000 ms` (mientras que la UI ya escucha `WM_DEVICECHANGE`).
   - Cada llamada a `Defender.Query()`, `SetRealTime()`, `AddExclusions()` o `Audit.ReadRecentEvents()` lanza una instancia nueva de `powershell.exe`, y `FirewallState.RestoreEnabledRules` lanza **un proceso `cmd.exe + netsh.exe` por cada regla guardada**.
   - `ProcessRunner.ReadLines` (`ProcessRunner.cs`, líneas 188–208) procesa la salida de procesos externos **byte a byte** mediante `pending.WriteByte(value)`.

---

## 5. Auditoría de Eficiencia (Memoria, Recursos GDI y Arquitectura)

1. **Fuga acumulativa de controles WinForms y bitmaps GDI (`src\UI.Retro\MainForm.cs`, líneas 1839–1965):**
   - `LoadDrivesForCurrentView()` ejecuta `_flowDrives.Controls.Clear()` (línea 1842) **sin llamar a `Dispose()`** sobre los paneles, `CheckBox`, `PictureBox` y `Label` previos.
   - En cada regeneración de tarjetas (cada cambio entre *Mi Equipo* / *Áreas Críticas* / *Memorias USB*, clic en *Refrescar* o evento `WM_DEVICECHANGE`), `CreateDriveTile` genera nuevos `Bitmap` con `RetroArt.CreateDriveBitmap` y los acumula en `_ownedImages` (`List<Image>`) sin liberar los anteriores hasta cerrar el formulario.
   - En los flujos asíncronos (`MainForm.cs`, líneas 2775 y 2882), `_operationCts = new CancellationTokenSource()` sobrescribe la instancia previa sin llamar a `Dispose()`.
2. **Lista visual de logs sin tope (`src\UI.Retro\MainForm.cs`, línea 2450):**
   - `AppendLog` añade líneas indefinidamente a `_lstScanLog.Items` sin límite máximo ni `BeginUpdate()`/`EndUpdate()`.
3. **Lectura íntegra de `clamd.log` (hasta 10 MB) para mostrar 4 líneas (`src\Core.Monitor\ResidentService.cs`, líneas 405–423):**
   - `ClamdHost.LastLogHint()` invoca `File.ReadAllLines(AppPaths.ClamdLog)`, cargando potencialmente un archivo de 10 MB entero en memoria para leer únicamente sus últimas 4 líneas.
4. **Triple ampliación de I/O y archivos temporales al poner en cuarentena (`src\Core.Storage\Quarantine.cs`, líneas 145–161):**
   - `QuarantineFile` cifra el original en `.tmp` (1 lectura + 1 escritura), vuelve a leer `.tmp` entero para calcular `HMACSHA256` (2.ª lectura) y vuelve a leer `.tmp` completo para copiarlo detrás de la cabecera del `.qtn` final (3.ª lectura + 2.ª escritura), lo que para el límite permitido de `1 GB` (`MaxQuarantineBytes`) multiplica innecesariamente la E/S y el uso temporal de disco.
5. **Funcionalidad declarada pero desconectada (`TaskSchedulerRunner`):**
   - `src\Core.Monitor\TaskSchedulerRunner.cs` implementa `IsDue` y `RunTask`, pero una búsqueda en todo `src\` confirma que **no es invocado ni desde `ResidentService.cs`, ni desde `MainForm.cs`, ni desde `percli`**: las tareas creadas en la pestaña *Tareas* se guardan en `tasks.json`, pero **no se disparan automáticamente en segundo plano**.
6. **Acoplamiento de proyectos y peso embebido en `dist\`:**
   - `OpenPER.Core.Storage.csproj`, `OpenPER.Core.ClamAV.csproj` y `OpenPER.Core.Monitor.csproj` incluyen `<UseWindowsForms>true</UseWindowsForms>`, acoplando el servicio `LocalSystem` y los núcleos lógicos a WinForms.
   - `OpenPER.UI.Retro.csproj` (líneas 17–19) embebe `lookandfeel.png` (`4,423,636` bytes), provocando que `dist\OpenPER.dll` alcance `4,795,904` bytes; además existen métodos idénticos duplicados (`FormatBytes` en `AppPaths.cs` y `ClamAv.cs`; `IsAdministrator`/`IsElevated` en 4 clases distintas) y referencias heredadas al nombre anterior `ClamGuard` en manifiesto, logs (`clamguard.log`), mutexes y mensajes.

---

## 6. Plan de Acción Priorizado

| Prioridad | Área | Acción Recomendada | Referencia Exacta |
|---|---|---|---|
| **P0** | Seguridad | Reemplazar `cmd.exe /c ... netsh` por invocación directa de `netsh.exe` con `ProcessStartInfo.ArgumentList`; eliminar `set rule all new enable=yes` y validar modos permitidos en `SetMode`. | `Firewall.cs:27-133`, `FirewallState.cs:100`, `CLI/Program.cs:535-555` |
| **P0** | Seguridad | Corregir `FileMonitor.Enqueue` para no vaciar `_pending` al superar `4000` entradas (usar límite con cola acotada + escaneo inmediato/backpressure o registro de desbordamiento con análisis de respaldo). | `ResidentService.cs:596-608` |
| **P1** | Seguridad | Aplicar ACLs estrictas (`SYSTEM` + `Administrators`) sobre `ProgramData\OpenPER` (`quarantine`, `temp`, `downloads`), separar claves AES/HMAC con HKDF, ignorar `OPENPER_DATA` cuando esté elevado y verificar firma Authenticode del `.msi` de ClamAV. | `AppPaths.cs:20-71`, `Quarantine.cs:355-383`, `Installer.cs:154-167`, `Audit.cs:59-80` |
| **P1** | Seguridad | Validar la identidad/PID del proceso en `ClamdHost` antes de confiar en un `clamd` preexistente en el puerto `3310` y respetar el parámetro `account` en `Audit.SetSacl`. | `ResidentService.cs:268-276`, `Audit.cs:63-67` |
| **P1** | Funcionalidad | Conectar `TaskSchedulerRunner.IsDue` / `RunTask` dentro del bucle supervisor de `ClamGuardService` para que las tareas programadas en `tasks.json` realmente se ejecuten. | `TaskSchedulerRunner.cs:13-65`, `ResidentService.cs:90-149` |
| **P2** | Velocidad | En `IocStore.Search`, calcular `SHA256+MD5+SHA1` en **una sola lectura** (solo los algoritmos presentes en `byType`), indexar indicadores exactos con `HashSet<string>`, usar enumeración perezosa y aplicar *throttling* de progreso (`>= 200 ms`). | `Ioc.cs:232-326, 442-518` |
| **P2** | Velocidad | Unificar el escaneo USB (`InspectAndCleanShortcutsAndAutorun` + `UnhideSafeTree`) en un único recorrido de árbol, optimizar `QuarantineFile` a 1 sola pasada de cifrado+HMAC (escribiendo cabecera reservada y actualizando el MAC al inicio mediante `Seek`) y paralelizar `FileMonitor.Work` acorde a `MaxThreads 4`. | `UsbShield.cs:127-131, 372-468`, `Quarantine.cs:145-161`, `ResidentService.cs:644-648` |
| **P3** | Eficiencia | Hacer `Dispose()` explícito de controles hijos antes de `_flowDrives.Controls.Clear()`, cachear los iconos por `RetroIconKind`, limitar `_lstScanLog.Items` (ej. 1,000 líneas), leer solo el final de `clamd.log` con `FileStream.Seek` y quitar `<UseWindowsForms>true</UseWindowsForms>` de los proyectos `Core.*`. | `MainForm.cs:1841-1965, 2446-2452`, `ResidentService.cs:405-423`, `src\Core.*\*.csproj` |

---

## 7. Estado de Remediación Aplicada (P0–P3)

- **Compilación `Release` verificada (`OpenPER.sln`):** **0 advertencias, 0 errores** (`OpenPER.Core.Storage`, `OpenPER.Core.ClamAV`, `OpenPER.Core.Monitor`, `OpenPER.UI.Retro` y `OpenPER.CLI`).
- **Cambios P0–P1 aplicados:**
  - `Firewall.cs` / `FirewallState.cs`: sustitución de `cmd.exe /c ... netsh` por invocación directa de `netsh.exe` con `ProcessStartInfo.ArgumentList` (`Proc.RunArgs`), validación estricta de modos, nombres, puertos y protocolos, y eliminación de `set rule all new enable=yes`.
  - `ResidentService.cs`: eliminación de `_pending.Clear()` en `FileMonitor.Enqueue` (sustituido por capacidad ampliada a 16,384 + cola de desbordamiento acotada), verificación de proceso `clamd.exe` confiable en el puerto configurado (`IsTrustedClamdRunning`), e integración de `TaskSchedulerRunner` en `Supervise()`.
  - `AppPaths.cs` / `Quarantine.cs`: protección ACL solo `SYSTEM` + `Administrators` sobre `quarantine`, `downloads` y `temp`; restricción de `OPENPER_DATA` en modo elevado `#if !DEBUG`; separación de claves AES-256 y HMAC-SHA256 con `HKDF` (`CGQ2` retrocompatible con `CGQ1`) y validación hex de `entry.Id`.
  - `Installer.cs` / `Audit.cs` / `Elevation.cs` / `.csproj` / `app.manifest`: migración a `HttpClient` (`TLS 1.2 | TLS 1.3`), validación Authenticode (`WinVerifyTrust`) del `.msi`, respeto de `account` y uso de `auditpol.exe` directo sin `cmd.exe` y temp privado en `Audit.cs`, restricción de `--no-elevate` a `DEBUG`, deshabilitación de `EnableUnsafeBinaryFormatterSerialization` en `OpenPER.runtimeconfig.json` y `percli.runtimeconfig.json`.
- **Cambios P2–P3 aplicados:**
  - `QuarantineFile` reescrito en **una sola pasada** sin archivo `.tmp`.
  - `Scanner.cs` y `UsbShield.cs` migrados a `EnumerateFileSystemInfos()`; `UsbShield` unificado en un único recorrido por unidad USB.
  - `Ioc.cs` optimizado con `HashSet<string>`, lectura única multi-hash (`IncrementalHash`), enumeración perezosa y *throttling* de progreso (200 ms), más lista blanca `raw.githubusercontent.com`.
  - `FileMonitor.Work` paralelizado (`MaxDegreeOfParallelism = 4`), `ClamAv.ScanStream` con `NoDelay` + `ArrayPool<byte>`, `LastLogHint` limitado a los últimos 4 KB, `MainForm` con `Dispose()` de tarjetas, caché de iconos y fuentes, límite de 2,000 líneas en `_lstScanLog` y eliminación de `UseWindowsForms` en `Core.*`.
- **Nota operativa pendiente para `dist\`:** Al intentar sincronizar la compilación `Release` hacia `dist\`, `dist\OpenPER.Core.ClamAV.dll` y `dist\runtimes\win\lib\net8.0\System.ServiceProcess.ServiceController.dll` se encontraban bloqueados por un proceso activo en el equipo. Es necesario cerrar `OpenPER.exe` y detener el servicio `OpenPERResident` antes de copiar el contenido de `src\UI.Retro\bin\Release\net8.0-windows\` y `src\CLI\bin\Release\net8.0-windows\` hacia `dist\`.

---

## 8. Re-Auditoría Posterior a las Correcciones (10/12/2026)

| Dimensión | Evaluación Anterior | Evaluación Actual (Código Fuente) | Estado en `dist\` |
|---|---|---|---|
| **Seguridad** | Media–Alta | **Alta (Endurecida)** — 0 invocaciones a `cmd.exe /c`, 0 usos de `WebClient`/`HttpWebRequest`, `BinaryFormatter` deshabilitado en los 5 `.csproj`, `AppPaths.IsAdministrator` unificado en `AppPaths.cs:280`, ACLs `SYSTEM` + `Administrators` en `quarantine`/`downloads`/`temp`, HKDF (`CGQ2`), `WinVerifyTrust` en `.msi`, verificación de `clamd.exe` confiable y cola `_pending` sin borrado masivo. | **Pendiente de copia** (`match=False` en `OpenPER.exe`, `OpenPER.dll`, `OpenPER.runtimeconfig.json`, `OpenPER.Core.*.dll`, `percli.exe`, `percli.dll`) |
| **Velocidad** | Media | **Media–Alta** — `IocStore.Search` en lectura única multi-hash con `HashSet<string>` y *throttling* 200 ms, `UsbShield` en 1 sola pasada, `QuarantineFile` en 1 pasada sin `.tmp`, `Scanner.BuildFileList` con `EnumerateFileSystemInfos()`, y `FileMonitor.Work` paralelo (4 hilos). | Pendiente de copia a `dist\` |
| **Eficiencia** | Media–Baja | **Alta** — `LoadDrivesForCurrentView` hace `Dispose()` de controles previos, cachea bitmaps/fuente, `_lstScanLog` acotado a 2,000 líneas, `LastLogHint` lee solo 4 KB finales, `TaskSchedulerRunner` conectado en `ResidentService.cs:181-183` y `<UseWindowsForms>false</UseWindowsForms>` en los 3 `Core.*`. | Pendiente de copia a `dist\` |

### Hallazgos menores residuales observados en la re-auditoría
1. **Desincronización actual de `dist\` (`match=False` por bloqueo en disco):** Los binarios corregidos compilados con **0 errores y 0 advertencias** existen en `src\UI.Retro\bin\Release\net8.0-windows\` y `src\CLI\bin\Release\net8.0-windows\`, pero `dist\OpenPER.Core.ClamAV.dll` permanece bloqueada por otro proceso activo en Windows (servicio/GUI en ejecución). Para actualizar `dist\` desde PowerShell como Administrador:
   ```powershell
   Stop-Service OpenPERResident -ErrorAction SilentlyContinue
   Stop-Process -Name OpenPER -Force -ErrorAction SilentlyContinue
   Copy-Item "C:\xampp\htdocs\OpenPER Antivirus\src\UI.Retro\bin\Release\net8.0-windows\*" "C:\xampp\htdocs\OpenPER Antivirus\dist\" -Recurse -Force
   Copy-Item "C:\xampp\htdocs\OpenPER Antivirus\src\CLI\bin\Release\net8.0-windows\*" "C:\xampp\htdocs\OpenPER Antivirus\dist\" -Recurse -Force
   Start-Service OpenPERResident -ErrorAction SilentlyContinue
   ```
2. **Listas secundarias de log (Corregido):** `_lstUpdateLog` (`MainForm.cs`) ya utiliza `AppendBoundedLogLine` y `_lstLog` (`RetroDialogs.cs`) quedó acotado a 2,000 elementos con `BeginUpdate()`/`EndUpdate()`.
3. **Subprocesos e hilos (Corregido parcialmente):** `FirewallState.RestoreEnabledRules` (`FirewallState.cs`) ahora restaura todas las reglas guardadas en una sola invocación `netsh.exe -f <script>` dentro de `AppPaths.TempDir`; `RemovableDriveWatcher` (`ResidentService.cs`) registra los hilos de escaneo USB en `_scanThreads` y ejecuta `Join()` sobre ellos en `Stop()`. `Defender.cs` mantiene el uso de `powershell.exe` bajo `AppPaths.TempDir` con ACL restringida.
