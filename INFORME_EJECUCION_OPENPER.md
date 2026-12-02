# Informe Técnico y Plan de Ejecución: OpenPER Antivirus (OPER)

> **Directorio del proyecto:** `C:\xampp\htdocs\OpenPER Antivirus`  
> **Base técnica:** Repositorio `ClamGuard` ([https://github.com/davidcasascompetenciadigital-prog/ClamGuard](https://github.com/davidcasascompetenciadigital-prog/ClamGuard))  
> **Referencia visual y funcional:** `C:\xampp\htdocs\PerAntivirus` (PER Antivirus v8.8.0.0)  
> **Fecha:** 2026-12-01

---

## 1. Análisis Crítico y Decisiones de Implementación

La implementación de **OpenPER Antivirus (OPER)** combina el núcleo en C# de **ClamGuard** sobre **ClamAV 1.5.5** con la estética retro de **PER Antivirus**, migrado íntegramente a **.NET 8 (`net8.0-windows`)** con soporte tanto gráfico (**WinForms**) como de línea de comandos (**CLI**).

### 1.1. Entorno de desarrollo verificado
| Componente | Estado | Detalle |
| :--- | :--- | :--- |
| **.NET 8 SDK** | Instalado | `Microsoft.DotNet.SDK.8` (`8.0.428`) vía `winget`. |
| **Motor ClamAV** | Operativo | `ClamAV 1.5.5` en `C:\Program Files\ClamAV` (`clamscan.exe`, `clamd.exe`, `freshclam.exe`). |
| **Base de firmas** | Descargada | `daily.cvd`, `main.cvd`, `bytecode.cvd` en `C:\ProgramData\OpenPER\db` (`~108 MB`). |

### 1.2. Adaptaciones clave realizadas sobre ClamGuard y PER clásico
1. **Migración a `.NET 8` (`OpenPER.sln`):**
   - Paquetes NuGet explícitos: `System.Security.Cryptography.ProtectedData 8.0.0` (DPAPI en `Quarantine.cs`) y `System.ServiceProcess.ServiceController 8.0.1` (`ResidentService.cs` / `ServiceManager.cs`).
   - Rutas portables en .NET 8 con `Environment.ProcessPath` / `AppContext.BaseDirectory` y apertura de URLs/carpetas con `UseShellExecute = true`.
2. **Las 5 opciones de exploración conectadas al motor (`AppSettings.cs`, `ClamAv.cs`, `Scanner.cs`):**
   - `AutoQuarantine`: aísla amenazas detectadas en cuarentena cifrada (`AES-256-CBC` + `HMAC-SHA256` con clave protegida por DPAPI).
   - `ScanAllFiles`: analiza todo tipo de archivo o aplica filtro rápido (`LowRiskExtensions`) si se desmarca.
   - `ScanArchives`: `--scan-archive=yes|no` y `ScanArchive`.
   - `WiseHeuristics`: `--heuristic-alerts=yes|no` y `HeuristicAlerts`.
   - `DetectPua`: `--detect-pua=yes|no` y `DetectPUA`.
   - Validación previa `ClamAv.HasDatabase(AppPaths.DatabaseDir)` antes de lanzar escaneos (evitando errores de motor sin firmas) y filtrado de barras de progreso `\r` de `freshclam` (`IsFreshclamProgressLine`) en los registros.
3. **Interfaz retro OPER (`UI.Retro` — `OpenPER.exe`):**
   - Cabecera carmesí `OPER ANTIVIRUS® TOTAL SECURITY` con subtítulo `OPEN PROJECT - HOMENAJE A PER Antivirus`, fecha dinámica de firmas y botón **Actualizar firmas**.
   - Menú lateral izquierdo compacto sin scrollbars: **Explorar** (`Mi Equipo`, `Áreas Críticas`, `Memorias USB`, `Tareas`), **Reportes** (`Reporte de Virus`), **Protección Residente**, **Actualización**, **Licencia** (deduplicada, solo texto legal), **Avanzado** (IOCs STIX2, Cortafuegos de Windows, Restaurar Defender, carpeta de datos y tamaño máximo por archivo), **Ayuda** *(nombra explícitamente a `OpenPER Antivirus (OPER)`)* y **Acerca de** *(botón debajo de Ayuda que abre `AboutDialog` modal con banda carmesí vertical `OPER ANTIVIRUS®`, fechas, cuadro `Fixed3D` y silueta del inspector)*.
   - ToolTips multilínea (`RetroTheme.WrapToolTip` / `RetroTheme.SetTip`) repartidos automáticamente en 2–3 filas legibles.
   - Icono oficial (`src/UI.Retro/app.ico`, `16..256 px` recortado de borde a borde a partir de `OPERlogo.png`).
4. **Módulo de consola (`CLI` — `percli.exe`, homenaje a `PERD.EXE`):**
   - Subcomandos modernos (`scan`, `status`, `update`, `install-clamav`, `vacuna`, `quarantine`, `ioc`, `firewall`) y modificadores clásicos (`/R`, `/NR`, `/Z`, `/H`, `/PUA`, `/ALL`, `/NS`, `/NN`, `/GR=`, `/AR=`, `--json`) con códigos de salida estándar (`0` limpio/OK, `1` amenaza, `2` error, `3` cancelado).

---

## 2. Arquitectura Implementada (4 Capas + CLI)

```text
OpenPER Antivirus/
├── OpenPER.sln
├── OPERlogo.png
├── INFORME_EJECUCION_OPENPER.md
├── README.md
├── LICENSE
├── dist/                  # Salida compilada unificada (OpenPER.exe + percli.exe)
├── tools/
│   └── clamav/
│       └── install-clamav.ps1
└── src/
    ├── Core.Storage/      # Persistencia JSON (%ProgramData%\OpenPER), logs, tareas y cuarentena AES+DPAPI
    ├── Core.ClamAV/       # Wrapper clamd (TCP 127.0.0.1:3310), clamscan, freshclam, Defender, IOCs, Firewall
    ├── Core.Monitor/      # Servicio Windows OpenPERResident, FileSystemWatcher, USB y planificador de tareas
    ├── UI.Retro/          # Interfaz WinForms OPER + servicio Windows (--service) + icono oficial app.ico
    └── CLI/               # Consola percli.exe compatible con parámetros clásicos PERD.EXE y salida JSON
```

---

## 3. Reutilización de Código desde `ClamGuard`

Comparando los archivos `.cs` fuente (excluyendo `bin`/`obj`):
- **De `ClamGuard` (`27` archivos `.cs`, `7,949` líneas significativas):** se reutilizaron **17 módulos** del núcleo (`Core.Storage`, `Core.ClamAV`, `Core.Monitor` y base de `Program.cs`, con `93.9 %–99.8 %` de coincidencia en las capas `Core.*`), equivalentes al **42.8 %** del código significativo total de `ClamGuard`.
- **En `OpenPER Antivirus` (`22` archivos `.cs` originales + `1` proyecto `CLI` añadido posteriormente):** el **64.2 %** de las líneas significativas iniciales de `src/` proviene del núcleo de `ClamGuard`, mientras la interfaz retro (`MainForm.cs`, `RetroArt.cs`, `RetroDialogs.cs`), las tareas programadas (`ScheduledTaskStore.cs`, `TaskSchedulerRunner.cs`) y `CLI/Program.cs` fueron desarrollados específicamente para **OPER**.

---

## 4. Mapeo Funcional: PER Antivirus Clásico -> OPER (.NET 8 + ClamAV)

| Elemento clásico | Implementación en `OPER Antivirus` | Capa |
| :--- | :--- | :--- |
| Cabecera carmesí y **Actualizar** | Ejecuta `freshclam.exe` asíncrono, recarga `clamd` y muestra la fecha real de las firmas | `UI.Retro` + `Core.ClamAV` |
| **Explorar** (`Mi Equipo`, `Áreas Críticas`, `Memorias USB`, `Tareas`) | Rejilla horizontal con iconos GDI+ retro, carpetas personalizadas y tareas en `tasks.json` | `UI.Retro` + `Core.Storage` |
| **Reportes** (`Reporte de Virus`) | Tabla de detecciones, registro de análisis y exportación `.txt` | `UI.Retro` |
| **Protección Residente** | Control del servicio `OpenPERResident` (`Vacuna`) y gestor de **Cuarentena Cifrada** | `Core.Monitor` + `Core.Storage` |
| **Licencia** / **Acerca de** *(popup)* / **Ayuda** | Licencia limpia (sin duplicados), guía rápida (`OpenPER Antivirus (OPER)`) y diálogo modal clásico | `UI.Retro` |
| **Avanzado** | Escáner IOC (STIX2), Cortafuegos de Windows, Restaurar Defender y límite MB con tooltips multilínea | `UI.Retro` + `Core.ClamAV` |
| `PERD.EXE` *(línea de comandos)* | `percli.exe` con `/R`, `/NR`, `/Z`, `/H`, `/PUA`, `/NS`, `/NN`, `/GR=`, `/AR=` y `--json` | `CLI` + `Core.ClamAV` |

---

## 5. Estado de Ejecución

1. **Fase 1 (Entorno, arquitectura, UI OPER y CLI — completada):**
   - Solución compilada en Release en `C:\xampp\htdocs\OpenPER Antivirus\dist\` (`OpenPER.exe` y `percli.exe`) con `0 errores`.
2. **Fase 2 (Validación funcional verificada):**
   - `freshclam` descargó `daily.cvd`, `main.cvd` y `bytecode.cvd` (`108 MB`).
   - `clamd` operativo en `TCP 127.0.0.1:3310` y servicio `OpenPERResident` activo.
   - `percli.exe` validado con `status`, `/NN /GR=...` (`21` archivos en `1.7 s`) y `--json`.
3. **Fase 3 (Distribución):**
   - Binarios finales en `dist\`, documentación (`README.md`, `INFORME_EJECUCION_OPENPER.md`, `LICENSE`) sincronizada sin afiliación a PER SYSTEMS S.A. y créditos limitados al repositorio base `ClamGuard` y `ClamAV`.
