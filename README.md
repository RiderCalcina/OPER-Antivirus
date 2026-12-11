# OpenPER Antivirus (OPER)

**OpenPER Antivirus (OPER)** es un proyecto homenaje de código abierto al clásico **PER Antivirus** (PER SYSTEMS S.A.), construido en **C# (.NET 8 / Windows Forms)** sobre la arquitectura y motor de **ClamGuard** y **ClamAV**.

<p align="center">
  <img src="assets/interfaz.png" alt="Interfaz clásica de OpenPER Antivirus (OPER)" width="820" />
</p>

> [!IMPORTANT]
> **Aviso de homenaje sin afiliación:** OpenPER Antivirus (OPER) es un tributo independiente de software libre inspirado en la estética clásica de PER Antivirus. No está afiliado, patrocinado ni respaldado por PER SYSTEMS S.A. ni utiliza sus binarios o firmas propietarias.

> [!NOTE]
> **Alcance técnico y defensa en profundidad:** Aunque OpenPER Antivirus (OPER) es una herramienta completamente funcional para análisis bajo demanda, cuarentena cifrada, detección mediante IOCs (STIX2) y protección de unidades USB, **no reemplaza al 100 % a una solución antivirus con integración a nivel de kernel** como Microsoft Defender (la cual incorpora controladores minifiltro de sistema de archivos, integración con AMSI, telemetría ETW y análisis heurístico/en la nube). Por defecto (`PauseDefender = false`), OPER está diseñado para operar como una **segunda capa complementaria** que convive con Windows Defender sin desactivarlo.

## En homenaje a Jorge Machado, pionero del software peruano

Antes de que la ciberseguridad fuera una industria global omnipresente, en una época de disquetes, pantallas de MS-DOS y cabinas de internet que recién abrían sus puertas al mundo, **Jorge Machado** demostró que desde el Perú se podía crear tecnología capaz de competir de igual a igual con los gigantes del software.

Al dar vida a **PER Antivirus**, no solo construyó una herramienta eficaz y ligera para defender miles de computadoras en hogares, universidades, oficinas y empresas de toda Latinoamérica; construyó un símbolo de ingenio local. Para toda una generación de usuarios y programadores, ver aquella interfaz carmesí escaneando el disco duro —o ejecutar `PERD.EXE` desde la línea de comandos— fue el primer encuentro cercano con la seguridad informática y la prueba tangible de que el talento hecho en casa podía proteger al mundo.

Su visión trascendió las líneas de código y las bases de vacunas: dejó una huella imborrable en la historia de la informática peruana y sembró la curiosidad en quienes hoy siguen programando, investigando y creando software con la misma pasión independiente.

*Gracias, Jorge Machado, por abrir camino y demostrar que las grandes ideas no entienden de fronteras. Tu legado sigue vivo en la memoria de quienes crecimos frente a una pantalla protegida por tu trabajo.*

## Arquitectura (4 capas)

- **`src/UI.Retro`** (`OpenPER.exe`): Interfaz clásica homenaje PER Antivirus (cabecera carmesí `OPER ANTIVIRUS® TOTAL SECURITY`, menú lateral izquierdo por categorías hasta **Ayuda** y popup modal **Acerca de**, rejilla horizontal de unidades con iconos vectoriales GDI+, 5 opciones de exploración, tooltips multilínea explicativos y operaciones asíncronas `async/await`).
- **`src/CLI`** (`percli.exe`): Utilidad de línea de comandos homenaje a `PERD.EXE`, con subcomandos modernos (`scan`, `status`, `update`, `install-clamav`, `vacuna`, `quarantine`, `ioc`, `firewall`) y modificadores clásicos (`/R`, `/NR`, `/Z`, `/H`, `/PUA`, `/ALL`, `/NS`, `/NN`, `/GR=`, `/AR=`, `--json`).
- **`src/Core.ClamAV`**: Wrapper de `clamd.exe` (socket TCP `127.0.0.1:3310`, `zINSTREAM`), `clamscan.exe`, `freshclam.exe`, convivencia con Windows Defender, IOCs (STIX2) y Cortafuegos de Windows.
- **`src/Core.Monitor`**: Servicio residente Windows (`OpenPERResident`), monitoreo en tiempo real (`FileSystemWatcher`), unidades USB y planificador de tareas.
- **`src/Core.Storage`**: Cuarentena cifrada (`AES-256-CBC` + `HMAC-SHA256` con clave protegida por DPAPI), configuración JSON (`settings.json`, `state.json`), historial y tareas programadas (`tasks.json`).

## Uso por línea de comandos (`percli.exe`)

```powershell
# Ver estado del motor, base de firmas, clamd y servicio Vacuna
dist\percli.exe status

# Análisis estilo clásico PERD.EXE (reporte /GR, cuarentena /R y sin listar cada archivo /NN)
dist\percli.exe "C:\ruta\a\analizar" /R /NN /GR=C:\perrpt.txt

# Análisis con salida JSON para automatización
dist\percli.exe scan "C:\ruta\a\analizar" --archives --heuristics --json
```

## Requisitos y compilación

- Windows 10 u 11 (x64).
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) para compilar desde fuente.
- **ClamAV** para Windows (`tools/clamav/install-clamav.ps1` o `winget install Cisco.ClamAV`).

```powershell
# Compilar UI y CLI en una carpeta limpia de distribución
dotnet build "src\UI.Retro\OpenPER.UI.Retro.csproj" -c Release -o dist
dotnet build "src\CLI\OpenPER.CLI.csproj" -c Release -o dist
```

*(Nota: Si el servicio `OpenPERResident` o una instancia previa de `OpenPER.exe` están en ejecución desde `src\UI.Retro\bin\Release\net8.0-windows\`, detén la Vacuna y cierra la app antes de compilar sobre la carpeta por defecto, o compila hacia `-o dist`.)*

Para pruebas de interfaz sin elevación UAC:
```powershell
$env:OPENPER_NO_ELEVATE = '1'
dotnet run --project "src\UI.Retro\OpenPER.UI.Retro.csproj" -- --no-elevate
```

## Créditos y Licencias

- **Base técnica:** Adaptado del repositorio [ClamGuard](https://github.com/davidcasascompetenciadigital-prog/ClamGuard) (licencia Creative Commons Atribución-CompartirIgual 4.0 Internacional — CC BY-SA 4.0).
- **Motor antivirus:** [ClamAV](https://www.clamav.net/) (Cisco Talos — licencia GPLv2; descargado externamente desde fuentes oficiales).
