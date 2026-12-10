# Guía de Uso por Línea de Comandos (CLI) — `percli.exe`

**`percli.exe`** es la versión de consola (texto) de **OPER Antivirus**. Te permite analizar carpetas, actualizar vacunas, revisar la cuarentena, controlar el servicio residente y gestionar el cortafuegos escribiendo comandos rápidos o automatizando tareas en archivos `.bat` o en el Programador de tareas de Windows.

Además, entiende tanto **opciones modernas (`--...`)** como los **comandos clásicos del antiguo `PERD.EXE` (`/R`, `/Z`, `/H`, `/GR`, etc.)**.

---

## 1. Cómo abrir `percli.exe` y primeros pasos

1. Abre **Símbolo del sistema (CMD)** o **PowerShell** en Windows.
   > **Consejo:** Para acciones que cambian cosas del sistema (instalar ClamAV, activar/detener la vacuna o cambiar el Cortafuegos de Windows), abre CMD o PowerShell haciendo clic derecho y eligiendo **"Ejecutar como administrador"**.
2. Ubícate en la carpeta donde está `percli.exe` (por ejemplo la carpeta `dist\` o la ruta donde instalaste OPER), o escribe su ruta completa entre comillas.
3. Para ver el resumen de ayuda rápido en pantalla en cualquier momento, escribe:
   ```bat
   percli --help
   ```
   *(También funcionan `percli help`, `percli -h`, `percli /?` y `percli /h`.)*

Si deseas cancelar un análisis o descarga que esté corriendo en la consola, presiona **`Ctrl + C`** una vez y el programa se detendrá ordenadamente.

---

## 2. Resumen de todos los comandos disponibles

| Comando | Para qué sirve | ¿Requiere Administrador? |
|---|---|---|
| `percli status` (o `estado`) | Muestra de un vistazo cómo está el antivirus, vacunas, cuarentena y servicio | No |
| `percli scan <ruta...>` (o `explorar`) | Analiza archivos, carpetas o memorias USB | Solo si va a mover archivos protegidos |
| `percli update` (o `actualizar`) | Descarga las últimas vacunas contra virus (`freshclam`) | Recomendado |
| `percli install-clamav` | Descarga e instala el motor oficial de ClamAV verificando su firma | **Sí** |
| `percli vacuna <acción>` (o `service`) | Instala, inicia, detiene o quita la protección automática en segundo plano | **Sí** (salvo `status`) |
| `percli quarantine <acción>` (o `cuarentena`) | Lista, devuelve (restaura) o borra definitivamente archivos aislados | Según la ruta destino |
| `percli ioc <acción>` | Descarga listas de amenazas y revisa procesos, archivos de inicio, DNS y registro | No |
| `percli firewall <acción>` (o `cortafuegos`) | Consulta o cambia el modo del Cortafuegos de Windows | **Sí** (salvo `status`) |

---

## 3. Cómo analizar archivos, carpetas o memorias USB (`scan`)

Puedes escribir `percli scan` seguido de una o varias rutas (entre comillas si tienen espacios), o incluso **omitir la palabra `scan`** igual que en el clásico `PERD.EXE`:

```bat
percli scan "C:\Users\TuUsuario\Downloads"
```
Equivalente clásico directo:
```bat
percli "C:\Users\TuUsuario\Downloads" /R /Z
```

### 3.1 Todas las opciones de `scan` (modernas y equivalentes clásicos)

| Opción moderna | Equivalente clásico (`PERD.EXE`) | Qué hace en palabras simples |
|---|---|---|
| `--quarantine` | `/R` | Si encuentra un virus, lo mueve automáticamente a **Cuarentena cifrada** para aislarlo. |
| `--no-quarantine` | `/NR` | Solo avisa en pantalla/reporte, sin mover ni tocar el archivo detectado. |
| `--archives` | `/Z` | Analiza también dentro de archivos comprimidos (`.zip`, `.rar`, `.7z`, etc.). |
| `--no-archives` | *(sin equivalente)* | Omite analizar el interior de archivos comprimidos. |
| `--heuristics` | `/H` | Activa la detección inteligente (**Wise Heuristics**) para sospechosos nuevos. |
| `--no-heuristics` | *(sin equivalente)* | Desactiva el análisis heurístico. |
| `--pua` | `/PUA` | Detecta programas molestos con publicidad o no deseados (**Spyware / Adware**). |
| `--no-pua` | *(sin equivalente)* | No reporta programas PUA/publicidad. |
| `--all-files` | `/ALL` | Revisa todo tipo de archivos (fotos, documentos, música, programas). |
| `--fast` | *(sin equivalente)* | Modo rápido: omite extensiones de bajo riesgo (fotos, audio, texto plano). |
| `--quiet` | `/NS` | Modo silencioso: oculta detalles normales y muestra solo amenazas y resumen final. |
| `--no-names` | `/NN` | No imprime el porcentaje/nombre archivo por archivo mientras escanea. |
| `--report=archivo.txt` o `--report archivo.txt` | `/GR` o `/GR=archivo.txt` | Guarda un reporte en texto (si usas `/GR` sin nombre, crea `perrpt.txt` reemplazando el anterior). |
| `--append=archivo.txt` o `--append archivo.txt` | `/AR` o `/AR=archivo.txt` | Agrega el resultado al final de un archivo de reporte existente sin borrar lo anterior. |
| `--json` | *(solo CLI moderno)* | Imprime el resultado final en formato JSON (útil para scripts o integraciones). |

> **Nota sobre modificadores DOS antiguos:** Si usas scripts viejos con `/M`, `/B`, `/MBR`, `/ND` o `/NH`, `percli.exe` los acepta mostrando un aviso de que no aplican en Windows moderno, para no romper scripts antiguos.

### 3.2 Ejemplos prácticos de análisis
- **Revisar una memoria USB (`E:\`) aislando virus y guardando reporte:**
  ```bat
  percli scan E:\ --quarantine --archives --heuristics --report=E:\reporte_usb.txt
  ```
- **Revisión rápida y silenciosa de Descargas:**
  ```bat
  percli scan "%USERPROFILE%\Downloads" --fast --quiet --quarantine
  ```
- **Salida automatizada en JSON para otro programa:**
  ```bat
  percli scan C:\Carpeta --fast --json
  ```

---

## 4. Comprobar estado y actualizar vacunas (`status`, `update`, `install-clamav`)

- **Ver estado general del antivirus:**
  ```bat
  percli status
  ```
  Muestra la versión de ClamAV, fecha y tamaño de firmas, si el demonio rápido `clamd` está escuchando en `127.0.0.1:3310`, estado del servicio residente, cantidad de archivos en cuarentena, cantidad de patrones IOC, estado de Windows Defender y carpeta de datos (`C:\ProgramData\OpenPER`).
- **Descargar las últimas vacunas contra virus:**
  ```bat
  percli update
  ```
- **Instalar ClamAV por primera vez (como Administrador):**
  ```bat
  percli install-clamav
  ```

---

## 5. Controlar la protección automática en segundo plano (`vacuna`)

Gestiona el servicio de Windows `OpenPERResident`:

```bat
percli vacuna status      & :: Ver si la protección automática está activa o detenida
percli vacuna install     & :: Instalar el servicio residente e iniciarlo (Administrador)
percli vacuna start       & :: Activar la protección automática (Administrador)
percli vacuna stop        & :: Detener la protección automática (Administrador)
percli vacuna uninstall   & :: Desinstalar el servicio residente (Administrador)
```

---

## 6. Gestionar archivos aislados (`quarantine` o `cuarentena`)

1. **Ver la lista numerada de archivos en cuarentena:**
   ```bat
   percli quarantine list
   ```
   Mostrará columnas con índice (`[1]`, `[2]`, ...), ID, fecha, amenaza, tamaño y ruta original.
2. **Devolver un archivo a su carpeta original (por número o ID):**
   ```bat
   percli quarantine restore 1
   ```
   Si ya existe un archivo en esa ruta y quieres reemplazarlo:
   ```bat
   percli quarantine restore 1 --overwrite
   ```
3. **Eliminar definitivamente un archivo en cuarentena:**
   ```bat
   percli quarantine delete 1
   ```

---

## 7. Revisar memoria, red e inicio (`ioc`)

Comprueba indicadores públicos (STIX2) contra procesos en ejecución, archivos frecuentes, archivo `hosts`, caché DNS y claves de inicio automático de Windows:

```bat
percli ioc status   & :: Ver cuántos patrones de amenaza hay descargados localmente
percli ioc update   & :: Descargar o actualizar las listas de patrones desde internet
percli ioc scan     & :: Analizar procesos, carpetas críticas, DNS y registro de Windows
```

---

## 8. Controlar el Cortafuegos de Windows (`firewall` o `cortafuegos`)

Permite consultar o cambiar rápidamente cómo maneja Windows las conexiones de red *(los cambios requieren consola como Administrador)*:

```bat
percli firewall status     & :: Mostrar el estado actual del Firewall de Windows
percli firewall active     & :: Modo normal: bloquea entrantes no pedidas y permite salir
percli firewall allowall   & :: Apaga los perfiles del cortafuegos (permite todo)
percli firewall blockall   & :: Modo emergencia: bloquea conexiones entrantes y salientes
```

---

## 9. Códigos de salida (para scripts y automatizaciones)

Cuando `percli.exe` termina, devuelve un número a Windows (`%ERRORLEVEL%`) para que sepas qué ocurrió sin leer todo el texto:

| Código | Significado |
|---|---|
| **`0`** | Todo bien / Equipo limpio / Comando ejecutado con éxito. |
| **`1`** | **Se encontró al menos una amenaza** (o coincidencia en `ioc scan`). |
| **`2`** | Error (comando inválido, faltan permisos de administrador o fallo al ejecutar). |
| **`3`** | Operación cancelada por el usuario (`Ctrl + C`). |

### Ejemplo de script `.bat` automático
```bat
@echo off
percli scan "%USERPROFILE%\Downloads" --quarantine --quiet --report="%TEMP%\revision.txt"
if errorlevel 3 echo Revision cancelada por el usuario. & exit /b 3
if errorlevel 2 echo Ocurrio un error al revisar. & exit /b 2
if errorlevel 1 echo ATENCION: Se detectaron y aislaron amenazas. Revisa %TEMP%\revision.txt & exit /b 1
echo Carpeta Descargas limpia.
```
