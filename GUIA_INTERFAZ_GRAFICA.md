# Guía de Uso de la Interfaz Gráfica — OPER Antivirus (`OpenPER.exe`)

Bienvenido a **OPER Antivirus (OpenPER)**, un antivirus gratuito de código abierto que homenajea el estilo clásico de *PER Antivirus*, impulsado por el motor libre **ClamAV**.

Esta guía explica **botón por botón y pantalla por pantalla** en lenguaje sencillo para que cualquier persona pueda proteger su equipo sin necesitar conocimientos técnicos.

---

## 1. Cómo abrir el programa y requisitos

1. Haz doble clic en **`OpenPER.exe`**.
2. Windows te mostrará la ventana de permiso de administrador (**Control de cuentas de usuario / UAC**). Pulsa **Sí**: el antivirus necesita ese permiso para revisar carpetas del sistema, aislar virus en cuarentena, instalar actualizaciones del motor y controlar la protección en segundo plano.
3. Si el programa ya está abierto o minimizado junto al reloj, al volver a abrirlo aparecerá de nuevo la ventana principal.

---

## 2. Vista general de la pantalla principal

La ventana (**"OPER Antivirus - Administrador de Componentes"**) está dividida en **4 zonas**:

1. **Barra superior roja (Cabecera):**
   - Muestra el nombre **OPER ANTIVIRUS® — TOTAL SECURITY**, el motor instalado (por ejemplo `ClamAV`) y la fecha de la última actualización de vacunas (`Actualizado al ...`).
   - **Icono azul de ayuda (`?`):** ubicado en la esquina superior derecha; abre directamente la **Ayuda rápida** de uso.
   - **Botón `Actualizar ahora`:** atajo rápido para ir a la sección de actualizaciones.
2. **Menú izquierdo:** tarjetas y botones rojos para cambiar de sección:
   - **Explorar:** *Mi Equipo*, *Áreas Críticas*, *Memorias USB* y *Tareas*.
   - **Reportes:** *Reporte de Virus*.
   - **Protección**
   - **Actualización**
   - **Avanzado**
   - **Licencia**
   - **Acerca de** (abre una ventana emergente con versión, fechas y licencia).
3. **Área central de trabajo:** cambia según la sección elegida en el menú izquierdo.
4. **Barra inferior gris (Barra de estado):** muestra siempre de un vistazo 4 datos clave:
   - **Motor:** versión de ClamAV instalada.
   - **Base:** fecha y tamaño de la lista de virus descargada.
   - **Protección:** si la vacuna en segundo plano está *activa*, *detenida* o *no instalada*.
   - **Carpeta:** ubicación donde se guardan datos, cuarentena y registros (`C:\ProgramData\OpenPER`).

> **Consejo:** Si dejas el puntero del mouse unos segundos sobre cualquier botón, pestaña o casilla, aparecerá un pequeño cuadro amarillo explicando para qué sirve.

---

## 3. Sección "Explorar" (Revisar tu PC o memorias USB)

Las tres primeras opciones (*Mi Equipo*, *Áreas Críticas* y *Memorias USB*) comparten el mismo panel con **dos pestañas arriba** y una **barra fija abajo** para iniciar o detener la revisión.

### 3.1 Modos de selección del menú izquierdo
- **Mi Equipo:** muestra tus discos locales (`C:`, `D:`, etc.), memorias USB conectadas, unidades de CD/DVD y las carpetas personalizadas que añadas. Por defecto, si solo tienes una unidad, aparece marcada automáticamente.
- **Áreas Críticas:** marca automáticamente las carpetas donde suelen entrar la mayoría de virus sin que te des cuenta (*Escritorio*, *Descargas*, *Documentos*, carpeta temporal e inicio de Windows). Ideal para una revisión rápida diaria.
- **Memorias USB:** muestra únicamente las memorias USB y discos externos conectados en ese momento.

### 3.2 Pestaña `Unidades a explorar`
- **Casillas y tarjetas de unidades:** haz clic sobre cualquier icono o casilla para marcar o desmarcar esa unidad/carpeta.
- **`+ Carpeta...`:** te permite elegir una carpeta específica de tu PC para revisarla sin analizar todo el disco.
- **`Todas` / `Ninguna`:** marca o desmarca de golpe todas las unidades visibles.
- **`Refrescar`:** vuelve a detectar discos o memorias USB recién conectadas.
- **`Recuperar ocultos...`:** herramienta especial para memorias USB. Si un virus ocultó tus carpetas/archivos en la memoria o creó accesos directos falsos, este botón bloquea los accesos directos maliciosos y vuelve a hacer visibles tus archivos reales sin borrar tus documentos.

### 3.3 Pestaña `Opciones de exploración`
Tus elecciones en esta pestaña **se guardan automáticamente** para las próximas veces:

| Casilla | Qué hace (en palabras simples) | Recomendación |
|---|---|---|
| **Eliminar Virus automáticamente** | Si encuentra un archivo peligroso, lo mueve automáticamente a un lugar seguro llamado **Cuarentena** donde queda aislado y no puede ejecutarse ni dañar tu PC. Si está desmarcada, solo avisa y tú decides qué hacer. | Déjala marcada si quieres limpieza automática; desmárcala si prefieres revisar antes de mover archivos. |
| **Explorar todos los archivos** | Revisa absolutamente todos los archivos (también fotos, música, textos). Si la desmarcas, omite formatos de bajo riesgo y el análisis termina mucho más rápido. | Marcada para revisión profunda; desmarcada para revisión rápida. |
| **Explorar en archivos comprimidos** | Mira también dentro de paquetes `.zip`, `.rar` o `.7z` para comprobar que no escondan virus adentro. | Recomendado dejarla marcada. |
| **Utilizar tecnología Wise Heuristics®** | Activa el análisis inteligente capaz de detectar amenazas nuevas o sospechosas aunque todavía no tengan una vacuna exacta publicada. | Recomendado dejarla marcada. |
| **Eliminar Spyware & Adware** | Detecta programas molestos no deseados (publicidad invasiva, barras ocultas en el navegador, instaladores engañosos). | Útil activarla si notas ventanas o anuncios raros. |

### 3.4 Barra inferior de análisis
- **Barra de progreso y contadores:** muestra en tiempo real `Archivos`, `Infectados`, `Cuarentena`, `Errores` y `Duración`.
- **`Explorar Ahora`:** inicia la revisión de todo lo que hayas marcado.
- **`Detener`:** cancela la revisión en curso si necesitas parar antes de que termine.

---

## 4. Sección `Tareas` (Análisis programados)

Permite dejar programadas revisiones automáticas sin tener que acordarte de abrir el antivirus:

- **Tabla de tareas:** muestra *Nombre*, *Frecuencia*, *Hora*, *Estado*, *Última ejecución* y *Resultado*.
- **`Nueva tarea...`:** abre una ventana donde eliges:
  - **Nombre de tarea:** cómo identificarla (ejemplo: *"Revisión diaria"*).
  - **Frecuencia:** `Diario`, `Semanal` o `Manual`.
  - **Hora (HH:mm):** hora en formato 24 h (ejemplo: `14:30`).
  - **Ruta objetivo:** carpeta o disco que se analizará (puedes usar `...` para buscarla). Si lo dejas en blanco, analizará las *Áreas Críticas*.
- **`Ejecutar ahora`:** lanza de inmediato la tarea que tengas seleccionada en la lista.
- **`Eliminar`:** borra la tarea seleccionada.

> **Importante:** Para que las tareas configuradas como *Diario* o *Semanal* se ejecuten solas en segundo plano, la **Protección automática (Vacuna)** debe estar instalada y activa.

---

## 5. Sección `Reportes` -> `Reporte de Virus`

Aquí ves el detalle técnico legible de todo lo que está pasando o se encontró durante tus análisis:

- **Tabla superior de amenazas:** muestra `Fecha/Hora`, `Amenaza` (nombre del virus o patrón), `Archivo` (ubicación exacta) y `Acción` (*Detectado*, *En cuarentena*, *En cuarentena (USB)*).
- **Registro inferior paso a paso:** muestra la actividad en vivo durante escaneos, descargas y revisiones USB.
- **`Guardar reporte (.txt)...`:** exporta un archivo de texto con el resumen y todas las detecciones para guardarlo o enviarlo a soporte.
- **`Ver carpeta de registros`:** abre en el Explorador de Windows la carpeta `logs` donde se guardan los historiales del programa.
- **`Limpiar lista`:** limpia visualmente la tabla y el registro de la pantalla actual (no borra los archivos en cuarentena).

---

## 6. Sección `Protección` (3 pestañas)

Está organizada en **3 pestañas** en la parte superior para que todo sea fácil de encontrar:

### 6.1 Pestaña `Protección automática`
Controla el servicio en segundo plano llamado **Vacuna** (`OpenPERResident`), que vigila tus carpetas (*Escritorio*, *Descargas*, *Documentos* y carpeta temporal) y bloquea amenazas al instante cuando llegan o se modifican archivos:

- **Botones de control del servicio:**
  - **`Instalar`:** instala el servicio residente en Windows para que arranque automáticamente con la PC.
  - **`Activar`:** inicia la protección automática en segundo plano.
  - **`Detener`:** pausa el servicio residente (y vuelve a activar Windows Defender si había quedado pausado para no duplicar análisis).
  - **`Quitar`:** desinstala el servicio residente de Windows.
  - **`Actualizar`:** refresca el estado mostrado en pantalla.
- **Opciones de bandeja junto al reloj:**
  - **`Minimizar junto al reloj al bajar la ventana`:** al minimizar o cerrar la ventana hacia la bandeja, el programa sigue protegiendo discretamente al lado del reloj de Windows sin ocupar espacio en la barra de tareas.
  - **`Animar el icono del antivirus junto al reloj`:** muestra una animación en el icono mientras la protección está activa o explorando.
  - **`Reproducir un sonido de alerta cuando haya un aviso`:** emite un sonido cuando termina un análisis USB o se detecta una amenaza.

### 6.2 Pestaña `Escudo USB`
Protección especializada contra virus comunes en memorias USB:

- **`Revisar automáticamente la memoria USB al conectarla`:** apenas insertas un pendrive, lo analiza en busca de amenazas.
- **`Bloquear accesos directos falsos y archivos autorun peligrosos`:** aísla en cuarentena archivos `.lnk` maliciosos y `autorun.inf` sospechosos sin tocar tus accesos directos sanos.
- **`Recuperar carpetas y archivos ocultados por virus en la USB`:** restaura la visibilidad de carpetas y documentos ocultados por malware USB.
- **`Mostrar un aviso junto al reloj cuando se revise una USB`:** muestra notificaciones globo al conectar o terminar de analizar una memoria.
- **`Recuperar archivos ocultos de USB ahora...`:** ejecuta de inmediato el desocultado y limpieza de accesos falsos sobre las USB conectadas.

### 6.3 Pestaña `Cuarentena (N)`
Muestra los archivos sospechosos o infectados que fueron aislados de forma segura (cifrados para que no puedan ejecutarse ni infectar el sistema):

- **Tabla:** lista `Fecha`, `Amenaza`, `Tamaño` y `Ruta original`.
- **`Devolver...`:** saca el archivo seleccionado de cuarentena y lo restaura en su carpeta original *(úsalos solo si estás seguro de que fue una falsa alarma)*.
- **`Borrar del todo`:** elimina permanentemente el archivo aislado para liberar espacio y quitarlo del equipo.
- **`Actualizar`:** recarga la lista de archivos en cuarentena.

---

## 7. Sección `Actualización`

Sirve para mantener el motor antivirus al día:

- Muestra el estado del **Motor antivirus**, la fecha y tamaño de la **Lista de virus** y la **Última búsqueda de actualizaciones**.
- **`Buscar actualizaciones ahora`:** descarga las vacunas más recientes de ClamAV (`freshclam`). Si el servicio residente está activo, recarga las nuevas firmas sin reiniciar tu PC.
- **`Instalar o reparar motor...`:** descarga e instala automáticamente el motor oficial de ClamAV verificando su firma digital e integridad antes de instalarlo.
- **Registro inferior:** muestra el avance de la descarga o instalación.

---

## 8. Sección `Avanzado`

Incluye herramientas extra de seguridad y ajustes globales:

- **`Revisar memoria y red...`:** abre una herramienta adicional que busca rastros de programas espía o amenazas conocidas (indicadores STIX2) en procesos abiertos, archivos frecuentes, caché DNS, archivo `hosts` e inicio de Windows:
  - **`Actualizar lista`:** descarga las listas actualizadas de patrones de amenaza.
  - **`Revisar ahora`:** ejecuta la comprobación y muestra coincidencias.
- **`Cortafuegos de Windows...`:** abre un panel sencillo para controlar internet en tu equipo al instante:
  - **`Protección normal`:** bloquea conexiones entrantes no pedidas y permite salir a internet con normalidad.
  - **`Permitir todo`:** apaga los perfiles del cortafuegos de Windows.
  - **`Bloquear internet`:** corta el tráfico entrante y saliente de emergencia (guardando qué reglas estaban activas para restaurarlas al volver a *Protección normal*).
  - **`Ver estado`:** muestra el estado actual del Firewall de Windows.
- **`Activar Windows Defender`:** reactiva manualmente la protección integrada de Windows si alguna vez quedó pausada.
- **`Abrir carpeta del programa...`:** abre `C:\ProgramData\OpenPER` en el Explorador de Windows.
- **`Tamaño máximo por archivo a revisar (MB)` + `Guardar`:** permite fijar entre `10` y `1024 MB` el límite máximo por archivo a analizar (por defecto `200 MB`) para evitar que videos gigantes o imágenes de disco ralenticen las exploraciones.
- Debajo muestra si **Windows Defender** está activo o en pausa y la lista de carpetas vigiladas en tiempo real.

---

## 9. `Licencia`, `Acerca de` y el Icono junto al reloj

- **`Licencia`:** informa las licencias libres del proyecto (GPLv2 / CC BY-SA 4.0) y aclara que es un proyecto abierto sin afiliación comercial con *PER Systems S.A.*.
- **`Acerca de`:** muestra a quién está licenciado el equipo, versión del programa, versión de ClamAV y fecha de la base de virus.
- **Icono junto al reloj (Bandeja del sistema):** haciendo clic derecho sobre el icono de OPER junto al reloj puedes:
  - **Abrir OPER Antivirus**
  - **Exploración Rápida (Áreas Críticas)**
  - Ver el estado de la **Vacuna** y abrir *Protección*
  - Activar o desactivar **Animar icono junto al reloj** y **Minimizar a la bandeja como monitor**
  - **Salir** (cierra completamente la ventana gráfica; si la Vacuna está activa como servicio de Windows, la protección en segundo plano sigue funcionando).
