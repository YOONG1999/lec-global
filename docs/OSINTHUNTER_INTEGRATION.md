# Integración separada de OsintHunter con LEC Global

## Arquitectura

LEC Global y OsintHunter conservan aplicaciones e interfaces independientes:

- LEC Global sigue ejecutándose como servicio Node.js.
- OsintHunter se ejecuta como servicio Python/FastAPI independiente y conserva su interfaz web original.
- LEC Global consulta únicamente el endpoint público `/api/meta` de OsintHunter para mostrar el estado de conexión y sus capacidades.
- No se comparten bases de datos, sesiones, cookies ni tokens entre las aplicaciones.
- El endpoint de estado de LEC no envía datos de objetivos a OsintHunter.

## Estado de esta integración

El backend de LEC incorpora `GET /api/osint/status`. El endpoint informa si OsintHunter está configurado y accesible, y devuelve el número de módulos y tipos de entidad anunciado por su API.

La interfaz de OsintHunter no se incrusta dentro de LEC. Se abre como aplicación independiente.

## Preparar OsintHunter para alojamiento

El repositorio original de OsintHunter está diseñado para uso local. Antes de publicarlo, creá un fork en tu cuenta y trabajá sobre ese fork. No se modifica el repositorio original del autor.

En `app/main.py`, reemplazá la configuración fija de TrustedHostMiddleware:

```python
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"], www_redirect=False)
```

por:

```python
allowed_hosts = [
    host.strip()
    for host in os.getenv("OSINT_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",")
    if host.strip()
]
app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts, www_redirect=False)
```

Agregá `import os` al bloque de imports de `app/main.py`. Conservá intactos el middleware CSRF, `SESSION_TOKEN`, las rutas, la interfaz y todos los módulos, incluido `app/modules/email.py` y su importación en `app/modules/__init__.py`.

El servicio necesita almacenamiento persistente para su base de datos y los archivos de casos. Configurá el directorio de datos persistente siguiendo las variables y rutas que admita la versión del fork. No montes un disco sobre el directorio del código fuente.

## Servicio Python independiente

En Render, creá un servicio Web usando el fork de OsintHunter:

- Runtime: Python.
- Build command: `pip install -r requirements.txt`.
- Start command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`.
- Health check path: `/api/meta`.
- Configurá `OSINT_ALLOWED_HOSTS` con el hostname público exacto del servicio, sin protocolo ni rutas, además de localhost si lo necesitás para pruebas.
- Configurá un Persistent Disk para los datos de casos y evidencias siguiendo la configuración de datos de OsintHunter.

No desactives la protección CSRF ni expongas el servicio con hosts comodín. Configurá HTTPS y restringí el acceso a la interfaz de investigación con el mecanismo de autenticación que vayas a utilizar antes de cargar información real.

## Conectar LEC Global

En el servicio Node de LEC Global, agregá la variable de entorno:

```
OSINT_PUBLIC_URL=https://TU-SERVICIO-OSINTHUNTER.onrender.com
```

Debe ser la URL base, sin `/api/meta`, credenciales, query strings ni fragmentos.

Después de desplegar ambas aplicaciones, comprobá:

- `GET https://TU-LEC/api/osint/status`
- `GET https://TU-OSINTHUNTER/api/meta`

Si el primer endpoint responde `online: true`, LEC detecta OsintHunter. La interfaz de OsintHunter sigue en su propia URL.

## Límites deliberados

Esta primera conexión es de descubrimiento/estado, no un proxy de investigaciones. No reenvía búsquedas ni archivos y no comparte sesiones. Una futura transferencia de resultados deberá implementarse explícitamente con autenticación servicio-a-servicio, autorización por caso, límites de tamaño y auditoría.

No se debe desplegar con información personal o evidencias reales hasta configurar autenticación, almacenamiento persistente, copias de seguridad y controles de acceso adecuados.
