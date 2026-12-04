"""Servidor web de la aplicación web accesible para consulta de información académica con trazabilidad de respuestas.

Uso:
    python server.py                      -> arranca el servidor en http://localhost:8000
    python server.py add <usuario> <pass> -> crea un usuario (o cambia su contraseña)
    python server.py role <usuario> <rol> -> asigna admin o user

Organización:
    Acceso: permite crear una cuenta e iniciar sesión.
    Ajustes: permite cambiar contraseñas y administrar cuentas.
    Consultas: recibe preguntas, muestra la respuesta y guarda el historial.

Bases de datos:
    Requiere los ficherosdatos/usuarios.db y datos/consultas.db para almacenar cuentas y consultas.
"""
# Importaciones.
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# Configuración y estado compartido de la aplicación.
CARPETA = Path(__file__).parent
WEB = CARPETA / "web"
CONTENIDO = CARPETA / "contenido"
DATOS = CARPETA / "datos"
BASE_DE_DATOS = DATOS / "usuarios.db"
BASE_CONSULTAS = DATOS / "consultas.db"
ARCHIVO_RESPUESTA = CONTENIDO / "respuesta.txt"
URL_FICHEROS_DESCARGABLES = {"respuesta.txt": "/respuesta.txt"}
SESIONES = {}
ULTIMA_ACTIVIDAD = {}
TIEMPO_EXPIRACION_SESION = 300 # 300s -> 5 minutos.
# Límite aplicado a los nombres de usuario nuevos.
LONGITUD_MAXIMA_USUARIO = 16
LONGITUD_MAXIMA_CONSULTA = 2000
NUMERO_CONSULTAS_RECIENTES = 10
SEGURO_SESIONES = threading.Lock()

# Funciones de fechas y bases de datos.

def fecha_actual():
    """Devuelve una marca temporal UTC con formato para guardar en SQLite."""
    return datetime.now(timezone.utc).strftime("%Y/%m/%d %H:%M:%S")

def conectar():
    """Abre conexión con la base de datos de usuarios."""
    if not BASE_DE_DATOS.is_file():
        raise FileNotFoundError(f"No existe la base de datos de usuarios: {BASE_DE_DATOS}")
    return sqlite3.connect(BASE_DE_DATOS)

def conectar_consultas():
    """Abre conexión con la base de datos del historial de consultas."""
    if not BASE_CONSULTAS.is_file():
        raise FileNotFoundError(f"No existe la base de datos de consultas: {BASE_CONSULTAS}")
    return sqlite3.connect(BASE_CONSULTAS)

def validar_bases_datos():
    """Comprueba que ambas bases existentes contienen las tablas y columnas requeridas."""
    con = conectar()
    try:
        con.execute(
            "SELECT id, usuario, salt, hash, rol, conectado, created_at, updated_at "
            "FROM usuarios LIMIT 0"
        )
    finally:
        con.close()
    con = conectar_consultas()
    try:
        con.execute(
            "SELECT id, usuario_id, nombre_usuario, pregunta, respuesta, ficheros, fecha_hora "
            "FROM consultas LIMIT 0"
        )
    finally:
        con.close()

def guardar_consulta(usuario_id, usuario, pregunta, respuesta, ficheros):
    """Guarda la consulta y una instantánea JSON de sus ficheros de respuesta."""
    con = conectar_consultas()
    try:
        con.execute(
            "INSERT INTO consultas "
            "(usuario_id, nombre_usuario, pregunta, respuesta, ficheros, fecha_hora) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                usuario_id,
                usuario,
                pregunta,
                respuesta,
                json.dumps(ficheros, ensure_ascii=False),
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
            ),
        )
        con.commit()
    finally:
        con.close()

def enlaces_descarga_ficheros(nombres):
    """Convierte nombres de archivos almacenados en enlaces que la interfaz puede mostrar."""
    if not isinstance(nombres, list):
        raise ValueError("La lista de ficheros de origen no es válida")
    enlaces = []
    for nombre in nombres:
        if not isinstance(nombre, str):
            raise ValueError("El nombre de un fichero de origen no es válido")
        url = URL_FICHEROS_DESCARGABLES.get(nombre)
        if url is None:
            raise ValueError("El fichero de origen no está disponible")
        enlaces.append({"nombre": nombre, "url": url})
    return enlaces

# Funciones de usuarios y contraseñas

def siguiente_id_disponible(con):
    """Busca el menor ID libre para asignar a una cuenta nueva."""
    existentes = {fila[0] for fila in con.execute("SELECT id FROM usuarios")}
    identificador = 1
    while identificador in existentes:
        identificador += 1
    return identificador

def calcular_hash(password, salt):
    """Calcula el hash de una contraseña."""
    # scrypt dificulta ataques de fuerza bruta; la sal aleatoria evita hashes repetidos.
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()

def guardar_usuario(usuario, password):
    """Crea o restablece una cuenta mediante los comandos de consola."""
    salt = os.urandom(16)
    password_hash = calcular_hash(password, salt)
    ahora = fecha_actual()
    con = conectar()
    try:
        with con:
            # Serializa el alta y la asignación del ID.
            con.execute("BEGIN IMMEDIATE")
            existente = con.execute(
                "SELECT id FROM usuarios WHERE usuario = ?", (usuario,)
            ).fetchone()
            if existente:
                # Actualiza el hash con una sal nueva.
                con.execute(
                    "UPDATE usuarios SET salt = ?, hash = ?, updated_at = ? WHERE usuario = ?",
                    (salt.hex(), password_hash, ahora, usuario),
                )
            else:
                # Asigna el ID dentro de la transacción.
                con.execute(
                    "INSERT INTO usuarios "
                    "(id, usuario, salt, hash, rol, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, 'user', ?, ?)",
                    (
                        siguiente_id_disponible(con), usuario, salt.hex(), password_hash,
                        ahora, ahora,
                    ),
                )
    finally:
        con.close()

def registrar_usuario(usuario, password, rol="user"):
    """Registra una cuenta desde Acceso o desde el panel de Ajustes."""
    if rol not in ("admin", "user"):
        return False
    salt = os.urandom(16)
    password_hash = calcular_hash(password, salt)
    ahora = fecha_actual()
    con = conectar()
    try:
        with con:
            # Evita colisiones entre altas concurrentes.
            con.execute("BEGIN IMMEDIATE")
            con.execute(
                "INSERT INTO usuarios "
                "(id, usuario, salt, hash, rol, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    siguiente_id_disponible(con), usuario, salt.hex(), password_hash,
                    rol, ahora, ahora,
                ),
            )
        return True
    except sqlite3.IntegrityError:
        # UNIQUE rechaza nombres duplicados, incluso en altas simultáneas.
        return False
    finally:
        con.close()

def establecer_conectado(usuario, conectado):
    """Actualiza el indicador de conexión de una cuenta."""
    ahora = fecha_actual()
    con = conectar()
    with con:
        # Evita actualizar updated_at si el estado ya coincide.
        con.execute(
            "UPDATE usuarios SET conectado = ?, updated_at = ? "
            "WHERE usuario = ? AND conectado != ?",
            (int(conectado), ahora, usuario, int(conectado)),
        )
    con.close()

def restablecer_conexiones():
    """Marca como desconectadas las sesiones que no se desconectaron antes de reiniciar el servidor."""
    ahora = fecha_actual()
    con = conectar()
    with con:
        con.execute(
            "UPDATE usuarios SET conectado = 0, updated_at = ? WHERE conectado != 0",
            (ahora,),
        )
    con.close()

def cambiar_rol(usuario, rol):
    """Cambia el rol de una cuenta."""
    if rol not in ("admin", "user"):
        return False
    con = conectar()
    try:
        with con:
            fila = con.execute("SELECT rol FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
            if fila is None:
                return False
            if fila[0] == "admin" and rol != "admin":
                # Conserva al menos un administrador.
                administradores = con.execute(
                    "SELECT COUNT(*) FROM usuarios WHERE rol = 'admin'"
                ).fetchone()[0]
                if administradores <= 1:
                    return False
            # Guarda el rol y la fecha de modificación juntos.
            cursor = con.execute(
                "UPDATE usuarios SET rol = ?, updated_at = ? WHERE usuario = ?",
                (rol, fecha_actual(), usuario),
            )
        return cursor.rowcount > 0
    finally:
        con.close()

def actualizar_password(usuario, password):
    """Actualiza el hash de una cuenta."""
    salt = os.urandom(16)
    ahora = fecha_actual()
    con = conectar()
    with con:
        # Actualiza sal y hash en una sola transacción.
        cursor = con.execute(
            "UPDATE usuarios SET salt = ?, hash = ?, updated_at = ? WHERE usuario = ?",
            (salt.hex(), calcular_hash(password, salt), ahora, usuario),
        )
    con.close()
    return cursor.rowcount > 0

def eliminar_usuario(usuario):
    """Elimina una cuenta, sin permitir borrar al último admin."""
    con = conectar()
    try:
        with con:
            fila = con.execute("SELECT rol FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
            if fila is None:
                return "not_found"
            if fila[0] == "admin":
                # No permite eliminar al último administrador.
                administradores = con.execute(
                    "SELECT COUNT(*) FROM usuarios WHERE rol = 'admin'"
                ).fetchone()[0]
                if administradores <= 1:
                    return "last_admin"
            # Libera el ID para poder reutilizarlo.
            con.execute("DELETE FROM usuarios WHERE usuario = ?", (usuario,))
        return "deleted"
    finally:
        con.close()

def comprobar(usuario, password):
    """Verifica la contraseña de un usuario."""
    con = conectar()
    fila = con.execute("SELECT salt, hash FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
    con.close()
    # Calcula un hash ficticio si el usuario no existe para reducir diferencias de tiempo.
    salt, esperado = fila if fila else ("00" * 16, "")
    calculado = calcular_hash(password, bytes.fromhex(salt))
    # Compara hashes en tiempo constante.
    return fila is not None and hmac.compare_digest(calculado, esperado)

# Gestión de sesiones.
def limpiar_sesiones_expiradas(ahora):
    """Expira sesiones inactivas y sincroniza su estado de conexión."""
    expiradas = [
        token for token, actividad in ULTIMA_ACTIVIDAD.items()
        if ahora - actividad > TIEMPO_EXPIRACION_SESION
    ]
    usuarios = set()
    for token in expiradas:
        usuario = SESIONES.pop(token, None)
        ULTIMA_ACTIVIDAD.pop(token, None)
        if usuario:
            usuarios.add(usuario)
    usuarios_activos = set(SESIONES.values())
    for usuario in usuarios:
        if usuario not in usuarios_activos:
            # Desconecta la cuenta solo si no conserva otras sesiones.
            establecer_conectado(usuario, False)

# Controladores HTTP de los módulos de la aplicación.
class Manejador(BaseHTTPRequestHandler):
    """Clase que atiende las peticiones HTTP."""
    def responder(self, codigo, contenido, tipo="application/json", encabezados=()):
        """Serializa y envía la respuesta HTTP común a todos los módulos."""
        # Serializa JSON o conserva los bytes de archivos.
        datos = contenido if isinstance(contenido, bytes) else json.dumps(contenido).encode()
        self.send_response(codigo)
        contenido_tipo = tipo
        # Declara UTF-8 para respuestas de texto.
        if tipo.startswith("text/") or tipo == "application/json":
            contenido_tipo = f"{tipo}; charset=utf-8"
        self.send_header("Content-Type", contenido_tipo)
        # Indica el tamaño exacto del cuerpo.
        self.send_header("Content-Length", str(len(datos)))
        for nombre, valor in encabezados:
            self.send_header(nombre, valor)
        self.end_headers()
        self.wfile.write(datos)

    # Lee el token de la cookie HttpOnly.
    def token_sesion(self):
        """Lee el token de sesión de la cookie HttpOnly de la petición."""
        cookie = SimpleCookie()
        try:
            # El parser maneja cookies malformadas.
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        sesion = cookie.get("sesion")
        return sesion.value if sesion else None

    def comprobar_administrador(self):
        """Devuelve el usuario administrador, o el estado HTTP para denegar la petición."""
        with SEGURO_SESIONES:
            # Limpia y consulta sesiones bajo el mismo bloqueo.
            ahora = time.monotonic()
            limpiar_sesiones_expiradas(ahora)
            token = self.token_sesion()
            usuario = SESIONES.get(token)
            if usuario is None:
                return None, 401
            # Consulta el rol actualizado en la base de datos.
            con = conectar()
            fila = con.execute("SELECT rol FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
            con.close()
            if fila is None or fila[0] != "admin":
                return None, 403
            # Renueva la actividad tras una petición autorizada.
            ULTIMA_ACTIVIDAD[token] = ahora
            return usuario, 200

    # Comprueba y renueva la actividad de la sesión.
    def tiene_sesion(self):
        """Comprueba si una petición tiene una sesión activa y la renueva."""
        with SEGURO_SESIONES:
            # Sincroniza el acceso al estado compartido.
            ahora = time.monotonic()
            limpiar_sesiones_expiradas(ahora)
            token = self.token_sesion()
            usuario = SESIONES.get(token)
            if usuario:
                ULTIMA_ACTIVIDAD[token] = ahora
            return usuario is not None

    def usuario_y_id_sesion(self):
        """Obtiene el ID y nombre de usuario asociado a una sesión."""
        with SEGURO_SESIONES:
            ahora = time.monotonic()
            limpiar_sesiones_expiradas(ahora)
            token = self.token_sesion()
            usuario = SESIONES.get(token)
            if usuario is None:
                return None
            con = conectar()
            try:
                fila = con.execute(
                    "SELECT id FROM usuarios WHERE usuario = ?", (usuario,)
                ).fetchone()
            finally:
                con.close()
            if fila is None:
                return None
            ULTIMA_ACTIVIDAD[token] = ahora
            return fila[0], usuario

    # Indica que se hace con cada una de las peticiones GET.
    def do_GET(self):
        """Distribuye páginas, recursos y lecturas de API según su módulo."""
        # Páginas de Acceso, portal y Ajustes.
        if self.path in ("/", "/index.html"):
            if not self.tiene_sesion():
                return self.responder(303, b"", "text/plain", (("Location", "/acceso"),))
            self.responder(200, (WEB / "index.html").read_bytes(), "text/html")
        elif self.path in ("/acceso", "/acceso.html"):
            self.responder(200, (WEB / "acceso.html").read_bytes(), "text/html")
        elif self.path in ("/ajustes", "/ajustes.html"):
            if not self.tiene_sesion():
                return self.responder(303, b"", "text/plain", (("Location", "/acceso"),))
            self.responder(200, (WEB / "ajustes.html").read_bytes(), "text/html")
        elif self.path in ("/estilos.css", "/css/estilos.css"):
            # Sirve la hoja de estilos.
            self.responder(200, (WEB / "css" / "estilos.css").read_bytes(), "text/css")
        elif self.path in ("/doc/Logo.png", "/img/Logo.png"):
            # Sirve el logotipo usado por la interfaz.
            self.responder(200, (WEB / "img" / "Logo.png").read_bytes(), "image/png")
        # Módulo de consulta: descarga de la fuente y últimas consultas.
        elif self.path == "/respuesta.txt":
            if not self.tiene_sesion():
                return self.responder(303, b"", "text/plain", (("Location", "/acceso"),))
            try:
                contenido = ARCHIVO_RESPUESTA.read_bytes()
            except OSError:
                return self.responder(404, {"mensaje": "Fichero de respuesta no encontrado"})
            return self.responder(200, contenido, "text/plain", (
                ("Content-Disposition", 'attachment; filename="respuesta.txt"'),
                ("Cache-Control", "no-store"),
            ))
        # Devuelve hasta las últimas 10 consultas del usuario autenticado.
        elif self.path == "/consultas":
            identidad = self.usuario_y_id_sesion()
            if identidad is None:
                return self.responder(401, {"mensaje": "Inicia sesión para continuar"})
            usuario_id, _ = identidad
            try:
                con = conectar_consultas()
                try:
                    filas = con.execute(
                        "SELECT pregunta, respuesta, ficheros, fecha_hora "
                        "FROM consultas WHERE usuario_id = ? "
                        "ORDER BY id DESC LIMIT ?",
                        (usuario_id, NUMERO_CONSULTAS_RECIENTES),
                    ).fetchall()
                finally:
                    con.close()
                consultas = [
                    {
                        "pregunta": pregunta,
                        "respuesta": respuesta,
                        "ficheros": enlaces_descarga_ficheros(json.loads(ficheros)),
                        "fecha_hora": fecha_hora,
                    }
                    for pregunta, respuesta, ficheros, fecha_hora in filas
                ]
            except (sqlite3.Error, json.JSONDecodeError, ValueError):
                print("Error: no se pudo leer el historial de consultas.")
                return self.responder(500, {"mensaje": "No se pudo cargar el historial"})
            return self.responder(200, {"consultas": consultas}, encabezados=(
                ("Cache-Control", "no-store"),
            ))
        # Devuelve la identidad y el rol del usuario. Si es administrador, también devuelve la tabla de cuentas.
        elif self.path == "/usuarios":
            # Devuelve la identidad y, si es administrador, la tabla de cuentas.
            sesion = self.token_sesion()
            with SEGURO_SESIONES:
                ahora = time.monotonic()
                limpiar_sesiones_expiradas(ahora)
                usuario_actual = SESIONES.get(sesion)
                if usuario_actual is None:
                    return self.responder(401, {"mensaje": "Inicia sesión para continuar"})
                con = conectar()
                rol = con.execute("SELECT rol FROM usuarios WHERE usuario = ?",
                                  (usuario_actual,)).fetchone()[0]
                if rol == "admin":
                    # Devuelve todas las cuentas ordenadas por ID al panel de administración.
                    filas = con.execute(
                        "SELECT id, usuario, rol, conectado, created_at, updated_at "
                        "FROM usuarios ORDER BY id ASC"
                    ).fetchall()
                    usuarios = [
                        {
                            "id": identificador,
                            "usuario": nombre,
                            "rol": user_rol,
                            "conectado": bool(conectado),
                            "created_at": creado,
                            "updated_at": actualizado,
                        }
                        for identificador, nombre, user_rol, conectado, creado, actualizado in filas
                    ]
                else:
                    usuarios = []
                con.close()
            # Evita reutilizar datos de sesión obsoletos.
            self.responder(200, {
                "usuario": usuario_actual,
                "rol": rol,
                "usuarios": usuarios,
            }, encabezados=(
                ("Cache-Control", "no-store"),
            ))
        else:
            # Rechaza rutas GET desconocidas.
            self.responder(404, {"mensaje": "No encontrado"})

    # Lee y valida el cuerpo JSON de una petición POST.
    def leer_datos(self, maximo=4096):
        """Lee y valida un objeto JSON del cuerpo de una petición POST."""
        try:
            # Requiere una longitud válida antes de leer.
            tamano = int(self.headers.get("Content-Length", ""))
        except ValueError as error:
            raise ValueError("Longitud de petición inválida") from error
        if not 0 < tamano <= maximo:
            raise ValueError("Tamaño de petición inválido")
        # Rechaza cuerpos vacíos o mayores del límite configurado.
        contenido = self.rfile.read(tamano)
        if len(contenido) != tamano:
            raise ValueError("Cuerpo incompleto")
        datos = json.loads(contenido)
        # Requiere un objeto JSON.
        if not isinstance(datos, dict):
            raise ValueError("Se esperaba un objeto JSON")
        return datos

    # Extrae usuario y password del JSON, verificando antes que sean cadenas de texto.
    def leer_credenciales(self):
        """Extrae y valida usuario/contraseña enviados desde Acceso."""
        datos = self.leer_datos()
        usuario = datos.get("usuario")
        password = datos.get("password")
        if not isinstance(usuario, str) or not isinstance(password, str):
            raise ValueError("Credenciales inválidas")
        return usuario.strip(), password

    # Despachador POST: delega en el controlador del módulo correspondiente.
    def do_POST(self):
        """Enruta peticiones POST de Acceso, Ajustes, sesión y Consultas."""
        if self.path == "/consulta":
            return self.post_consulta()
        if self.path.startswith("/admin/"):
            return self.post_admin()
        if self.path == "/cuenta/password":
            return self.post_cambiar_password()
        if self.path == "/actividad":
            return self.post_actividad()
        if self.path == "/logout":
            return self.post_logout()
        if self.path in ("/registro", "/login"):
            return self.post_acceso()
        return self.responder(404, {"mensaje": "No encontrado"})

    # Gestiona el login y el registro de usuarios.
    def post_acceso(self):
        """Crea cuentas desde Registro o autentica usuarios existentes."""
        try:
            # Comparte la validación de acceso y registro.
            usuario, password = self.leer_credenciales()
        except ValueError:
            return self.responder(400, {"mensaje": "Petición no válida"})

        if self.path == "/registro":
            # Repite en el servidor los límites del formulario.
            if not usuario or len(usuario) > LONGITUD_MAXIMA_USUARIO or len(password) < 8:
                return self.responder(400, {
                    "mensaje": f"El usuario debe tener 1-{LONGITUD_MAXIMA_USUARIO} caracteres y la contraseña al menos 8"
                })
            if not registrar_usuario(usuario, password):
                return self.responder(409, {"mensaje": "Ese usuario ya existe"})
            return self.responder(201, {
                "mensaje": "Cuenta creada. Ya puedes iniciar sesión.",
                "usuario": usuario,
            })

        # Crea una sesión solo si las credenciales son correctas.
        if comprobar(usuario, password):
            sesion = secrets.token_urlsafe(32)
            with SEGURO_SESIONES:
                # Asigna un token aleatorio y registra su inicio de actividad.
                SESIONES[sesion] = usuario
                ULTIMA_ACTIVIDAD[sesion] = time.monotonic()
                establecer_conectado(usuario, True)
            # Envía el token en una cookie HttpOnly.
            self.responder(200, {"mensaje": f"Acceso concedido. Bienvenido, {usuario}."}, encabezados=(
                # HttpOnly protege el token; SameSite limita envíos entre sitios.
                ("Set-Cookie", f"sesion={sesion}; Path=/; HttpOnly; SameSite=Strict"),
                ("Cache-Control", "no-store"),
            ))
        else:
            # Usa el mismo error para usuario o contraseña incorrectos.
            self.responder(401, {"mensaje": "Usuario o contraseña incorrectos"})

    # Ajustes: gestión de usuarios por administradores.
    def post_admin(self):
        """Autoriza al administrador y procesa alta, rol, contraseña o baja."""
        administrador, estado_admin = self.comprobar_administrador()
        if estado_admin != 200:
            mensaje = "Inicia sesión para continuar" if estado_admin == 401 else "Se requiere rol de administrador"
            return self.responder(estado_admin, {"mensaje": mensaje})
        try:
            datos = self.leer_datos()
        except ValueError:
            return self.responder(400, {"mensaje": "Petición no válida"})
        # Crea una cuenta con el rol solicitado.
        if self.path == "/admin/usuarios":
            usuario = datos.get("usuario")
            password = datos.get("password")
            rol = datos.get("rol")
            if (not isinstance(usuario, str) or not usuario.strip()
                    or len(usuario.strip()) > LONGITUD_MAXIMA_USUARIO
                    or not isinstance(password, str) or len(password) < 8
                    or rol not in ("admin", "user")):
                return self.responder(400, {
                    "mensaje": f"El usuario admite hasta {LONGITUD_MAXIMA_USUARIO} caracteres; indica una contraseña de 8 o más y un rol válido"
                })
            usuario = usuario.strip()
            if not registrar_usuario(usuario, password, rol):
                return self.responder(409, {"mensaje": "Ese usuario ya existe"})
            return self.responder(201, {"mensaje": f"Usuario {usuario} creado"})

        usuario = datos.get("usuario")
        if not isinstance(usuario, str) or not usuario.strip():
            return self.responder(400, {"mensaje": "Usuario no válido"})
        usuario = usuario.strip()

        # Cambia el rol de un usuario existente.
        if self.path == "/admin/usuarios/rol":
            rol = datos.get("rol")
            if rol not in ("admin", "user"):
                return self.responder(400, {"mensaje": "Rol no válido"})
            with SEGURO_SESIONES:
                cambiado = cambiar_rol(usuario, rol)
                existe = None
                if not cambiado:
                    con = conectar()
                    existe = con.execute(
                        "SELECT 1 FROM usuarios WHERE usuario = ?", (usuario,)
                    ).fetchone()
                    con.close()
            if not cambiado and existe:
                return self.responder(409, {"mensaje": "No se puede quitar el rol del último administrador"})
            if not cambiado:
                return self.responder(404, {"mensaje": "Usuario no encontrado"})
            return self.responder(200, {"mensaje": f"Rol de {usuario} actualizado"})

        # Restablece la contraseña de un usuario y cierra sus sesiones activas.
        if self.path == "/admin/usuarios/password":
            password = datos.get("password")
            if not isinstance(password, str) or len(password) < 8:
                return self.responder(400, {"mensaje": "La contraseña debe tener al menos 8 caracteres"})
            with SEGURO_SESIONES:
                if not actualizar_password(usuario, password):
                    return self.responder(404, {"mensaje": "Usuario no encontrado"})
                tokens = [token for token, nombre in SESIONES.items() if nombre == usuario]
                for token in tokens:
                    SESIONES.pop(token, None)
                    ULTIMA_ACTIVIDAD.pop(token, None)
                establecer_conectado(usuario, False)
            encabezados = ()
            if usuario == administrador:
                encabezados = (("Set-Cookie", "sesion=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"),)
            return self.responder(
                200, {"mensaje": f"Contraseña de {usuario} restablecida"},
                encabezados=encabezados,
            )
        
        # Elimina la cuenta de un usuario.
        if self.path == "/admin/usuarios/eliminar":
            if usuario == administrador:
                return self.responder(400, {"mensaje": "No puedes eliminar tu propia cuenta"})
            with SEGURO_SESIONES:
                resultado = eliminar_usuario(usuario)
                if resultado == "deleted":
                    tokens = [token for token, nombre in SESIONES.items() if nombre == usuario]
                    for token in tokens:
                        SESIONES.pop(token, None)
                        ULTIMA_ACTIVIDAD.pop(token, None)
            if resultado == "not_found":
                return self.responder(404, {"mensaje": "Usuario no encontrado"})
            if resultado == "last_admin":
                return self.responder(409, {"mensaje": "No se puede eliminar al último administrador"})
            return self.responder(200, {"mensaje": f"Usuario {usuario} eliminado"})

        return self.responder(404, {"mensaje": "No encontrado"})

    # Cambio de contraseña de la propia cuenta.
    def post_cambiar_password(self):
        """Valida la contraseña actual y cambia la contraseña del usuario."""
        try:
            datos = self.leer_datos()
        except ValueError:
            return self.responder(400, {"mensaje": "Petición no válida"})
        password_actual = datos.get("password_actual")
        password_nueva = datos.get("password_nueva")
        if not isinstance(password_actual, str) or not isinstance(password_nueva, str):
            return self.responder(400, {"mensaje": "Indica la contraseña actual y la nueva contraseña"})
        if len(password_nueva) < 8:
            return self.responder(400, {"mensaje": "La nueva contraseña debe tener al menos 8 caracteres"})

        token = self.token_sesion()
        with SEGURO_SESIONES:
            limpiar_sesiones_expiradas(time.monotonic())
            usuario = SESIONES.get(token)
        if usuario is None:
            return self.responder(401, {"mensaje": "Inicia sesión para continuar"})
        if not comprobar(usuario, password_actual):
            return self.responder(403, {"mensaje": "La contraseña actual no es correcta"})

        with SEGURO_SESIONES:
            ahora = time.monotonic()
            limpiar_sesiones_expiradas(ahora)
            if SESIONES.get(token) != usuario:
                return self.responder(401, {"mensaje": "La sesión ha caducado"})
            if not actualizar_password(usuario, password_nueva):
                return self.responder(404, {"mensaje": "Usuario no encontrado"})
            otras_sesiones = [
                otra_sesion for otra_sesion, nombre in SESIONES.items()
                if nombre == usuario and otra_sesion != token
            ]
            for otra_sesion in otras_sesiones:
                SESIONES.pop(otra_sesion, None)
                ULTIMA_ACTIVIDAD.pop(otra_sesion, None)
            ULTIMA_ACTIVIDAD[token] = ahora
            establecer_conectado(usuario, True)
        return self.responder(200, {
            "mensaje": "Contraseña actualizada. Se cerraron las demás sesiones."
        })

    # Renueva el tiempo de actividad de la sesión autenticada.
    def post_actividad(self):
        """Renueva el límite de inactividad para la sesión autenticada."""
        with SEGURO_SESIONES:
            ahora = time.monotonic()
            limpiar_sesiones_expiradas(ahora)
            token = self.token_sesion()
            if token not in SESIONES:
                return self.responder(401, {"mensaje": "Inicia sesión para continuar"})
            ULTIMA_ACTIVIDAD[token] = ahora
        return self.responder(200, {"ok": True})

    # Cierra la sesión actual.
    def post_logout(self):
        """Revoca la sesión actual, actualiza el estado y borra su cookie."""
        with SEGURO_SESIONES:
            token = self.token_sesion()
            usuario = SESIONES.pop(token, None)
            ULTIMA_ACTIVIDAD.pop(token, None)
            if usuario and usuario not in SESIONES.values():
                establecer_conectado(usuario, False)
        return self.responder(200, {"ok": True}, encabezados=(
            ("Set-Cookie", "sesion=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"),
        ))

    # Recibe una pregunta, obtiene la respuesta y guarda el historial. Pte de implementar la respuesta con IA.
    def post_consulta(self):
        """Valida una pregunta, obtiene la respuesta y la guarda en Consultas."""
        identidad = self.usuario_y_id_sesion()
        if identidad is None:
            return self.responder(401, {"mensaje": "Inicia sesión para continuar"})
        usuario_id, usuario = identidad

        try:
            datos = self.leer_datos(maximo=12000)
        except ValueError:
            return self.responder(400, {"mensaje": "Petición no válida"})
        pregunta = datos.get("pregunta")
        if not isinstance(pregunta, str):
            return self.responder(400, {"mensaje": "La consulta debe ser texto"})
        pregunta = pregunta.strip()
        if not pregunta or len(pregunta) > LONGITUD_MAXIMA_CONSULTA:
            return self.responder(400, {
                "mensaje": f"La consulta debe tener entre 1 y {LONGITUD_MAXIMA_CONSULTA} caracteres"
            })

        try:
            respuesta = ARCHIVO_RESPUESTA.read_text(encoding="utf-8").strip()
        except OSError:
            print("Error: no se pudo leer respuesta.txt.")
            return self.responder(500, {"mensaje": "No se pudo obtener la respuesta"})
        if not respuesta:
            print("Error: respuesta.txt está vacío.")
            return self.responder(500, {"mensaje": "El fichero de respuesta está vacío"})

        ficheros = ["respuesta.txt"]
        try:
            guardar_consulta(usuario_id, usuario, pregunta, respuesta, ficheros)
        except sqlite3.Error:
            print("Error: no se pudo guardar la consulta en consultas.db.")
            return self.responder(500, {"mensaje": "No se pudo guardar la consulta"})

        return self.responder(200, {
            "pregunta": pregunta,
            "respuesta": respuesta,
            "ficheros": enlaces_descarga_ficheros(ficheros),
        }, encabezados=(("Cache-Control", "no-store"),))


# Bloque de arranque del servidor.
if __name__ == "__main__":
    # Admite comandos administrativos o inicia el servidor.
    if len(sys.argv) == 4 and sys.argv[1] == "add":
        # Crea una cuenta o actualiza su contraseña desde la consola.
        guardar_usuario(sys.argv[2], sys.argv[3])
        print(f"Usuario '{sys.argv[2]}' guardado.")
    elif len(sys.argv) == 4 and sys.argv[1] == "role":
        # Aplica los roles admitidos por la interfaz.
        if not cambiar_rol(sys.argv[2], sys.argv[3]):
            sys.exit("Rol inválido o usuario no encontrado. Usa admin o user.")
        print(f"Rol de '{sys.argv[2]}' actualizado a '{sys.argv[3]}'.")
    else:
        # Comprueba las bases y el esquema antes de iniciar.
        try:
            validar_bases_datos()
        except (FileNotFoundError, sqlite3.Error) as error:
            sys.exit(f"No se puede iniciar la aplicación con las bases de datos actuales: {error}")
        servidor = ThreadingHTTPServer(("127.0.0.1", 8000), Manejador)
        # Limpia los indicadores de sesiones que no sobreviven al reinicio.
        restablecer_conexiones()
        print("Servidor en http://localhost:8000  (Ctrl+C para parar)")
        servidor.serve_forever()
