"""
SAES 2.0 - Sistema de Administración Escolar
Aplicación principal Flask

Estructura:
    - Autenticación con sesiones (Flask-Login)
    - Autorización por rol (administrador, gestion, alumno)
    - CRUD de usuarios de gestión (solo administrador)
    - CRUD de alumnos, materias y calificaciones (solo gestion)
    - Vista de calificaciones y cambio de foto de perfil (alumno)
    - Subida de fotos de perfil a Azure Blob Storage
"""

import os
import re
from datetime import datetime

from flask import Flask, render_template, redirect, url_for, request, flash, jsonify, abort
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import mysql.connector
from mysql.connector import pooling
from azure.storage.blob import BlobServiceClient, ContentSettings
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cambia-esta-clave-en-produccion")

# ============================================================
# Configuración de Base de Datos (vm-db, fuera del balanceador)
# ============================================================
# Configuración corregida con los datos reales
DB_CONFIG = {
    "host": os.environ.get("DB_HOST", "10.0.2.4"),
    "port": int(os.environ.get("DB_PORT", 3306)),
    "user": os.environ.get("DB_USER", "adan"),
    "password": os.environ.get("DB_PASSWORD", "Diavloguardian1999.es"),
    "database": os.environ.get("DB_NAME", "saes2_db"),
}

cnx_pool = pooling.MySQLConnectionPool(
    pool_name="saes2_pool",
    pool_size=5,
    **DB_CONFIG
)


def get_db():
    """Obtiene una conexión del pool de MySQL."""
    return cnx_pool.get_connection()


# ============================================================
# Configuración de Azure Blob Storage (fotos de perfil)
# ============================================================
AZURE_STORAGE_CONNECTION_STRING = os.environ.get("AZURE_STORAGE_CONNECTION_STRING", "")
AZURE_CONTAINER_NAME = os.environ.get("AZURE_CONTAINER_NAME", "fotos-perfil")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def subir_foto_blob(file_obj, boleta_o_id):
    """
    Sube una imagen a Azure Blob Storage y devuelve (nombre_blob, url_publica).
    Requiere que la cuenta tenga --allow-blob-public-access true
    y el contenedor 'fotos-perfil' configurado como tipo blob (acceso público).
    """
    blob_service_client = BlobServiceClient.from_connection_string(
        AZURE_STORAGE_CONNECTION_STRING
    )
    container_client = blob_service_client.get_container_client(AZURE_CONTAINER_NAME)

    ext = file_obj.filename.rsplit(".", 1)[1].lower()
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    blob_name = f"perfil_{boleta_o_id}_{timestamp}.{ext}"

    content_settings = ContentSettings(content_type=f"image/{ext}")
    container_client.upload_blob(
        name=blob_name,
        data=file_obj.stream,
        overwrite=True,
        content_settings=content_settings
    )

    blob_url = container_client.get_blob_client(blob_name).url
    return blob_name, blob_url


# ============================================================
# Flask-Login
# ============================================================
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Por favor inicia sesión para acceder a esta página."
login_manager.login_message_category = "warning"


class Usuario(UserMixin):
    """Modelo de usuario para Flask-Login. Representa cualquiera de los 3 roles."""

    def __init__(self, id, nombre_completo, rol, boleta=None, correo=None,
                 edad=None, cargo=None, foto_perfil_url=None):
        self.id = id
        self.nombre_completo = nombre_completo
        self.rol = rol
        self.boleta = boleta
        self.correo = correo
        self.edad = edad
        self.cargo = cargo
        self.foto_perfil_url = foto_perfil_url

    @staticmethod
    def from_row(row):
        if row is None:
            return None
        return Usuario(
            id=row["id"],
            nombre_completo=row["nombre_completo"],
            rol=row["rol"],
            boleta=row.get("boleta"),
            correo=row.get("correo"),
            edad=row.get("edad"),
            cargo=row.get("cargo"),
            foto_perfil_url=row.get("foto_perfil_url"),
        )


@login_manager.user_loader
def load_user(user_id):
    conn = get_db()
    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT * FROM usuarios WHERE id = %s AND activo = TRUE", (user_id,))
        row = cursor.fetchone()
        cursor.close()
        return Usuario.from_row(row)
    finally:
        conn.close()


# ============================================================
# Decorador de autorización por rol
# ============================================================
def rol_requerido(*roles_permitidos):
    """Restringe el acceso a una vista según el rol del usuario actual."""
    def decorador(f):
        from functools import wraps

        @wraps(f)
        def envoltura(*args, **kwargs):
            if current_user.rol not in roles_permitidos:
                abort(403)
            return f(*args, **kwargs)
        return envoltura
    return decorador


# ============================================================
# Validación de contraseñas
# Requisito: mayúscula, minúscula, número y carácter especial
# ============================================================
PASSWORD_REGEX = re.compile(r"^(?=.*[A-Z])(?=.*[a-z])(?=.*\d)(?=.*[!@#$%^&*(),.?\":{}|<>]).{8,}$")


def password_valida(password):
    return bool(PASSWORD_REGEX.match(password))


# ============================================================
# Rutas: Autenticación
# ============================================================

@app.route("/", methods=["GET"])
def index():
    """Página principal: redirige según sesión o muestra login."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        identificador = request.form.get("identificador", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        try:
            cursor = conn.cursor(dictionary=True)
            # El identificador puede ser boleta (alumno) o correo (gestion/admin)
            cursor.execute(
                """
                SELECT * FROM usuarios
                WHERE (boleta = %s OR correo = %s) AND activo = TRUE
                """,
                (identificador, identificador)
            )
            row = cursor.fetchone()
            cursor.close()
        finally:
            conn.close()

        if row and check_password_hash(row["contrasena_hash"], password):
            usuario = Usuario.from_row(row)
            login_user(usuario)
            flash(f"Bienvenido, {usuario.nombre_completo}.", "success")
            return redirect(url_for("dashboard"))

        flash("Credenciales incorrectas. Verifica tu boleta/correo y contraseña.", "danger")

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("Sesión cerrada correctamente.", "info")
    return redirect(url_for("login"))


# ============================================================
# Rutas: Dashboard (redirección por rol)
# ============================================================

@app.route("/dashboard")
@login_required
def dashboard():
    if current_user.rol == "administrador":
        return redirect(url_for("admin_gestion_lista"))
    elif current_user.rol == "gestion":
        return redirect(url_for("gestion_alumnos_lista"))
    elif current_user.rol == "alumno":
        return redirect(url_for("alumno_calificaciones"))
    abort(403)


# ============================================================
# Rutas: ADMINISTRADOR
# CRUD de usuarios de tipo "gestion"
# ============================================================

@app.route("/admin/gestion")
@login_required
@rol_requerido("administrador")
def admin_gestion_lista():
    conn = get_db()
    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT * FROM usuarios WHERE rol = 'gestion' ORDER BY nombre_completo"
        )
        usuarios_gestion = cursor.fetchall()
        cursor.close()
    finally:
        conn.close()

    return render_template("admin_gestion.html", gestores=usuarios_gestion)


@app.route("/admin/gestion/crear", methods=["POST"])
@login_required
@rol_requerido("administrador")
def admin_gestion_crear():
    nombre = request.form.get("nombre_completo", "").strip()
    correo = request.form.get("correo", "").strip()
    cargo = request.form.get("cargo", "").strip()
    password = request.form.get("password", "")

    if not password_valida(password):
        flash("La contraseña debe tener mayúscula, minúscula, número y carácter especial (mín. 8).", "danger")
        return redirect(url_for("admin_gestion_lista"))

    password_hash = generate_password_hash(password)

    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO usuarios (nombre_completo, correo, contrasena_hash, rol, cargo)
            VALUES (%s, %s, %s, 'gestion', %s)
            """,
            (nombre, correo, password_hash, cargo)
        )
        conn.commit()
        cursor.close()
    except mysql.connector.IntegrityError:
        flash("Ya existe un usuario con ese correo.", "danger")
    else:
        flash(f"Usuario de gestión '{nombre}' creado correctamente.", "success")
    finally:
        conn.close()

    return redirect(url_for("admin_gestion_lista"))


@app.route("/admin/gestion/<int:usuario_id>/actualizar", methods=["POST"])
@login_required
@rol_requerido("administrador")
def admin_gestion_actualizar(usuario_id):
    nombre = request.form.get("nombre_completo", "").strip()
    correo = request.form.get("correo", "").strip()
    cargo = request.form.get("cargo", "").strip()
    password = request.form.get("password", "").strip()

    conn = get_db()
    try:
        cursor = conn.cursor()
        if password:
            if not password_valida(password):
                flash("La contraseña debe tener mayúscula, minúscula, número y carácter especial (mín. 8).", "danger")
                return redirect(url_for("admin_gestion_lista"))
            password_hash = generate_password_hash(password)
            cursor.execute(
                """
                UPDATE usuarios
                SET nombre_completo=%s, correo=%s, cargo=%s, contrasena_hash=%s
                WHERE id=%s AND rol='gestion'
                """,
                (nombre, correo, cargo, password_hash, usuario_id)
            )
        else:
            cursor.execute(
                """
                UPDATE usuarios
                SET nombre_completo=%s, correo=%s, cargo=%s
                WHERE id=%s AND rol='gestion'
                """,
                (nombre, correo, cargo, usuario_id)
            )
        conn.commit()
        cursor.close()
    finally:
        conn.close()

    flash("Usuario de gestión actualizado correctamente.", "success")
    return redirect(url_for("admin_gestion_lista"))


@app.route("/admin/gestion/<int:usuario_id>/eliminar", methods=["POST"])
@login_required
@rol_requerido("administrador")
def admin_gestion_eliminar(usuario_id):
    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM usuarios WHERE id=%s AND rol='gestion'", (usuario_id,))
        conn.commit()
        cursor.close()
    finally:
        conn.close()

    flash("Usuario de gestión eliminado.", "info")
    return redirect(url_for("admin_gestion_lista"))


# ============================================================
# Rutas: GESTIÓN
# CRUD de alumnos, asignación de materias y calificaciones
# ============================================================

@app.route("/gestion/alumnos")
@login_required
@rol_requerido("gestion")
def gestion_alumnos_lista():
    conn = get_db()
    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT * FROM usuarios WHERE rol = 'alumno' ORDER BY nombre_completo"
        )
        alumnos = cursor.fetchall()
        cursor.close()
    finally:
        conn.close()

    return render_template("gestion_alumnos.html", alumnos=alumnos)


@app.route("/gestion/alumnos/crear", methods=["POST"])
@login_required
@rol_requerido("gestion")
def gestion_alumnos_crear():
    nombre = request.form.get("nombre_completo", "").strip()
    boleta = request.form.get("boleta", "").strip()
    edad = request.form.get("edad", "").strip()
    password = request.form.get("password", "")

    if not password_valida(password):
        flash("La contraseña debe tener mayúscula, minúscula, número y carácter especial (mín. 8).", "danger")
        return redirect(url_for("gestion_alumnos_lista"))

    password_hash = generate_password_hash(password)

    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO usuarios (nombre_completo, boleta, edad, contrasena_hash, rol)
            VALUES (%s, %s, %s, %s, 'alumno')
            """,
            (nombre, boleta, edad or None, password_hash)
        )
        conn.commit()
        cursor.close()
    except mysql.connector.IntegrityError:
        flash("Ya existe un alumno con esa boleta.", "danger")
    else:
        flash(f"Alumno '{nombre}' registrado correctamente.", "success")
    finally:
        conn.close()

    return redirect(url_for("gestion_alumnos_lista"))


@app.route("/gestion/alumnos/<int:alumno_id>")
@login_required
@rol_requerido("gestion")
def gestion_alumno_detalle(alumno_id):
    conn = get_db()
    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT * FROM usuarios WHERE id=%s AND rol='alumno'", (alumno_id,))
        alumno = cursor.fetchone()
        if not alumno:
            cursor.close()
            abort(404)

        cursor.execute(
            """
            SELECT i.id AS inscripcion_id, m.id AS materia_id, m.nombre_materia,
                   i.parcial_1, i.parcial_2, i.parcial_3, i.final
            FROM inscripciones i
            JOIN materias m ON m.id = i.materia_id
            WHERE i.alumno_id = %s
            ORDER BY m.nombre_materia
            """,
            (alumno_id,)
        )
        inscripciones = cursor.fetchall()

        cursor.execute(
            """
            SELECT m.id, m.nombre_materia FROM materias m
            WHERE m.id NOT IN (
                SELECT materia_id FROM inscripciones WHERE alumno_id = %s
            )
            ORDER BY m.nombre_materia
            """,
            (alumno_id,)
        )
        materias_disponibles = cursor.fetchall()
        cursor.close()
    finally:
        conn.close()

    return render_template(
        "gestion_alumno_detalle.html",
        alumno=alumno,
        inscripciones=inscripciones,
        materias_disponibles=materias_disponibles,
    )


@app.route("/gestion/alumnos/<int:alumno_id>/inscribir", methods=["POST"])
@login_required
@rol_requerido("gestion")
def gestion_inscribir_materia(alumno_id):
    materia_id = request.form.get("materia_id")

    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO inscripciones (alumno_id, materia_id) VALUES (%s, %s)",
            (alumno_id, materia_id)
        )
        conn.commit()
        cursor.close()
    except mysql.connector.IntegrityError:
        flash("El alumno ya está inscrito en esa materia.", "warning")
    else:
        flash("Materia asignada correctamente.", "success")
    finally:
        conn.close()

    return redirect(url_for("gestion_alumno_detalle", alumno_id=alumno_id))


@app.route("/gestion/inscripciones/<int:inscripcion_id>/calificar", methods=["POST"])
@login_required
@rol_requerido("gestion")
def gestion_calificar(inscripcion_id):
    alumno_id = request.form.get("alumno_id")

    def parse_calif(valor):
        if valor in (None, ""):
            return None
        try:
            num = float(valor)
            if 0 <= num <= 10:
                return num
        except ValueError:
            pass
        return None

    p1 = parse_calif(request.form.get("parcial_1"))
    p2 = parse_calif(request.form.get("parcial_2"))
    p3 = parse_calif(request.form.get("parcial_3"))

    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE inscripciones
            SET parcial_1=%s, parcial_2=%s, parcial_3=%s
            WHERE id=%s
            """,
            (p1, p2, p3, inscripcion_id)
        )
        conn.commit()
        cursor.close()
    finally:
        conn.close()

    flash("Calificaciones actualizadas.", "success")
    return redirect(url_for("gestion_alumno_detalle", alumno_id=alumno_id))


# ============================================================
# Rutas: ALUMNO
# Vista de materias/calificaciones y cambio de foto de perfil
# ============================================================

@app.route("/alumno/calificaciones")
@login_required
@rol_requerido("alumno")
def alumno_calificaciones():
    conn = get_db()
    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            """
            SELECT m.nombre_materia, i.parcial_1, i.parcial_2, i.parcial_3, i.final
            FROM inscripciones i
            JOIN materias m ON m.id = i.materia_id
            WHERE i.alumno_id = %s
            ORDER BY m.nombre_materia
            """,
            (current_user.id,)
        )
        materias = cursor.fetchall()
        cursor.close()
    finally:
        conn.close()

    return render_template("alumno_calificaciones.html", materias=materias)


@app.route("/perfil", methods=["GET", "POST"])
@login_required
@rol_requerido("alumno", "gestion") # Ahora ambos pueden entrar
def perfil_usuario():
    if request.method == "POST":
        file = request.files.get("foto")

        if not file or file.filename == "":
            flash("No se seleccionó ningún archivo.", "warning")
            return redirect(url_for("perfil_usuario"))

        if not allowed_file(file.filename):
            flash("Formato no permitido. Usa PNG, JPG, JPEG, GIF o WEBP.", "danger")
            return redirect(url_for("perfil_usuario"))

        # Usa boleta si es alumno, o el ID si es gestión
        identificador = current_user.boleta if current_user.rol == "alumno" else f"gestion_{current_user.id}"
        blob_name, blob_url = subir_foto_blob(file, identificador)

        conn = get_db()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE usuarios SET foto_perfil=%s, foto_perfil_url=%s WHERE id=%s",
                (blob_name, blob_url, current_user.id)
            )
            conn.commit()
            cursor.close()
        finally:
            conn.close()

        current_user.foto_perfil_url = blob_url
        flash("Foto de perfil actualizada correctamente.", "success")
        return redirect(url_for("perfil_usuario"))

    # Renderizamos el mismo HTML para ambos
    return render_template("perfil.html")


# ============================================================
# Manejo de errores
# ============================================================

@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", codigo=403,
                            mensaje="No tienes permiso para acceder a esta página."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", codigo=404,
                            mensaje="La página que buscas no existe."), 404


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
