"""
SAES 2.0 - Script para crear el usuario Administrador inicial
Ejecutar UNA VEZ después de crear el esquema con schema.sql

Uso:
    python seed_admin.py
"""

import mysql.connector
from werkzeug.security import generate_password_hash
import getpass

# ============================================================
# Configuración de conexión a la base de datos
# Ajusta según tu .env (vm-db está en 10.0.2.4)
# ============================================================
DB_CONFIG = {
    "host": "10.0.2.4",
    "user": "saes2_app",
    "password": "CAMBIA_ESTA_CONTRASENA",
    "database": "saes2_db"
}


def crear_administrador():
    nombre = input("Nombre completo del administrador: ").strip()
    correo = input("Correo del administrador: ").strip()
    password = getpass.getpass("Contraseña (Mayus, minus, numero y caracter especial): ")

    # Validación básica de complejidad de contraseña
    import re
    patron = r"^(?=.*[A-Z])(?=.*[a-z])(?=.*\d)(?=.*[!@#$%^&*(),.?\":{}|<>]).{8,}$"
    if not re.match(patron, password):
        print("La contraseña no cumple los requisitos de seguridad.")
        print("Debe contener: mayúscula, minúscula, número y carácter especial (mínimo 8 caracteres).")
        return

    password_hash = generate_password_hash(password)

    conn = mysql.connector.connect(**DB_CONFIG)
    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT INTO usuarios (nombre_completo, correo, contrasena_hash, rol, cargo)
        VALUES (%s, %s, %s, 'administrador', 'Director General')
        """,
        (nombre, correo, password_hash)
    )

    conn.commit()
    print(f"Administrador '{nombre}' creado correctamente con id={cursor.lastrowid}.")

    cursor.close()
    conn.close()


if __name__ == "__main__":
    crear_administrador()
