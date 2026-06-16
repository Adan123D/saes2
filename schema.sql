-- ============================================================
-- SAES 2.0 - Esquema de Base de Datos
-- Sistema de Administración Escolar
-- Ejecutar en vm-db (10.0.2.4)
-- ============================================================

CREATE DATABASE IF NOT EXISTS saes2_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE saes2_db;

-- ============================================================
-- Tabla: usuarios
-- Tabla unificada para los tres tipos de usuario
-- (administrador, gestion, alumno)
-- ============================================================
CREATE TABLE usuarios (
    id INT AUTO_INCREMENT PRIMARY KEY,
    boleta VARCHAR(20) UNIQUE,                 -- Solo aplica a alumnos
    nombre_completo VARCHAR(150) NOT NULL,
    correo VARCHAR(150) UNIQUE,                -- Solo aplica a gestion
    contrasena_hash VARCHAR(255) NOT NULL,     -- Hash bcrypt/werkzeug
    rol ENUM('administrador', 'gestion', 'alumno') NOT NULL,
    edad INT,                                   -- Solo aplica a alumnos
    cargo VARCHAR(100),                         -- Solo aplica a gestion (Directivo)
    foto_perfil VARCHAR(255) DEFAULT NULL,      -- Nombre del blob en Storage
    foto_perfil_url VARCHAR(500) DEFAULT NULL,  -- URL completa al blob
    fecha_creacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    activo BOOLEAN DEFAULT TRUE
) ENGINE=InnoDB;

-- ============================================================
-- Tabla: materias
-- Catálogo de materias disponibles
-- ============================================================
CREATE TABLE materias (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nombre_materia VARCHAR(150) NOT NULL,
    fecha_creacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ============================================================
-- Tabla: inscripciones
-- Relación N:M entre alumnos y materias, con calificaciones
-- La calificación final es el promedio de los 3 parciales
-- ============================================================
CREATE TABLE inscripciones (
    id INT AUTO_INCREMENT PRIMARY KEY,
    alumno_id INT NOT NULL,
    materia_id INT NOT NULL,
    parcial_1 DECIMAL(4,2) DEFAULT NULL,
    parcial_2 DECIMAL(4,2) DEFAULT NULL,
    parcial_3 DECIMAL(4,2) DEFAULT NULL,
    final DECIMAL(4,2) GENERATED ALWAYS AS (
        ROUND((
            COALESCE(parcial_1, 0) +
            COALESCE(parcial_2, 0) +
            COALESCE(parcial_3, 0)
        ) / (
            (parcial_1 IS NOT NULL) +
            (parcial_2 IS NOT NULL) +
            (parcial_3 IS NOT NULL) +
            ((parcial_1 IS NULL) AND (parcial_2 IS NULL) AND (parcial_3 IS NULL))
        ), 2)
    ) STORED,
    fecha_inscripcion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (alumno_id) REFERENCES usuarios(id) ON DELETE CASCADE,
    FOREIGN KEY (materia_id) REFERENCES materias(id) ON DELETE CASCADE,
    UNIQUE KEY uq_alumno_materia (alumno_id, materia_id)
) ENGINE=InnoDB;

-- ============================================================
-- Datos iniciales (seed)
-- ============================================================

-- Usuario administrador inicial
-- Contraseña en texto plano antes de hashear: Admin#2025
-- (El hash real se genera con generate_password_hash de Werkzeug,
--  ejecuta seed_admin.py para insertarlo correctamente)

-- Materias de ejemplo
INSERT INTO materias (nombre_materia) VALUES
    ('Cómputo de Alto Desempeño'),
    ('Analítica Avanzada de Datos'),
    ('Cómputo en la Nube'),
    ('Bases de Datos Avanzadas'),
    ('Inteligencia Artificial');
