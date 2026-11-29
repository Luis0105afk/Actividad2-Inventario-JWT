
import os
import getpass
import bcrypt
import psycopg2
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError("Falta DATABASE_URL en el archivo .env")

def crear_usuario():
    print("\n=== CREAR USUARIO DE INVENTARIO ===")

    username = input("Nombre de usuario: ").strip()

    print("\nSelecciona el rol:")
    print("1. Administrador")
    print("2. Almacenista")

    opcion = input("Opción (1 o 2): ").strip()

    if opcion == "1":
        rol = "administrador"
    elif opcion == "2":
        rol = "almacenista"
    else:
        print("Rol inválido.")
        return

    if not username:
        print("El nombre de usuario es obligatorio.")
        return

    password = getpass.getpass("Contraseña: ")
    password_confirmacion = getpass.getpass(
        "Confirmar contraseña: "
    )

    if password != password_confirmacion:
        print("Las contraseñas no coinciden.")
        return

    if len(password) < 8:
        print("La contraseña debe tener al menos 8 caracteres.")
        return

    if len(password.encode("utf-8")) > 72:
        print("La contraseña es demasiado larga.")
        return

    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    ).decode("utf-8")

    conn = None

    try:
        conn = psycopg2.connect(DATABASE_URL)

        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO usuarios_inventario
                (username, password_hash, rol)
                VALUES (%s, %s, %s)
                RETURNING id_usuario;
                """,
                (username, password_hash, rol)
            )

            id_usuario = cursor.fetchone()[0]

        conn.commit()

        print("\nUsuario creado correctamente.")
        print("ID:", id_usuario)
        print("Usuario:", username)
        print("Rol:", rol)

    except psycopg2.errors.UniqueViolation:
        if conn:
            conn.rollback()
        print("Ese nombre de usuario ya existe.")

    except Exception:
        if conn:
            conn.rollback()
        print("No se pudo crear el usuario. Revisa la conexión y la tabla.")

    finally:
        if conn:
            conn.close()

if __name__ == "__main__":
    crear_usuario()